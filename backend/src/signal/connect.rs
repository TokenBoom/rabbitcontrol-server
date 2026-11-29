use std::sync::atomic::Ordering;
use std::time::Instant;

use tokio::sync::mpsc;
use tracing::warn;

use crate::auth::{OwnerGrantTicket, OWNER_GRANT_DEFAULT_TTL};
use crate::ephemeral::{EphemeralError, RelayTokenRecord};
use crate::generated::error_codes::wire as err_code;
use crate::store::normalize_device_id;

use super::codec_tcp::encode_signal_frame;
use super::codec_udp::{compute_punch_start_after_ms, select_legacy_public_udp_pair};
use super::hub::SignalHub;
use super::state::{EnqueueError, PeerCancel, PeerNatUpdate};
use super::types::{SignalMsg, MAX_NONCE_LEN, MAX_SESSION_ID_LEN, PUNCH_SECRET_LEN};
use super::validation::{
    check_sliding_window_rate_limit, non_empty_opt, random_hex, resolve_optional_ascii_token,
    validate_lan_addrs,
};

pub(super) struct ConnectRequestParams {
    pub(super) target_id: String,
    pub(super) session_id: Option<String>,
    pub(super) lan_addrs: Vec<String>,
    pub(super) nonce: Option<String>,
    pub(super) nat_type: Option<String>,
    pub(super) nat_port_delta: Option<i16>,
    pub(super) nat_port_range: Option<[u16; 2]>,
    pub(super) takeover: bool,
}

pub(super) struct RelayAllocParams {
    pub(super) target_id: String,
    pub(super) session_id: Option<String>,
    pub(super) takeover: bool,
}

impl SignalHub {
    pub(super) async fn allocate_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
    ) -> Result<(), &'static str> {
        let max_tokens = self.config.max_relay_tokens;
        if max_tokens == 0 {
            return Err(err_code::RELAY_CAPACITY_EXCEEDED);
        }
        let use_local_tracker = match self.ephemeral.active_relay_token_count().await {
            Ok(Some(active)) => {
                if active >= max_tokens {
                    return Err(err_code::RELAY_CAPACITY_EXCEEDED);
                }
                false
            }
            Ok(None) | Err(_) => {
                // Fallback local cap tracking when backend does not cheaply report count (e.g. Redis).
                let now = Instant::now();
                if self.issued_relay_tokens.len() >= max_tokens {
                    self.issued_relay_tokens.retain(|_, exp| *exp > now);
                    if self.issued_relay_tokens.len() >= max_tokens {
                        return Err(err_code::RELAY_CAPACITY_EXCEEDED);
                    }
                }
                true
            }
        };

        match self
            .ephemeral
            .put_relay_token(token, record, self.config.relay_token_ttl)
            .await
        {
            Ok(()) => {
                if use_local_tracker {
                    if let Some(exp) = Instant::now().checked_add(self.config.relay_token_ttl) {
                        self.issued_relay_tokens.insert(token.to_string(), exp);
                    }
                }
                Ok(())
            }
            Err(EphemeralError::RelayTokenCapacityExceeded(_)) => {
                Err(err_code::RELAY_CAPACITY_EXCEEDED)
            }
            Err(err) => {
                warn!(error = %err, "failed to store relay token in ephemeral store");
                Err(err_code::RELAY_TOKEN_ERROR)
            }
        }
    }

    async fn cleanup_relay_token(&self, token: &str) {
        self.issued_relay_tokens.remove(token);
        if let Err(err) = self.ephemeral.take_relay_token(token).await {
            warn!(error = %err, "failed to clean up undelivered relay token");
        }
    }

    async fn authorize_peer_connection(
        &self,
        caller_device_id: &str,
        target_device_id: &str,
        session_id: &str,
    ) -> Result<(Option<OwnerGrantTicket>, bool), (&'static str, String)> {
        let caller_peer = self
            .peers
            .get(caller_device_id)
            .map(|p| (p.owner_user_id, p.device_pubkey.clone()));
        let caller_in_peers = caller_peer.is_some();
        let (peer_owner_uid, peer_pubkey) = caller_peer.unwrap_or((None, String::new()));

        let (caller_uid, caller_pubkey) = match self.device_store.get_by_id(caller_device_id).await
        {
            Ok(Some(rec)) => {
                if rec.disabled {
                    return Err((err_code::PEER_DISABLED, "当前设备已被禁用".to_string()));
                }
                if caller_in_peers && peer_owner_uid != rec.owner_user_id {
                    return Err((
                        err_code::UNAUTHORIZED,
                        "设备归属已变更，请重新登录认证".to_string(),
                    ));
                }
                let pk = if !rec.device_pubkey.trim().is_empty() {
                    rec.device_pubkey
                } else {
                    peer_pubkey
                };
                (rec.owner_user_id, pk)
            }
            Ok(None)
                if caller_in_peers && !self.config.require_auth && peer_owner_uid.is_none() =>
            {
                (None, peer_pubkey)
            }
            Ok(None) => return Err((err_code::UNAUTHORIZED, "当前设备未注册或已失效".to_string())),
            Err(err) => {
                warn!(caller = %caller_device_id, error = %err, "failed to load caller device for authorization");
                return Err((err_code::INTERNAL_ERROR, "校验当前设备状态失败".to_string()));
            }
        };
        let target_peer_rc = self
            .peers
            .get(target_device_id)
            .map(|p| p.allow_remote_control);
        let (target_uid, target_allow_assist, target_allow_remote_control) = match self
            .device_store
            .get_by_id(target_device_id)
            .await
        {
            Ok(Some(rec)) => {
                if rec.disabled {
                    return Err((err_code::PEER_DISABLED, "目标设备已被禁用".to_string()));
                }
                (
                    rec.owner_user_id,
                    rec.allow_remote_assist,
                    rec.allow_remote_control,
                )
            }
            Ok(None)
                if target_peer_rc.is_some()
                    && !self.config.require_auth
                    && caller_uid.is_none() =>
            {
                (None, false, target_peer_rc.unwrap_or(true))
            }
            Ok(None) => return Err((err_code::PEER_NOT_FOUND, "目标设备不存在".to_string())),
            Err(err) => {
                warn!(target = %target_device_id, error = %err, "failed to load target device for authorization");
                return Err((err_code::INTERNAL_ERROR, "校验目标设备状态失败".to_string()));
            }
        };

        if !target_allow_remote_control {
            return Err((
                err_code::REMOTE_CONTROL_DISABLED,
                "对方未开启允许远程控制".to_string(),
            ));
        }

        if let (Some(c_uid), Some(t_uid)) = (caller_uid, target_uid) {
            if c_uid == t_uid {
                let mut owner_grant = None;
                if let Some(ref auth_authority) = self.auth_authority {
                    let trimmed = caller_pubkey.trim();
                    let pk_hex = trimmed.strip_prefix("ed25519:").unwrap_or(trimmed);
                    if pk_hex.len() == 64 && pk_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        match auth_authority.issue_owner_grant(
                            c_uid,
                            caller_device_id,
                            pk_hex,
                            target_device_id,
                            session_id,
                            OWNER_GRANT_DEFAULT_TTL,
                        ) {
                            Ok(ticket) => owner_grant = Some(ticket),
                            Err(err) => {
                                warn!(
                                    caller = %caller_device_id,
                                    target = %target_device_id,
                                    error = %err,
                                    "failed to issue owner_grant ticket"
                                );
                            }
                        }
                    }
                }
                return Ok((owner_grant, true));
            }
        }

        if (self.config.require_auth || caller_uid.is_some() || target_uid.is_some())
            && !target_allow_assist
        {
            return Err((
                err_code::ASSIST_DISABLED,
                "对方未开启允许他人远程协助".to_string(),
            ));
        }

        Ok((None, false))
    }

    fn check_target_in_session_and_takeover(
        &self,
        caller_device_id: &str,
        target_device_id: &str,
        is_owner_connection: bool,
        requested_takeover: bool,
    ) -> Result<bool, (&'static str, String)> {
        let effective_takeover = is_owner_connection && requested_takeover;
        let Some(target_peer) = self.peers.get(target_device_id) else {
            return Ok(effective_takeover);
        };
        if target_peer.active_controllers.is_empty() {
            return Ok(effective_takeover);
        }
        let is_same_controller = target_peer.active_controllers.iter().any(|c| {
            !c.controller_device_id.is_empty()
                && normalize_device_id(&c.controller_device_id) == caller_device_id
        });
        if is_same_controller {
            return Ok(effective_takeover);
        }
        if !requested_takeover {
            return Err((
                err_code::TARGET_IN_SESSION,
                "目标设备正在被其他控制端远控中".to_string(),
            ));
        }
        if !is_owner_connection {
            return Err((
                err_code::TARGET_IN_SESSION,
                "目标设备正在被其他控制端远控中，非同账号访客不允许接管".to_string(),
            ));
        }
        Ok(true)
    }

    pub(super) async fn handle_connect_request(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: ConnectRequestParams,
    ) {
        let target_norm = normalize_device_id(&params.target_id);
        if target_norm.is_empty() {
            Self::send_error(
                self_tx,
                device_id,
                err_code::INVALID_PAYLOAD,
                "target_id is required",
            );
            return;
        }
        if target_norm == device_id {
            Self::send_error(
                self_tx,
                device_id,
                err_code::SELF_CONNECT,
                "cannot connect to self",
            );
            return;
        }
        if let Err(reason) = validate_lan_addrs(&params.lan_addrs) {
            Self::send_error(self_tx, device_id, err_code::INVALID_PAYLOAD, reason);
            return;
        }
        let session_id = match resolve_optional_ascii_token(
            params.session_id,
            MAX_SESSION_ID_LEN,
            12,
            "session_id",
        ) {
            Ok(s) => s,
            Err(reason) => {
                Self::send_error(self_tx, device_id, err_code::INVALID_PAYLOAD, reason);
                return;
            }
        };
        let nonce = match resolve_optional_ascii_token(params.nonce, MAX_NONCE_LEN, 8, "nonce") {
            Ok(n) => n,
            Err(reason) => {
                Self::send_error(self_tx, device_id, err_code::INVALID_PAYLOAD, reason);
                return;
            }
        };

        // H6: Per-peer rate limiting on ConnectRequest / RelayAlloc.
        if !check_sliding_window_rate_limit(
            &self.connect_rate_limits,
            device_id.to_string(),
            self.config.connect_rate_limit_max,
            self.config.connect_rate_limit_window,
        ) {
            Self::send_error(
                self_tx,
                device_id,
                err_code::RATE_LIMITED,
                "too many connect/relay requests",
            );
            return;
        }

        // L5 + M4: Refresh ephemeral online TTL on authenticated peer activity.
        let updated_lan = if params.lan_addrs.is_empty() {
            None
        } else {
            Some(params.lan_addrs.clone())
        };
        let nat_update = if params.nat_type.is_some()
            || params.nat_port_delta.is_some()
            || params.nat_port_range.is_some()
        {
            Some(PeerNatUpdate {
                nat_type: params.nat_type,
                nat_port_delta: params.nat_port_delta,
                nat_port_range: params.nat_port_range,
            })
        } else {
            None
        };
        if !self
            .refresh_online_and_nat_under_lock(device_id, conn_id, cancel, updated_lan, nat_update)
            .await
        {
            return;
        }

        let (
            client_lan_addrs,
            client_nat_type,
            client_nat_port_delta,
            client_nat_port_range,
            client_rtt_ms,
            client_rcp2_v2,
            client_hostname,
            client_os,
        ) = {
            let snapshot = self
                .peers
                .get(device_id)
                .filter(|p| p.conn_id == conn_id)
                .map(|p| {
                    (
                        p.lan_addrs.clone(),
                        p.nat_type.clone(),
                        p.nat_port_delta,
                        p.nat_port_range,
                        p.smoothed_rtt_ms.unwrap_or(0),
                        p.rcp2_v2,
                        p.hostname.clone(),
                        p.os.clone(),
                    )
                });
            match snapshot {
                Some((peer_lan, nt, delta, range, rtt, rcp2_v2, hostname, os)) => {
                    let addrs = if !params.lan_addrs.is_empty() {
                        params.lan_addrs
                    } else {
                        peer_lan
                    };
                    (addrs, nt, delta, range, rtt, rcp2_v2, hostname, os)
                }
                None => (
                    params.lan_addrs,
                    None,
                    None,
                    None,
                    0,
                    false,
                    String::new(),
                    String::new(),
                ),
            }
        };

        if !self.peers.contains_key(&target_norm) {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::PeerOffline {
                    target_id: target_norm,
                    session_id,
                },
            );
            return;
        }

        let (owner_grant, is_owner_connection) = match self
            .authorize_peer_connection(device_id, &target_norm, &session_id)
            .await
        {
            Ok(res) => res,
            Err((code, message)) => {
                Self::send_error(self_tx, device_id, code, message);
                return;
            }
        };

        let effective_takeover = match self.check_target_in_session_and_takeover(
            device_id,
            &target_norm,
            is_owner_connection,
            params.takeover,
        ) {
            Ok(v) => v,
            Err((code, message)) => {
                Self::send_error(self_tx, device_id, code, message);
                return;
            }
        };

        let target_snapshot = self.peers.get(&target_norm).map(|p| {
            (
                p.tx.clone(),
                p.lan_addrs.clone(),
                p.nat_type.clone(),
                p.nat_port_delta,
                p.nat_port_range,
                p.smoothed_rtt_ms.unwrap_or(0),
                p.rcp2_v2,
                p.hostname.clone(),
                p.os.clone(),
            )
        });

        let Some((
            host_tx,
            host_lan_addrs,
            host_nat_type,
            host_nat_port_delta,
            host_nat_port_range,
            host_rtt_ms,
            host_rcp2_v2,
            host_hostname,
            host_os,
        )) = target_snapshot
        else {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::PeerOffline {
                    target_id: target_norm,
                    session_id,
                },
            );
            return;
        };

        let client_udp_fallback = self
            .ephemeral
            .get_public_udp(device_id)
            .await
            .ok()
            .flatten();
        let client_udp_all_addrs = self
            .ephemeral
            .get_public_udp_all(device_id)
            .await
            .unwrap_or_default();
        let host_udp_fallback = self
            .ephemeral
            .get_public_udp(&target_norm)
            .await
            .ok()
            .flatten();
        let host_udp_all_addrs = self
            .ephemeral
            .get_public_udp_all(&target_norm)
            .await
            .unwrap_or_default();
        let (client_udp, host_udp) = select_legacy_public_udp_pair(
            &client_udp_all_addrs,
            client_udp_fallback,
            &host_udp_all_addrs,
            host_udp_fallback,
        );
        let client_udp_all: Vec<String> = client_udp_all_addrs
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        let host_udp_all: Vec<String> = host_udp_all_addrs
            .into_iter()
            .map(|a| a.to_string())
            .collect();

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        let relay_token = random_hex(32);
        let punch_secret = (client_rcp2_v2 && host_rcp2_v2).then(|| random_hex(PUNCH_SECRET_LEN));
        let client_start_after_ms = compute_punch_start_after_ms(client_rtt_ms, host_rtt_ms);
        let host_start_after_ms = compute_punch_start_after_ms(host_rtt_ms, client_rtt_ms);
        let relay_fallback_after_ms = Some(self.config.relay_fallback_after_ms);
        let client_msg = SignalMsg::PunchCoord {
            session_id: session_id.clone(),
            role: "client".into(),
            peer_id: target_norm.clone(),
            peer_public_udp_addr: host_udp.clone(),
            peer_public_udp_addrs: host_udp_all,
            self_public_udp_addr: client_udp.clone(),
            peer_nat_type: host_nat_type,
            peer_nat_port_delta: host_nat_port_delta,
            self_nat_port_range: client_nat_port_range,
            peer_nat_port_range: host_nat_port_range,
            peer_lan_addrs: host_lan_addrs,
            nonce: nonce.clone(),
            punch_secret: punch_secret.clone(),
            start_after_ms: Some(client_start_after_ms),
            relay_fallback_after_ms,
            relay_token: relay_token.clone(),
            relay_addr: self.config.public_relay_addr.clone(),
            owner_grant,
            is_owner_connection,
            takeover: effective_takeover,
            peer_hostname: non_empty_opt(&host_hostname),
            peer_os: non_empty_opt(&host_os),
        };
        let host_msg = SignalMsg::PunchCoord {
            session_id: session_id.clone(),
            role: "host".into(),
            peer_id: device_id.to_string(),
            peer_public_udp_addr: client_udp,
            peer_public_udp_addrs: client_udp_all,
            self_public_udp_addr: host_udp,
            peer_nat_type: client_nat_type,
            peer_nat_port_delta: client_nat_port_delta,
            self_nat_port_range: host_nat_port_range,
            peer_nat_port_range: client_nat_port_range,
            peer_lan_addrs: client_lan_addrs,
            nonce,
            punch_secret,
            start_after_ms: Some(host_start_after_ms),
            relay_fallback_after_ms,
            relay_token: relay_token.clone(),
            relay_addr: self.config.public_relay_addr.clone(),
            owner_grant: None,
            is_owner_connection,
            takeover: effective_takeover,
            peer_hostname: non_empty_opt(&client_hostname),
            peer_os: non_empty_opt(&client_os),
        };

        self.allocate_and_deliver_pair(RelayPairDelivery {
            device_id,
            conn_id,
            cancel,
            self_tx,
            host_tx: &host_tx,
            target_norm,
            session_id,
            relay_token,
            client_msg,
            host_msg,
            frame_name: "punch_coord",
            alloc_err_msg: "failed to allocate fallback relay token",
            count_punch: true,
        })
        .await;
    }

    pub(super) async fn handle_relay_alloc(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: RelayAllocParams,
    ) {
        let target_norm = normalize_device_id(&params.target_id);
        if target_norm.is_empty() {
            Self::send_error(
                self_tx,
                device_id,
                err_code::INVALID_PAYLOAD,
                "target_id is required",
            );
            return;
        }
        if target_norm == device_id {
            Self::send_error(
                self_tx,
                device_id,
                err_code::SELF_CONNECT,
                "cannot relay to self",
            );
            return;
        }
        let session_id = match resolve_optional_ascii_token(
            params.session_id,
            MAX_SESSION_ID_LEN,
            12,
            "session_id",
        ) {
            Ok(s) => s,
            Err(reason) => {
                Self::send_error(self_tx, device_id, err_code::INVALID_PAYLOAD, reason);
                return;
            }
        };

        // H6: Per-peer rate limiting on ConnectRequest / RelayAlloc.
        if !check_sliding_window_rate_limit(
            &self.connect_rate_limits,
            device_id.to_string(),
            self.config.connect_rate_limit_max,
            self.config.connect_rate_limit_window,
        ) {
            Self::send_error(
                self_tx,
                device_id,
                err_code::RATE_LIMITED,
                "too many connect/relay requests",
            );
            return;
        }

        // L5 + M4: Refresh ephemeral online TTL on authenticated peer activity.
        if !self
            .refresh_online_under_lock(device_id, conn_id, cancel, None)
            .await
        {
            return;
        }

        if !self.peers.contains_key(&target_norm) {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::PeerOffline {
                    target_id: target_norm,
                    session_id,
                },
            );
            return;
        }

        let (owner_grant, is_owner_connection) = match self
            .authorize_peer_connection(device_id, &target_norm, &session_id)
            .await
        {
            Ok(res) => res,
            Err((code, message)) => {
                Self::send_error(self_tx, device_id, code, message);
                return;
            }
        };

        let effective_takeover = match self.check_target_in_session_and_takeover(
            device_id,
            &target_norm,
            is_owner_connection,
            params.takeover,
        ) {
            Ok(v) => v,
            Err((code, message)) => {
                Self::send_error(self_tx, device_id, code, message);
                return;
            }
        };

        let (client_hostname, client_os) = self
            .peers
            .get(device_id)
            .filter(|p| p.conn_id == conn_id)
            .map(|p| (p.hostname.clone(), p.os.clone()))
            .unwrap_or_default();

        let target_snapshot = self
            .peers
            .get(&target_norm)
            .map(|p| (p.tx.clone(), p.hostname.clone(), p.os.clone()));
        let Some((host_tx, host_hostname, host_os)) = target_snapshot else {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::PeerOffline {
                    target_id: target_norm,
                    session_id,
                },
            );
            return;
        };

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        let relay_token = random_hex(32);
        let expires_in_sec = self.config.relay_token_ttl.as_secs();
        let client_msg = SignalMsg::RelayReady {
            session_id: session_id.clone(),
            role: "client".into(),
            peer_id: target_norm.clone(),
            relay_token: relay_token.clone(),
            relay_addr: self.config.public_relay_addr.clone(),
            expires_in_sec,
            owner_grant,
            is_owner_connection,
            takeover: effective_takeover,
            peer_hostname: non_empty_opt(&host_hostname),
            peer_os: non_empty_opt(&host_os),
        };
        let host_msg = SignalMsg::RelayReady {
            session_id: session_id.clone(),
            role: "host".into(),
            peer_id: device_id.to_string(),
            relay_token: relay_token.clone(),
            relay_addr: self.config.public_relay_addr.clone(),
            expires_in_sec,
            owner_grant: None,
            is_owner_connection,
            takeover: effective_takeover,
            peer_hostname: non_empty_opt(&client_hostname),
            peer_os: non_empty_opt(&client_os),
        };

        self.allocate_and_deliver_pair(RelayPairDelivery {
            device_id,
            conn_id,
            cancel,
            self_tx,
            host_tx: &host_tx,
            target_norm,
            session_id,
            relay_token,
            client_msg,
            host_msg,
            frame_name: "relay_ready",
            alloc_err_msg: "failed to allocate relay token",
            count_punch: false,
        })
        .await;
    }

    async fn allocate_and_deliver_pair(&self, delivery: RelayPairDelivery<'_>) {
        // H5: Pre-check serialized frame length <= MAX_SIGNAL_FRAME_LEN before
        // allocating token or enqueueing to either peer.
        if encode_signal_frame(&delivery.client_msg).is_err()
            || encode_signal_frame(&delivery.host_msg).is_err()
        {
            Self::send_error(
                delivery.self_tx,
                delivery.device_id,
                err_code::FRAME_TOO_LARGE,
                format!("{} frame exceeds maximum length", delivery.frame_name),
            );
            return;
        }

        let token_record = RelayTokenRecord {
            session_id: delivery.session_id.clone(),
            host_id: delivery.target_norm.clone(),
            client_id: delivery.device_id.to_string(),
        };
        if let Err(code) = self
            .allocate_relay_token(&delivery.relay_token, token_record)
            .await
        {
            Self::send_error(
                delivery.self_tx,
                delivery.device_id,
                code,
                delivery.alloc_err_msg,
            );
            return;
        }

        if !self.is_active_conn(delivery.device_id, delivery.conn_id, delivery.cancel) {
            self.cleanup_relay_token(&delivery.relay_token).await;
            return;
        }

        // H6: Deliver to host first; if delivery fails, consume/delete the relay token
        // immediately so it never lingers in ephemeral storage.
        match Self::try_enqueue_checked(delivery.host_tx, &delivery.target_norm, delivery.host_msg)
        {
            Ok(()) => {
                if delivery.count_punch {
                    self.punch_coord_count.fetch_add(1, Ordering::Relaxed);
                }
                Self::send_nonblocking(delivery.self_tx, delivery.device_id, delivery.client_msg);
            }
            Err(EnqueueError::Closed) => {
                self.cleanup_relay_token(&delivery.relay_token).await;
                Self::send_nonblocking(
                    delivery.self_tx,
                    delivery.device_id,
                    SignalMsg::PeerOffline {
                        target_id: delivery.target_norm,
                        session_id: delivery.session_id,
                    },
                );
            }
            Err(EnqueueError::Full) => {
                self.cleanup_relay_token(&delivery.relay_token).await;
                Self::send_error(
                    delivery.self_tx,
                    delivery.device_id,
                    err_code::PEER_BUSY,
                    "target peer signaling queue is full",
                );
            }
            Err(EnqueueError::FrameTooLarge) => {
                self.cleanup_relay_token(&delivery.relay_token).await;
                Self::send_error(
                    delivery.self_tx,
                    delivery.device_id,
                    err_code::FRAME_TOO_LARGE,
                    format!("{} frame exceeds maximum length", delivery.frame_name),
                );
            }
        }
    }
}

struct RelayPairDelivery<'a> {
    device_id: &'a str,
    conn_id: u64,
    cancel: &'a PeerCancel,
    self_tx: &'a mpsc::Sender<SignalMsg>,
    host_tx: &'a mpsc::Sender<SignalMsg>,
    target_norm: String,
    session_id: String,
    relay_token: String,
    client_msg: SignalMsg,
    host_msg: SignalMsg,
    frame_name: &'static str,
    alloc_err_msg: &'static str,
    count_punch: bool,
}
