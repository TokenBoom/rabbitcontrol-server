use tokio::sync::mpsc;
use tracing::warn;

use crate::generated::error_codes::wire as err_code;
use crate::store::normalize_device_id;

use super::super::hub::SignalHub;
use super::super::state::PeerCancel;
use super::super::types::{SignalMsg, MAX_SESSION_ID_LEN};
use super::super::validation::{
    check_sliding_window_rate_limit, non_empty_opt, random_hex, resolve_optional_ascii_token,
    validate_ascii_token,
};
use super::delivery::RelayPairDelivery;
use super::RelayAllocParams;

impl SignalHub {
    pub(in crate::signal) async fn handle_connect_cancel(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        session_id: String,
        target_id: Option<String>,
    ) {
        let send_err = |code: &'static str, message: String| {
            Self::send_error(self_tx, device_id, code, message);
        };

        if session_id.trim().is_empty() {
            send_err(
                err_code::INVALID_PAYLOAD,
                "connect_cancel session_id is required".into(),
            );
            return;
        }
        if let Err(reason) = validate_ascii_token(&session_id, MAX_SESSION_ID_LEN, "session_id") {
            send_err(err_code::INVALID_PAYLOAD, reason);
            return;
        }

        if !check_sliding_window_rate_limit(
            &self.connect_rate_limits,
            device_id.to_string(),
            self.config.connect_rate_limit_max,
            self.config.connect_rate_limit_window,
        ) {
            send_err(
                err_code::RATE_LIMITED,
                "too many connect/relay/cancel requests".into(),
            );
            return;
        }

        if !self
            .refresh_online_under_lock(device_id, conn_id, cancel, None)
            .await
        {
            return;
        }

        let requested_target_norm = target_id
            .as_deref()
            .map(normalize_device_id)
            .filter(|id| !id.is_empty());

        let tracked_meta = self
            .recent_connect_sessions
            .get(&session_id)
            .filter(|entry| entry.caller_device_id == device_id)
            .map(|entry| (entry.target_device_id.clone(), entry.relay_token.clone()));

        let (resolved_target_id, relay_token_opt) = if let Some((tracked_target, tracked_token)) =
            tracked_meta
        {
            if let Some(ref req_target) = requested_target_norm {
                if req_target != &tracked_target {
                    send_err(
                        err_code::FORBIDDEN,
                        "connect_cancel target_id does not match session".into(),
                    );
                    return;
                }
            }
            self.recent_connect_sessions.remove(&session_id);
            (tracked_target, tracked_token)
        } else {
            let Some(target_norm) = requested_target_norm else {
                send_err(
                    err_code::FORBIDDEN,
                    "connect_cancel requires an active caller session or authorized target_id"
                        .into(),
                );
                return;
            };
            if target_norm == device_id {
                send_err(
                    err_code::SELF_CONNECT,
                    "cannot cancel connection to self".into(),
                );
                return;
            }

            let caller_peer_owner = self.peers.get(device_id).and_then(|p| p.owner_user_id);
            let caller_uid = match self.device_store.get_by_id(device_id).await {
                Ok(Some(rec)) => {
                    if rec.disabled {
                        send_err(err_code::PEER_DISABLED, "当前设备已被禁用".into());
                        return;
                    }
                    if self.peers.contains_key(device_id) && caller_peer_owner != rec.owner_user_id
                    {
                        send_err(
                            err_code::UNAUTHORIZED,
                            "设备归属已变更，请重新登录认证".into(),
                        );
                        return;
                    }
                    match rec.owner_user_id {
                        Some(uid) => uid,
                        None => {
                            send_err(
                                err_code::FORBIDDEN,
                                "仅允许取消本人发起的会话或同账号下设备的连接".into(),
                            );
                            return;
                        }
                    }
                }
                Ok(None) => {
                    send_err(err_code::UNAUTHORIZED, "当前设备未注册或已失效".into());
                    return;
                }
                Err(err) => {
                    warn!(caller = %device_id, error = %err, "failed to load caller device for connect_cancel");
                    send_err(err_code::INTERNAL_ERROR, "校验当前设备状态失败".into());
                    return;
                }
            };

            match self.device_store.get_by_id(&target_norm).await {
                Ok(Some(rec)) => {
                    if rec.owner_user_id != Some(caller_uid) {
                        send_err(
                            err_code::FORBIDDEN,
                            "仅允许取消本人发起的会话或同账号下设备的连接".into(),
                        );
                        return;
                    }
                    if rec.disabled {
                        send_err(err_code::PEER_DISABLED, "目标设备已被禁用".into());
                        return;
                    }
                }
                Ok(None) => {
                    send_err(err_code::PEER_NOT_FOUND, "目标设备不存在".into());
                    return;
                }
                Err(err) => {
                    warn!(target = %target_norm, error = %err, "failed to load target device for connect_cancel");
                    send_err(err_code::INTERNAL_ERROR, "校验目标设备状态失败".into());
                    return;
                }
            }

            (target_norm, None)
        };

        if let Some(tok) = relay_token_opt {
            self.cleanup_relay_token(&tok).await;
        }
        if let Some(relay) = self.relay_server.get() {
            let _ = relay.kick_session(&session_id);
        }

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        if let Some(host_tx) = self.peers.get(&resolved_target_id).map(|p| p.tx.clone()) {
            Self::send_nonblocking(
                &host_tx,
                &resolved_target_id,
                SignalMsg::ConnectCancel {
                    session_id,
                    target_id: Some(resolved_target_id.clone()),
                },
            );
        }
    }

    pub(in crate::signal) async fn handle_relay_alloc(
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
}
