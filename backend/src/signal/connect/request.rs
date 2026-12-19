use tokio::sync::mpsc;

use crate::generated::error_codes::wire as err_code;
use crate::store::normalize_device_id;

use super::super::codec_udp::{compute_punch_start_after_ms, select_legacy_public_udp_pair};
use super::super::hub::SignalHub;
use super::super::state::{PeerCancel, PeerNatUpdate};
use super::super::types::{SignalMsg, MAX_NONCE_LEN, MAX_SESSION_ID_LEN, PUNCH_SECRET_LEN};
use super::super::validation::{
    check_sliding_window_rate_limit, non_empty_opt, random_hex, resolve_optional_ascii_token,
    validate_lan_addrs,
};
use super::delivery::RelayPairDelivery;
use super::ConnectRequestParams;

impl SignalHub {
    pub(in crate::signal) async fn handle_connect_request(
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
            || params.nat_filtering.is_some()
        {
            Some(PeerNatUpdate {
                nat_type: params.nat_type,
                nat_port_delta: params.nat_port_delta,
                nat_port_range: params.nat_port_range,
                nat_filtering: params.nat_filtering,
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
            client_nat_filtering,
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
                        p.nat_filtering.clone(),
                        p.smoothed_rtt_ms.unwrap_or(0),
                        p.rcp2_v2,
                        p.hostname.clone(),
                        p.os.clone(),
                    )
                });
            match snapshot {
                Some((peer_lan, nt, delta, range, filtering, rtt, rcp2_v2, hostname, os)) => {
                    let addrs = if !params.lan_addrs.is_empty() {
                        params.lan_addrs
                    } else {
                        peer_lan
                    };
                    (
                        addrs, nt, delta, range, filtering, rtt, rcp2_v2, hostname, os,
                    )
                }
                None => (
                    params.lan_addrs,
                    None,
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
                p.nat_filtering.clone(),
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
            host_nat_filtering,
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

        let (client_udp_all_addrs, host_udp_all_addrs) = tokio::join!(
            async {
                self.ephemeral
                    .get_public_udp_all(device_id)
                    .await
                    .unwrap_or_default()
            },
            async {
                self.ephemeral
                    .get_public_udp_all(&target_norm)
                    .await
                    .unwrap_or_default()
            },
        );
        let (client_udp, host_udp) =
            select_legacy_public_udp_pair(&client_udp_all_addrs, None, &host_udp_all_addrs, None);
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

        let p2p_only = params
            .connection_mode
            .as_deref()
            .map(str::trim)
            .is_some_and(|m| m == "p2p_only");
        let relay_token = if p2p_only {
            String::new()
        } else {
            random_hex(32)
        };
        let punch_secret = (client_rcp2_v2 && host_rcp2_v2).then(|| random_hex(PUNCH_SECRET_LEN));
        let client_start_after_ms = compute_punch_start_after_ms(client_rtt_ms, host_rtt_ms);
        let host_start_after_ms = compute_punch_start_after_ms(host_rtt_ms, client_rtt_ms);
        let relay_fallback_after_ms = (!p2p_only).then_some(self.config.relay_fallback_after_ms);
        let client_msg = SignalMsg::PunchCoord {
            session_id: session_id.clone(),
            role: "client".into(),
            peer_id: target_norm.clone(),
            peer_public_udp_addr: host_udp.clone(),
            peer_public_udp_addrs: host_udp_all.clone(),
            self_public_udp_addr: client_udp.clone(),
            self_public_udp_addrs: client_udp_all.clone(),
            peer_nat_type: host_nat_type,
            peer_nat_port_delta: host_nat_port_delta,
            self_nat_port_range: client_nat_port_range,
            peer_nat_port_range: host_nat_port_range,
            peer_nat_filtering: host_nat_filtering,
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
            self_public_udp_addrs: host_udp_all,
            peer_nat_type: client_nat_type,
            peer_nat_port_delta: client_nat_port_delta,
            self_nat_port_range: host_nat_port_range,
            peer_nat_port_range: client_nat_port_range,
            peer_nat_filtering: client_nat_filtering,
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

        if p2p_only {
            self.deliver_pair_without_relay(RelayPairDelivery {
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
                alloc_err_msg: "failed to deliver punch_coord",
                count_punch: true,
            });
        } else {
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
    }
}
