use std::time::Instant;

use tokio::sync::mpsc;

use crate::generated::error_codes::wire as err_code;
use crate::store::{is_valid_device_id, normalize_device_id};

use super::super::codec_tcp::encode_signal_frame;
use super::super::codec_udp::compute_punch_start_after_ms;
use super::super::hub::SignalHub;
use super::super::state::{
    canonical_tcp_punch_key, EnqueueError, PeerCancel, PendingTcpPunchInsert,
};
use super::super::types::{SignalMsg, MAX_SESSION_ID_LEN, PUNCH_SECRET_LEN};
use super::super::validation::{
    check_sliding_window_rate_limit, random_hex, validate_ascii_token, validate_lan_addrs,
    validate_optional_tcp_punch_nonce, validate_public_tcp_addrs,
};
use super::TcpPunchOfferParams;

enum TcpPunchResolution {
    NotifyTarget {
        was_fresh_insert: bool,
    },
    Matched {
        initiator_public_tcp_addrs: Vec<String>,
        initiator_lan_tcp_addrs: Vec<String>,
    },
}

impl SignalHub {
    pub(in crate::signal) async fn handle_tcp_punch_offer(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: TcpPunchOfferParams,
    ) {
        let sid_trimmed = params.session_id.trim();
        let err_sid = (!sid_trimmed.is_empty()).then(|| sid_trimmed.to_string());
        let send_err = |code: &'static str, message: String| {
            Self::send_session_error(self_tx, device_id, code, message, err_sid.clone());
        };

        let target_norm = normalize_device_id(&params.target_id);
        if !is_valid_device_id(&target_norm) {
            send_err(
                err_code::INVALID_PAYLOAD,
                "tcp_punch target_id must be a valid 9-digit device ID".into(),
            );
            return;
        }
        if target_norm == device_id {
            send_err(err_code::SELF_CONNECT, "cannot tcp_punch to self".into());
            return;
        }
        if sid_trimmed.is_empty() {
            send_err(
                err_code::INVALID_PAYLOAD,
                "tcp_punch session_id is required".into(),
            );
            return;
        }
        if let Err(reason) =
            validate_ascii_token(&params.session_id, MAX_SESSION_ID_LEN, "session_id")
        {
            send_err(err_code::INVALID_PAYLOAD, reason);
            return;
        }
        let normalized_nonce = match validate_optional_tcp_punch_nonce(params.nonce) {
            Ok(n) => n,
            Err(reason) => {
                send_err(err_code::INVALID_PAYLOAD, reason);
                return;
            }
        };
        let public_tcp_addrs = match validate_public_tcp_addrs(&params.public_tcp_addrs) {
            Ok(addrs) => addrs,
            Err(reason) => {
                send_err(err_code::INVALID_PAYLOAD, reason);
                return;
            }
        };
        if let Err(reason) = validate_lan_addrs(&params.lan_tcp_addrs) {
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
                "too many connect/relay/tcp_punch requests".into(),
            );
            return;
        }

        if !self
            .refresh_online_under_lock(device_id, conn_id, cancel, None)
            .await
        {
            return;
        }

        let key = canonical_tcp_punch_key(
            &params.session_id,
            normalized_nonce.as_deref(),
            device_id,
            &target_norm,
        );
        let mut authorized_self_as_initiator = false;
        let mut authorized_target_as_initiator = false;

        let (resolution, self_rtt_ms, target_conn_id, target_cancel, target_tx, target_rtt_ms) = loop {
            if !self.is_active_conn(device_id, conn_id, cancel) {
                return;
            }

            let Some((self_tcp_punch, self_rtt_ms)) = self
                .peers
                .get(device_id)
                .filter(|p| p.conn_id == conn_id)
                .map(|p| (p.tcp_punch, p.smoothed_rtt_ms.unwrap_or(0)))
            else {
                return;
            };

            let Some((
                target_conn_id,
                target_cancel,
                target_tx,
                target_tcp_punch_now,
                target_rtt_ms,
            )) = self.peers.get(&target_norm).map(|p| {
                (
                    p.conn_id,
                    p.cancel.clone(),
                    p.tx.clone(),
                    p.tcp_punch,
                    p.smoothed_rtt_ms.unwrap_or(0),
                )
            })
            else {
                send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                return;
            };

            if target_cancel.is_kicked() {
                send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                return;
            }

            if !(self_tcp_punch && target_tcp_punch_now) {
                send_err(
                    err_code::INVALID_PAYLOAD,
                    "both peers must declare tcp_punch support".into(),
                );
                return;
            }

            let need_auth_target_as_initiator: Option<bool> = {
                let mut pending = self
                    .pending_tcp_punches
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();

                let existing_state = pending
                    .get_live(&key, now)
                    .map(|e| (e.initiator_id == target_norm, e.initiator_conn_id));

                match existing_state {
                    Some((true, existing_conn_id)) if existing_conn_id == target_conn_id => {
                        if !authorized_target_as_initiator {
                            Some(true)
                        } else {
                            let entry = pending.remove(&key).expect("entry checked above");
                            break (
                                TcpPunchResolution::Matched {
                                    initiator_public_tcp_addrs: entry.initiator_public_tcp_addrs,
                                    initiator_lan_tcp_addrs: entry.initiator_lan_tcp_addrs,
                                },
                                self_rtt_ms,
                                target_conn_id,
                                target_cancel,
                                target_tx,
                                target_rtt_ms,
                            );
                        }
                    }
                    _ => {
                        if !authorized_self_as_initiator {
                            Some(false)
                        } else if matches!(
                            existing_state,
                            Some((false, existing_conn_id)) if existing_conn_id == conn_id
                        ) {
                            pending.refresh_in_place(
                                &key,
                                public_tcp_addrs.clone(),
                                params.lan_tcp_addrs.clone(),
                                now + self.config.tcp_punch_pending_ttl,
                            );
                            break (
                                TcpPunchResolution::NotifyTarget {
                                    was_fresh_insert: false,
                                },
                                self_rtt_ms,
                                target_conn_id,
                                target_cancel,
                                target_tx,
                                target_rtt_ms,
                            );
                        } else {
                            let insert_res = pending.insert_with_capacity(
                                PendingTcpPunchInsert {
                                    key: key.clone(),
                                    initiator_id: device_id.to_string(),
                                    initiator_conn_id: conn_id,
                                    public_tcp_addrs: public_tcp_addrs.clone(),
                                    lan_tcp_addrs: params.lan_tcp_addrs.clone(),
                                    expires_at: now + self.config.tcp_punch_pending_ttl,
                                },
                                self.config.max_pending_tcp_punches,
                                now,
                            );
                            if insert_res.is_err() {
                                drop(pending);
                                send_err(
                                    err_code::SERVICE_UNAVAILABLE,
                                    "tcp punch coordination capacity is zero".into(),
                                );
                                return;
                            }
                            break (
                                TcpPunchResolution::NotifyTarget {
                                    was_fresh_insert: true,
                                },
                                self_rtt_ms,
                                target_conn_id,
                                target_cancel,
                                target_tx,
                                target_rtt_ms,
                            );
                        }
                    }
                }
            };

            match need_auth_target_as_initiator {
                Some(true) => {
                    if let Err((code, message)) = self
                        .authorize_peer_connection(&target_norm, device_id, &params.session_id)
                        .await
                    {
                        send_err(code, message);
                        return;
                    }
                    authorized_target_as_initiator = true;
                }
                Some(false) => {
                    if let Err((code, message)) = self
                        .authorize_peer_connection(device_id, &target_norm, &params.session_id)
                        .await
                    {
                        send_err(code, message);
                        return;
                    }
                    authorized_self_as_initiator = true;
                }
                None => unreachable!(),
            }
        };

        match resolution {
            TcpPunchResolution::NotifyTarget { was_fresh_insert } => {
                // Dekker post-insert re-check (both insert and refresh branches):
                // cleanup/kick/replace updates `peers`/kicks `cancel` before purging
                // `pending_tcp_punches`; we updated `pending_tcp_punches` before
                // re-checking `peers` and `cancel` here.
                let self_active = self.is_active_conn(device_id, conn_id, cancel);
                let target_active = !target_cancel.is_kicked()
                    && self
                        .peers
                        .get(&target_norm)
                        .is_some_and(|p| p.conn_id == target_conn_id);
                if !self_active || !target_active {
                    let mut pending = self
                        .pending_tcp_punches
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    pending.rollback_initiator(&key, device_id, conn_id);
                    drop(pending);
                    if self_active && !target_active {
                        send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                    }
                    return;
                }

                let req_msg = SignalMsg::TcpPunchRequest {
                    session_id: params.session_id,
                    peer_id: device_id.to_string(),
                    nonce: normalized_nonce,
                    peer_public_tcp_addrs: public_tcp_addrs,
                    peer_lan_tcp_addrs: params.lan_tcp_addrs,
                };
                match Self::try_enqueue_checked(&target_tx, &target_norm, req_msg) {
                    Ok(()) => {}
                    Err(err) => {
                        if matches!(err, EnqueueError::Closed) || was_fresh_insert {
                            let mut pending = self
                                .pending_tcp_punches
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            pending.rollback_initiator(&key, device_id, conn_id);
                        }
                        match err {
                            EnqueueError::Closed => {
                                send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                            }
                            EnqueueError::Full => {
                                send_err(
                                    err_code::PEER_BUSY,
                                    "target peer signaling queue is full".into(),
                                );
                            }
                            EnqueueError::FrameTooLarge => {
                                send_err(
                                    err_code::FRAME_TOO_LARGE,
                                    "tcp_punch_request frame exceeds maximum length".into(),
                                );
                            }
                        }
                    }
                }
            }
            TcpPunchResolution::Matched {
                initiator_public_tcp_addrs,
                initiator_lan_tcp_addrs,
            } => {
                let punch_secret = random_hex(PUNCH_SECRET_LEN);
                let client_start_after_ms =
                    compute_punch_start_after_ms(target_rtt_ms, self_rtt_ms);
                let host_start_after_ms = compute_punch_start_after_ms(self_rtt_ms, target_rtt_ms);

                let client_msg = SignalMsg::TcpPunchCoord {
                    session_id: params.session_id.clone(),
                    role: "client".into(),
                    peer_id: device_id.to_string(),
                    nonce: normalized_nonce.clone(),
                    peer_public_tcp_addrs: public_tcp_addrs,
                    peer_lan_tcp_addrs: params.lan_tcp_addrs,
                    punch_secret: punch_secret.clone(),
                    start_after_ms: Some(client_start_after_ms),
                };
                let host_msg = SignalMsg::TcpPunchCoord {
                    session_id: params.session_id,
                    role: "host".into(),
                    peer_id: target_norm.clone(),
                    nonce: normalized_nonce,
                    peer_public_tcp_addrs: initiator_public_tcp_addrs,
                    peer_lan_tcp_addrs: initiator_lan_tcp_addrs,
                    punch_secret,
                    start_after_ms: Some(host_start_after_ms),
                };

                if encode_signal_frame(&client_msg).is_err()
                    || encode_signal_frame(&host_msg).is_err()
                {
                    send_err(
                        err_code::FRAME_TOO_LARGE,
                        "tcp_punch_coord frame exceeds maximum length".into(),
                    );
                    return;
                }

                if !self.is_active_conn(device_id, conn_id, cancel) {
                    return;
                }

                if target_cancel.is_kicked()
                    || !self
                        .peers
                        .get(&target_norm)
                        .is_some_and(|p| p.conn_id == target_conn_id)
                {
                    send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                    return;
                }

                match Self::try_enqueue_checked(&target_tx, &target_norm, client_msg) {
                    Ok(()) => {
                        if target_cancel.is_kicked() {
                            send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                        } else if self.is_active_conn(device_id, conn_id, cancel) {
                            Self::send_nonblocking(self_tx, device_id, host_msg);
                        }
                    }
                    Err(EnqueueError::Closed) => {
                        send_err(err_code::PEER_OFFLINE, "target peer is offline".into());
                    }
                    Err(EnqueueError::Full) => {
                        send_err(
                            err_code::PEER_BUSY,
                            "target peer signaling queue is full".into(),
                        );
                    }
                    Err(EnqueueError::FrameTooLarge) => {
                        send_err(
                            err_code::FRAME_TOO_LARGE,
                            "tcp_punch_coord frame exceeds maximum length".into(),
                        );
                    }
                }
            }
        }
    }
}
