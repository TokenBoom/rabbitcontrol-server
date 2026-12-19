use std::sync::atomic::Ordering;
use std::time::Instant;

use tokio::sync::mpsc;
use tracing::warn;

use crate::ephemeral::{EphemeralError, RelayTokenRecord};
use crate::generated::error_codes::wire as err_code;

use super::super::codec_tcp::encode_signal_frame;
use super::super::hub::SignalHub;
use super::super::state::{EnqueueError, PeerCancel};
use super::super::types::SignalMsg;

pub(super) struct RelayPairDelivery<'a> {
    pub(super) device_id: &'a str,
    pub(super) conn_id: u64,
    pub(super) cancel: &'a PeerCancel,
    pub(super) self_tx: &'a mpsc::Sender<SignalMsg>,
    pub(super) host_tx: &'a mpsc::Sender<SignalMsg>,
    pub(super) target_norm: String,
    pub(super) session_id: String,
    pub(super) relay_token: String,
    pub(super) client_msg: SignalMsg,
    pub(super) host_msg: SignalMsg,
    pub(super) frame_name: &'static str,
    pub(super) alloc_err_msg: &'static str,
    pub(super) count_punch: bool,
}

impl SignalHub {
    pub(in crate::signal) async fn allocate_relay_token(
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

    pub(super) async fn cleanup_relay_token(&self, token: &str) {
        self.issued_relay_tokens.remove(token);
        if let Err(err) = self.ephemeral.take_relay_token(token).await {
            warn!(error = %err, "failed to clean up undelivered relay token");
        }
    }

    pub(super) fn deliver_pair_without_relay(&self, delivery: RelayPairDelivery<'_>) {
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

        if !self.is_active_conn(delivery.device_id, delivery.conn_id, delivery.cancel) {
            return;
        }

        match Self::try_enqueue_checked(delivery.host_tx, &delivery.target_norm, delivery.host_msg)
        {
            Ok(()) => {
                if delivery.count_punch {
                    self.punch_coord_count.fetch_add(1, Ordering::Relaxed);
                }
                self.record_recent_connect_session(
                    delivery.session_id,
                    delivery.device_id.to_string(),
                    delivery.target_norm,
                    None,
                );
                Self::send_nonblocking(delivery.self_tx, delivery.device_id, delivery.client_msg);
            }
            Err(EnqueueError::Closed) => {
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
                Self::send_error(
                    delivery.self_tx,
                    delivery.device_id,
                    err_code::PEER_BUSY,
                    "target peer signaling queue is full",
                );
            }
            Err(EnqueueError::FrameTooLarge) => {
                Self::send_error(
                    delivery.self_tx,
                    delivery.device_id,
                    err_code::FRAME_TOO_LARGE,
                    format!("{} frame exceeds maximum length", delivery.frame_name),
                );
            }
        }
    }

    pub(super) async fn allocate_and_deliver_pair(&self, delivery: RelayPairDelivery<'_>) {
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
                self.record_recent_connect_session(
                    delivery.session_id,
                    delivery.device_id.to_string(),
                    delivery.target_norm,
                    Some(delivery.relay_token),
                );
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
