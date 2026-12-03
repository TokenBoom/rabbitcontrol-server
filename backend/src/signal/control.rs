use std::time::Instant;

use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::generated::error_codes::wire as err_code;
use crate::store::normalize_device_id;

use super::codec_tcp::encode_signal_frame;
use super::hub::SignalHub;
use super::state::{EnqueueError, PeerCancel};
use super::types::{
    ActiveControllerSummary, SignalMsg, MAX_CONTROLLER_DEVICE_ID_LEN, MAX_SESSION_ID_LEN,
};
use super::validation::{
    check_sliding_window_rate_limit, validate_active_controllers, validate_ascii_token,
    validate_metadata_field,
};

impl SignalHub {
    pub(super) async fn handle_control_state_report(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        active_controllers: Vec<ActiveControllerSummary>,
    ) {
        if let Err(reason) = validate_active_controllers(&active_controllers) {
            Self::send_error(self_tx, device_id, err_code::INVALID_PAYLOAD, reason);
            return;
        }
        let _guard = self.lock_device(device_id).await;
        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }
        let owner_user_id = {
            let Some(mut peer) = self.peers.get_mut(device_id) else {
                return;
            };
            if peer.conn_id != conn_id {
                return;
            }
            peer.active_controllers = active_controllers.clone();
            peer.active_controllers_updated_at =
                (!peer.active_controllers.is_empty()).then(Instant::now);
            peer.owner_user_id
        };
        if let Err(err) = self
            .ephemeral
            .set_online(device_id, self.config.online_ttl)
            .await
        {
            warn!(
                %device_id,
                error = %err,
                "failed to refresh ephemeral online TTL on control_state_report"
            );
        }
        self.broadcast_device_control_state(owner_user_id, device_id, active_controllers);
    }

    pub(super) async fn handle_force_disconnect_request(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        (target_id, controller_device_id, session_id): (String, Option<String>, Option<String>),
    ) {
        let send_err = |code: &'static str, message: String| {
            Self::send_error(self_tx, device_id, code, message);
        };

        let target_norm = normalize_device_id(&target_id);
        if target_norm.is_empty() {
            send_err(err_code::INVALID_PAYLOAD, "target_id is required".into());
            return;
        }

        let controller_device_id = match controller_device_id {
            Some(raw) => {
                if let Err(reason) = validate_metadata_field(
                    &raw,
                    MAX_CONTROLLER_DEVICE_ID_LEN,
                    "controller_device_id",
                ) {
                    send_err(err_code::INVALID_PAYLOAD, reason);
                    return;
                }
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };

        let session_id = match session_id {
            Some(raw) if !raw.is_empty() => {
                if let Err(reason) = validate_ascii_token(&raw, MAX_SESSION_ID_LEN, "session_id") {
                    send_err(err_code::INVALID_PAYLOAD, reason);
                    return;
                }
                Some(raw)
            }
            _ => None,
        };

        if !check_sliding_window_rate_limit(
            &self.connect_rate_limits,
            device_id.to_string(),
            self.config.connect_rate_limit_max,
            self.config.connect_rate_limit_window,
        ) {
            send_err(
                err_code::RATE_LIMITED,
                "too many connect/relay/force_disconnect requests".into(),
            );
            return;
        }

        if !self
            .refresh_online_under_lock(device_id, conn_id, cancel, None)
            .await
        {
            return;
        }

        let caller_peer_owner = self.peers.get(device_id).and_then(|p| p.owner_user_id);
        let caller_uid = match self.device_store.get_by_id(device_id).await {
            Ok(Some(rec)) => {
                if rec.disabled {
                    send_err(err_code::PEER_DISABLED, "当前设备已被禁用".into());
                    return;
                }
                if self.peers.contains_key(device_id) && caller_peer_owner != rec.owner_user_id {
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
                            err_code::UNAUTHORIZED,
                            "当前设备未绑定账号，无法发起远程断开".into(),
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
                warn!(caller = %device_id, error = %err, "failed to load caller device for force_disconnect");
                send_err(err_code::INTERNAL_ERROR, "校验当前设备状态失败".into());
                return;
            }
        };

        match self.device_store.get_by_id(&target_norm).await {
            Ok(Some(rec)) => {
                if rec.owner_user_id != Some(caller_uid) {
                    send_err(
                        err_code::FORBIDDEN,
                        "仅允许断开同一账号下设备的远控连接".into(),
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
                warn!(target = %target_norm, error = %err, "failed to load target device for force_disconnect");
                send_err(err_code::INTERNAL_ERROR, "校验目标设备状态失败".into());
                return;
            }
        }

        let target_peer = self
            .peers
            .get(&target_norm)
            .map(|p| (p.tx.clone(), p.owner_user_id));
        let Some((target_tx, target_peer_owner)) = target_peer else {
            send_err(err_code::PEER_OFFLINE, "目标设备当前不在线".into());
            return;
        };
        if target_peer_owner != Some(caller_uid) {
            send_err(
                err_code::FORBIDDEN,
                "仅允许断开同一账号下设备的远控连接".into(),
            );
            return;
        }

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        let msg = SignalMsg::ForceDisconnect {
            requester_device_id: device_id.to_string(),
            controller_device_id,
            session_id,
        };
        match Self::try_enqueue_checked(&target_tx, &target_norm, msg) {
            Ok(()) => {}
            Err(EnqueueError::Closed) => {
                send_err(err_code::PEER_OFFLINE, "目标设备当前不在线".into());
            }
            Err(EnqueueError::Full) => {
                send_err(err_code::PEER_BUSY, "目标设备信令队列已满".into());
            }
            Err(EnqueueError::FrameTooLarge) => {
                send_err(
                    err_code::FRAME_TOO_LARGE,
                    "force_disconnect frame exceeds maximum length".into(),
                );
            }
        }
    }

    pub(super) fn try_enqueue_checked(
        tx: &mpsc::Sender<SignalMsg>,
        target_id: &str,
        msg: SignalMsg,
    ) -> Result<(), EnqueueError> {
        if let Err(err) = encode_signal_frame(&msg) {
            warn!(
                peer = %target_id,
                error = %err,
                "refusing to enqueue oversized or unencodable signaling frame"
            );
            return Err(EnqueueError::FrameTooLarge);
        }
        match tx.try_send(msg) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(peer = %target_id, "signaling outbound queue full");
                Err(EnqueueError::Full)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                debug!(peer = %target_id, "signaling outbound queue closed");
                Err(EnqueueError::Closed)
            }
        }
    }

    pub(super) fn send_nonblocking(tx: &mpsc::Sender<SignalMsg>, target_id: &str, msg: SignalMsg) {
        let _ = Self::try_enqueue_checked(tx, target_id, msg);
    }

    pub(super) fn send_error(
        tx: &mpsc::Sender<SignalMsg>,
        target_id: &str,
        code: &'static str,
        message: impl Into<String>,
    ) {
        Self::send_session_error(tx, target_id, code, message, None);
    }

    pub(super) fn send_session_error(
        tx: &mpsc::Sender<SignalMsg>,
        target_id: &str,
        code: &'static str,
        message: impl Into<String>,
        session_id: Option<String>,
    ) {
        Self::send_nonblocking(
            tx,
            target_id,
            SignalMsg::Error {
                code: code.into(),
                message: message.into(),
                session_id,
            },
        );
    }
}
