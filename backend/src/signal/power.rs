use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::mapref::entry::Entry;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::generated::error_codes::wire as err_code;
use crate::store::{is_valid_device_id, normalize_device_id};

use super::hub::SignalHub;
use super::state::{EnqueueError, PeerCancel, PendingPowerAction, PendingPowerPhase};
use super::types::{
    SignalMsg, MAX_POWER_ACTION_DELAY_SECS, MAX_POWER_MESSAGE_LEN, MAX_POWER_PENDING_TTL,
    MAX_SESSION_ID_LEN, POWER_COUNTDOWN_TTL_GRACE,
};
use super::validation::{check_sliding_window_rate_limit, validate_ascii_token};

/// Extra buffer on `AwaitingAck.expires_at` so periodic `cleanup_stale_state_at` never races
/// ahead of the spawned `power_ack_timeout` task and silently drops the timeout ack.
const AWAITING_ACK_CLEANUP_BUFFER: Duration = Duration::from_secs(5);

pub(super) struct PowerActionRequestParams {
    pub(super) request_id: String,
    pub(super) target_device_id: String,
    pub(super) action: String,
    pub(super) delay_secs: u16,
    pub(super) force: bool,
}

pub(super) struct PowerActionAckParams {
    pub(super) request_id: String,
    pub(super) target_device_id: String,
    pub(super) ok: bool,
    pub(super) status: String,
    pub(super) effective_delay_secs: u16,
    pub(super) code: Option<String>,
    pub(super) message: String,
}

pub(super) struct PowerActionStatusParams {
    pub(super) request_id: String,
    pub(super) target_device_id: String,
    pub(super) status: String,
    pub(super) code: Option<String>,
    pub(super) message: String,
}

fn is_valid_power_action(action: &str) -> bool {
    matches!(action, "reboot" | "shutdown")
}

fn is_consistent_power_ack(ok: bool, status: &str) -> bool {
    matches!(
        (ok, status),
        (true, "scheduled" | "executing") | (false, "rejected")
    )
}

fn is_valid_power_final_status(status: &str) -> bool {
    matches!(
        status,
        "executing" | "cancelled_by_host" | "cancelled_by_controller" | "failed"
    )
}

fn sanitize_power_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && c != '\0')
        .collect();
    let trimmed = cleaned.trim();
    let mut end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > MAX_POWER_MESSAGE_LEN {
            break;
        }
        end = next;
    }
    trimmed[..end].trim_end().to_string()
}

fn sanitize_optional_power_code(raw: Option<String>) -> Option<String> {
    raw.and_then(|c| {
        let trimmed = c.trim();
        if trimmed.is_empty() || validate_ascii_token(trimmed, MAX_SESSION_ID_LEN, "code").is_err()
        {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

impl SignalHub {
    pub(super) async fn handle_power_action_request(
        self: &Arc<Self>,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: PowerActionRequestParams,
    ) {
        let target_norm = normalize_device_id(&params.target_device_id);
        let req_id_valid = !params.request_id.is_empty()
            && validate_ascii_token(&params.request_id, MAX_SESSION_ID_LEN, "request_id").is_ok();
        if !req_id_valid {
            Self::send_error(
                self_tx,
                device_id,
                err_code::INVALID_INPUT,
                "invalid request_id for power_action_request",
            );
            return;
        }

        let send_ack_err = |code: &'static str, message: String| {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::PowerActionAck {
                    request_id: params.request_id.clone(),
                    target_device_id: target_norm.clone(),
                    ok: false,
                    status: "rejected".into(),
                    effective_delay_secs: 0,
                    code: Some(code.into()),
                    message,
                },
            );
        };

        if !is_valid_device_id(&target_norm) {
            send_ack_err(err_code::INVALID_INPUT, "invalid target_device_id".into());
            return;
        }
        if !is_valid_power_action(&params.action) {
            send_ack_err(
                err_code::INVALID_INPUT,
                "action must be 'reboot' or 'shutdown'".into(),
            );
            return;
        }
        if params.delay_secs > MAX_POWER_ACTION_DELAY_SECS {
            send_ack_err(
                err_code::INVALID_INPUT,
                format!("delay_secs exceeds maximum {MAX_POWER_ACTION_DELAY_SECS}"),
            );
            return;
        }

        // Gate 1: Caller must be authenticated with an active owner session (even when require_auth=false).
        let (caller_uid, caller_hostname) = match self
            .peers
            .get(device_id)
            .filter(|p| p.conn_id == conn_id && !p.cancel.is_kicked())
            .and_then(|p| p.owner_user_id.map(|uid| (uid, p.hostname.clone())))
        {
            Some(v) => v,
            None => {
                send_ack_err(
                    err_code::UNAUTHORIZED,
                    "authentication required for remote power actions".into(),
                );
                return;
            }
        };

        // Gate 1b: Per-caller sliding-window rate limit BEFORE any DB lookups.
        if !check_sliding_window_rate_limit(
            &self.power_caller_rate_limits,
            device_id.to_string(),
            self.config.power_caller_rate_limit_max,
            self.config.power_caller_rate_limit_window,
        ) {
            send_ack_err(
                err_code::RATE_LIMITED,
                "too many remote power requests from this caller".into(),
            );
            return;
        }

        // Gate 1c: Verify caller DB record (not disabled, ownership intact).
        match self.device_store.get_by_id(device_id).await {
            Ok(Some(rec)) => {
                if rec.disabled {
                    send_ack_err(
                        err_code::DEVICE_DISABLED,
                        "caller device is disabled".into(),
                    );
                    return;
                }
                if rec.owner_user_id != Some(caller_uid) {
                    send_ack_err(
                        err_code::UNAUTHORIZED,
                        "caller device ownership changed".into(),
                    );
                    return;
                }
            }
            Ok(None) => {
                send_ack_err(
                    err_code::UNAUTHORIZED,
                    "caller device is not registered".into(),
                );
                return;
            }
            Err(err) => {
                warn!(caller = %device_id, error = %err, "failed to verify caller device for power action");
                send_ack_err(
                    err_code::INTERNAL_ERROR,
                    "failed to verify caller device".into(),
                );
                return;
            }
        }

        if !self
            .refresh_online_under_lock(device_id, conn_id, cancel, None)
            .await
        {
            return;
        }

        // Gate 2: Reject self-targeting.
        if target_norm == device_id {
            send_ack_err(
                err_code::POWER_SELF_TARGET,
                "cannot send remote power action to the current device".into(),
            );
            return;
        }

        // Gate 3: Target DB checks (exists, same owner, not disabled, allow_remote_control == true).
        let target_rec = match self.device_store.get_by_id(&target_norm).await {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                send_ack_err(err_code::DEVICE_NOT_FOUND, "target device not found".into());
                return;
            }
            Err(err) => {
                warn!(target = %target_norm, error = %err, "failed to load target device for power action");
                send_ack_err(
                    err_code::INTERNAL_ERROR,
                    "failed to load target device".into(),
                );
                return;
            }
        };

        if target_rec.owner_user_id != Some(caller_uid) {
            send_ack_err(
                err_code::FORBIDDEN,
                "target device is not owned by the authenticated user".into(),
            );
            return;
        }
        if target_rec.disabled {
            send_ack_err(
                err_code::DEVICE_DISABLED,
                "target device is disabled".into(),
            );
            return;
        }
        if !target_rec.allow_remote_control {
            send_ack_err(
                err_code::REMOTE_CONTROL_DISABLED,
                "target device has remote control disabled".into(),
            );
            return;
        }

        // Gate 4: Online + runtime capability gate BEFORE consuming per-target rate limit.
        let Some((target_tx, target_conn_id, target_owner, target_capable)) = self
            .peers
            .get(&target_norm)
            .filter(|p| !p.cancel.is_kicked())
            .map(|p| {
                (
                    p.tx.clone(),
                    p.conn_id,
                    p.owner_user_id,
                    p.power_control_capable,
                )
            })
        else {
            send_ack_err(err_code::PEER_OFFLINE, "target device is offline".into());
            return;
        };

        if target_owner != Some(caller_uid) {
            send_ack_err(
                err_code::FORBIDDEN,
                "target device is not owned by the authenticated user".into(),
            );
            return;
        }
        if !target_capable {
            send_ack_err(
                err_code::POWER_UNSUPPORTED,
                "target device does not support or has not enabled remote power control".into(),
            );
            return;
        }

        let pending_key = (target_norm.clone(), params.request_id.clone());

        // Fast duplicate and bounded-capacity checks BEFORE consuming per-target rate limit.
        if self.pending_power_actions.contains_key(&pending_key) {
            send_ack_err(
                err_code::INVALID_INPUT,
                "duplicate in-flight power action request_id".into(),
            );
            return;
        }

        let now = Instant::now();
        if self.pending_power_actions.len() >= self.config.max_pending_power_actions {
            self.pending_power_actions.retain(|_, v| v.expires_at > now);
            if self.pending_power_actions.len() >= self.config.max_pending_power_actions {
                send_ack_err(
                    err_code::SERVICE_UNAVAILABLE,
                    "too many pending remote power actions on server".into(),
                );
                return;
            }
        }

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        // Gate 5: Per-target sliding-window rate limit (1 per 15s by default).
        if !check_sliding_window_rate_limit(
            &self.power_target_rate_limits,
            target_norm.clone(),
            1,
            self.config.power_target_rate_limit_window,
        ) {
            send_ack_err(
                err_code::RATE_LIMITED,
                "too many remote power requests for this target device".into(),
            );
            return;
        }

        // Atomic vacant-only insertion (eliminates concurrent overwrite / clobber race).
        let ack_timeout = self.config.power_ack_timeout;
        let pending_entry = PendingPowerAction {
            requester_device_id: device_id.to_string(),
            requester_conn_id: conn_id,
            target_device_id: target_norm.clone(),
            target_conn_id,
            owner_user_id: caller_uid,
            phase: PendingPowerPhase::AwaitingAck,
            cancel_requested: false,
            expires_at: now + ack_timeout + AWAITING_ACK_CLEANUP_BUFFER,
        };
        match self.pending_power_actions.entry(pending_key.clone()) {
            Entry::Occupied(_) => {
                send_ack_err(
                    err_code::INVALID_INPUT,
                    "duplicate in-flight power action request_id".into(),
                );
                return;
            }
            Entry::Vacant(slot) => {
                slot.insert(pending_entry);
            }
        }

        // Dekker post-insert verification: ensure both target and caller are still the exact
        // active, non-kicked connections (preventing orphaned pending entries across disconnect/replace).
        let target_still_live = self.peers.get(&target_norm).is_some_and(|p| {
            p.conn_id == target_conn_id
                && !p.cancel.is_kicked()
                && p.owner_user_id == Some(caller_uid)
                && p.power_control_capable
        });
        if !target_still_live {
            self.pending_power_actions.remove_if(&pending_key, |_, e| {
                e.requester_conn_id == conn_id && e.target_conn_id == target_conn_id
            });
            send_ack_err(err_code::PEER_OFFLINE, "target device is offline".into());
            return;
        }
        if !self.is_active_conn(device_id, conn_id, cancel) {
            self.pending_power_actions.remove_if(&pending_key, |_, e| {
                e.requester_conn_id == conn_id && e.target_conn_id == target_conn_id
            });
            return;
        }

        let forward_msg = SignalMsg::PowerAction {
            request_id: params.request_id.clone(),
            requester_device_id: device_id.to_string(),
            requester_hostname: caller_hostname,
            action: params.action.clone(),
            delay_secs: params.delay_secs,
            force: params.force,
        };

        match Self::try_enqueue_checked(&target_tx, &target_norm, forward_msg) {
            Ok(()) => {
                info!(
                    caller = %device_id,
                    target = %target_norm,
                    request_id = %params.request_id,
                    action = %params.action,
                    delay_secs = params.delay_secs,
                    force = params.force,
                    "forwarded remote power action request"
                );
            }
            Err(EnqueueError::Closed) => {
                self.pending_power_actions.remove_if(&pending_key, |_, e| {
                    e.requester_conn_id == conn_id && e.target_conn_id == target_conn_id
                });
                send_ack_err(err_code::PEER_OFFLINE, "target device is offline".into());
                return;
            }
            Err(EnqueueError::Full) => {
                self.pending_power_actions.remove_if(&pending_key, |_, e| {
                    e.requester_conn_id == conn_id && e.target_conn_id == target_conn_id
                });
                send_ack_err(
                    err_code::PEER_BUSY,
                    "target device signaling queue is full".into(),
                );
                return;
            }
            Err(EnqueueError::FrameTooLarge) => {
                self.pending_power_actions.remove_if(&pending_key, |_, e| {
                    e.requester_conn_id == conn_id && e.target_conn_id == target_conn_id
                });
                send_ack_err(
                    err_code::FRAME_TOO_LARGE,
                    "power_action frame exceeds maximum length".into(),
                );
                return;
            }
        }

        if let Some(ref auth_store) = self.auth_store {
            if let Err(err) = auth_store
                .append_audit_log(
                    Some(caller_uid),
                    Some(&target_norm),
                    "device.power_action",
                    serde_json::json!({
                        "request_id": params.request_id,
                        "requester_device_id": device_id,
                        "action": params.action,
                        "delay_secs": params.delay_secs,
                        "force": params.force,
                    }),
                )
                .await
            {
                warn!(
                    caller = %device_id,
                    target = %target_norm,
                    request_id = %params.request_id,
                    error = %err,
                    "failed to append audit log for device.power_action"
                );
            }
        }

        // Shutdown-aware AwaitingAck timeout task.
        let hub = Arc::clone(self);
        let timeout_key = pending_key;
        let req_id = params.request_id;
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = hub.shutdown.cancelled() => {}
                _ = tokio::time::sleep(ack_timeout) => {
                    let timed_out = hub
                        .pending_power_actions
                        .remove_if(&timeout_key, |_, entry| {
                            entry.phase == PendingPowerPhase::AwaitingAck
                                && entry.target_conn_id == target_conn_id
                                && entry.requester_conn_id == conn_id
                        })
                        .map(|(_, entry)| entry);
                    if let Some(entry) = timed_out {
                        hub.send_to_peer_conn(
                            &entry.requester_device_id,
                            entry.requester_conn_id,
                            SignalMsg::PowerActionAck {
                                request_id: req_id,
                                target_device_id: entry.target_device_id,
                                ok: false,
                                status: "rejected".into(),
                                effective_delay_secs: 0,
                                code: Some(err_code::NETWORK_TIMEOUT.into()),
                                message: "timed out waiting for target device power acknowledgment"
                                    .into(),
                            },
                        );
                    }
                }
            }
        });
    }

    pub(super) async fn handle_power_action_ack(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: PowerActionAckParams,
    ) {
        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }
        if params.request_id.is_empty()
            || validate_ascii_token(&params.request_id, MAX_SESSION_ID_LEN, "request_id").is_err()
        {
            Self::send_error(
                self_tx,
                device_id,
                err_code::INVALID_PAYLOAD,
                "invalid request_id in power_action_ack",
            );
            return;
        }
        if !is_consistent_power_ack(params.ok, &params.status) {
            Self::send_session_error(
                self_tx,
                device_id,
                err_code::INVALID_PAYLOAD,
                "inconsistent ok/status combination in power_action_ack",
                Some(params.request_id),
            );
            return;
        }

        let effective_delay = params.effective_delay_secs.min(MAX_POWER_ACTION_DELAY_SECS);
        let clean_code = sanitize_optional_power_code(params.code);
        let clean_msg = sanitize_power_message(&params.message);
        let pending_key = (device_id.to_string(), params.request_id.clone());

        let route_target: Option<(String, u64, String)> = {
            if params.ok && params.status == "scheduled" {
                self.pending_power_actions
                    .get_mut(&pending_key)
                    .and_then(|mut entry| {
                        if entry.target_device_id != device_id
                            || entry.target_conn_id != conn_id
                            || entry.phase != PendingPowerPhase::AwaitingAck
                        {
                            return None;
                        }
                        let ttl = Duration::from_secs(u64::from(effective_delay))
                            .saturating_add(POWER_COUNTDOWN_TTL_GRACE)
                            .min(MAX_POWER_PENDING_TTL);
                        entry.phase = PendingPowerPhase::Scheduled;
                        entry.expires_at = Instant::now() + ttl;
                        Some((
                            entry.requester_device_id.clone(),
                            entry.requester_conn_id,
                            entry.target_device_id.clone(),
                        ))
                    })
            } else {
                self.pending_power_actions
                    .remove_if(&pending_key, |_, entry| {
                        entry.target_device_id == device_id
                            && entry.target_conn_id == conn_id
                            && entry.phase == PendingPowerPhase::AwaitingAck
                    })
                    .map(|(_, entry)| {
                        (
                            entry.requester_device_id,
                            entry.requester_conn_id,
                            entry.target_device_id,
                        )
                    })
            }
        };

        let Some((requester_id, requester_conn_id, canonical_target_id)) = route_target else {
            return;
        };

        let _ = params.target_device_id;
        self.send_to_peer_conn(
            &requester_id,
            requester_conn_id,
            SignalMsg::PowerActionAck {
                request_id: params.request_id,
                target_device_id: canonical_target_id,
                ok: params.ok,
                status: params.status,
                effective_delay_secs: effective_delay,
                code: clean_code,
                message: clean_msg,
            },
        );
    }

    pub(super) async fn handle_power_action_cancel(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        request_id: String,
        target_device_id: String,
    ) {
        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }
        if request_id.is_empty()
            || validate_ascii_token(&request_id, MAX_SESSION_ID_LEN, "request_id").is_err()
        {
            Self::send_error(
                self_tx,
                device_id,
                err_code::INVALID_INPUT,
                "invalid request_id in power_action_cancel",
            );
            return;
        }
        let target_norm = normalize_device_id(&target_device_id);
        if !is_valid_device_id(&target_norm) {
            Self::send_session_error(
                self_tx,
                device_id,
                err_code::INVALID_INPUT,
                "invalid target_device_id in power_action_cancel",
                Some(request_id),
            );
            return;
        }

        let Some(caller_uid) = self
            .peers
            .get(device_id)
            .filter(|p| p.conn_id == conn_id && !p.cancel.is_kicked())
            .and_then(|p| p.owner_user_id)
        else {
            Self::send_session_error(
                self_tx,
                device_id,
                err_code::UNAUTHORIZED,
                "authentication required for power_action_cancel",
                Some(request_id),
            );
            return;
        };

        if !check_sliding_window_rate_limit(
            &self.power_caller_rate_limits,
            device_id.to_string(),
            self.config.power_caller_rate_limit_max,
            self.config.power_caller_rate_limit_window,
        ) {
            Self::send_session_error(
                self_tx,
                device_id,
                err_code::RATE_LIMITED,
                "too many remote power requests from this caller",
                Some(request_id),
            );
            return;
        }

        let now = Instant::now();
        let pending_key = (target_norm.clone(), request_id.clone());
        let outcome = self
            .pending_power_actions
            .get_mut(&pending_key)
            .map(|mut e| {
                if e.expires_at <= now
                    || e.owner_user_id != caller_uid
                    || e.requester_device_id != device_id
                    || e.requester_conn_id != conn_id
                    || e.target_device_id != target_norm
                {
                    return Err(false);
                }
                if e.cancel_requested {
                    return Err(true);
                }
                e.cancel_requested = true;
                Ok((e.target_device_id.clone(), e.target_conn_id))
            });

        let (target_id, target_conn_id) = match outcome {
            Some(Ok(v)) => v,
            // Duplicate cancel for an already-cancelled in-flight action: idempotent no-op.
            Some(Err(true)) => return,
            Some(Err(false)) | None => {
                Self::send_session_error(
                    self_tx,
                    device_id,
                    err_code::INVALID_INPUT,
                    "no matching in-flight power action found for cancel",
                    Some(request_id),
                );
                return;
            }
        };

        self.send_to_peer_conn(
            &target_id,
            target_conn_id,
            SignalMsg::PowerActionCancel {
                request_id: request_id.clone(),
                target_device_id: target_id.clone(),
                requester_device_id: Some(device_id.to_string()),
            },
        );

        if let Some(ref auth_store) = self.auth_store {
            if let Err(err) = auth_store
                .append_audit_log(
                    Some(caller_uid),
                    Some(&target_id),
                    "device.power_action_cancel",
                    serde_json::json!({
                        "request_id": request_id,
                        "requester_device_id": device_id,
                    }),
                )
                .await
            {
                warn!(
                    caller = %device_id,
                    target = %target_id,
                    request_id = %request_id,
                    error = %err,
                    "failed to append audit log for device.power_action_cancel"
                );
            }
        }
    }

    pub(super) async fn handle_power_action_status(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: PowerActionStatusParams,
    ) {
        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }
        if params.request_id.is_empty()
            || validate_ascii_token(&params.request_id, MAX_SESSION_ID_LEN, "request_id").is_err()
        {
            Self::send_error(
                self_tx,
                device_id,
                err_code::INVALID_PAYLOAD,
                "invalid request_id in power_action_status",
            );
            return;
        }
        if !is_valid_power_final_status(&params.status) {
            Self::send_session_error(
                self_tx,
                device_id,
                err_code::INVALID_PAYLOAD,
                "invalid status in power_action_status",
                Some(params.request_id),
            );
            return;
        }

        let pending_key = (device_id.to_string(), params.request_id.clone());
        let removed = self
            .pending_power_actions
            .remove_if(&pending_key, |_, entry| {
                entry.target_device_id == device_id
                    && entry.target_conn_id == conn_id
                    && entry.phase == PendingPowerPhase::Scheduled
            })
            .map(|(_, entry)| entry);

        let Some(entry) = removed else {
            return;
        };

        let _ = params.target_device_id;
        let clean_code = sanitize_optional_power_code(params.code);
        let clean_msg = sanitize_power_message(&params.message);

        self.send_to_peer_conn(
            &entry.requester_device_id,
            entry.requester_conn_id,
            SignalMsg::PowerActionStatus {
                request_id: params.request_id,
                target_device_id: entry.target_device_id,
                status: params.status,
                code: clean_code,
                message: clean_msg,
            },
        );
    }

    pub(super) fn send_to_peer_conn(&self, device_id: &str, conn_id: u64, msg: SignalMsg) {
        let tx = self
            .peers
            .get(device_id)
            .filter(|p| p.conn_id == conn_id && !p.cancel.is_kicked())
            .map(|p| p.tx.clone());
        if let Some(tx) = tx {
            Self::send_nonblocking(&tx, device_id, msg);
        }
    }

    /// Clean up in-flight `pending_power_actions` bound to `(device_id, conn_id)` when a peer
    /// disconnects, is kicked, or is replaced by a newer connection.
    ///
    /// Uses `remove_if` with the exact `(device_id, conn_id)` predicate to avoid ABA races.
    /// Entries that already emitted terminal `executing` / `rejected` / `cancelled` / `failed`
    /// were removed immediately upon receipt, so normal OS reboot/shutdown disconnects never emit
    /// spurious `peer_offline` errors.
    pub(super) fn cleanup_pending_power_actions_for_peer(&self, device_id: &str, conn_id: u64) {
        let keys: Vec<(String, String)> = self
            .pending_power_actions
            .iter()
            .filter(|e| {
                let v = e.value();
                (v.target_device_id == device_id && v.target_conn_id == conn_id)
                    || (v.requester_device_id == device_id
                        && v.requester_conn_id == conn_id
                        && v.phase == PendingPowerPhase::AwaitingAck)
            })
            .map(|e| e.key().clone())
            .collect();

        for key in keys {
            let Some(((_, req_id), entry)) = self.pending_power_actions.remove_if(&key, |_, v| {
                (v.target_device_id == device_id && v.target_conn_id == conn_id)
                    || (v.requester_device_id == device_id
                        && v.requester_conn_id == conn_id
                        && v.phase == PendingPowerPhase::AwaitingAck)
            }) else {
                continue;
            };
            if entry.target_device_id == device_id && entry.target_conn_id == conn_id {
                match entry.phase {
                    PendingPowerPhase::AwaitingAck => {
                        self.send_to_peer_conn(
                            &entry.requester_device_id,
                            entry.requester_conn_id,
                            SignalMsg::PowerActionAck {
                                request_id: req_id,
                                target_device_id: entry.target_device_id,
                                ok: false,
                                status: "rejected".into(),
                                effective_delay_secs: 0,
                                code: Some(err_code::PEER_OFFLINE.into()),
                                message:
                                    "target device went offline before acknowledging power action"
                                        .into(),
                            },
                        );
                    }
                    PendingPowerPhase::Scheduled => {
                        self.send_to_peer_conn(
                            &entry.requester_device_id,
                            entry.requester_conn_id,
                            SignalMsg::PowerActionStatus {
                                request_id: req_id,
                                target_device_id: entry.target_device_id,
                                status: "failed".into(),
                                code: Some(err_code::PEER_OFFLINE.into()),
                                message: "target device disconnected during power countdown".into(),
                            },
                        );
                    }
                }
            }
        }
    }
}
