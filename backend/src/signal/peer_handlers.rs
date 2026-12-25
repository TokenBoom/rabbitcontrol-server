use chrono::Utc;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::generated::error_codes::wire as err_code;
use crate::store::{
    DeviceHardwareUpdate, MAX_CPU_MODEL_LEN, MAX_GPU_MODEL_LEN, MAX_OS_VERSION_LEN,
};

use super::codec_udp::{canonical_ip, update_smoothed_rtt_ms};
use super::connect::{ConnectRequestParams, RelayAllocParams, TcpPunchOfferParams};
use super::hub::SignalHub;
use super::power::{PowerActionAckParams, PowerActionRequestParams, PowerActionStatusParams};
use super::state::{apply_peer_nat_update, PeerCancel};
use super::types::SignalMsg;
use super::validation::{
    validate_lan_addrs, validate_optional_signal_mac_addr, validate_optional_signal_mac_address,
    validate_optional_signal_text, validate_optional_signal_total_memory_mb,
};
use std::sync::Arc;

struct HeartbeatParams {
    lan_addrs: Vec<String>,
    mac_addr: Option<String>,
    wol_enabled: Option<bool>,
    nat_type: Option<String>,
    nat_port_delta: Option<i16>,
    nat_port_range: Option<[u16; 2]>,
    nat_filtering: Option<String>,
    rtt_ms: Option<u32>,
}

struct AssistStateRawParams {
    allow_remote_assist: Option<bool>,
    allow_remote_control: Option<bool>,
    mac_addr: Option<String>,
    wol_enabled: Option<bool>,
    cpu_model: Option<String>,
    mac_address: Option<String>,
    total_memory_mb: Option<u64>,
    os_version: Option<String>,
    gpu_model: Option<String>,
    power_control_capable: Option<bool>,
}

struct ValidatedAssistUpdate {
    allow_remote_assist: Option<bool>,
    allow_remote_control: Option<bool>,
    normalized_mac: Option<String>,
    wol_enabled: Option<bool>,
    clean_cpu_model: Option<String>,
    clean_mac_address: Option<String>,
    clean_total_memory_mb: Option<u64>,
    clean_os_version: Option<String>,
    clean_gpu_model: Option<String>,
    power_control_capable: Option<bool>,
    has_hardware_update: bool,
}

fn validate_assist_state_params(
    params: AssistStateRawParams,
) -> Result<ValidatedAssistUpdate, (&'static str, String)> {
    let normalized_mac = validate_optional_signal_mac_addr(params.mac_addr.as_deref())
        .map_err(|reason| (err_code::INVALID_INPUT, reason.into()))?;
    let clean_cpu_model =
        validate_optional_signal_text(params.cpu_model.as_deref(), MAX_CPU_MODEL_LEN, "cpu_model")
            .map_err(|reason| (err_code::INVALID_INPUT, reason))?;
    let clean_mac_address = validate_optional_signal_mac_address(params.mac_address.as_deref())
        .map_err(|reason| (err_code::INVALID_INPUT, reason))?;
    let clean_total_memory_mb = validate_optional_signal_total_memory_mb(params.total_memory_mb)
        .map_err(|reason| (err_code::INVALID_INPUT, reason))?;
    let clean_os_version = validate_optional_signal_text(
        params.os_version.as_deref(),
        MAX_OS_VERSION_LEN,
        "os_version",
    )
    .map_err(|reason| (err_code::INVALID_INPUT, reason))?;
    let clean_gpu_model =
        validate_optional_signal_text(params.gpu_model.as_deref(), MAX_GPU_MODEL_LEN, "gpu_model")
            .map_err(|reason| (err_code::INVALID_INPUT, reason))?;

    let has_hardware_update = clean_cpu_model.is_some()
        || clean_mac_address.is_some()
        || clean_total_memory_mb.is_some()
        || clean_os_version.is_some()
        || clean_gpu_model.is_some();

    if params.allow_remote_assist.is_none()
        && params.allow_remote_control.is_none()
        && normalized_mac.is_none()
        && params.wol_enabled.is_none()
        && params.power_control_capable.is_none()
        && !has_hardware_update
    {
        return Err((
            err_code::INVALID_PAYLOAD,
            "at least one policy, Wake-on-LAN, power capability, or hardware metadata field is required".into(),
        ));
    }

    Ok(ValidatedAssistUpdate {
        allow_remote_assist: params.allow_remote_assist,
        allow_remote_control: params.allow_remote_control,
        normalized_mac,
        wol_enabled: params.wol_enabled,
        clean_cpu_model,
        clean_mac_address,
        clean_total_memory_mb,
        clean_os_version,
        clean_gpu_model,
        power_control_capable: params.power_control_capable,
        has_hardware_update,
    })
}

impl SignalHub {
    pub(super) async fn handle_peer_message(
        self: &Arc<Self>,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        msg: SignalMsg,
    ) {
        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        match msg {
            SignalMsg::Heartbeat {
                lan_addrs,
                mac_addr,
                wol_enabled,
                nat_type,
                nat_port_delta,
                nat_port_range,
                nat_filtering,
                rtt_ms,
            } => {
                self.handle_heartbeat(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    HeartbeatParams {
                        lan_addrs,
                        mac_addr,
                        wol_enabled,
                        nat_type,
                        nat_port_delta,
                        nat_port_range,
                        nat_filtering,
                        rtt_ms,
                    },
                )
                .await;
            }

            SignalMsg::UpdateAssistState {
                allow_remote_assist,
                allow_remote_control,
                mac_addr,
                wol_enabled,
                cpu_model,
                mac_address,
                total_memory_mb,
                os_version,
                gpu_model,
                power_control_capable,
            } => {
                self.handle_update_assist_state(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    AssistStateRawParams {
                        allow_remote_assist,
                        allow_remote_control,
                        mac_addr,
                        wol_enabled,
                        cpu_model,
                        mac_address,
                        total_memory_mb,
                        os_version,
                        gpu_model,
                        power_control_capable,
                    },
                )
                .await;
            }

            SignalMsg::ControlStateReport { active_controllers } => {
                self.handle_control_state_report(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    active_controllers,
                )
                .await;
            }

            SignalMsg::ForceDisconnectRequest {
                target_id,
                controller_device_id,
                session_id,
            } => {
                self.handle_force_disconnect_request(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    (target_id, controller_device_id, session_id),
                )
                .await;
            }

            SignalMsg::ConnectRequest {
                target_id,
                session_id,
                lan_addrs,
                nonce,
                nat_type,
                nat_port_delta,
                nat_port_range,
                nat_filtering,
                takeover,
                connection_mode,
            } => {
                self.handle_connect_request(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    ConnectRequestParams {
                        target_id,
                        session_id,
                        lan_addrs,
                        nonce,
                        nat_type,
                        nat_port_delta,
                        nat_port_range,
                        nat_filtering,
                        takeover,
                        connection_mode,
                    },
                )
                .await;
            }

            SignalMsg::ConnectCancel {
                session_id,
                target_id,
            } => {
                self.handle_connect_cancel(
                    device_id, conn_id, cancel, self_tx, session_id, target_id,
                )
                .await;
            }

            SignalMsg::RelayAlloc {
                target_id,
                session_id,
                takeover,
            } => {
                self.handle_relay_alloc(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    RelayAllocParams {
                        target_id,
                        session_id,
                        takeover,
                    },
                )
                .await;
            }

            SignalMsg::TcpPunchOffer {
                target_id,
                session_id,
                nonce,
                public_tcp_addrs,
                lan_tcp_addrs,
            } => {
                self.handle_tcp_punch_offer(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    TcpPunchOfferParams {
                        target_id,
                        session_id,
                        nonce,
                        public_tcp_addrs,
                        lan_tcp_addrs,
                    },
                )
                .await;
            }

            SignalMsg::WolRequest {
                request_id,
                target_device_id,
                supports_self_lan,
            } => {
                self.handle_wol_request(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    request_id,
                    target_device_id,
                    supports_self_lan,
                )
                .await;
            }

            SignalMsg::PowerActionRequest {
                request_id,
                target_device_id,
                action,
                delay_secs,
                force,
            } => {
                self.handle_power_action_request(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    PowerActionRequestParams {
                        request_id,
                        target_device_id,
                        action,
                        delay_secs,
                        force,
                    },
                )
                .await;
            }

            SignalMsg::PowerActionAck {
                request_id,
                target_device_id,
                ok,
                status,
                effective_delay_secs,
                code,
                message,
            } => {
                self.handle_power_action_ack(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    PowerActionAckParams {
                        request_id,
                        target_device_id,
                        ok,
                        status,
                        effective_delay_secs,
                        code,
                        message,
                    },
                )
                .await;
            }

            SignalMsg::PowerActionCancel {
                request_id,
                target_device_id,
                ..
            } => {
                self.handle_power_action_cancel(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    request_id,
                    target_device_id,
                )
                .await;
            }

            SignalMsg::PowerActionStatus {
                request_id,
                target_device_id,
                status,
                code,
                message,
            } => {
                self.handle_power_action_status(
                    device_id,
                    conn_id,
                    cancel,
                    self_tx,
                    PowerActionStatusParams {
                        request_id,
                        target_device_id,
                        status,
                        code,
                        message,
                    },
                )
                .await;
            }

            SignalMsg::Register { .. } => {
                Self::send_error(
                    self_tx,
                    device_id,
                    err_code::ALREADY_REGISTERED,
                    "connection is already registered",
                );
            }

            _ => {
                Self::send_error(
                    self_tx,
                    device_id,
                    err_code::UNEXPECTED_MESSAGE,
                    "unsupported client-to-server signaling message",
                );
            }
        }
    }

    async fn handle_heartbeat(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        params: HeartbeatParams,
    ) {
        if let Err(reason) = validate_lan_addrs(&params.lan_addrs) {
            Self::send_error(self_tx, device_id, err_code::INVALID_PAYLOAD, reason);
            return;
        }
        let normalized_mac = match validate_optional_signal_mac_addr(params.mac_addr.as_deref()) {
            Ok(mac) => mac,
            Err(reason) => {
                Self::send_error(self_tx, device_id, err_code::INVALID_INPUT, reason);
                return;
            }
        };
        let has_wol_update = normalized_mac.is_some() || params.wol_enabled.is_some();

        // Serialize online TTL refresh, peer LAN/WoL cache updates, and conditional DB
        // persistence under the per-device stripe lock to eliminate TOCTOU races with
        // concurrent bind/unbind/UpdateAssistState/PATCH.
        let changed_peer = {
            let _guard = self.lock_device(device_id).await;
            if !self.is_active_conn(device_id, conn_id, cancel) {
                return;
            }

            let (owner_uid, public_ip_str, lan_addrs_changed) = match self.peers.get_mut(device_id)
            {
                Some(mut peer) if peer.conn_id == conn_id => {
                    let changed =
                        !params.lan_addrs.is_empty() && peer.lan_addrs != params.lan_addrs;
                    if changed {
                        peer.lan_addrs = params.lan_addrs.clone();
                    }
                    apply_peer_nat_update(
                        &mut peer,
                        params.nat_type.as_deref(),
                        params.nat_port_delta,
                        params.nat_port_range,
                        params.nat_filtering.as_deref(),
                    );
                    if let Some(sample_ms) = params.rtt_ms {
                        peer.smoothed_rtt_ms =
                            Some(update_smoothed_rtt_ms(peer.smoothed_rtt_ms, sample_ms));
                    }
                    (
                        peer.owner_user_id,
                        canonical_ip(peer.remote_addr.ip()).to_string(),
                        changed,
                    )
                }
                _ => return,
            };

            if let Err(err) = self
                .ephemeral
                .set_online(device_id, self.config.online_ttl)
                .await
            {
                warn!(%device_id, error = %err, "failed to refresh ephemeral online TTL");
            }

            if has_wol_update || lan_addrs_changed {
                let hb_lan_slice = lan_addrs_changed.then_some(params.lan_addrs.as_slice());
                match self
                    .device_store
                    .update_device_wol_state(
                        device_id,
                        owner_uid,
                        normalized_mac.as_deref(),
                        params.wol_enabled,
                        hb_lan_slice,
                        Some(&public_ip_str),
                    )
                    .await
                {
                    Ok(true) => {
                        if has_wol_update {
                            if let Ok(Some(rec)) = self.device_store.get_by_id(device_id).await {
                                let new_wol_capable = rec.wol_capable();
                                let effective_mac = rec.effective_mac_address();
                                self.peers.get_mut(device_id).and_then(|mut peer| {
                                    if peer.conn_id == conn_id
                                        && (peer.wol_capable != new_wol_capable
                                            || peer.mac_address != effective_mac)
                                    {
                                        peer.wol_capable = new_wol_capable;
                                        peer.mac_address = effective_mac;
                                        Some(peer.to_owned_status())
                                    } else {
                                        None
                                    }
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    Ok(false) => {
                        if owner_uid.is_none() {
                            debug!(
                                %device_id,
                                "ignoring unauthenticated heartbeat WoL/topology update on bound or missing device"
                            );
                        }
                        None
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "heartbeat failed to persist WoL/network state");
                        None
                    }
                }
            } else {
                None
            }
        };

        if let Some(status) = changed_peer {
            self.broadcast_user_device_status(status.as_broadcast(device_id, true));
        }

        if let Err(err) = self.device_store.touch_last_seen(device_id).await {
            warn!(%device_id, error = %err, "heartbeat failed to touch last_seen_at");
        }
        let public_udp_addr = self
            .ephemeral
            .get_public_udp(device_id)
            .await
            .ok()
            .flatten()
            .map(|a| a.to_string());

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }
        Self::send_nonblocking(
            self_tx,
            device_id,
            SignalMsg::HeartbeatAck {
                server_time: Utc::now(),
                public_udp_addr,
                online_peers: self.peers.len(),
            },
        );
    }

    async fn handle_update_assist_state(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        raw: AssistStateRawParams,
    ) {
        let update = match validate_assist_state_params(raw) {
            Ok(v) => v,
            Err((code, message)) => {
                Self::send_error(self_tx, device_id, code, message);
                return;
            }
        };

        let updated_peer = {
            let _guard = self.lock_device(device_id).await;
            if !self.is_active_conn(device_id, conn_id, cancel) {
                return;
            }
            let owner = self.peers.get(device_id).and_then(|p| p.owner_user_id);
            if owner.is_none() {
                match self.device_store.get_by_id(device_id).await {
                    Ok(Some(rec)) if rec.owner_user_id.is_some() => {
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::UNAUTHORIZED,
                            "device ownership changed",
                        );
                        return;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::UPDATE_FAILED,
                            "device not found",
                        );
                        return;
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to verify device owner before UpdateAssistState");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::INTERNAL_ERROR,
                            "failed to verify device ownership",
                        );
                        return;
                    }
                }
            }

            if let Some(allow_assist) = update.allow_remote_assist {
                match self
                    .device_store
                    .set_device_allow_remote_assist(device_id, owner, allow_assist)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(%device_id, "UpdateAssistState allow_remote_assist affected 0 rows");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::UPDATE_FAILED,
                            "failed to update allow_remote_assist",
                        );
                        return;
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist allow_remote_assist");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::INTERNAL_ERROR,
                            "failed to persist allow_remote_assist",
                        );
                        return;
                    }
                }
            }

            if let Some(allow_rc) = update.allow_remote_control {
                match self
                    .device_store
                    .set_device_allow_remote_control(device_id, owner, allow_rc)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(%device_id, "UpdateAssistState allow_remote_control affected 0 rows");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::UPDATE_FAILED,
                            "failed to update allow_remote_control",
                        );
                        return;
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist allow_remote_control");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::INTERNAL_ERROR,
                            "failed to persist allow_remote_control",
                        );
                        return;
                    }
                }
            }

            let mut refreshed_wol_capable: Option<bool> = None;
            let mut refreshed_mac_address: Option<String> = None;
            if update.normalized_mac.is_some() || update.wol_enabled.is_some() {
                match self
                    .device_store
                    .update_device_wol_state(
                        device_id,
                        owner,
                        update.normalized_mac.as_deref(),
                        update.wol_enabled,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(true) => {
                        if let Ok(Some(rec)) = self.device_store.get_by_id(device_id).await {
                            refreshed_wol_capable = Some(rec.wol_capable());
                            refreshed_mac_address = Some(rec.effective_mac_address());
                        }
                    }
                    Ok(false) => {
                        warn!(%device_id, "UpdateAssistState WoL update affected 0 rows");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::UPDATE_FAILED,
                            "failed to update Wake-on-LAN state",
                        );
                        return;
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist Wake-on-LAN state");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::INTERNAL_ERROR,
                            "failed to persist Wake-on-LAN state",
                        );
                        return;
                    }
                }
            }

            if update.has_hardware_update {
                match self
                    .device_store
                    .update_device_hardware_info(
                        device_id,
                        owner,
                        DeviceHardwareUpdate {
                            cpu_model: update.clean_cpu_model.as_deref(),
                            mac_address: update.clean_mac_address.as_deref(),
                            total_memory_mb: update.clean_total_memory_mb,
                            os_version: update.clean_os_version.as_deref(),
                            gpu_model: update.clean_gpu_model.as_deref(),
                        },
                    )
                    .await
                {
                    Ok(true) => {
                        if let Ok(Some(rec)) = self.device_store.get_by_id(device_id).await {
                            refreshed_mac_address = Some(rec.effective_mac_address());
                        }
                    }
                    Ok(false) => {
                        warn!(%device_id, "UpdateAssistState hardware update affected 0 rows");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::UPDATE_FAILED,
                            "failed to update hardware metadata",
                        );
                        return;
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist hardware metadata");
                        Self::send_error(
                            self_tx,
                            device_id,
                            err_code::INTERNAL_ERROR,
                            "failed to persist hardware metadata",
                        );
                        return;
                    }
                }
            }

            self.peers.get_mut(device_id).and_then(|mut peer| {
                if peer.conn_id == conn_id {
                    if let Some(allow_assist) = update.allow_remote_assist {
                        peer.allow_remote_assist = allow_assist;
                    }
                    if let Some(allow_rc) = update.allow_remote_control {
                        peer.allow_remote_control = allow_rc;
                    }
                    if let Some(wol_cap) = refreshed_wol_capable {
                        peer.wol_capable = wol_cap;
                    }
                    if let Some(power_cap) = update.power_control_capable {
                        peer.power_control_capable = power_cap;
                    }
                    if let Some(ref cpu) = update.clean_cpu_model {
                        peer.cpu_model = cpu.clone();
                    }
                    if let Some(ref mac) = refreshed_mac_address {
                        peer.mac_address = mac.clone();
                    } else if let Some(ref mac) = update.clean_mac_address {
                        peer.mac_address = mac.clone();
                    }
                    if let Some(mem) = update.clean_total_memory_mb {
                        peer.total_memory_mb = mem;
                    }
                    if let Some(ref ov) = update.clean_os_version {
                        peer.os_version = ov.clone();
                    }
                    if let Some(ref gpu) = update.clean_gpu_model {
                        peer.gpu_model = gpu.clone();
                    }
                    Some(peer.to_owned_status())
                } else {
                    None
                }
            })
        };

        if let Some(status) = updated_peer {
            self.broadcast_user_device_status(status.as_broadcast(device_id, true));
        }
    }
}
