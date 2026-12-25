use std::net::SocketAddr;
use std::time::Duration;

use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;

use crate::auth::AuthError;
use crate::generated::error_codes::wire as err_code;
use crate::store::{
    format_device_id, normalize_device_id, RegisterInput, StoreError, MAX_DEVICE_PUBKEY_LEN,
    STATUS_ACTIVE,
};

use super::codec_tcp::{read_signal_frame, write_frame_with_timeout};
use super::codec_udp::{
    canonical_ip, normalize_nat_filtering, normalize_nat_port_delta, normalize_nat_port_range,
    normalize_nat_type,
};
use super::hub::SignalHub;
use super::state::{ActivePeer, OwnedDeviceStatus, PeerCancel};
use super::types::{SignalMsg, UDP_PROBE_TOKEN_LEN};
use super::validation::{
    validate_metadata_field, validate_optional_signal_mac_addr, validate_register_fields,
    RegisterMetadataFields,
};

pub(super) struct ParsedRegister {
    pub(super) claimed_id: Option<String>,
    pub(super) register_input: RegisterInput,
    pub(super) initial_lan_addrs: Vec<String>,
    pub(super) access_token: Option<String>,
    pub(super) device_pubkey: Option<String>,
    pub(super) allow_remote_assist_opt: Option<bool>,
    pub(super) allow_remote_control_opt: Option<bool>,
    pub(super) mac_addr_opt: Option<String>,
    pub(super) wol_enabled_opt: Option<bool>,
    pub(super) nat_type_opt: Option<String>,
    pub(super) nat_port_delta_opt: Option<i16>,
    pub(super) nat_port_range_opt: Option<[u16; 2]>,
    pub(super) nat_filtering_opt: Option<String>,
    pub(super) rcp2_v2: bool,
    pub(super) tcp_punch: bool,
    pub(super) power_control_capable: bool,
}

pub(super) struct ActivationInput {
    pub(super) device_id: String,
    pub(super) conn_id: u64,
    pub(super) remote_addr: SocketAddr,
    pub(super) authed_user_id: Option<Uuid>,
    pub(super) access_token: Option<String>,
    pub(super) device_pubkey: Option<String>,
    pub(super) initial_lan_addrs: Vec<String>,
    pub(super) allow_remote_assist_opt: Option<bool>,
    pub(super) allow_remote_control_opt: Option<bool>,
    pub(super) mac_addr_opt: Option<String>,
    pub(super) wol_enabled_opt: Option<bool>,
    pub(super) nat_type_opt: Option<String>,
    pub(super) nat_port_delta_opt: Option<i16>,
    pub(super) nat_port_range_opt: Option<[u16; 2]>,
    pub(super) nat_filtering_opt: Option<String>,
    pub(super) rcp2_v2: bool,
    pub(super) tcp_punch: bool,
    pub(super) power_control_capable: bool,
}

impl SignalHub {
    pub(super) async fn send_error_frame<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        code: &'static str,
        message: impl Into<String>,
    ) {
        write_frame_with_timeout(
            writer,
            &SignalMsg::Error {
                code: code.into(),
                message: message.into(),
                session_id: None,
            },
            self.config.write_timeout,
        )
        .await;
    }

    pub(super) async fn authenticate_signal_token(
        &self,
        access_token: Option<&str>,
    ) -> Result<Option<Uuid>, (&'static str, String)> {
        let token = access_token.map(str::trim).filter(|s| !s.is_empty());
        let Some(token) = token else {
            if self.config.require_auth {
                return Err((err_code::UNAUTHORIZED, "access_token is required".into()));
            }
            return Ok(None);
        };

        let (Some(auth_authority), Some(auth_store)) =
            (self.auth_authority.as_ref(), self.auth_store.as_ref())
        else {
            if self.config.require_auth {
                return Err((
                    err_code::SERVER_MISCONFIGURED,
                    "signaling auth authority is not configured".into(),
                ));
            }
            return Ok(None);
        };

        let claims = match auth_authority.verify_access_token(token) {
            Ok(c) => c,
            Err(AuthError::TokenExpired) => {
                return Err((err_code::TOKEN_EXPIRED, "access token expired".into()));
            }
            Err(_) => {
                return Err((err_code::UNAUTHORIZED, "invalid access token".into()));
            }
        };

        if claims.pwd_change_only {
            return Err((
                err_code::PASSWORD_CHANGE_REQUIRED,
                "password change is required before connecting signaling".into(),
            ));
        }

        let user = match auth_store.get_user_by_id(claims.sub).await {
            Ok(Some(u)) => u,
            Ok(None) => return Err((err_code::UNAUTHORIZED, "user not found".into())),
            Err(err) => return Err((err_code::REGISTER_FAILED, err.to_string())),
        };

        if user.status != STATUS_ACTIVE {
            return Err((
                err_code::ACCOUNT_DISABLED,
                "user account is disabled".into(),
            ));
        }
        if user.token_version != claims.ver {
            return Err((
                err_code::TOKEN_REVOKED,
                "access token has been revoked".into(),
            ));
        }
        if user.must_change_password {
            return Err((
                err_code::PASSWORD_CHANGE_REQUIRED,
                "password change is required before connecting signaling".into(),
            ));
        }
        match auth_store.get_user_session(claims.sid).await {
            Ok(Some(sess)) => {
                if sess.revoked_at.is_some() {
                    return Err((err_code::TOKEN_REVOKED, "session has been revoked".into()));
                }
            }
            Ok(None) => {
                return Err((
                    err_code::TOKEN_REVOKED,
                    "session not found or expired".into(),
                ));
            }
            Err(err) => {
                return Err((err_code::SERVICE_UNAVAILABLE, err.to_string()));
            }
        }

        Ok(Some(user.id))
    }

    pub(super) async fn read_first_signal_frame<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Option<SignalMsg>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // Step 1: First frame MUST arrive within handshake_timeout.
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => None,
            res = tokio::time::timeout(
                self.config.handshake_timeout,
                read_signal_frame(reader),
            ) => match res {
                Ok(Ok(Some(msg))) => Some(msg),
                Ok(Ok(None)) => None,
                Ok(Err(err)) => {
                    self.send_error_frame(writer, err_code::INVALID_FRAME, err.to_string()).await;
                    None
                }
                Err(_) => {
                    self.send_error_frame(
                        writer,
                        err_code::HANDSHAKE_TIMEOUT,
                        "register frame timed out",
                    )
                    .await;
                    None
                }
            },
        }
    }

    pub(super) async fn parse_register_frame<W>(
        &self,
        first_frame: SignalMsg,
        writer: &mut W,
    ) -> Option<ParsedRegister>
    where
        W: AsyncWrite + Unpin,
    {
        let SignalMsg::Register {
            device_id,
            device_key,
            hostname,
            os,
            app_version,
            arch,
            cpu_model,
            mac_address,
            total_memory_mb,
            os_version,
            gpu_model,
            device_group,
            lan_addrs,
            access_token,
            device_pubkey,
            allow_remote_assist,
            allow_remote_control,
            mac_addr,
            wol_enabled,
            nat_type,
            nat_port_delta,
            nat_port_range,
            nat_filtering,
            rcp2_v2,
            tcp_punch,
            power_control_capable,
        } = first_frame
        else {
            self.send_error_frame(
                writer,
                err_code::EXPECTED_REGISTER,
                "first signaling frame must be register",
            )
            .await;
            return None;
        };

        let norm_mac_address = match validate_register_fields(RegisterMetadataFields {
            hostname: &hostname,
            os: &os,
            app_version: &app_version,
            arch: &arch,
            cpu_model: &cpu_model,
            mac_address: &mac_address,
            total_memory_mb,
            os_version: &os_version,
            gpu_model: &gpu_model,
            device_group: &device_group,
            lan_addrs: &lan_addrs,
        }) {
            Ok(mac) => mac,
            Err(reason) => {
                self.send_error_frame(writer, err_code::INVALID_PAYLOAD, reason)
                    .await;
                return None;
            }
        };
        if let Some(ref pk) = device_pubkey {
            if let Err(reason) = validate_metadata_field(pk, MAX_DEVICE_PUBKEY_LEN, "device_pubkey")
            {
                self.send_error_frame(writer, err_code::INVALID_PAYLOAD, reason)
                    .await;
                return None;
            }
        }
        let normalized_mac = match validate_optional_signal_mac_addr(mac_addr.as_deref()) {
            Ok(mac) => mac,
            Err(reason) => {
                self.send_error_frame(writer, err_code::INVALID_INPUT, reason)
                    .await;
                return None;
            }
        };

        Some(ParsedRegister {
            claimed_id: device_id,
            register_input: RegisterInput {
                device_key,
                hostname,
                os,
                app_version,
                arch,
                cpu_model,
                mac_address: norm_mac_address,
                total_memory_mb,
                os_version,
                gpu_model,
                device_group,
                ..Default::default()
            },
            initial_lan_addrs: lan_addrs,
            access_token,
            device_pubkey,
            allow_remote_assist_opt: allow_remote_assist,
            allow_remote_control_opt: allow_remote_control,
            mac_addr_opt: normalized_mac,
            wol_enabled_opt: wol_enabled,
            nat_type_opt: normalize_nat_type(nat_type.as_deref()),
            nat_port_delta_opt: normalize_nat_port_delta(nat_port_delta),
            nat_port_range_opt: normalize_nat_port_range(nat_port_range),
            nat_filtering_opt: normalize_nat_filtering(nat_filtering.as_deref()),
            rcp2_v2,
            tcp_punch,
            power_control_capable: power_control_capable.unwrap_or(false),
        })
    }

    pub(super) async fn verify_and_bind_device<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        claimed_id: Option<&str>,
        register_input: RegisterInput,
        authed_user_id: Option<Uuid>,
        device_pubkey: Option<&str>,
    ) -> Option<String> {
        // Step 2: If the client claims an existing `device_id`, verify ownership against
        // `device_key` BEFORE calling `register_or_get` so mismatched or unknown keys cannot
        // insert orphan device rows or mutate another device's metadata.
        let claimed = claimed_id
            .map(normalize_device_id)
            .filter(|id| !id.is_empty());

        if let Some(ref claimed) = claimed {
            match self.device_store.get_by_id(claimed).await {
                Ok(Some(existing)) if existing.device_key == register_input.device_key.trim() => {
                    if existing.disabled {
                        self.send_error_frame(
                            writer,
                            err_code::DEVICE_DISABLED,
                            format!("device {} is disabled", existing.device_id),
                        )
                        .await;
                        return None;
                    }
                }
                Ok(_) => {
                    self.send_error_frame(
                        writer,
                        err_code::DEVICE_ID_MISMATCH,
                        "provided device_id does not match device_key",
                    )
                    .await;
                    return None;
                }
                Err(err) => {
                    self.send_error_frame(writer, err_code::REGISTER_FAILED, err.to_string())
                        .await;
                    return None;
                }
            }
        }

        let record = match self.device_store.register_or_get(register_input).await {
            Ok(rec) => rec,
            Err(StoreError::DeviceDisabled(id)) => {
                self.send_error_frame(
                    writer,
                    err_code::DEVICE_DISABLED,
                    format!("device {id} is disabled"),
                )
                .await;
                return None;
            }
            Err(err) => {
                self.send_error_frame(writer, err_code::REGISTER_FAILED, err.to_string())
                    .await;
                return None;
            }
        };

        if let Some(ref claimed) = claimed {
            if claimed != &record.device_id {
                self.send_error_frame(
                    writer,
                    err_code::DEVICE_ID_MISMATCH,
                    "provided device_id does not match device_key",
                )
                .await;
                return None;
            }
        }

        let device_id = record.device_id;

        if let Some(uid) = authed_user_id {
            let clean_pubkey = device_pubkey.map(str::trim).filter(|s| !s.is_empty());
            let prev_owner = match self
                .device_store
                .bind_device_to_user_with_prev(&device_id, uid, None, clean_pubkey)
                .await
            {
                Ok(Some((_, prev_owner))) => prev_owner,
                Ok(None) => {
                    self.send_error_frame(
                        writer,
                        err_code::REGISTER_FAILED,
                        format!("device {device_id} disappeared during bind"),
                    )
                    .await;
                    return None;
                }
                Err(err) => {
                    self.send_error_frame(writer, err_code::REGISTER_FAILED, err.to_string())
                        .await;
                    return None;
                }
            };
            if let Some(prev_uid) = prev_owner {
                if prev_uid != uid {
                    self.revoke_previous_owner_credentials(prev_uid, &device_id)
                        .await;
                }
            }
        }

        Some(device_id)
    }

    async fn revoke_previous_owner_credentials(&self, prev_uid: Uuid, device_id: &str) {
        let Some(ref auth_store) = self.auth_store else {
            return;
        };
        if let Ok(certs) = auth_store
            .list_device_certs(Some(prev_uid), Some(device_id))
            .await
        {
            for cert in certs {
                if cert.revoked_at.is_none() {
                    if let Ok(Some(revoked)) = auth_store
                        .revoke_cert_by_serial(&cert.serial_hex, Some("device_rebound"))
                        .await
                    {
                        let rem = (revoked.expires_at - Utc::now())
                            .to_std()
                            .unwrap_or_else(|_| Duration::from_secs(1));
                        let _ = self
                            .ephemeral
                            .revoke_cert_serial(&revoked.serial_hex, rem)
                            .await;
                    }
                }
            }
        }
        let _ = auth_store.revoke_device_sessions(prev_uid, device_id).await;
    }

    /// Step 3 (M4): Serialize disabled re-check + policy persistence + `peers.insert` +
    /// `ephemeral.set_online` under the per-device stripe lock so concurrent admin disable/kick,
    /// REST PATCH, or reconnect transitions can never interleave inconsistently.
    ///
    /// Returning `Err((code, message))` releases `_guard` before the caller writes any error frame.
    pub(super) async fn activate_peer_under_lock(
        &self,
        input: ActivationInput,
        tx: &mpsc::Sender<SignalMsg>,
        cancel: &PeerCancel,
    ) -> Result<Option<OwnedDeviceStatus>, (&'static str, String)> {
        let device_id = input.device_id;
        let _guard = self.lock_device(&device_id).await;
        if self.shutdown.is_cancelled() {
            return Ok(None);
        }
        if input.authed_user_id.is_some() {
            self.authenticate_signal_token(input.access_token.as_deref())
                .await?;
        }
        let mut latest = match self.device_store.get_by_id(&device_id).await {
            Ok(Some(latest)) if !latest.disabled => latest,
            Ok(_) => {
                return Err((
                    err_code::DEVICE_DISABLED,
                    format!("device {device_id} is disabled"),
                ));
            }
            Err(err) => return Err((err_code::REGISTER_FAILED, err.to_string())),
        };
        if input.authed_user_id.is_some() && latest.owner_user_id != input.authed_user_id {
            return Err((
                err_code::DEVICE_UNBOUND,
                format!("device {device_id} ownership changed"),
            ));
        }

        // Persist optional Register policy flags strictly inside the per-device lock.
        // Anonymous connections (`authed_user_id.is_none()`) may ONLY update policy on
        // unbound devices (`latest.owner_user_id.is_none()`).
        let can_update_policy = input.authed_user_id.is_some() || latest.owner_user_id.is_none();
        let mut policy_write_attempted = false;
        if can_update_policy {
            if let Some(allow) = input.allow_remote_assist_opt {
                policy_write_attempted = true;
                match self
                    .device_store
                    .set_device_allow_remote_assist(&device_id, input.authed_user_id, allow)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(%device_id, "register allow_remote_assist update affected 0 rows");
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist register allow_remote_assist");
                    }
                }
            }
            if let Some(allow_rc) = input.allow_remote_control_opt {
                policy_write_attempted = true;
                match self
                    .device_store
                    .set_device_allow_remote_control(&device_id, input.authed_user_id, allow_rc)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(%device_id, "register allow_remote_control update affected 0 rows");
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist register allow_remote_control");
                    }
                }
            }
            let public_ip_str = canonical_ip(input.remote_addr.ip()).to_string();
            let reg_lan_slice =
                (!input.initial_lan_addrs.is_empty()).then_some(input.initial_lan_addrs.as_slice());
            if input.mac_addr_opt.is_some()
                || input.wol_enabled_opt.is_some()
                || reg_lan_slice.is_some()
                || !public_ip_str.is_empty()
            {
                if input.mac_addr_opt.is_some() || input.wol_enabled_opt.is_some() {
                    policy_write_attempted = true;
                }
                match self
                    .device_store
                    .update_device_wol_state(
                        &device_id,
                        input.authed_user_id,
                        input.mac_addr_opt.as_deref(),
                        input.wol_enabled_opt,
                        reg_lan_slice,
                        Some(&public_ip_str),
                    )
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(%device_id, "register WoL/network metadata update affected 0 rows");
                    }
                    Err(err) => {
                        warn!(%device_id, error = %err, "failed to persist register WoL/network metadata");
                    }
                }
            }
        } else if input.allow_remote_assist_opt.is_some()
            || input.allow_remote_control_opt.is_some()
            || input.mac_addr_opt.is_some()
            || input.wol_enabled_opt.is_some()
        {
            warn!(
                %device_id,
                "ignoring policy/WoL flags from unauthenticated register on bound device"
            );
        }

        if policy_write_attempted {
            latest = match self.device_store.get_by_id(&device_id).await {
                Ok(Some(rec)) if !rec.disabled => rec,
                Ok(_) => {
                    return Err((
                        err_code::DEVICE_DISABLED,
                        format!("device {device_id} is disabled"),
                    ));
                }
                Err(err) => return Err((err_code::REGISTER_FAILED, err.to_string())),
            };
        }

        let effective_owner = input.authed_user_id;
        let effective_pubkey = if !latest.device_pubkey.is_empty() {
            latest.device_pubkey.clone()
        } else {
            input.device_pubkey.unwrap_or_default()
        };
        let effective_assist = latest.allow_remote_assist;
        let effective_remote_control = latest.allow_remote_control;
        let effective_wol_capable = latest.wol_capable();
        let effective_mac_address = latest.effective_mac_address();
        let mut udp_probe_token = [0u8; UDP_PROBE_TOKEN_LEN];
        OsRng.fill_bytes(&mut udp_probe_token);
        let udp_probe_token_hex = hex::encode(udp_probe_token);

        let replaced_owner_to_clear_ctrl = if let Some(old_peer) = self.peers.insert(
            device_id.clone(),
            ActivePeer {
                conn_id: input.conn_id,
                tx: tx.clone(),
                cancel: cancel.clone(),
                lan_addrs: input.initial_lan_addrs,
                remote_addr: input.remote_addr,
                connected_at: Utc::now(),
                owner_user_id: effective_owner,
                device_pubkey: effective_pubkey,
                allow_remote_assist: effective_assist,
                allow_remote_control: effective_remote_control,
                wol_capable: effective_wol_capable,
                power_control_capable: input.power_control_capable,
                hostname: latest.hostname.clone(),
                alias: latest.alias.clone(),
                os: latest.os.clone(),
                app_version: latest.app_version.clone(),
                arch: latest.arch.clone(),
                cpu_model: latest.cpu_model.clone(),
                mac_address: effective_mac_address.clone(),
                total_memory_mb: latest.total_memory_mb,
                os_version: latest.os_version.clone(),
                gpu_model: latest.gpu_model.clone(),
                udp_probe_token: Some(udp_probe_token),
                nat_type: input.nat_type_opt,
                nat_port_delta: input.nat_port_delta_opt,
                nat_port_range: input.nat_port_range_opt,
                nat_filtering: input.nat_filtering_opt,
                smoothed_rtt_ms: None,
                rcp2_v2: input.rcp2_v2,
                tcp_punch: input.tcp_punch,
                active_controllers: Vec::new(),
                active_controllers_updated_at: None,
            },
        ) {
            old_peer.cancel.kick(err_code::REPLACED_BY_NEW_CONNECTION);
            self.cleanup_pending_power_actions_for_peer(&device_id, old_peer.conn_id);
            if !old_peer.active_controllers.is_empty() {
                old_peer.owner_user_id
            } else {
                None
            }
        } else {
            None
        };
        // Clear any pending offline-grace disconnect marker now that this peer is back online.
        self.clear_recent_peer_disconnect(&device_id);
        // Defense-in-depth: a newly activated connection must never inherit stale pending TCP punch entries.
        self.purge_pending_tcp_punches_for_peer(&device_id);

        const REGISTER_CLEAR_EXTRA_UDP_TIMEOUT: Duration = Duration::from_millis(200);
        let (online_res, clear_extra_res) = tokio::join!(
            self.ephemeral
                .set_online(&device_id, self.config.online_ttl),
            tokio::time::timeout(
                REGISTER_CLEAR_EXTRA_UDP_TIMEOUT,
                self.ephemeral.clear_extra_public_udp(&device_id),
            ),
        );
        if let Err(err) = online_res {
            warn!(%device_id, error = %err, "failed to set device online in ephemeral store");
        }
        match clear_extra_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(%device_id, error = %err, "failed to clear stale extra public UDP endpoints on register");
            }
            Err(_) => {
                warn!(%device_id, "timed out clearing stale extra public UDP endpoints on register");
            }
        }

        // Enqueue `registered` response while still serialized before spawning writer.
        let _ = tx.try_send(SignalMsg::Registered {
            device_id: device_id.clone(),
            formatted_id: format_device_id(&device_id),
            server_time: Utc::now(),
            udp_probe_addr: self.config.public_udp_probe_addr.clone(),
            udp_probe_alt_addr: self.config.public_udp_probe_alt_addr.clone(),
            udp_probe_alt_ip_addr: self.config.public_udp_probe_alt_ip_addr.clone(),
            udp_probe_token: Some(udp_probe_token_hex),
            relay_addr: self.config.public_relay_addr.clone(),
        });

        drop(_guard);

        if let Some(prev_owner) = replaced_owner_to_clear_ctrl {
            self.broadcast_device_control_state(Some(prev_owner), &device_id, Vec::new());
        }

        Ok(Some(OwnedDeviceStatus {
            owner_user_id: effective_owner,
            hostname: latest.hostname,
            alias: latest.alias,
            os: latest.os,
            app_version: latest.app_version,
            arch: latest.arch,
            cpu_model: latest.cpu_model,
            mac_address: effective_mac_address,
            total_memory_mb: latest.total_memory_mb,
            os_version: latest.os_version,
            gpu_model: latest.gpu_model,
            allow_remote_assist: effective_assist,
            allow_remote_control: effective_remote_control,
            wol_capable: effective_wol_capable,
            power_control_capable: input.power_control_capable,
        }))
    }
}
