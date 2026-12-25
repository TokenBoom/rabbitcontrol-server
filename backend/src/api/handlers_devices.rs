use std::collections::HashSet;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use tracing::warn;

use crate::generated::error_codes::wire as err_code;
use crate::pki::PkiError;
use crate::signal::sanitize_private_lan_ips;
use crate::store::{format_device_id, is_valid_device_id, normalize_device_id};

use super::dto::{
    BindDeviceRequest, DeviceBindingResponse, IssueCertRequest, IssueCertResponse, MyDeviceView,
    MyDevicesResponse, UpdateMyDeviceRequest,
};
use super::middleware::{
    register_and_bind_device_for_user, revoke_cert_list_in_ephemeral, BindDeviceParams,
};
use super::state::{api_error, map_store_error, ApiJson, AppState, AuthenticatedUser};

pub(super) async fn get_my_devices(
    State(state): State<AppState>,
    Extension(authed): Extension<AuthenticatedUser>,
    headers: HeaderMap,
) -> Response {
    let verified_caller_device_id = headers
        .get("x-rc-device-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            state
                .signal_hub
                .verified_online_owner_device_id(raw, authed.user.id)
        });

    let records = match state.auth_store.list_user_devices(authed.user.id).await {
        Ok(list) => list,
        Err(err) => return map_store_error(err, "list_user_devices"),
    };

    let online_set: HashSet<String> = state
        .ephemeral
        .online_ids()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let in_session_set = state.relay_server.in_session_device_ids();

    let mut devices = Vec::with_capacity(records.len());
    for rec in records {
        let active_controllers = state.signal_hub.peer_active_controllers(&rec.device_id);
        let in_session = !active_controllers.is_empty() || in_session_set.contains(&rec.device_id);
        let online = online_set.contains(&rec.device_id)
            || state.signal_hub.is_peer_connected(&rec.device_id);
        let status = if in_session {
            "in_session"
        } else if online {
            "online"
        } else {
            "offline"
        };
        let public_udp_addr = if online || in_session {
            state
                .ephemeral
                .get_public_udp(&rec.device_id)
                .await
                .ok()
                .flatten()
                .map(|a| a.to_string())
        } else {
            None
        };
        let lan_addrs = if online {
            state
                .signal_hub
                .peer_lan_addrs(&rec.device_id)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let wol_capable = rec.wol_capable();
        let wol_reach = state.signal_hub.evaluate_device_wol_reachability(
            &rec,
            online,
            authed.user.id,
            verified_caller_device_id.as_deref(),
        );
        let power_control_capable =
            online && state.signal_hub.peer_power_control_capable(&rec.device_id);
        let last_lan_addrs = sanitize_private_lan_ips(&rec.last_lan_addrs);
        let mac_address = rec.effective_mac_address();
        devices.push(MyDeviceView {
            formatted_id: format_device_id(&rec.device_id),
            device_id: rec.device_id,
            hostname: rec.hostname,
            os: rec.os,
            app_version: rec.app_version,
            arch: rec.arch,
            cpu_model: rec.cpu_model,
            mac_address,
            total_memory_mb: rec.total_memory_mb,
            os_version: rec.os_version,
            gpu_model: rec.gpu_model,
            device_group: rec.device_group,
            alias: rec.alias,
            allow_remote_assist: rec.allow_remote_assist,
            allow_remote_control: rec.allow_remote_control,
            wol_capable,
            wol_reachable: wol_reach.reachable,
            wol_reachability_reason: wol_reach.reason.to_string(),
            power_control_capable,
            disabled: rec.disabled,
            online,
            in_session,
            active_controllers,
            status: status.to_string(),
            public_udp_addr,
            lan_addrs,
            last_lan_addrs,
            bound_at: rec.bound_at,
            created_at: rec.created_at,
            last_seen_at: rec.last_seen_at,
        });
    }

    // Keep online devices at the top and offline devices at the bottom,
    // preserving the store's `last_seen_at DESC, device_id ASC` tie-break order.
    devices.sort_by_key(|d| std::cmp::Reverse(d.online));

    let total = devices.len();
    (StatusCode::OK, Json(MyDevicesResponse { devices, total })).into_response()
}

pub(super) async fn post_bind_my_device(
    State(state): State<AppState>,
    Extension(authed): Extension<AuthenticatedUser>,
    ApiJson(req): ApiJson<BindDeviceRequest>,
) -> Response {
    let dk = req.device_key.trim();
    if dk.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_INPUT,
            "device_key is required",
        );
    }

    if let Some(ref raw_did) = req.device_id {
        let norm_did = normalize_device_id(raw_did);
        if !is_valid_device_id(&norm_did) {
            return api_error(
                StatusCode::BAD_REQUEST,
                err_code::INVALID_INPUT,
                "invalid device_id",
            );
        }
        match state.device_store.get_by_id(&norm_did).await {
            Ok(Some(existing)) if existing.device_key == dk => {
                if existing.disabled {
                    return api_error(
                        StatusCode::FORBIDDEN,
                        err_code::DEVICE_DISABLED,
                        format!("device {norm_did} is disabled"),
                    );
                }
            }
            Ok(Some(_)) | Ok(None) => {
                return api_error(
                    StatusCode::FORBIDDEN,
                    err_code::INVALID_DEVICE_KEY,
                    "device_id does not match device_key",
                );
            }
            Err(err) => return map_store_error(err, "verify_bind_device"),
        }
    }

    let device = match register_and_bind_device_for_user(
        &state,
        authed.user.id,
        BindDeviceParams {
            device_key: dk,
            hostname: req.hostname.as_deref(),
            os: req.os.as_deref(),
            app_version: req.app_version.as_deref(),
            arch: req.arch.as_deref(),
            cpu_model: req.cpu_model.as_deref(),
            mac_address: req.mac_address.as_deref(),
            total_memory_mb: req.total_memory_mb,
            os_version: req.os_version.as_deref(),
            gpu_model: req.gpu_model.as_deref(),
            device_group: req.device_group.as_deref(),
            alias: req.alias.as_deref(),
            device_pubkey: req.device_pubkey.as_deref(),
        },
    )
    .await
    {
        Ok(d) => d,
        Err(resp) => return *resp,
    };

    let _ = state
        .auth_store
        .append_audit_log(
            Some(authed.user.id),
            Some(&device.device_id),
            "device.bind",
            serde_json::json!({ "hostname": device.hostname }),
        )
        .await;

    (StatusCode::OK, Json(DeviceBindingResponse { device })).into_response()
}

pub(super) async fn patch_my_device(
    State(state): State<AppState>,
    Extension(authed): Extension<AuthenticatedUser>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<UpdateMyDeviceRequest>,
) -> Response {
    let norm = normalize_device_id(&id);
    if !is_valid_device_id(&norm) {
        return api_error(
            StatusCode::NOT_FOUND,
            err_code::DEVICE_NOT_FOUND,
            format!("device {id} not found"),
        );
    }

    match state.device_store.get_by_id(&norm).await {
        Ok(Some(d)) if d.owner_user_id == Some(authed.user.id) => {}
        Ok(_) => {
            return api_error(
                StatusCode::NOT_FOUND,
                err_code::DEVICE_NOT_FOUND,
                format!("device {norm} not found"),
            );
        }
        Err(err) => return map_store_error(err, "get_my_device_patch"),
    }

    if let Some(ref alias) = req.alias {
        match state
            .auth_store
            .update_device_alias(&norm, authed.user.id, alias)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return api_error(
                    StatusCode::NOT_FOUND,
                    err_code::DEVICE_NOT_FOUND,
                    format!("device {norm} not found"),
                );
            }
            Err(err) => return map_store_error(err, "update_device_alias"),
        }
    }

    if let Some(allow) = req.allow_remote_assist {
        match state
            .auth_store
            .set_device_allow_remote_assist(&norm, Some(authed.user.id), allow)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return api_error(
                    StatusCode::NOT_FOUND,
                    err_code::DEVICE_NOT_FOUND,
                    format!("device {norm} not found"),
                );
            }
            Err(err) => return map_store_error(err, "set_device_allow_remote_assist"),
        }
    }

    if let Some(allow) = req.allow_remote_control {
        match state
            .auth_store
            .set_device_allow_remote_control(&norm, Some(authed.user.id), allow)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return api_error(
                    StatusCode::NOT_FOUND,
                    err_code::DEVICE_NOT_FOUND,
                    format!("device {norm} not found"),
                );
            }
            Err(err) => return map_store_error(err, "set_device_allow_remote_control"),
        }
    }

    let updated = match state.device_store.get_by_id(&norm).await {
        Ok(Some(dev)) => dev,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                err_code::DEVICE_NOT_FOUND,
                format!("device {norm} not found"),
            );
        }
        Err(err) => return map_store_error(err, "get_my_device_patch_after_update"),
    };

    if req.alias.is_some()
        || req.allow_remote_assist.is_some()
        || req.allow_remote_control.is_some()
    {
        state
            .signal_hub
            .sync_device_policy_and_broadcast(&updated)
            .await;
    }

    (
        StatusCode::OK,
        Json(DeviceBindingResponse { device: updated }),
    )
        .into_response()
}

pub(super) async fn delete_my_device(
    State(state): State<AppState>,
    Extension(authed): Extension<AuthenticatedUser>,
    Path(id): Path<String>,
) -> Response {
    let norm = normalize_device_id(&id);
    if !is_valid_device_id(&norm) {
        return api_error(
            StatusCode::NOT_FOUND,
            err_code::DEVICE_NOT_FOUND,
            format!("device {id} not found"),
        );
    }

    match state.auth_store.unbind_device(&norm, authed.user.id).await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::NOT_FOUND,
                err_code::DEVICE_NOT_FOUND,
                format!("device {norm} not found"),
            );
        }
        Err(err) => return map_store_error(err, "unbind_device"),
    }

    if let Ok(revoked_certs) = state
        .auth_store
        .revoke_device_certs(&norm, Some("device_unbound"))
        .await
    {
        revoke_cert_list_in_ephemeral(&*state.ephemeral, &revoked_certs).await;
    }
    let _ = state
        .auth_store
        .revoke_device_sessions(authed.user.id, &norm)
        .await;
    let _ = state
        .signal_hub
        .kick_device(&norm, err_code::DEVICE_UNBOUND)
        .await;
    let _ = state.relay_server.kick_device_sessions(&norm);

    let _ = state
        .auth_store
        .append_audit_log(
            Some(authed.user.id),
            Some(&norm),
            "device.unbind",
            serde_json::json!({}),
        )
        .await;

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "unbound",
            "device_id": norm,
        })),
    )
        .into_response()
}

pub(super) async fn post_issue_cert(
    State(state): State<AppState>,
    Extension(authed): Extension<AuthenticatedUser>,
    ApiJson(req): ApiJson<IssueCertRequest>,
) -> Response {
    let norm = normalize_device_id(&req.device_id);
    if !is_valid_device_id(&norm) {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_INPUT,
            "invalid device_id",
        );
    }

    match state.device_store.get_by_id(&norm).await {
        Ok(Some(dev)) => {
            if dev.disabled {
                return api_error(
                    StatusCode::FORBIDDEN,
                    err_code::DEVICE_DISABLED,
                    format!("device {norm} is disabled"),
                );
            }
            if dev.owner_user_id != Some(authed.user.id) {
                return api_error(
                    StatusCode::FORBIDDEN,
                    err_code::DEVICE_NOT_OWNED,
                    "device is not bound to the current user",
                );
            }
        }
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                err_code::DEVICE_NOT_FOUND,
                format!("device {norm} not found"),
            );
        }
        Err(err) => return map_store_error(err, "get_device_issue_cert"),
    }

    let issued = match state
        .pki_authority
        .issue_and_persist_device_cert(
            &*state.auth_store,
            req.csr_pem.as_bytes(),
            authed.user.id,
            &norm,
        )
        .await
    {
        Ok(c) => c,
        Err(PkiError::InvalidCsr(msg)) | Err(PkiError::InvalidInput(msg)) => {
            return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_CSR, msg);
        }
        Err(PkiError::Store(err)) => return map_store_error(err, "persist_device_cert"),
        Err(err) => {
            warn!(error = %err, "failed to issue device certificate");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::PKI_ERROR,
                "failed to issue device certificate",
            );
        }
    };

    let _ = state
        .auth_store
        .append_audit_log(
            Some(authed.user.id),
            Some(&norm),
            "cert.issue",
            serde_json::json!({
                "serial_hex": issued.serial_hex,
                "fingerprint_sha256": issued.fingerprint_sha256,
            }),
        )
        .await;

    (
        StatusCode::OK,
        Json(IssueCertResponse {
            serial_hex: issued.serial_hex,
            user_id: issued.user_id,
            device_id: issued.device_id,
            fingerprint_sha256: issued.fingerprint_sha256,
            cert_pem: issued.cert_pem,
            ca_cert_pem: issued.ca_cert_pem,
            issued_at: issued.issued_at,
            expires_at: issued.expires_at,
        }),
    )
        .into_response()
}
