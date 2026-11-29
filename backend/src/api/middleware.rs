use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use chrono::Utc;
use tracing::warn;
use uuid::Uuid;

use crate::auth::AuthError;
use crate::ephemeral::EphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::store::{
    normalize_display_mac_address, validate_text_field, validate_total_memory_mb, DeviceCertRecord,
    DeviceRecord, RegisterInput, MAX_APP_VERSION_LEN, MAX_ARCH_LEN, MAX_CLIENT_INFO_LEN,
    MAX_CPU_MODEL_LEN, MAX_DEVICE_ALIAS_LEN, MAX_DEVICE_GROUP_LEN, MAX_DEVICE_KEY_LEN,
    MAX_DEVICE_PUBKEY_LEN, MAX_GPU_MODEL_LEN, MAX_HOSTNAME_LEN, MAX_OS_LEN, MAX_OS_VERSION_LEN,
    ROLE_ADMIN, STATUS_ACTIVE,
};

use super::state::{
    api_error, constant_time_eq, map_store_error, AdminActor, AppState, AuthenticatedUser,
    MAX_PASSWORD_LEN, MIN_PASSWORD_LEN,
};

pub(super) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn unauthorized_response(code: &'static str, message: &'static str) -> Response {
    let mut resp = api_error(StatusCode::UNAUTHORIZED, code, message);
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"rc-server\""),
    );
    resp
}

pub(super) async fn authenticate_bearer_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedUser, Box<Response>> {
    let Some(token) = extract_bearer_token(headers) else {
        return Err(Box::new(unauthorized_response(
            err_code::UNAUTHORIZED,
            "missing bearer token",
        )));
    };

    let claims = match state.auth_authority.verify_access_token(token) {
        Ok(c) => c,
        Err(AuthError::TokenExpired) => {
            return Err(Box::new(unauthorized_response(
                err_code::TOKEN_EXPIRED,
                "access token expired",
            )));
        }
        Err(_) => {
            return Err(Box::new(unauthorized_response(
                err_code::UNAUTHORIZED,
                "invalid access token",
            )));
        }
    };

    let user = match state.auth_store.get_user_by_id(claims.sub).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return Err(Box::new(unauthorized_response(
                err_code::UNAUTHORIZED,
                "user account not found",
            )));
        }
        Err(err) => {
            warn!(error = %err, "failed to load authenticated user");
            return Err(Box::new(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::DATABASE_ERROR,
                "failed to verify user",
            )));
        }
    };

    if user.status != STATUS_ACTIVE {
        return Err(Box::new(api_error(
            StatusCode::FORBIDDEN,
            err_code::ACCOUNT_DISABLED,
            "user account is disabled",
        )));
    }
    if user.token_version != claims.ver {
        return Err(Box::new(unauthorized_response(
            err_code::TOKEN_REVOKED,
            "access token has been revoked",
        )));
    }
    match state.auth_store.get_user_session(claims.sid).await {
        Ok(Some(sess)) => {
            if sess.revoked_at.is_some() {
                return Err(Box::new(unauthorized_response(
                    err_code::TOKEN_REVOKED,
                    "session has been revoked",
                )));
            }
        }
        Ok(None) => {
            return Err(Box::new(unauthorized_response(
                err_code::TOKEN_REVOKED,
                "session not found or expired",
            )));
        }
        Err(err) => {
            warn!(error = %err, "failed to verify user session");
            return Err(Box::new(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                err_code::DATABASE_ERROR,
                "failed to verify session",
            )));
        }
    }

    Ok(AuthenticatedUser { user, claims })
}

pub(super) async fn require_user_auth_allow_pwd_change(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    match authenticate_bearer_user(&state, request.headers()).await {
        Ok(authed) => {
            request.extensions_mut().insert(authed);
            next.run(request).await
        }
        Err(resp) => *resp,
    }
}

pub(super) async fn require_user_auth_full(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    match authenticate_bearer_user(&state, request.headers()).await {
        Ok(authed) => {
            if authed.user.must_change_password || authed.claims.pwd_change_only {
                return api_error(
                    StatusCode::FORBIDDEN,
                    err_code::PASSWORD_CHANGE_REQUIRED,
                    "initial password must be changed before accessing this endpoint",
                );
            }
            request.extensions_mut().insert(authed);
            next.run(request).await
        }
        Err(resp) => *resp,
    }
}

pub(super) async fn require_admin_auth(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if let Some(provided) = extract_bearer_token(request.headers()) {
        if let Some(expected) = state.admin_token.as_deref() {
            if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
                request.extensions_mut().insert(AdminActor::StaticToken);
                return next.run(request).await;
            }
        }

        match authenticate_bearer_user(&state, request.headers()).await {
            Ok(authed) => {
                if authed.user.must_change_password || authed.claims.pwd_change_only {
                    return api_error(
                        StatusCode::FORBIDDEN,
                        err_code::PASSWORD_CHANGE_REQUIRED,
                        "initial password must be changed before accessing admin endpoints",
                    );
                }
                if authed.user.role != ROLE_ADMIN {
                    return api_error(
                        StatusCode::FORBIDDEN,
                        err_code::FORBIDDEN,
                        "administrator privileges required",
                    );
                }
                request
                    .extensions_mut()
                    .insert(AdminActor::Jwt(Box::new(authed)));
                return next.run(request).await;
            }
            Err(resp) => return *resp,
        }
    }

    if state.allow_unauthenticated_legacy_admin && state.admin_token.is_none() {
        request.extensions_mut().insert(AdminActor::StaticToken);
        return next.run(request).await;
    }

    unauthorized_response(
        err_code::UNAUTHORIZED,
        "missing or invalid admin bearer token",
    )
}

pub(super) fn validate_password_policy(password: &str) -> Result<(), &'static str> {
    if password.contains('\0') {
        return Err("password must not contain NUL bytes");
    }
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&password.len()) {
        return Err("password length must be between 8 and 128 bytes");
    }
    Ok(())
}

pub(super) async fn revoke_cert_list_in_ephemeral(
    ephemeral: &dyn EphemeralStore,
    certs: &[DeviceCertRecord],
) {
    let now = Utc::now();
    for cert in certs {
        if cert.expires_at > now {
            let ttl = (cert.expires_at - now)
                .to_std()
                .unwrap_or_else(|_| Duration::from_secs(1));
            if let Err(err) = ephemeral.revoke_cert_serial(&cert.serial_hex, ttl).await {
                warn!(serial = %cert.serial_hex, error = %err, "failed to write cert revocation to ephemeral cache");
            }
        }
    }
}

pub(super) async fn revoke_and_kick_device_previous_owner(
    state: &AppState,
    device_id: &str,
    prev_owner_id: Uuid,
    reason: &str,
) {
    if let Ok(certs) = state
        .auth_store
        .list_device_certs(Some(prev_owner_id), Some(device_id))
        .await
    {
        for cert in certs {
            if cert.revoked_at.is_none() {
                if let Ok(Some(revoked)) = state
                    .auth_store
                    .revoke_cert_by_serial(&cert.serial_hex, Some(reason))
                    .await
                {
                    revoke_cert_list_in_ephemeral(&*state.ephemeral, &[revoked]).await;
                }
            }
        }
    }
    let _ = state
        .auth_store
        .revoke_device_sessions(prev_owner_id, device_id)
        .await;
    let _ = state.signal_hub.kick_device(device_id, reason).await;
    let _ = state.relay_server.kick_device_sessions(device_id);
}

pub(super) struct BindDeviceParams<'a> {
    pub(super) device_key: &'a str,
    pub(super) hostname: Option<&'a str>,
    pub(super) os: Option<&'a str>,
    pub(super) app_version: Option<&'a str>,
    pub(super) arch: Option<&'a str>,
    pub(super) cpu_model: Option<&'a str>,
    pub(super) mac_address: Option<&'a str>,
    pub(super) total_memory_mb: Option<u64>,
    pub(super) os_version: Option<&'a str>,
    pub(super) gpu_model: Option<&'a str>,
    pub(super) device_group: Option<&'a str>,
    pub(super) alias: Option<&'a str>,
    pub(super) device_pubkey: Option<&'a str>,
}

pub(super) struct OptionalAuthDeviceFields<'a> {
    pub(super) device_key: Option<&'a str>,
    pub(super) hostname: Option<&'a str>,
    pub(super) os: Option<&'a str>,
    pub(super) app_version: Option<&'a str>,
    pub(super) arch: Option<&'a str>,
    pub(super) cpu_model: Option<&'a str>,
    pub(super) mac_address: Option<&'a str>,
    pub(super) total_memory_mb: Option<u64>,
    pub(super) os_version: Option<&'a str>,
    pub(super) gpu_model: Option<&'a str>,
    pub(super) device_group: Option<&'a str>,
    pub(super) alias: Option<&'a str>,
    pub(super) device_pubkey: Option<&'a str>,
    pub(super) client_info: Option<&'a str>,
}

pub(super) fn validate_optional_auth_device_fields(
    fields: OptionalAuthDeviceFields<'_>,
) -> Result<(), Box<Response>> {
    if let Some(dk) = fields.device_key.map(str::trim).filter(|s| !s.is_empty()) {
        validate_text_field(dk, MAX_DEVICE_KEY_LEN, "device_key")
            .map_err(|e| Box::new(map_store_error(e, "validate_device_key")))?;
    }
    if let Some(h) = fields.hostname {
        validate_text_field(h, MAX_HOSTNAME_LEN, "hostname")
            .map_err(|e| Box::new(map_store_error(e, "validate_hostname")))?;
    }
    if let Some(o) = fields.os {
        validate_text_field(o, MAX_OS_LEN, "os")
            .map_err(|e| Box::new(map_store_error(e, "validate_os")))?;
    }
    if let Some(v) = fields.app_version {
        validate_text_field(v, MAX_APP_VERSION_LEN, "app_version")
            .map_err(|e| Box::new(map_store_error(e, "validate_app_version")))?;
    }
    if let Some(ar) = fields.arch {
        validate_text_field(ar, MAX_ARCH_LEN, "arch")
            .map_err(|e| Box::new(map_store_error(e, "validate_arch")))?;
    }
    if let Some(cpu) = fields.cpu_model {
        validate_text_field(cpu, MAX_CPU_MODEL_LEN, "cpu_model")
            .map_err(|e| Box::new(map_store_error(e, "validate_cpu_model")))?;
    }
    if let Some(mac) = fields.mac_address {
        normalize_display_mac_address(mac)
            .map_err(|e| Box::new(map_store_error(e, "validate_mac_address")))?;
    }
    if let Some(mem) = fields.total_memory_mb {
        validate_total_memory_mb(mem)
            .map_err(|e| Box::new(map_store_error(e, "validate_total_memory_mb")))?;
    }
    if let Some(ov) = fields.os_version {
        validate_text_field(ov, MAX_OS_VERSION_LEN, "os_version")
            .map_err(|e| Box::new(map_store_error(e, "validate_os_version")))?;
    }
    if let Some(gpu) = fields.gpu_model {
        validate_text_field(gpu, MAX_GPU_MODEL_LEN, "gpu_model")
            .map_err(|e| Box::new(map_store_error(e, "validate_gpu_model")))?;
    }
    if let Some(g) = fields.device_group {
        validate_text_field(g, MAX_DEVICE_GROUP_LEN, "device_group")
            .map_err(|e| Box::new(map_store_error(e, "validate_device_group")))?;
    }
    if let Some(a) = fields.alias {
        validate_text_field(a, MAX_DEVICE_ALIAS_LEN, "alias")
            .map_err(|e| Box::new(map_store_error(e, "validate_alias")))?;
    }
    if let Some(pk) = fields.device_pubkey {
        validate_text_field(pk, MAX_DEVICE_PUBKEY_LEN, "device_pubkey")
            .map_err(|e| Box::new(map_store_error(e, "validate_device_pubkey")))?;
    }
    if let Some(ci) = fields.client_info {
        validate_text_field(ci, MAX_CLIENT_INFO_LEN, "client_info")
            .map_err(|e| Box::new(map_store_error(e, "validate_client_info")))?;
    }
    Ok(())
}

pub(super) async fn register_and_bind_device_for_user(
    state: &AppState,
    user_id: Uuid,
    params: BindDeviceParams<'_>,
) -> Result<DeviceRecord, Box<Response>> {
    validate_optional_auth_device_fields(OptionalAuthDeviceFields {
        device_key: Some(params.device_key),
        hostname: params.hostname,
        os: params.os,
        app_version: params.app_version,
        arch: params.arch,
        cpu_model: params.cpu_model,
        mac_address: params.mac_address,
        total_memory_mb: params.total_memory_mb,
        os_version: params.os_version,
        gpu_model: params.gpu_model,
        device_group: params.device_group,
        alias: params.alias,
        device_pubkey: params.device_pubkey,
        client_info: None,
    })?;

    let reg = state
        .device_store
        .register_or_get(RegisterInput {
            device_key: params.device_key.to_string(),
            hostname: params.hostname.unwrap_or_default().to_string(),
            os: params.os.unwrap_or_default().to_string(),
            app_version: params.app_version.unwrap_or_default().to_string(),
            arch: params.arch.unwrap_or_default().to_string(),
            cpu_model: params.cpu_model.unwrap_or_default().to_string(),
            mac_address: params.mac_address.unwrap_or_default().to_string(),
            total_memory_mb: params.total_memory_mb.unwrap_or(0),
            os_version: params.os_version.unwrap_or_default().to_string(),
            gpu_model: params.gpu_model.unwrap_or_default().to_string(),
            device_group: params.device_group.unwrap_or_default().to_string(),
            ..Default::default()
        })
        .await
        .map_err(|e| Box::new(map_store_error(e, "register_device_for_user")))?;

    let (bound, prev_owner) = state
        .auth_store
        .bind_device_to_user_with_prev(
            &reg.device_id,
            user_id,
            params.alias.map(str::trim).filter(|s| !s.is_empty()),
            params
                .device_pubkey
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
        .await
        .map_err(|e| Box::new(map_store_error(e, "bind_device_to_user")))?
        .ok_or_else(|| {
            Box::new(api_error(
                StatusCode::NOT_FOUND,
                err_code::DEVICE_NOT_FOUND,
                "device vanished",
            ))
        })?;

    if let Some(prev_uid) = prev_owner {
        if prev_uid != user_id {
            revoke_and_kick_device_previous_owner(
                state,
                &bound.device_id,
                prev_uid,
                err_code::DEVICE_REBOUND_TO_ANOTHER_USER,
            )
            .await;
        }
    }

    Ok(bound)
}
