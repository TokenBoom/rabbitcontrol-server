use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use tracing::warn;

use crate::auth::{
    generate_refresh_token, hash_password, hash_token_sha256_hex, verify_password,
    ACCESS_TOKEN_TTL, REFRESH_GRACE_PERIOD, REFRESH_TOKEN_TTL,
};
use crate::generated::error_codes::wire as err_code;
use crate::store::{
    normalize_email, validate_email, CreateSessionInput, CreateUserInput, StoreError, ROLE_USER,
    STATUS_ACTIVE,
};

use super::dto::{
    AuthLoginRequest, AuthRefreshRequest, AuthRegisterRequest, AuthTokenResponse, PublicUserView,
    RefreshTokenResponse,
};
use super::middleware::{
    register_and_bind_device_for_user, validate_optional_auth_device_fields,
    validate_password_policy, BindDeviceParams, OptionalAuthDeviceFields,
};
use super::router::client_ip_from_headers_and_ext;
use super::state::{api_error, map_store_error, ApiJson, AppState, AuthenticatedUser};

pub(super) async fn post_auth_register(
    State(state): State<AppState>,
    conn_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(req): ApiJson<AuthRegisterRequest>,
) -> Response {
    let client_ip = client_ip_from_headers_and_ext(conn_info.as_ref().map(|e| &e.0));
    if !state.auth_rate_limiter.check_ip(client_ip) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            err_code::RATE_LIMITED,
            "too many authentication attempts from this IP",
        );
    }

    match state.settings_cache.get_allow_registration().await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::FORBIDDEN,
                err_code::REGISTRATION_DISABLED,
                "self-service user registration is currently disabled",
            );
        }
        Err(err) => return map_store_error(err, "check_allow_registration"),
    }

    let email = match validate_email(&req.email) {
        Ok(e) => e,
        Err(err) => return map_store_error(err, "validate_email"),
    };
    if !state.auth_rate_limiter.check_email(&email) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            err_code::RATE_LIMITED,
            "too many authentication attempts for this email",
        );
    }

    if let Err(msg) = validate_password_policy(&req.password) {
        return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg);
    }

    if let Err(resp) = validate_optional_auth_device_fields(OptionalAuthDeviceFields {
        device_key: req.device_key.as_deref(),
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
        client_info: req.client_info.as_deref(),
    }) {
        return *resp;
    }
    if let Some(dk) = req
        .device_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(Some(existing_dev)) = state.device_store.get_by_key(dk).await {
            if existing_dev.disabled {
                return api_error(
                    StatusCode::FORBIDDEN,
                    err_code::DEVICE_DISABLED,
                    format!("device {} is disabled", existing_dev.device_id),
                );
            }
        }
    }

    let password_hash = match hash_password(&req.password) {
        Ok(h) => h,
        Err(err) => {
            warn!(error = %err, "password hashing failed");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::INTERNAL_ERROR,
                "failed to process password",
            );
        }
    };

    let user = match state
        .auth_store
        .create_user(CreateUserInput {
            email: email.clone(),
            display_name: req.display_name.clone(),
            password_hash,
            role: ROLE_USER.to_string(),
            status: STATUS_ACTIVE.to_string(),
            must_change_password: false,
        })
        .await
    {
        Ok(u) => u,
        Err(err) => return map_store_error(err, "create_user_register"),
    };

    let device = match req
        .device_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(dk) => {
            match register_and_bind_device_for_user(
                &state,
                user.id,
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
                Ok(dev) => Some(dev),
                Err(resp) => return *resp,
            }
        }
        None => None,
    };

    let bound_device_id = device.as_ref().map(|d| d.device_id.clone());
    let refresh_token = generate_refresh_token();
    let refresh_hash = hash_token_sha256_hex(&refresh_token);
    let expires_at =
        Utc::now() + chrono::Duration::from_std(REFRESH_TOKEN_TTL).expect("TTL fits chrono");

    let session = match state
        .auth_store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: bound_device_id.clone(),
            family_id: None,
            token_hash: refresh_hash,
            expires_at,
            client_info: req.client_info.unwrap_or_default(),
        })
        .await
    {
        Ok(s) => s,
        Err(err) => return map_store_error(err, "create_session_register"),
    };

    let access_token = match state.auth_authority.issue_access_token_for_user(
        &user,
        session.id,
        bound_device_id.as_deref(),
        ACCESS_TOKEN_TTL,
    ) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "failed to sign JWT");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::INTERNAL_ERROR,
                "failed to issue access token",
            );
        }
    };

    let _ = state
        .auth_store
        .append_audit_log(
            Some(user.id),
            bound_device_id.as_deref(),
            "auth.register",
            serde_json::json!({ "email": user.email }),
        )
        .await;

    (
        StatusCode::OK,
        Json(AuthTokenResponse {
            access_token,
            refresh_token,
            expires_in_sec: ACCESS_TOKEN_TTL.as_secs(),
            user: user.into(),
            device,
        }),
    )
        .into_response()
}

pub(super) async fn post_auth_login(
    State(state): State<AppState>,
    conn_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(req): ApiJson<AuthLoginRequest>,
) -> Response {
    let client_ip = client_ip_from_headers_and_ext(conn_info.as_ref().map(|e| &e.0));
    if !state.auth_rate_limiter.check_ip(client_ip) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            err_code::RATE_LIMITED,
            "too many authentication attempts from this IP",
        );
    }

    let email = normalize_email(&req.email);
    if email.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_INPUT,
            "email is required",
        );
    }
    if !state.auth_rate_limiter.check_email(&email) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            err_code::RATE_LIMITED,
            "too many authentication attempts for this email",
        );
    }

    let user = match state.auth_store.get_user_by_email(&email).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                err_code::INVALID_CREDENTIALS,
                "invalid email or password",
            );
        }
        Err(err) => return map_store_error(err, "get_user_by_email_login"),
    };

    let password_ok = verify_password(&req.password, &user.password_hash).unwrap_or(false);
    if !password_ok {
        return api_error(
            StatusCode::UNAUTHORIZED,
            err_code::INVALID_CREDENTIALS,
            "invalid email or password",
        );
    }

    if user.status != STATUS_ACTIVE {
        return api_error(
            StatusCode::FORBIDDEN,
            err_code::ACCOUNT_DISABLED,
            "user account is disabled",
        );
    }

    if let Err(resp) = validate_optional_auth_device_fields(OptionalAuthDeviceFields {
        device_key: req.device_key.as_deref(),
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
        client_info: req.client_info.as_deref(),
    }) {
        return *resp;
    }

    let device = if user.must_change_password {
        None
    } else if let Some(dk) = req
        .device_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match register_and_bind_device_for_user(
            &state,
            user.id,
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
            Ok(dev) => Some(dev),
            Err(resp) => return *resp,
        }
    } else {
        None
    };

    let bound_device_id = device.as_ref().map(|d| d.device_id.clone());
    let refresh_token = generate_refresh_token();
    let refresh_hash = hash_token_sha256_hex(&refresh_token);
    let expires_at =
        Utc::now() + chrono::Duration::from_std(REFRESH_TOKEN_TTL).expect("TTL fits chrono");

    let session = match state
        .auth_store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: bound_device_id.clone(),
            family_id: None,
            token_hash: refresh_hash,
            expires_at,
            client_info: req.client_info.unwrap_or_default(),
        })
        .await
    {
        Ok(s) => s,
        Err(err) => return map_store_error(err, "create_session_login"),
    };

    if let Err(err) = state.auth_store.touch_user_last_login(user.id).await {
        warn!(user_id = %user.id, error = %err, "failed to update last_login_at");
    }
    let user = state
        .auth_store
        .get_user_by_id(user.id)
        .await
        .ok()
        .flatten()
        .unwrap_or(user);

    let access_token = match state.auth_authority.issue_access_token_for_user(
        &user,
        session.id,
        bound_device_id.as_deref(),
        ACCESS_TOKEN_TTL,
    ) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "failed to sign JWT");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::INTERNAL_ERROR,
                "failed to issue access token",
            );
        }
    };

    let _ = state
        .auth_store
        .append_audit_log(
            Some(user.id),
            bound_device_id.as_deref(),
            "auth.login",
            serde_json::json!({
                "email": user.email,
                "must_change_password": user.must_change_password,
            }),
        )
        .await;

    (
        StatusCode::OK,
        Json(AuthTokenResponse {
            access_token,
            refresh_token,
            expires_in_sec: ACCESS_TOKEN_TTL.as_secs(),
            user: user.into(),
            device,
        }),
    )
        .into_response()
}

pub(super) async fn post_auth_refresh(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<AuthRefreshRequest>,
) -> Response {
    let presented = req.refresh_token.trim();
    if presented.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_INPUT,
            "refresh_token is required",
        );
    }

    let presented_hash = hash_token_sha256_hex(presented);
    let new_refresh_token = generate_refresh_token();
    let new_hash = hash_token_sha256_hex(&new_refresh_token);
    let new_expires_at =
        Utc::now() + chrono::Duration::from_std(REFRESH_TOKEN_TTL).expect("TTL fits chrono");

    let session = match state
        .auth_store
        .rotate_refresh_token(
            &presented_hash,
            &new_hash,
            new_expires_at,
            REFRESH_GRACE_PERIOD,
        )
        .await
    {
        Ok(sess) => sess,
        Err(StoreError::TokenReplayDetected { family_id, user_id }) => {
            let _ = state
                .auth_store
                .append_audit_log(
                    Some(user_id),
                    None,
                    "auth.refresh_replay_detected",
                    serde_json::json!({ "family_id": family_id }),
                )
                .await;
            return api_error(
                StatusCode::UNAUTHORIZED,
                err_code::TOKEN_REUSE_DETECTED,
                "refresh token replay detected; session family revoked",
            );
        }
        Err(StoreError::Unauthorized(msg)) => {
            return api_error(
                StatusCode::UNAUTHORIZED,
                err_code::INVALID_REFRESH_TOKEN,
                msg,
            );
        }
        Err(err) => return map_store_error(err, "rotate_refresh_token"),
    };

    let user = match state.auth_store.get_user_by_id(session.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            let _ = state.auth_store.revoke_session(session.id).await;
            return api_error(
                StatusCode::UNAUTHORIZED,
                err_code::INVALID_REFRESH_TOKEN,
                "user account not found",
            );
        }
        Err(err) => return map_store_error(err, "get_user_refresh"),
    };

    if user.status != STATUS_ACTIVE {
        let _ = state
            .auth_store
            .revoke_session_family(session.family_id)
            .await;
        return api_error(
            StatusCode::FORBIDDEN,
            err_code::ACCOUNT_DISABLED,
            "user account is disabled",
        );
    }

    let access_token = match state.auth_authority.issue_access_token_for_user(
        &user,
        session.id,
        session.device_id.as_deref(),
        ACCESS_TOKEN_TTL,
    ) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "failed to sign JWT during refresh");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::INTERNAL_ERROR,
                "failed to issue access token",
            );
        }
    };

    (
        StatusCode::OK,
        Json(RefreshTokenResponse {
            access_token,
            refresh_token: new_refresh_token,
            expires_in_sec: ACCESS_TOKEN_TTL.as_secs(),
            user: user.into(),
        }),
    )
        .into_response()
}

pub(super) async fn get_me(Extension(authed): Extension<AuthenticatedUser>) -> impl IntoResponse {
    (StatusCode::OK, Json(PublicUserView::from(authed.user)))
}
