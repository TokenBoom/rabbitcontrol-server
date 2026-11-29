use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use tracing::warn;
use uuid::Uuid;

use crate::auth::{
    generate_refresh_token, hash_password, hash_token_sha256_hex, verify_password,
    ACCESS_TOKEN_TTL, REFRESH_TOKEN_TTL,
};
use crate::generated::error_codes::wire as err_code;
use crate::store::{
    is_valid_device_id, normalize_device_id, CreateSessionInput, UpdateUserInput, STATUS_ACTIVE,
};

use super::dto::{AuthLogoutRequest, ChangePasswordRequest, RefreshTokenResponse};
use super::middleware::{
    authenticate_bearer_user, extract_bearer_token, revoke_cert_list_in_ephemeral,
    unauthorized_response, validate_password_policy,
};
use super::state::{api_error, map_store_error, ApiJson, AppState, AuthenticatedUser};

async fn logout_cleanup_owned_device(
    state: &AppState,
    user_id: Uuid,
    explicit_did: Option<&str>,
    fallback_did: Option<&str>,
) -> Result<Option<String>, Box<Response>> {
    let target_did = if let Some(did) = explicit_did {
        match state.device_store.get_device_owner(did).await {
            Ok(Some(owner)) if owner == user_id => Some(did.to_string()),
            Ok(_) => {
                return Err(Box::new(api_error(
                    StatusCode::FORBIDDEN,
                    err_code::FORBIDDEN,
                    "device is not owned by the authenticated user",
                )));
            }
            Err(err) => {
                return Err(Box::new(map_store_error(err, "verify_logout_device_owner")));
            }
        }
    } else if let Some(did) = fallback_did {
        match state.device_store.get_device_owner(did).await {
            Ok(Some(owner)) if owner == user_id => Some(did.to_string()),
            Ok(_) => None,
            Err(err) => {
                return Err(Box::new(map_store_error(err, "verify_logout_device_owner")));
            }
        }
    } else {
        None
    };

    if let Some(ref did) = target_did {
        if let Ok(certs) = state
            .auth_store
            .list_device_certs(Some(user_id), Some(did))
            .await
        {
            for cert in certs {
                if cert.revoked_at.is_none() {
                    if let Ok(Some(revoked)) = state
                        .auth_store
                        .revoke_cert_by_serial(&cert.serial_hex, Some("user_logout"))
                        .await
                    {
                        revoke_cert_list_in_ephemeral(&*state.ephemeral, &[revoked]).await;
                    }
                }
            }
        }
        let _ = state.auth_store.revoke_device_sessions(user_id, did).await;
        let _ = state
            .signal_hub
            .kick_device(did, err_code::USER_LOGOUT)
            .await;
        let _ = state.relay_server.kick_device_sessions(did);
    }

    Ok(target_did)
}

async fn verify_explicit_device_owner(
    state: &AppState,
    user_id: Uuid,
    explicit_did: Option<&str>,
) -> Result<(), Box<Response>> {
    if let Some(did) = explicit_did {
        match state.device_store.get_device_owner(did).await {
            Ok(Some(owner)) if owner == user_id => Ok(()),
            Ok(_) => Err(Box::new(api_error(
                StatusCode::FORBIDDEN,
                err_code::FORBIDDEN,
                "device is not owned by the authenticated user",
            ))),
            Err(err) => Err(Box::new(map_store_error(err, "verify_logout_device_owner"))),
        }
    } else {
        Ok(())
    }
}

async fn logout_via_refresh_token(
    state: &AppState,
    refresh_token: &str,
    explicit_did: Option<&str>,
) -> Result<Option<(Uuid, Uuid, Option<String>, bool)>, Box<Response>> {
    let token_hash = hash_token_sha256_hex(refresh_token);
    if explicit_did.is_some() {
        let Some(sess) = state
            .auth_store
            .get_active_session_by_refresh_hash(&token_hash)
            .await
            .map_err(|e| Box::new(map_store_error(e, "lookup_session_by_refresh")))?
        else {
            return Ok(None);
        };
        verify_explicit_device_owner(state, sess.user_id, explicit_did).await?;
    }

    let Some(sess) = state
        .auth_store
        .revoke_session_by_refresh_hash(&token_hash)
        .await
        .map_err(|e| Box::new(map_store_error(e, "revoke_session_by_refresh")))?
    else {
        return Ok(None);
    };
    let is_active = state
        .auth_store
        .get_user_by_id(sess.user_id)
        .await
        .ok()
        .flatten()
        .is_some_and(|u| u.status == STATUS_ACTIVE);
    Ok(Some((sess.user_id, sess.id, sess.device_id, is_active)))
}

pub(super) async fn post_auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: AuthLogoutRequest = if body.is_empty() {
        AuthLogoutRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    err_code::INVALID_JSON_SYNTAX,
                    err.to_string(),
                );
            }
        }
    };

    let explicit_did = req
        .device_id
        .as_deref()
        .map(normalize_device_id)
        .filter(|d| is_valid_device_id(d));
    if req
        .device_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|raw| !raw.is_empty())
        && explicit_did.is_none()
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_INPUT,
            "device_id must be a valid 9-digit device id",
        );
    }

    let (logout_user_id, logout_session_id, fallback_did, run_device_cleanup) =
        if extract_bearer_token(&headers).is_some() {
            match authenticate_bearer_user(&state, &headers).await {
                Ok(authed) => {
                    if let Err(resp) = verify_explicit_device_owner(
                        &state,
                        authed.user.id,
                        explicit_did.as_deref(),
                    )
                    .await
                    {
                        return *resp;
                    }
                    if let Err(err) = state.auth_store.revoke_session(authed.claims.sid).await {
                        return map_store_error(err, "revoke_session_logout");
                    }
                    (authed.user.id, authed.claims.sid, authed.claims.did, true)
                }
                Err(bearer_err_resp) => {
                    let Some(rt) = req
                        .refresh_token
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return *bearer_err_resp;
                    };
                    match logout_via_refresh_token(&state, rt, explicit_did.as_deref()).await {
                        Ok(Some(res)) => res,
                        Ok(None) => return *bearer_err_resp,
                        Err(resp) => return *resp,
                    }
                }
            }
        } else {
            let Some(rt) = req
                .refresh_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return unauthorized_response(
                    err_code::UNAUTHORIZED,
                    "missing bearer token or refresh_token",
                );
            };
            match logout_via_refresh_token(&state, rt, explicit_did.as_deref()).await {
                Ok(Some(res)) => res,
                Ok(None) => {
                    return unauthorized_response(
                        err_code::UNAUTHORIZED,
                        "invalid or expired refresh_token",
                    );
                }
                Err(resp) => return *resp,
            }
        };

    let kicked_did = if run_device_cleanup {
        match logout_cleanup_owned_device(
            &state,
            logout_user_id,
            explicit_did.as_deref(),
            fallback_did.as_deref(),
        )
        .await
        {
            Ok(did) => did,
            Err(resp) => return *resp,
        }
    } else {
        None
    };

    let _ = state
        .auth_store
        .append_audit_log(
            Some(logout_user_id),
            kicked_did.as_deref(),
            "auth.logout",
            serde_json::json!({ "session_id": logout_session_id }),
        )
        .await;

    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response()
}

pub(super) async fn post_change_password(
    State(state): State<AppState>,
    Extension(authed): Extension<AuthenticatedUser>,
    ApiJson(req): ApiJson<ChangePasswordRequest>,
) -> Response {
    let current_ok =
        verify_password(&req.current_password, &authed.user.password_hash).unwrap_or(false);
    if !current_ok {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_CURRENT_PASSWORD,
            "current password is incorrect",
        );
    }

    if let Err(msg) = validate_password_policy(&req.new_password) {
        return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg);
    }
    if req.new_password == req.current_password {
        return api_error(
            StatusCode::BAD_REQUEST,
            err_code::INVALID_INPUT,
            "new password must differ from current password",
        );
    }

    let new_hash = match hash_password(&req.new_password) {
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

    let updated_user = match state
        .auth_store
        .update_user(
            authed.user.id,
            UpdateUserInput {
                password_hash: Some(new_hash),
                must_change_password: Some(false),
                bump_token_version: true,
                ..Default::default()
            },
        )
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                err_code::USER_NOT_FOUND,
                "user not found",
            );
        }
        Err(err) => return map_store_error(err, "update_user_password"),
    };

    let _ = state.auth_store.revoke_user_sessions(updated_user.id).await;
    if let Ok(revoked_certs) = state
        .auth_store
        .revoke_user_certs(updated_user.id, Some("password_changed"))
        .await
    {
        revoke_cert_list_in_ephemeral(&*state.ephemeral, &revoked_certs).await;
    }
    let caller_did = authed.claims.did.as_deref();
    if let Ok(devs) = state.auth_store.list_user_devices(updated_user.id).await {
        for dev in devs {
            let _ = state.relay_server.kick_device_sessions(&dev.device_id);
            if caller_did != Some(dev.device_id.as_str()) {
                let _ = state
                    .signal_hub
                    .kick_device(&dev.device_id, err_code::PASSWORD_CHANGED)
                    .await;
            }
        }
    }

    let refresh_token = generate_refresh_token();
    let refresh_hash = hash_token_sha256_hex(&refresh_token);
    let expires_at =
        Utc::now() + chrono::Duration::from_std(REFRESH_TOKEN_TTL).expect("TTL fits chrono");

    let new_session = match state
        .auth_store
        .create_user_session(CreateSessionInput {
            user_id: updated_user.id,
            device_id: authed.claims.did.clone(),
            family_id: None,
            token_hash: refresh_hash,
            expires_at,
            client_info: "change-password".to_string(),
        })
        .await
    {
        Ok(s) => s,
        Err(err) => return map_store_error(err, "create_session_change_password"),
    };

    let access_token = match state.auth_authority.issue_access_token_for_user(
        &updated_user,
        new_session.id,
        authed.claims.did.as_deref(),
        ACCESS_TOKEN_TTL,
    ) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "failed to sign JWT after password change");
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
            Some(updated_user.id),
            authed.claims.did.as_deref(),
            "auth.change_password",
            serde_json::json!({ "token_version": updated_user.token_version }),
        )
        .await;

    (
        StatusCode::OK,
        Json(RefreshTokenResponse {
            access_token,
            refresh_token,
            expires_in_sec: ACCESS_TOKEN_TTL.as_secs(),
            user: updated_user.into(),
        }),
    )
        .into_response()
}
