use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use tracing::warn;
use uuid::Uuid;

use crate::auth::hash_password;
use crate::generated::error_codes::wire as err_code;
use crate::store::{
    validate_email, validate_role, validate_status, CreateUserInput, StoreError, UpdateUserInput,
    UserRecord, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT, ROLE_USER, STATUS_ACTIVE,
};

use super::dto::{
    AdminSettingsResponse, AdminUserMutationResponse, AdminUserView, AdminUsersQuery,
    AdminUsersResponse, CreateAdminUserRequest, UpdateAdminSettingsRequest, UpdateAdminUserRequest,
};
use super::middleware::{revoke_cert_list_in_ephemeral, validate_password_policy};
use super::state::{api_error, map_store_error, AdminActor, ApiJson, AppState};

pub(super) async fn get_admin_settings(State(state): State<AppState>) -> Response {
    match state
        .settings_cache
        .get_allow_registration_with_meta()
        .await
    {
        Ok((allow_registration, updated_at)) => (
            StatusCode::OK,
            Json(AdminSettingsResponse {
                allow_registration,
                cache_backend: state.ephemeral.backend_name().to_string(),
                updated_at: updated_at.unwrap_or_else(Utc::now),
            }),
        )
            .into_response(),
        Err(err) => map_store_error(err, "get_admin_settings"),
    }
}

pub(super) async fn patch_admin_settings(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    ApiJson(req): ApiJson<UpdateAdminSettingsRequest>,
) -> Response {
    let actor_uid = match actor {
        AdminActor::Jwt(ref u) => Some(u.user.id),
        AdminActor::StaticToken => None,
    };

    if let Err(err) = state
        .settings_cache
        .set_allow_registration(req.allow_registration, actor_uid)
        .await
    {
        return map_store_error(err, "set_allow_registration");
    }

    let _ = state
        .auth_store
        .append_audit_log(
            actor_uid,
            None,
            "admin.settings_update",
            serde_json::json!({ "allow_registration": req.allow_registration }),
        )
        .await;

    (
        StatusCode::OK,
        Json(AdminSettingsResponse {
            allow_registration: req.allow_registration,
            cache_backend: state.ephemeral.backend_name().to_string(),
            updated_at: Utc::now(),
        }),
    )
        .into_response()
}

fn to_admin_user_view(user: UserRecord, device_count: u64) -> AdminUserView {
    AdminUserView {
        id: user.id,
        email: user.email,
        display_name: user.display_name,
        role: user.role,
        status: user.status,
        must_change_password: user.must_change_password,
        token_version: user.token_version,
        device_count,
        created_at: user.created_at,
        updated_at: user.updated_at,
        last_login_at: user.last_login_at,
    }
}

pub(super) async fn get_admin_users(
    State(state): State<AppState>,
    Query(query): Query<AdminUsersQuery>,
) -> Response {
    let role_filter = match query
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(r) => match validate_role(r) {
            Ok(v) => Some(v),
            Err(StoreError::InvalidInput(msg)) => {
                return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg);
            }
            Err(err) => return map_store_error(err, "validate_role_filter"),
        },
        None => None,
    };
    let status_filter = match query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => match validate_status(s) {
            Ok(v) => Some(v),
            Err(StoreError::InvalidInput(msg)) => {
                return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg);
            }
            Err(err) => return map_store_error(err, "validate_status_filter"),
        },
        None => None,
    };

    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let offset = query.offset.unwrap_or(0);

    let mut users = Vec::with_capacity(limit.min(64));

    if role_filter.is_none() && status_filter.is_none() {
        let rows = match state
            .auth_store
            .list_users(query.q.as_deref(), limit, offset)
            .await
        {
            Ok(list) => list,
            Err(err) => return map_store_error(err, "list_users"),
        };
        let total = state
            .auth_store
            .count_users(query.q.as_deref())
            .await
            .unwrap_or(rows.len() as u64) as usize;
        for row in rows {
            users.push(to_admin_user_view(row.user, row.device_count));
        }
        return (
            StatusCode::OK,
            Json(AdminUsersResponse {
                users,
                total,
                limit,
                offset,
            }),
        )
            .into_response();
    }

    let mut db_offset = 0usize;
    let mut matched_total = 0usize;
    let batch_size = MAX_LIST_LIMIT;

    loop {
        let batch = match state
            .auth_store
            .list_users(query.q.as_deref(), batch_size, db_offset)
            .await
        {
            Ok(list) => list,
            Err(err) => return map_store_error(err, "list_users_filtered"),
        };
        let batch_len = batch.len();
        if batch_len == 0 {
            break;
        }

        for row in batch {
            if let Some(ref rf) = role_filter {
                if &row.user.role != rf {
                    continue;
                }
            }
            if let Some(ref sf) = status_filter {
                if &row.user.status != sf {
                    continue;
                }
            }
            if matched_total >= offset && users.len() < limit {
                users.push(to_admin_user_view(row.user, row.device_count));
            }
            matched_total += 1;
        }

        if batch_len < batch_size {
            break;
        }
        db_offset = db_offset.saturating_add(batch_len);
    }

    (
        StatusCode::OK,
        Json(AdminUsersResponse {
            users,
            total: matched_total,
            limit,
            offset,
        }),
    )
        .into_response()
}

pub(super) async fn post_admin_user(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    ApiJson(req): ApiJson<CreateAdminUserRequest>,
) -> Response {
    let email = match validate_email(&req.email) {
        Ok(e) => e,
        Err(err) => return map_store_error(err, "admin_create_user_email"),
    };
    if let Err(msg) = validate_password_policy(&req.password) {
        return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg);
    }
    let role = match validate_role(req.role.as_deref().unwrap_or(ROLE_USER)) {
        Ok(r) => r,
        Err(err) => return map_store_error(err, "admin_create_user_role"),
    };
    let status = match validate_status(req.status.as_deref().unwrap_or(STATUS_ACTIVE)) {
        Ok(s) => s,
        Err(err) => return map_store_error(err, "admin_create_user_status"),
    };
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

    let created = match state
        .auth_store
        .create_user(CreateUserInput {
            email,
            display_name: req.display_name,
            password_hash,
            role,
            status,
            must_change_password: req.must_change_password.unwrap_or(false),
        })
        .await
    {
        Ok(u) => u,
        Err(err) => return map_store_error(err, "admin_create_user"),
    };

    let actor_uid = match actor {
        AdminActor::Jwt(ref u) => Some(u.user.id),
        AdminActor::StaticToken => None,
    };
    let _ = state
        .auth_store
        .append_audit_log(
            actor_uid,
            None,
            "admin.user_create",
            serde_json::json!({
                "target_user_id": created.id,
                "email": created.email,
                "role": created.role,
            }),
        )
        .await;

    (
        StatusCode::OK,
        Json(AdminUserMutationResponse {
            user: to_admin_user_view(created, 0),
        }),
    )
        .into_response()
}

pub(super) async fn patch_admin_user(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(user_id): Path<Uuid>,
    ApiJson(req): ApiJson<UpdateAdminUserRequest>,
) -> Response {
    let existing = match state.auth_store.get_user_by_id(user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                err_code::USER_NOT_FOUND,
                "user not found",
            );
        }
        Err(err) => return map_store_error(err, "get_user_patch"),
    };

    let password_hash = if let Some(ref raw_pw) = req.reset_password {
        if let Err(msg) = validate_password_policy(raw_pw) {
            return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg);
        }
        match hash_password(raw_pw) {
            Ok(h) => Some(h),
            Err(err) => {
                warn!(error = %err, "password hashing failed");
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    err_code::INTERNAL_ERROR,
                    "failed to process password",
                );
            }
        }
    } else {
        None
    };

    let next_role_norm = req.role.as_deref().map(validate_role).transpose();
    let next_role = match next_role_norm {
        Ok(r) => r,
        Err(err) => return map_store_error(err, "validate_patch_role"),
    };
    let next_status_norm = req.status.as_deref().map(validate_status).transpose();
    let next_status = match next_status_norm {
        Ok(s) => s,
        Err(err) => return map_store_error(err, "validate_patch_status"),
    };

    let role_changed = next_role.as_deref().is_some_and(|r| r != existing.role);
    let disabled_now = next_status.as_deref().is_some_and(|s| s != STATUS_ACTIVE);
    let must_change_enabled = req.must_change_password == Some(true);
    let password_reset = password_hash.is_some();

    let should_revoke_and_kick =
        role_changed || disabled_now || must_change_enabled || password_reset;

    let updated = match state
        .auth_store
        .update_user(
            user_id,
            UpdateUserInput {
                email: req.email,
                display_name: req.display_name,
                role: next_role,
                status: next_status,
                must_change_password: req.must_change_password,
                password_hash,
                bump_token_version: should_revoke_and_kick,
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
        Err(err) => return map_store_error(err, "admin_update_user"),
    };

    if should_revoke_and_kick {
        let _ = state.auth_store.revoke_user_sessions(user_id).await;
        if let Ok(revoked_certs) = state
            .auth_store
            .revoke_user_certs(user_id, Some("admin_user_updated"))
            .await
        {
            revoke_cert_list_in_ephemeral(&*state.ephemeral, &revoked_certs).await;
        }
        let _ = state
            .signal_hub
            .kick_user_devices(user_id, err_code::ACCOUNT_UPDATED)
            .await;
        if let Ok(devs) = state.auth_store.list_user_devices(user_id).await {
            for dev in devs {
                let _ = state.relay_server.kick_device_sessions(&dev.device_id);
            }
        }
    }

    let device_count = state
        .auth_store
        .list_user_devices(user_id)
        .await
        .map(|d| d.len() as u64)
        .unwrap_or(0);

    let actor_uid = match actor {
        AdminActor::Jwt(ref u) => Some(u.user.id),
        AdminActor::StaticToken => None,
    };
    let _ = state
        .auth_store
        .append_audit_log(
            actor_uid,
            None,
            "admin.user_update",
            serde_json::json!({
                "target_user_id": user_id,
                "revoked_and_kicked": should_revoke_and_kick,
                "status": updated.status,
                "role": updated.role,
            }),
        )
        .await;

    (
        StatusCode::OK,
        Json(AdminUserMutationResponse {
            user: to_admin_user_view(updated, device_count),
        }),
    )
        .into_response()
}

pub(super) async fn delete_admin_user(
    State(state): State<AppState>,
    Extension(actor): Extension<AdminActor>,
    Path(user_id): Path<Uuid>,
) -> Response {
    let user_devices = state
        .auth_store
        .list_user_devices(user_id)
        .await
        .unwrap_or_default();
    let user_certs = state
        .auth_store
        .list_device_certs(Some(user_id), None)
        .await
        .unwrap_or_default();

    let deleted = match state.auth_store.delete_user(user_id).await {
        Ok(flag) => flag,
        Err(err) => return map_store_error(err, "admin_delete_user"),
    };

    if !deleted {
        return api_error(
            StatusCode::NOT_FOUND,
            err_code::USER_NOT_FOUND,
            "user not found",
        );
    }

    // Cascade-deleted certs in DB must immediately enter ephemeral revocation cache,
    // and every bound device must be kicked from signaling & relay.
    revoke_cert_list_in_ephemeral(&*state.ephemeral, &user_certs).await;
    let _ = state
        .signal_hub
        .kick_user_devices(user_id, err_code::USER_DELETED)
        .await;
    for dev in user_devices {
        let _ = state
            .signal_hub
            .kick_device(&dev.device_id, err_code::USER_DELETED)
            .await;
        let _ = state.relay_server.kick_device_sessions(&dev.device_id);
    }

    let actor_uid = match actor {
        AdminActor::Jwt(ref u) => Some(u.user.id),
        AdminActor::StaticToken => None,
    };
    let _ = state
        .auth_store
        .append_audit_log(
            actor_uid,
            None,
            "admin.user_delete",
            serde_json::json!({ "deleted_user_id": user_id }),
        )
        .await;

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "deleted",
            "user_id": user_id,
        })),
    )
        .into_response()
}
