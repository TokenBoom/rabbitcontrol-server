use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use tracing::warn;
use uuid::Uuid;

use crate::generated::error_codes::wire as err_code;
use crate::signal::ActiveControllerSummary;
use crate::store::{
    format_device_id, normalize_device_id, DeviceRecord, RegisterInput, StoreError,
    DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT,
};

use super::dto::{
    DeviceView, DevicesQuery, DevicesResponse, DisableDeviceResponse, KickSessionResponse,
    RegisterResponse, SessionsResponse, StatsResponse,
};
use super::middleware::revoke_cert_list_in_ephemeral;
use super::state::{api_error, ApiJson, AppState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeviceStatusFilter {
    All,
    Online,
    Offline,
    InSession,
}

impl DeviceStatusFilter {
    pub(super) fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::All);
        };
        match trimmed.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "online" => Ok(Self::Online),
            "offline" => Ok(Self::Offline),
            "in_session" => Ok(Self::InSession),
            _ => Err("status must be one of: online, offline, in_session, all"),
        }
    }

    fn matches(self, online: bool, in_session: bool) -> bool {
        match self {
            Self::All => true,
            Self::Online => online || in_session,
            Self::Offline => !online && !in_session,
            Self::InSession => in_session,
        }
    }
}

pub(super) async fn post_register_device(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<RegisterInput>,
) -> Response {
    match state.device_store.register_or_get(input).await {
        Ok(rec) => {
            let mac_address = rec.effective_mac_address();
            let resp = RegisterResponse {
                formatted_id: format_device_id(&rec.device_id),
                device_id: rec.device_id,
                device_key: rec.device_key,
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
                created_at: rec.created_at,
                last_seen_at: rec.last_seen_at,
                signal_tcp_addr: state.endpoints.signal_tcp_addr.clone(),
                udp_probe_addr: state.endpoints.udp_probe_addr.clone(),
                udp_probe_alt_addr: state.endpoints.udp_probe_alt_addr.clone(),
                udp_probe_alt_ip_addr: state.endpoints.udp_probe_alt_ip_addr.clone(),
                tcp_relay_addr: state.endpoints.tcp_relay_addr.clone(),
                relay_addr: state.endpoints.tcp_relay_addr.clone(),
            };
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(StoreError::InvalidInput(msg)) => {
            api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg)
        }
        Err(StoreError::DeviceDisabled(id)) => api_error(
            StatusCode::FORBIDDEN,
            err_code::DEVICE_DISABLED,
            format!("device {id} is disabled"),
        ),
        Err(err) => {
            warn!(error = %err, "device registration failed");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::INTERNAL_ERROR,
                "failed to register device",
            )
        }
    }
}

pub(super) async fn get_stats(State(state): State<AppState>) -> Response {
    let registered_count = match state.device_store.count_devices().await {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, "failed to count registered devices");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::DATABASE_ERROR,
                "failed to query device count",
            );
        }
    };

    let online_count = match state.ephemeral.online_ids().await {
        Ok(ids) => ids.len().max(state.signal_hub.online_count()),
        Err(err) => {
            warn!(error = %err, "failed to list online ids from ephemeral store");
            state.signal_hub.online_count()
        }
    };

    let relay_stats = state.relay_server.stats();

    (
        StatusCode::OK,
        Json(StatsResponse {
            online_count,
            registered_count,
            active_relay_sessions: relay_stats.active_sessions,
            total_relay_sessions: relay_stats.total_sessions,
            total_relay_bytes: relay_stats.total_relay_bytes,
            total_bytes_up: relay_stats.total_bytes_up,
            total_bytes_down: relay_stats.total_bytes_down,
            punch_coord_count: state.signal_hub.punch_coord_count(),
            ephemeral_backend: state.ephemeral.backend_name().to_string(),
            relay_engine: relay_stats.engine,
            uptime_sec: state.started_at.elapsed().as_secs(),
            udp_probe_alt_ip_addr: state.endpoints.udp_probe_alt_ip_addr.clone(),
        }),
    )
        .into_response()
}

pub(super) async fn get_devices(
    State(state): State<AppState>,
    Query(query): Query<DevicesQuery>,
) -> Response {
    // M11: Validate `status` upfront before touching DeviceStore so invalid status
    // always yields 400 Bad Request even on an empty database.
    let status_filter = match DeviceStatusFilter::parse(query.status.as_deref()) {
        Ok(filter) => filter,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, err_code::INVALID_STATUS, msg),
    };

    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let offset = query.offset.unwrap_or(0);

    let online_set: HashSet<String> = state
        .ephemeral
        .online_ids()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let in_session_set = state.relay_server.in_session_device_ids();
    let mut email_cache: HashMap<Uuid, Option<String>> = HashMap::new();

    let mut devices = Vec::with_capacity(limit.min(64));

    let total_count: usize = if status_filter == DeviceStatusFilter::All {
        let records = match state
            .device_store
            .list_devices(query.q.as_deref(), limit, offset)
            .await
        {
            Ok(list) => list,
            Err(err) => {
                warn!(error = %err, "failed to list devices");
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    err_code::DATABASE_ERROR,
                    "failed to list devices",
                );
            }
        };

        for rec in records {
            let view =
                build_device_view(&state, rec, &online_set, &in_session_set, &mut email_cache)
                    .await;
            devices.push(view);
        }

        match state
            .device_store
            .count_devices_filtered(query.q.as_deref())
            .await
        {
            Ok(n) => usize::try_from(n).unwrap_or(devices.len()),
            Err(err) => {
                warn!(error = %err, "failed to count filtered devices");
                devices.len()
            }
        }
    } else {
        // Page through DeviceStore in bounded chunks so filtered pagination never loads
        // unbounded rows into memory while still respecting `offset`, `limit`, and true `total_count`.
        let mut db_offset = 0usize;
        let mut matched_seen = 0usize;
        let batch_size = MAX_LIST_LIMIT;

        loop {
            let batch = match state
                .device_store
                .list_devices(query.q.as_deref(), batch_size, db_offset)
                .await
            {
                Ok(list) => list,
                Err(err) => {
                    warn!(error = %err, "failed to list devices");
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        err_code::DATABASE_ERROR,
                        "failed to list devices",
                    );
                }
            };
            let batch_len = batch.len();
            if batch_len == 0 {
                break;
            }

            for rec in batch {
                let active_controllers = state.signal_hub.peer_active_controllers(&rec.device_id);
                let in_session =
                    !active_controllers.is_empty() || in_session_set.contains(&rec.device_id);
                let online = online_set.contains(&rec.device_id)
                    || state.signal_hub.is_peer_connected(&rec.device_id);

                if !status_filter.matches(online, in_session) {
                    continue;
                }
                let idx = matched_seen;
                matched_seen += 1;
                if idx < offset || devices.len() >= limit {
                    continue;
                }

                let view = build_device_view_with_state(
                    &state,
                    rec,
                    online,
                    in_session,
                    active_controllers,
                    &mut email_cache,
                )
                .await;
                devices.push(view);
            }

            if batch_len < batch_size {
                break;
            }
            db_offset = db_offset.saturating_add(batch_len);
        }
        matched_seen
    };

    let total = devices.len();
    (
        StatusCode::OK,
        Json(DevicesResponse {
            devices,
            total,
            total_count,
            limit,
            offset,
        }),
    )
        .into_response()
}

async fn resolve_owner_email(
    state: &AppState,
    owner_user_id: Option<Uuid>,
    cache: &mut HashMap<Uuid, Option<String>>,
) -> Option<String> {
    let uid = owner_user_id?;
    if let Some(cached) = cache.get(&uid) {
        return cached.clone();
    }
    let email = state
        .auth_store
        .get_user_by_id(uid)
        .await
        .ok()
        .flatten()
        .map(|u| u.email);
    cache.insert(uid, email.clone());
    email
}

async fn build_device_view(
    state: &AppState,
    rec: DeviceRecord,
    online_set: &HashSet<String>,
    in_session_set: &HashSet<String>,
    email_cache: &mut HashMap<Uuid, Option<String>>,
) -> DeviceView {
    let active_controllers = state.signal_hub.peer_active_controllers(&rec.device_id);
    let in_session = !active_controllers.is_empty() || in_session_set.contains(&rec.device_id);
    let online =
        online_set.contains(&rec.device_id) || state.signal_hub.is_peer_connected(&rec.device_id);
    build_device_view_with_state(
        state,
        rec,
        online,
        in_session,
        active_controllers,
        email_cache,
    )
    .await
}

async fn build_device_view_with_state(
    state: &AppState,
    rec: DeviceRecord,
    online: bool,
    in_session: bool,
    active_controllers: Vec<ActiveControllerSummary>,
    email_cache: &mut HashMap<Uuid, Option<String>>,
) -> DeviceView {
    let status = if in_session {
        "in_session"
    } else if online {
        "online"
    } else {
        "offline"
    };

    // L7: Skip ephemeral `get_public_udp` lookup for offline devices.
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

    let owner_email = resolve_owner_email(state, rec.owner_user_id, email_cache).await;
    let wol_capable = rec.wol_capable();
    let mac_address = rec.effective_mac_address();

    DeviceView {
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
        owner_user_id: rec.owner_user_id,
        owner_email,
        allow_remote_assist: rec.allow_remote_assist,
        allow_remote_control: rec.allow_remote_control,
        wol_capable,
        disabled: rec.disabled,
        online,
        in_session,
        active_controllers,
        status: status.to_string(),
        public_udp_addr,
        lan_addrs,
        created_at: rec.created_at,
        last_seen_at: rec.last_seen_at,
    }
}

pub(super) async fn get_sessions(State(state): State<AppState>) -> impl IntoResponse {
    let sessions = state.relay_server.active_sessions();
    let total = sessions.len();
    (StatusCode::OK, Json(SessionsResponse { sessions, total }))
}

pub(super) async fn delete_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    if state.relay_server.kick_session(&id) {
        (
            StatusCode::OK,
            Json(KickSessionResponse {
                status: "kicked".to_string(),
                session_id: id,
            }),
        )
            .into_response()
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            err_code::SESSION_NOT_FOUND,
            format!("active relay session {id} not found"),
        )
    }
}

pub(super) async fn delete_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let norm = normalize_device_id(&id);
    if norm.len() != 9 {
        return api_error(
            StatusCode::NOT_FOUND,
            err_code::DEVICE_NOT_FOUND,
            format!("device {id} not found"),
        );
    }

    let updated = match state.device_store.set_disabled(&norm, true).await {
        Ok(found) => found,
        Err(err) => {
            warn!(device_id = %norm, error = %err, "failed to disable device");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::DATABASE_ERROR,
                "failed to disable device",
            );
        }
    };

    if !updated {
        return api_error(
            StatusCode::NOT_FOUND,
            err_code::DEVICE_NOT_FOUND,
            format!("device {norm} not found"),
        );
    }

    let owner_uid = state
        .device_store
        .get_device_owner(&norm)
        .await
        .ok()
        .flatten();

    if let Ok(revoked_certs) = state
        .auth_store
        .revoke_device_certs(&norm, Some("disabled_by_admin"))
        .await
    {
        revoke_cert_list_in_ephemeral(&*state.ephemeral, &revoked_certs).await;
    }
    if let Some(uid) = owner_uid {
        let _ = state.auth_store.revoke_device_sessions(uid, &norm).await;
    }

    let kicked_signal = state
        .signal_hub
        .kick_device(&norm, err_code::DISABLED_BY_ADMIN)
        .await;
    let kicked_sessions = state.relay_server.kick_device_sessions(&norm);

    (
        StatusCode::OK,
        Json(DisableDeviceResponse {
            status: "disabled".to_string(),
            device_id: norm,
            kicked_signal,
            kicked_sessions,
        }),
    )
        .into_response()
}
