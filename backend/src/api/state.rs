use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::rejection::JsonRejection;
use axum::extract::FromRequest;
use axum::http::{header, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::warn;

use crate::auth::{AccessTokenClaims, AuthAuthority};
use crate::ephemeral::{EphemeralStore, SettingsCache};
use crate::generated::error_codes::wire as err_code;
use crate::pki::PkiAuthority;
use crate::relay::RelayServer;
use crate::signal::SignalHub;
use crate::store::{AuthStore, DeviceStore, StoreError, UserRecord};

pub const MAX_REGISTER_BODY_BYTES: usize = 8 * 1024;
pub const MAX_AUTH_BODY_BYTES: usize = 32 * 1024;
pub const MIN_PASSWORD_LEN: usize = 8;
pub const MAX_PASSWORD_LEN: usize = 128;

const DEFAULT_AUTH_RATE_LIMIT_MAX_IP: usize = 30;
const DEFAULT_AUTH_RATE_LIMIT_MAX_EMAIL: usize = 15;
const DEFAULT_AUTH_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_LIMIT_KEYS: usize = 16_384;

#[derive(Debug, Clone, Default)]
pub struct AdvertisedEndpoints {
    pub signal_tcp_addr: String,
    pub udp_probe_addr: String,
    pub udp_probe_alt_addr: Option<String>,
    pub udp_probe_alt_ip_addr: Option<String>,
    pub tcp_relay_addr: String,
}

#[derive(Debug)]
pub struct AuthRateLimiter {
    by_ip: DashMap<String, VecDeque<Instant>>,
    by_email: DashMap<String, VecDeque<Instant>>,
    max_per_ip: usize,
    max_per_email: usize,
    window: Duration,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_AUTH_RATE_LIMIT_MAX_IP,
            DEFAULT_AUTH_RATE_LIMIT_MAX_EMAIL,
            DEFAULT_AUTH_RATE_LIMIT_WINDOW,
        )
    }
}

impl AuthRateLimiter {
    pub fn new(max_per_ip: usize, max_per_email: usize, window: Duration) -> Self {
        Self {
            by_ip: DashMap::new(),
            by_email: DashMap::new(),
            max_per_ip,
            max_per_email,
            window,
        }
    }

    fn check_bucket(
        table: &DashMap<String, VecDeque<Instant>>,
        key: String,
        max_requests: usize,
        window: Duration,
    ) -> bool {
        if max_requests == 0 {
            return false;
        }
        let now = Instant::now();
        if table.len() >= MAX_RATE_LIMIT_KEYS && !table.contains_key(&key) {
            table.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= window)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if table.len() >= MAX_RATE_LIMIT_KEYS {
                let evict: Vec<String> = table.iter().take(256).map(|e| e.key().clone()).collect();
                for k in evict {
                    table.remove(&k);
                }
            }
        }

        let mut entry = table.entry(key).or_default();
        let queue = entry.value_mut();
        while queue
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            queue.pop_front();
        }
        if queue.len() >= max_requests {
            return false;
        }
        queue.push_back(now);
        true
    }

    pub fn check_ip(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return true;
        };
        Self::check_bucket(
            &self.by_ip,
            crate::net::rate_limit_ip_key(ip).to_string(),
            self.max_per_ip,
            self.window,
        )
    }

    pub fn check_email(&self, normalized_email: &str) -> bool {
        if normalized_email.is_empty() {
            return true;
        }
        Self::check_bucket(
            &self.by_email,
            normalized_email.to_string(),
            self.max_per_email,
            self.window,
        )
    }

    fn prune_table(
        table: &DashMap<String, VecDeque<Instant>>,
        window: Duration,
        now: Instant,
    ) -> usize {
        let mut removed = 0usize;
        table.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= window)
            {
                q.pop_front();
            }
            let keep = !q.is_empty();
            if !keep {
                removed += 1;
            }
            keep
        });
        crate::mem::shrink_dashmap_if_sparse(table);
        removed
    }

    /// Reclaim expired IP/email rate-limit buckets and shrink sparse maps back to OS.
    pub fn cleanup_expired(&self) -> usize {
        self.cleanup_expired_at(Instant::now())
    }

    pub(crate) fn cleanup_expired_at(&self, now: Instant) -> usize {
        Self::prune_table(&self.by_ip, self.window, now)
            + Self::prune_table(&self.by_email, self.window, now)
    }

    #[cfg(test)]
    pub(crate) fn tracked_capacities(&self) -> (usize, usize) {
        (self.by_ip.capacity(), self.by_email.capacity())
    }
}

#[derive(Clone)]
pub struct AppState {
    pub device_store: Arc<dyn DeviceStore>,
    pub auth_store: Arc<dyn AuthStore>,
    pub ephemeral: Arc<dyn EphemeralStore>,
    pub auth_authority: Arc<AuthAuthority>,
    pub pki_authority: Arc<PkiAuthority>,
    pub settings_cache: Arc<SettingsCache>,
    pub signal_hub: Arc<SignalHub>,
    pub relay_server: Arc<RelayServer>,
    pub endpoints: AdvertisedEndpoints,
    pub started_at: Instant,
    pub admin_token: Option<String>,
    pub cors_origins: Vec<String>,
    pub tls_enabled: bool,
    pub web_dir: Option<PathBuf>,
    pub auth_rate_limiter: Arc<AuthRateLimiter>,
    pub allow_unauthenticated_legacy_admin: bool,
}

#[derive(Clone, Debug)]
pub(super) struct AuthenticatedUser {
    pub(super) user: UserRecord,
    pub(super) claims: AccessTokenClaims,
}

#[derive(Clone, Debug)]
pub(super) enum AdminActor {
    Jwt(Box<AuthenticatedUser>),
    StaticToken,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
    pub message: String,
}

pub(super) fn api_error(
    status: StatusCode,
    error: impl Into<String>,
    message: impl Into<String>,
) -> Response {
    (
        status,
        Json(ErrorBody {
            error: error.into(),
            message: message.into(),
        }),
    )
        .into_response()
}

pub(super) fn map_store_error(err: StoreError, context: &'static str) -> Response {
    match err {
        StoreError::InvalidInput(msg) => {
            api_error(StatusCode::BAD_REQUEST, err_code::INVALID_INPUT, msg)
        }
        StoreError::Conflict(msg) => api_error(StatusCode::CONFLICT, err_code::CONFLICT, msg),
        StoreError::NotFound(msg) => api_error(StatusCode::NOT_FOUND, err_code::NOT_FOUND, msg),
        StoreError::Forbidden(msg) => api_error(StatusCode::FORBIDDEN, err_code::FORBIDDEN, msg),
        StoreError::Unauthorized(msg) => {
            api_error(StatusCode::UNAUTHORIZED, err_code::UNAUTHORIZED, msg)
        }
        StoreError::DeviceDisabled(id) => api_error(
            StatusCode::FORBIDDEN,
            err_code::DEVICE_DISABLED,
            format!("device {id} is disabled"),
        ),
        StoreError::Cache(msg) => {
            warn!(error = %msg, context, "ephemeral cache coherence operation failed");
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                err_code::CACHE_UNAVAILABLE,
                "settings cache temporarily unavailable",
            )
        }
        other => {
            warn!(error = %other, context, "store operation failed");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                err_code::DATABASE_ERROR,
                "internal storage error",
            )
        }
    }
}

/// Custom JSON extractor that always responds with `application/json` `ErrorBody`
/// on syntax/type/content-type/body-limit rejections instead of Axum's `text/plain` default.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    Json<T>: FromRequest<S, Rejection = JsonRejection>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                let status = rejection.status();
                let code = match rejection {
                    JsonRejection::JsonDataError(_) => err_code::INVALID_JSON_DATA,
                    JsonRejection::JsonSyntaxError(_) => err_code::INVALID_JSON_SYNTAX,
                    JsonRejection::MissingJsonContentType(_) => err_code::MISSING_JSON_CONTENT_TYPE,
                    JsonRejection::BytesRejection(_) => {
                        if status == StatusCode::PAYLOAD_TOO_LARGE {
                            err_code::PAYLOAD_TOO_LARGE
                        } else {
                            err_code::INVALID_BODY
                        }
                    }
                    _ => err_code::INVALID_JSON,
                };
                Err(api_error(status, code, rejection.body_text()))
            }
        }
    }
}

/// Constant-time byte slice equality check for bearer token comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let lhs = a.get(i).copied().unwrap_or(0);
        let rhs = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    std::hint::black_box(diff) == 0
}

/// Validate and build a strict `CorsLayer` from configured origin strings.
///
/// - Empty list: no cross-origin requests allowed (same-origin only).
/// - Contains `"*"`: allows any origin (`Access-Control-Allow-Origin: *`), explicitly opted in.
/// - Otherwise: parses every entry as an HTTP `HeaderValue` origin allowlist.
pub fn build_cors_layer(origins: &[String]) -> Result<CorsLayer, String> {
    let cleaned: Vec<&str> = origins
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let allow_origin = if cleaned.is_empty() {
        AllowOrigin::list(Vec::<HeaderValue>::new())
    } else if cleaned.contains(&"*") {
        AllowOrigin::any()
    } else {
        let mut parsed = Vec::with_capacity(cleaned.len());
        for origin in cleaned {
            let val = HeaderValue::from_str(origin)
                .map_err(|err| format!("invalid CORS origin '{origin}': {err}"))?;
            parsed.push(val);
        }
        AllowOrigin::list(parsed)
    };

    Ok(CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::HeaderName::from_static("x-rc-device-id"),
        ]))
}
