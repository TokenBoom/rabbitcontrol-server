use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use tracing::{debug, warn};

use crate::generated::error_codes::wire as err_code;

use super::dto::{AuthConfigResponse, HealthResponse, PkiCaResponse};
use super::handlers_admin_devices::{
    delete_device, delete_session, get_devices, get_sessions, get_stats, post_register_device,
};
use super::handlers_admin_users::{
    delete_admin_user, get_admin_settings, get_admin_users, patch_admin_settings, patch_admin_user,
    post_admin_user,
};
use super::handlers_auth::{get_me, post_auth_login, post_auth_refresh, post_auth_register};
use super::handlers_auth_session::{post_auth_logout, post_change_password};
use super::handlers_devices::{
    delete_my_device, get_my_devices, patch_my_device, post_bind_my_device, post_issue_cert,
};
use super::middleware::{
    require_admin_auth, require_user_auth_allow_pwd_change, require_user_auth_full,
};
use super::state::{
    api_error, build_cors_layer, map_store_error, AppState, MAX_AUTH_BODY_BYTES,
    MAX_REGISTER_BODY_BYTES,
};

const HTTPS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Controls which subset of REST APIs and static Web UI routes are mounted on a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterMode {
    /// Serve all client API, admin API, and optional static Web UI on a single listener.
    Combined,
    /// Serve only client-facing REST APIs (no admin endpoints, no static Web UI).
    ClientApiOnly,
    /// Serve only the Admin Web UI static bundle and admin/auth APIs required by it.
    WebAdminOnly,
}

/// Build the Axum 0.8 REST API router (plus optional SPA static hosting).
pub fn router(state: AppState) -> Router {
    router_with_mode(state, RouterMode::Combined)
}

/// Build the Axum 0.8 REST API router for a specific [`RouterMode`].
pub fn router_with_mode(state: AppState, mode: RouterMode) -> Router {
    let cors_layer = build_cors_layer(&state.cors_origins).unwrap_or_else(|err| {
        warn!(error = %err, "invalid CORS configuration; falling back to same-origin only");
        build_cors_layer(&[]).expect("empty CORS allowlist is always valid")
    });

    let common_public = Router::new()
        .route("/api/v1/health", get(get_health))
        .route("/api/v1/pki/ca", get(get_pki_ca));

    let shared_auth_routes = Router::new()
        .route("/api/v1/auth/login", post(post_auth_login))
        .route("/api/v1/auth/refresh", post(post_auth_refresh))
        .route("/api/v1/auth/logout", post(post_auth_logout))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES));

    let client_auth_routes = Router::new()
        .route("/api/v1/auth/config", get(get_auth_config))
        .route("/api/v1/auth/register", post(post_auth_register))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES));

    let register_route = Router::new()
        .route("/api/v1/devices/register", post(post_register_device))
        .layer(DefaultBodyLimit::max(MAX_REGISTER_BODY_BYTES));

    let restricted_user_routes = Router::new()
        .route("/api/v1/me", get(get_me))
        .route("/api/v1/auth/change-password", post(post_change_password))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_user_auth_allow_pwd_change,
        ));

    let full_user_routes = Router::new()
        .route("/api/v1/me/devices", get(get_my_devices))
        .route("/api/v1/me/devices/bind", post(post_bind_my_device))
        .route(
            "/api/v1/me/devices/{id}",
            patch(patch_my_device).delete(delete_my_device),
        )
        .route("/api/v1/certs/issue", post(post_issue_cert))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_user_auth_full,
        ));

    let admin_routes = Router::new()
        .route(
            "/api/v1/admin/settings",
            get(get_admin_settings).patch(patch_admin_settings),
        )
        .route(
            "/api/v1/admin/users",
            get(get_admin_users).post(post_admin_user),
        )
        .route(
            "/api/v1/admin/users/{id}",
            patch(patch_admin_user).delete(delete_admin_user),
        )
        .route("/api/v1/stats", get(get_stats))
        .route("/api/v1/devices", get(get_devices))
        .route("/api/v1/sessions", get(get_sessions))
        .route("/api/v1/sessions/{id}", delete(delete_session))
        .route("/api/v1/devices/{id}", delete(delete_device))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_admin_auth,
        ));

    let api_fallback = Router::new().route("/api/{*rest}", axum::routing::any(api_not_found));

    let mut app = common_public
        .merge(shared_auth_routes)
        .merge(restricted_user_routes);

    match mode {
        RouterMode::Combined => {
            app = app
                .merge(client_auth_routes)
                .merge(register_route)
                .merge(full_user_routes)
                .merge(admin_routes);
        }
        RouterMode::ClientApiOnly => {
            app = app
                .merge(client_auth_routes)
                .merge(register_route)
                .merge(full_user_routes);
        }
        RouterMode::WebAdminOnly => {
            app = app
                .merge(admin_routes)
                // Override `/api/v1/devices/{id}` (DELETE) so `/api/v1/devices/register` yields JSON 404 instead of empty 405.
                .route(
                    "/api/v1/devices/register",
                    axum::routing::any(api_not_found),
                );
        }
    }

    app = app.merge(api_fallback);

    if matches!(mode, RouterMode::Combined | RouterMode::WebAdminOnly) {
        if let Some(ref web_dir) = state.web_dir {
            let index_file = web_dir.join("index.html");
            let serve_dir = ServeDir::new(web_dir).fallback(ServeFile::new(index_file));
            app = app.fallback_service(serve_dir);
        }
    }

    app.layer(cors_layer)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn api_not_found() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        err_code::NOT_FOUND,
        "API route not found",
    )
}

/// Serve `app` over TLS (`tokio_rustls::TlsAcceptor`) with `ConnectInfo<SocketAddr>`
/// injected into request extensions and coordinated graceful shutdown.
pub async fn serve_https(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    app: Router,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    let builder = AutoHttpBuilder::new(TokioExecutor::new());

    loop {
        if *shutdown.borrow_and_update() {
            return Ok(());
        }

        let accepted = tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow_and_update() {
                    return Ok(());
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp_stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => {
                warn!(error = %err, "HTTPS accept error; backing off 50ms");
                tokio::select! {
                    biased;
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow_and_update() {
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };

        let spawn_https_conn =
            |tcp_stream: tokio::net::TcpStream,
             peer_addr: SocketAddr,
             mut conn_shutdown: watch::Receiver<bool>| {
                crate::net::configure_tcp_keepalive_and_nodelay(
                    &tcp_stream,
                    peer_addr,
                    crate::net::HTTPS_TCP_KEEPALIVE_TIME,
                    crate::net::HTTPS_TCP_KEEPALIVE_INTERVAL,
                    crate::net::HTTPS_TCP_KEEPALIVE_RETRIES,
                    "https",
                );
                let acceptor = acceptor.clone();
                let builder = builder.clone();
                let app = app.clone();

                tokio::spawn(async move {
                    let tls_res =
                        tokio::time::timeout(HTTPS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream))
                            .await;
                    let tls_stream = match tls_res {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            debug!(%peer_addr, error = %err, "HTTPS TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            debug!(%peer_addr, "HTTPS TLS handshake timed out");
                            return;
                        }
                    };

                    let svc = TowerToHyperService::new(app.map_request(
                        move |mut req: hyper::Request<hyper::body::Incoming>| {
                            req.extensions_mut().insert(ConnectInfo(peer_addr));
                            req
                        },
                    ));
                    let io = TokioIo::new(tls_stream);
                    let conn = builder.serve_connection_with_upgrades(io, svc);
                    tokio::pin!(conn);

                    tokio::select! {
                        res = conn.as_mut() => {
                            if let Err(err) = res {
                                debug!(%peer_addr, error = %err, "HTTPS connection ended with error");
                            }
                        }
                        _ = async {
                            if *conn_shutdown.borrow_and_update() {
                                return;
                            }
                            while conn_shutdown.changed().await.is_ok() {
                                if *conn_shutdown.borrow_and_update() {
                                    break;
                                }
                            }
                        } => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_secs(2), conn).await;
                        }
                    }
                });
            };

        spawn_https_conn(tcp_stream, peer_addr, shutdown.clone());

        for _ in 1..crate::net::ACCEPT_BURST_CAP {
            if shutdown.has_changed().is_err() || *shutdown.borrow_and_update() {
                return Ok(());
            }
            let next = std::future::poll_fn(|cx| match listener.poll_accept(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            match next {
                Some(Ok((s2, p2))) => spawn_https_conn(s2, p2, shutdown.clone()),
                Some(Err(err))
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::Interrupted
                    ) => {}
                Some(Err(err)) => {
                    warn!(error = %err, "HTTPS accept error; backing off 50ms");
                    tokio::select! {
                        biased;
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow_and_update() {
                                return Ok(());
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                    break;
                }
                None => break,
            }
        }
    }
}

async fn get_health(State(state): State<AppState>) -> impl IntoResponse {
    let pg_ok = match state.device_store.health_check().await {
        Ok(()) => true,
        Err(err) => {
            warn!(error = %err, "postgres health check failed");
            false
        }
    };
    let eph_ok = match state.ephemeral.health_check().await {
        Ok(()) => true,
        Err(err) => {
            warn!(error = %err, "ephemeral store health check failed");
            false
        }
    };
    let allow_registration = state
        .settings_cache
        .get_allow_registration()
        .await
        .unwrap_or(false);

    let healthy = pg_ok && eph_ok;
    let status_code = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let backend_name = state.ephemeral.backend_name().to_string();

    (
        status_code,
        Json(HealthResponse {
            status: if healthy { "ok" } else { "degraded" }.to_string(),
            postgres: if pg_ok { "ok" } else { "error" }.to_string(),
            ephemeral_backend: backend_name.clone(),
            cache_backend: backend_name,
            relay_engine: state.relay_server.engine().to_string(),
            tls_enabled: state.tls_enabled,
            ca_fingerprint_sha256: state.pki_authority.ca_fingerprint_sha256().to_string(),
            allow_registration,
            uptime_sec: state.started_at.elapsed().as_secs(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            udp_probe_alt_ip_addr: state.endpoints.udp_probe_alt_ip_addr.clone(),
        }),
    )
}

async fn get_pki_ca(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(PkiCaResponse {
            ca_cert_pem: state.pki_authority.ca_cert_pem().to_string(),
            ca_fingerprint_sha256: state.pki_authority.ca_fingerprint_sha256().to_string(),
            auth_pubkey_hex: state.auth_authority.public_key_hex(),
        }),
    )
}

async fn get_auth_config(State(state): State<AppState>) -> Response {
    match state.settings_cache.get_allow_registration().await {
        Ok(allow_registration) => (
            StatusCode::OK,
            Json(AuthConfigResponse { allow_registration }),
        )
            .into_response(),
        Err(err) => map_store_error(err, "get_auth_config"),
    }
}

pub(super) fn client_ip_from_headers_and_ext(
    req_ip: Option<&ConnectInfo<SocketAddr>>,
) -> Option<IpAddr> {
    req_ip.map(|c| c.0.ip())
}
