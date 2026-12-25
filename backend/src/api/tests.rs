use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use chrono::Utc;
use tower::ServiceExt;

use crate::auth::{AuthAuthority, ACCESS_TOKEN_TTL};
use crate::ephemeral::{MemoryEphemeralStore, SettingsCache};
use crate::generated::error_codes::{self, wire as err_code};
use crate::pki::PkiAuthority;
use crate::relay::{RelayConfig, RelayServer};
use crate::signal::{SignalConfig, SignalHub};
use crate::store::{
    CreateSessionInput, CreateUserInput, DeviceStore, MemoryDeviceStore, RegisterInput, StoreError,
    UserStore, ROLE_ADMIN, STATUS_ACTIVE,
};

use super::dto::{
    DevicesResponse, HealthResponse, MyDevicesResponse, RegisterResponse, StatsResponse,
};
use super::handlers_admin_devices::DeviceStatusFilter;
use super::middleware::unauthorized_response;
use super::router::router;
use super::state::{
    build_cors_layer, constant_time_eq, map_store_error, AdvertisedEndpoints, AppState,
    AuthRateLimiter,
};

#[test]
fn constant_time_eq_checks_exact_bytes_and_lengths() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
    assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
    assert!(!constant_time_eq(b"secret-token", b"secret-token-123"));
    assert!(!constant_time_eq(b"secret-token-123", b"secret-token"));
    assert!(!constant_time_eq(b"", b"a"));
}

#[test]
fn device_status_filter_parses_and_rejects_invalid() {
    assert_eq!(DeviceStatusFilter::parse(None), Ok(DeviceStatusFilter::All));
    assert_eq!(
        DeviceStatusFilter::parse(Some("")),
        Ok(DeviceStatusFilter::All)
    );
    assert_eq!(
        DeviceStatusFilter::parse(Some(" ALL ")),
        Ok(DeviceStatusFilter::All)
    );
    assert_eq!(
        DeviceStatusFilter::parse(Some("online")),
        Ok(DeviceStatusFilter::Online)
    );
    assert_eq!(
        DeviceStatusFilter::parse(Some("OFFLINE")),
        Ok(DeviceStatusFilter::Offline)
    );
    assert_eq!(
        DeviceStatusFilter::parse(Some("in_session")),
        Ok(DeviceStatusFilter::InSession)
    );
    assert!(DeviceStatusFilter::parse(Some("bogus")).is_err());
}

#[test]
fn build_cors_layer_validates_origins() {
    assert!(build_cors_layer(&[]).is_ok());
    assert!(build_cors_layer(&["*".to_string()]).is_ok());
    assert!(build_cors_layer(&["https://admin.example.com".to_string()]).is_ok());
    assert!(build_cors_layer(&["bad\norigin".to_string()]).is_err());
}

#[test]
fn all_rest_emitted_wire_codes_exist_in_spec() {
    // Every wire error code and kick reason emitted by api.rs, paired with its
    // expected legacy snake_case wire string to guarantee 100% wire compatibility.
    let emitted: &[(&str, &str)] = &[
        (err_code::ACCOUNT_DISABLED, "account_disabled"),
        (err_code::ACCOUNT_UPDATED, "account_updated"),
        (err_code::CACHE_UNAVAILABLE, "cache_unavailable"),
        (err_code::CONFLICT, "conflict"),
        (err_code::DATABASE_ERROR, "database_error"),
        (err_code::DEVICE_DISABLED, "device_disabled"),
        (err_code::DEVICE_NOT_FOUND, "device_not_found"),
        (err_code::DEVICE_NOT_OWNED, "device_not_owned"),
        (
            err_code::DEVICE_REBOUND_TO_ANOTHER_USER,
            "device_rebound_to_another_user",
        ),
        (err_code::DEVICE_UNBOUND, "device_unbound"),
        (err_code::DISABLED_BY_ADMIN, "disabled_by_admin"),
        (err_code::FORBIDDEN, "forbidden"),
        (err_code::INTERNAL_ERROR, "internal_error"),
        (err_code::INVALID_BODY, "invalid_body"),
        (err_code::INVALID_CREDENTIALS, "invalid_credentials"),
        (err_code::INVALID_CSR, "invalid_csr"),
        (
            err_code::INVALID_CURRENT_PASSWORD,
            "invalid_current_password",
        ),
        (err_code::INVALID_DEVICE_KEY, "invalid_device_key"),
        (err_code::INVALID_INPUT, "invalid_input"),
        (err_code::INVALID_JSON, "invalid_json"),
        (err_code::INVALID_JSON_DATA, "invalid_json_data"),
        (err_code::INVALID_JSON_SYNTAX, "invalid_json_syntax"),
        (err_code::INVALID_REFRESH_TOKEN, "invalid_refresh_token"),
        (err_code::INVALID_STATUS, "invalid_status"),
        (
            err_code::MISSING_JSON_CONTENT_TYPE,
            "missing_json_content_type",
        ),
        (err_code::NOT_FOUND, "not_found"),
        (
            err_code::PASSWORD_CHANGE_REQUIRED,
            "password_change_required",
        ),
        (err_code::PASSWORD_CHANGED, "password_changed"),
        (err_code::PAYLOAD_TOO_LARGE, "payload_too_large"),
        (err_code::PKI_ERROR, "pki_error"),
        (err_code::RATE_LIMITED, "rate_limited"),
        (err_code::REGISTRATION_DISABLED, "registration_disabled"),
        (err_code::SESSION_NOT_FOUND, "session_not_found"),
        (err_code::TOKEN_EXPIRED, "token_expired"),
        (err_code::TOKEN_REUSE_DETECTED, "token_reuse_detected"),
        (err_code::TOKEN_REVOKED, "token_revoked"),
        (err_code::UNAUTHORIZED, "unauthorized"),
        (err_code::USER_DELETED, "user_deleted"),
        (err_code::USER_LOGOUT, "user_logout"),
        (err_code::USER_NOT_FOUND, "user_not_found"),
    ];

    for &(constant, expected_wire) in emitted {
        assert_eq!(
            constant, expected_wire,
            "wire code drift for {expected_wire}"
        );
        assert!(
            error_codes::WIRE_ALIAS_MAP
                .iter()
                .any(|&(alias, _)| alias == constant),
            "REST wire code {constant} missing from WIRE_ALIAS_MAP"
        );
        assert!(
            error_codes::canonical_for_wire(constant).is_some(),
            "REST wire code {constant} failed canonical_for_wire lookup"
        );
    }
}

#[tokio::test]
async fn rest_error_response_json_and_status_backward_compatible() {
    let cases: Vec<(Response, StatusCode, &str)> = vec![
        (
            map_store_error(StoreError::InvalidInput("bad field".into()), "test"),
            StatusCode::BAD_REQUEST,
            "invalid_input",
        ),
        (
            map_store_error(StoreError::Conflict("duplicate".into()), "test"),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            map_store_error(StoreError::NotFound("missing".into()), "test"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            map_store_error(StoreError::Forbidden("denied".into()), "test"),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            map_store_error(StoreError::Unauthorized("unauth".into()), "test"),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
        (
            map_store_error(StoreError::DeviceDisabled("123456789".into()), "test"),
            StatusCode::FORBIDDEN,
            "device_disabled",
        ),
        (
            map_store_error(StoreError::Cache("redis down".into()), "test"),
            StatusCode::SERVICE_UNAVAILABLE,
            "cache_unavailable",
        ),
        (
            map_store_error(StoreError::IdAllocationExhausted, "test"),
            StatusCode::INTERNAL_SERVER_ERROR,
            "database_error",
        ),
        (
            unauthorized_response(err_code::TOKEN_EXPIRED, "access token expired"),
            StatusCode::UNAUTHORIZED,
            "token_expired",
        ),
    ];

    for (resp, expected_status, expected_code) in cases {
        assert_eq!(resp.status(), expected_status);
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["error"], expected_code);
        assert!(parsed["message"].is_string());
    }
}

#[tokio::test]
async fn devices_endpoints_expose_wol_capable_without_leaking_mac_addr() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let pki_authority = Arc::new(PkiAuthority::load_or_create(store.as_ref()).await.unwrap());
    let settings_cache = Arc::new(SettingsCache::new(store.clone(), ephemeral.clone()));
    let signal_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));
    let relay_server = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    let user = store
        .create_user(CreateUserInput {
            email: "wol-api@example.com".into(),
            display_name: "WoL API User".into(),
            password_hash: "hash".into(),
            role: ROLE_ADMIN.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let sess = store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: None,
            family_id: None,
            token_hash: format!("{:064x}", user.id.as_u128()),
            expires_at: Utc::now() + chrono::Duration::hours(24),
            client_info: "test".into(),
        })
        .await
        .unwrap();
    let jwt = auth_authority
        .issue_access_token_for_user(&user, sess.id, None, ACCESS_TOKEN_TTL)
        .unwrap();

    let dev_enabled = store
        .register_or_get(RegisterInput {
            device_key: "dk-api-wol-on".into(),
            hostname: "wol-on".into(),
            os: "macos".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&dev_enabled.device_id, user.id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &dev_enabled.device_id,
            Some(user.id),
            Some("AA:BB:CC:DD:EE:FF"),
            Some(true),
            None,
            None,
        )
        .await
        .unwrap();

    let dev_disabled = store
        .register_or_get(RegisterInput {
            device_key: "dk-api-wol-off".into(),
            hostname: "wol-off".into(),
            os: "macos".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&dev_disabled.device_id, user.id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &dev_disabled.device_id,
            Some(user.id),
            Some("02:11:22:33:44:55"),
            Some(false),
            None,
            None,
        )
        .await
        .unwrap();

    let state = AppState {
        device_store: store.clone(),
        auth_store: store,
        ephemeral,
        auth_authority,
        pki_authority,
        settings_cache,
        signal_hub,
        relay_server,
        endpoints: AdvertisedEndpoints {
            signal_tcp_addr: "127.0.0.1:21116".into(),
            udp_probe_addr: "127.0.0.1:21116".into(),
            udp_probe_alt_addr: None,
            udp_probe_alt_ip_addr: None,
            tcp_relay_addr: "127.0.0.1:21117".into(),
        },
        started_at: Instant::now(),
        admin_token: None,
        cors_origins: Vec::new(),
        tls_enabled: false,
        web_dir: None,
        auth_rate_limiter: Arc::new(AuthRateLimiter::default()),
        allow_unauthenticated_legacy_admin: false,
    };
    let app = router(state);

    // 1. Admin GET /api/v1/devices
    let req_admin = Request::builder()
        .uri("/api/v1/devices")
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp_admin = app.clone().oneshot(req_admin).await.unwrap();
    assert_eq!(resp_admin.status(), StatusCode::OK);
    let body_admin = axum::body::to_bytes(resp_admin.into_body(), 64 * 1024)
        .await
        .unwrap();
    let raw_admin = std::str::from_utf8(&body_admin).unwrap();
    assert!(
        !raw_admin.contains("\"mac_addr\":"),
        "raw admin JSON must not expose internal mac_addr key"
    );
    let parsed_admin: DevicesResponse = serde_json::from_slice(&body_admin).unwrap();
    let on_view = parsed_admin
        .devices
        .iter()
        .find(|d| d.device_id == dev_enabled.device_id)
        .unwrap();
    let off_view = parsed_admin
        .devices
        .iter()
        .find(|d| d.device_id == dev_disabled.device_id)
        .unwrap();
    assert!(on_view.wol_capable);
    assert_eq!(on_view.mac_address, "aa:bb:cc:dd:ee:ff");
    assert!(!off_view.wol_capable);
    assert_eq!(off_view.mac_address, "02:11:22:33:44:55");

    // 2. Owner GET /api/v1/me/devices
    let req_me = Request::builder()
        .uri("/api/v1/me/devices")
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp_me = app.oneshot(req_me).await.unwrap();
    assert_eq!(resp_me.status(), StatusCode::OK);
    let body_me = axum::body::to_bytes(resp_me.into_body(), 64 * 1024)
        .await
        .unwrap();
    let raw_me = std::str::from_utf8(&body_me).unwrap();
    assert!(
        !raw_me.contains("\"mac_addr\":"),
        "raw /me/devices JSON must not expose internal mac_addr key"
    );
    let parsed_me: MyDevicesResponse = serde_json::from_slice(&body_me).unwrap();
    let on_me = parsed_me
        .devices
        .iter()
        .find(|d| d.device_id == dev_enabled.device_id)
        .unwrap();
    let off_me = parsed_me
        .devices
        .iter()
        .find(|d| d.device_id == dev_disabled.device_id)
        .unwrap();
    assert!(on_me.wol_capable);
    assert_eq!(on_me.mac_address, "aa:bb:cc:dd:ee:ff");
    assert!(!off_me.wol_capable);
    assert_eq!(off_me.mac_address, "02:11:22:33:44:55");
}

#[tokio::test]
async fn health_register_and_stats_expose_udp_probe_alt_ip_addr() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let pki_authority = Arc::new(PkiAuthority::load_or_create(store.as_ref()).await.unwrap());
    let settings_cache = Arc::new(SettingsCache::new(store.clone(), ephemeral.clone()));
    let signal_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));
    let relay_server = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    let admin = store
        .create_user(CreateUserInput {
            email: "admin-alt-ip@example.com".into(),
            display_name: "Admin".into(),
            password_hash: "hash".into(),
            role: ROLE_ADMIN.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let sess = store
        .create_user_session(CreateSessionInput {
            user_id: admin.id,
            device_id: None,
            family_id: None,
            token_hash: format!("{:064x}", admin.id.as_u128()),
            expires_at: Utc::now() + chrono::Duration::hours(24),
            client_info: "test".into(),
        })
        .await
        .unwrap();
    let jwt = auth_authority
        .issue_access_token_for_user(&admin, sess.id, None, ACCESS_TOKEN_TTL)
        .unwrap();

    let state = AppState {
        device_store: store.clone(),
        auth_store: store,
        ephemeral,
        auth_authority,
        pki_authority,
        settings_cache,
        signal_hub,
        relay_server,
        endpoints: AdvertisedEndpoints {
            signal_tcp_addr: "198.51.100.1:21116".into(),
            udp_probe_addr: "198.51.100.1:21116".into(),
            udp_probe_alt_addr: Some("198.51.100.1:21119".into()),
            udp_probe_alt_ip_addr: Some("198.51.100.2:21116".into()),
            tcp_relay_addr: "198.51.100.1:21117".into(),
        },
        started_at: Instant::now(),
        admin_token: None,
        cors_origins: Vec::new(),
        tls_enabled: false,
        web_dir: None,
        auth_rate_limiter: Arc::new(AuthRateLimiter::default()),
        allow_unauthenticated_legacy_admin: false,
    };
    let app = router(state);

    // 1. /api/v1/health
    let resp_health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_health.status(), StatusCode::OK);
    let body_health = axum::body::to_bytes(resp_health.into_body(), 64 * 1024)
        .await
        .unwrap();
    let health: HealthResponse = serde_json::from_slice(&body_health).unwrap();
    assert_eq!(
        health.udp_probe_alt_ip_addr.as_deref(),
        Some("198.51.100.2:21116")
    );

    // 2. POST /api/v1/devices/register
    let resp_reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"device_key":"ed25519:alt-ip-reg","hostname":"mac","os":"macos"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reg.status(), StatusCode::OK);
    let body_reg = axum::body::to_bytes(resp_reg.into_body(), 64 * 1024)
        .await
        .unwrap();
    let reg: RegisterResponse = serde_json::from_slice(&body_reg).unwrap();
    assert_eq!(
        reg.udp_probe_alt_ip_addr.as_deref(),
        Some("198.51.100.2:21116")
    );

    // 3. GET /api/v1/stats
    let resp_stats = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/stats")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_stats.status(), StatusCode::OK);
    let body_stats = axum::body::to_bytes(resp_stats.into_body(), 64 * 1024)
        .await
        .unwrap();
    let stats: StatsResponse = serde_json::from_slice(&body_stats).unwrap();
    assert_eq!(
        stats.udp_probe_alt_ip_addr.as_deref(),
        Some("198.51.100.2:21116")
    );
}

#[tokio::test]
async fn devices_hardware_metadata_roundtrip_across_register_bind_and_views() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let pki_authority = Arc::new(PkiAuthority::load_or_create(store.as_ref()).await.unwrap());
    let settings_cache = Arc::new(SettingsCache::new(store.clone(), ephemeral.clone()));
    let signal_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));
    let relay_server = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    let admin = store
        .create_user(CreateUserInput {
            email: "hw-admin@example.com".into(),
            display_name: "HW Admin".into(),
            password_hash: "hash".into(),
            role: ROLE_ADMIN.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let sess = store
        .create_user_session(CreateSessionInput {
            user_id: admin.id,
            device_id: None,
            family_id: None,
            token_hash: format!("{:064x}", admin.id.as_u128()),
            expires_at: Utc::now() + chrono::Duration::hours(24),
            client_info: "test".into(),
        })
        .await
        .unwrap();
    let jwt = auth_authority
        .issue_access_token_for_user(&admin, sess.id, None, ACCESS_TOKEN_TTL)
        .unwrap();

    let state = AppState {
        device_store: store.clone(),
        auth_store: store,
        ephemeral,
        auth_authority,
        pki_authority,
        settings_cache,
        signal_hub,
        relay_server,
        endpoints: AdvertisedEndpoints {
            signal_tcp_addr: "127.0.0.1:21116".into(),
            udp_probe_addr: "127.0.0.1:21116".into(),
            udp_probe_alt_addr: None,
            udp_probe_alt_ip_addr: None,
            tcp_relay_addr: "127.0.0.1:21117".into(),
        },
        started_at: Instant::now(),
        admin_token: None,
        cors_origins: Vec::new(),
        tls_enabled: false,
        web_dir: None,
        auth_rate_limiter: Arc::new(AuthRateLimiter::default()),
        allow_unauthenticated_legacy_admin: false,
    };
    let app = router(state);

    // 1. Register via POST /api/v1/devices/register with full hardware metadata
    let resp_reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{
                            "device_key": "ed25519:hw-api-1",
                            "hostname": "workstation",
                            "os": "macos",
                            "app_version": "0.2.0",
                            "arch": "arm64",
                            "cpu_model": "Apple M3 Max",
                            "mac_address": "AA-BB-CC-11-22-33",
                            "total_memory_mb": 65536,
                            "os_version": "macOS 15.1",
                            "gpu_model": "Apple M3 Max"
                        }"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reg.status(), StatusCode::OK);
    let reg_bytes = axum::body::to_bytes(resp_reg.into_body(), 64 * 1024)
        .await
        .unwrap();
    let reg: RegisterResponse = serde_json::from_slice(&reg_bytes).unwrap();
    assert_eq!(reg.cpu_model, "Apple M3 Max");
    assert_eq!(reg.mac_address, "aa:bb:cc:11:22:33");
    assert_eq!(reg.total_memory_mb, 65536);
    assert_eq!(reg.os_version, "macOS 15.1");
    assert_eq!(reg.gpu_model, "Apple M3 Max");

    // 2. Bind via POST /api/v1/me/devices/bind with partial update (new os_version, omitted others)
    let resp_bind = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/me/devices/bind")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{
                            "device_key": "ed25519:hw-api-1",
                            "os_version": "macOS 15.2"
                        }"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bind.status(), StatusCode::OK);

    // 3. Verify GET /api/v1/me/devices and GET /api/v1/devices both expose hardware metadata
    let resp_me = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/me/devices")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_me.status(), StatusCode::OK);
    let me_bytes = axum::body::to_bytes(resp_me.into_body(), 64 * 1024)
        .await
        .unwrap();
    let me: MyDevicesResponse = serde_json::from_slice(&me_bytes).unwrap();
    let me_dev = me
        .devices
        .iter()
        .find(|d| d.device_id == reg.device_id)
        .unwrap();
    assert_eq!(me_dev.cpu_model, "Apple M3 Max");
    assert_eq!(me_dev.mac_address, "aa:bb:cc:11:22:33");
    assert_eq!(me_dev.total_memory_mb, 65536);
    assert_eq!(me_dev.os_version, "macOS 15.2");
    assert_eq!(me_dev.gpu_model, "Apple M3 Max");

    let resp_admin = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_admin.status(), StatusCode::OK);
    let admin_bytes = axum::body::to_bytes(resp_admin.into_body(), 64 * 1024)
        .await
        .unwrap();
    let admin_list: DevicesResponse = serde_json::from_slice(&admin_bytes).unwrap();
    let admin_dev = admin_list
        .devices
        .iter()
        .find(|d| d.device_id == reg.device_id)
        .unwrap();
    assert_eq!(admin_dev.cpu_model, "Apple M3 Max");
    assert_eq!(admin_dev.mac_address, "aa:bb:cc:11:22:33");
    assert_eq!(admin_dev.total_memory_mb, 65536);
    assert_eq!(admin_dev.os_version, "macOS 15.2");
    assert_eq!(admin_dev.gpu_model, "Apple M3 Max");
}

#[test]
fn auth_rate_limiter_cleanup_expired_at_reclaims_and_shrinks_without_weakening_active_windows() {
    use std::time::Duration;

    let limiter = AuthRateLimiter::new(2, 2, Duration::from_secs(60));
    let ip: std::net::IpAddr = "198.51.100.10".parse().unwrap();

    // Exhaust the 2-request window for one active IP and email, plus populate 200 distinct keys.
    assert!(limiter.check_ip(Some(ip)));
    assert!(limiter.check_ip(Some(ip)));
    assert!(!limiter.check_ip(Some(ip)));
    assert!(limiter.check_email("active@example.com"));
    assert!(limiter.check_email("active@example.com"));
    assert!(!limiter.check_email("active@example.com"));

    for i in 0..200u16 {
        let scan_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, (i % 250) as u8));
        let _ = limiter.check_ip(Some(scan_ip));
        let _ = limiter.check_email(&format!("scanner-{i}@example.com"));
    }

    // Before the window elapses, nothing is reclaimed and the active limits remain enforced.
    let mid_window = std::time::Instant::now() + Duration::from_secs(10);
    assert_eq!(limiter.cleanup_expired_at(mid_window), 0);
    assert!(!limiter.check_ip(Some(ip)));
    assert!(!limiter.check_email("active@example.com"));

    // Past the window, every expired key is reclaimed and both backing maps shrink to zero.
    let after_window = std::time::Instant::now() + Duration::from_secs(65);
    let reclaimed = limiter.cleanup_expired_at(after_window);
    assert_eq!(reclaimed, 201 + 201);
    assert_eq!(limiter.tracked_capacities(), (0, 0));
}

#[tokio::test]
async fn me_devices_exposes_wol_reachability_last_lan_addrs_power_cap_and_rejects_foreign_device_header(
) {
    use crate::signal::{read_signal_frame, write_signal_frame, SignalMsg};
    use tokio::net::{TcpListener, TcpStream};

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let pki_authority = Arc::new(PkiAuthority::load_or_create(store.as_ref()).await.unwrap());
    let settings_cache = Arc::new(SettingsCache::new(store.clone(), ephemeral.clone()));
    let signal_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));
    let relay_server = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    let alice = store
        .create_user(CreateUserInput {
            email: "alice-reach@example.com".into(),
            display_name: "Alice".into(),
            password_hash: "hash".into(),
            role: crate::store::ROLE_USER.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let alice_sess = store
        .create_user_session(CreateSessionInput {
            user_id: alice.id,
            device_id: None,
            family_id: None,
            token_hash: format!("{:064x}", 11u128),
            expires_at: Utc::now() + chrono::Duration::hours(24),
            client_info: "test".into(),
        })
        .await
        .unwrap();
    let alice_jwt = auth_authority
        .issue_access_token_for_user(&alice, alice_sess.id, None, ACCESS_TOKEN_TTL)
        .unwrap();

    let bob = store
        .create_user(CreateUserInput {
            email: "bob-reach@example.com".into(),
            display_name: "Bob".into(),
            password_hash: "hash".into(),
            role: crate::store::ROLE_USER.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let bob_sess = store
        .create_user_session(CreateSessionInput {
            user_id: bob.id,
            device_id: None,
            family_id: None,
            token_hash: format!("{:064x}", 22u128),
            expires_at: Utc::now() + chrono::Duration::hours(24),
            client_info: "test".into(),
        })
        .await
        .unwrap();
    let bob_jwt = auth_authority
        .issue_access_token_for_user(&bob, bob_sess.id, None, ACCESS_TOKEN_TTL)
        .unwrap();

    // Alice offline WoL target on 192.168.77.20
    let target = store
        .register_or_get(RegisterInput {
            device_key: "dk-reach-target".into(),
            hostname: "Alice-Desktop".into(),
            os: "windows".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&target.device_id, alice.id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &target.device_id,
            Some(alice.id),
            Some("aa:bb:cc:dd:ee:77"),
            Some(true),
            Some(&["192.168.77.20:50000".into(), "8.8.8.8:50000".into()]),
            Some("127.0.0.1"),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sig_addr = listener.local_addr().unwrap();
    let hub_srv = signal_hub.clone();
    let srv_task = tokio::spawn(async move {
        let _ = hub_srv.serve_tcp_signaling_on_listener(listener).await;
    });

    // Bring Alice caller online on same LAN 192.168.77.10 with power_control_capable=true
    let mut alice_conn = TcpStream::connect(sig_addr).await.unwrap();
    write_signal_frame(
        &mut alice_conn,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-reach-caller".into(),
            hostname: "Alice-Laptop".into(),
            os: "macos".into(),
            app_version: "0.2.91".into(),
            arch: "arm64".into(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.77.10:50000".into()],
            access_token: Some(alice_jwt.clone()),
            device_pubkey: None,
            allow_remote_assist: Some(false),
            allow_remote_control: Some(true),
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: Some(true),
        },
    )
    .await
    .unwrap();
    let alice_caller_id = match read_signal_frame(&mut alice_conn).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };
    store
        .bind_device_to_user(&alice_caller_id, alice.id, None, None)
        .await
        .unwrap();

    // Bob's offline target also on 192.168.77.30 (same /24 as Alice's online laptop, different owner)
    let bob_target = store
        .register_or_get(RegisterInput {
            device_key: "dk-bob-target".into(),
            hostname: "Bob-Desktop".into(),
            os: "windows".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&bob_target.device_id, bob.id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &bob_target.device_id,
            Some(bob.id),
            Some("aa:bb:cc:dd:ee:88"),
            Some(true),
            Some(&["192.168.77.30:50000".into()]),
            Some("127.0.0.1"),
        )
        .await
        .unwrap();

    let state = AppState {
        device_store: store.clone(),
        auth_store: store.clone(),
        auth_authority,
        pki_authority,
        settings_cache,
        ephemeral,
        signal_hub: signal_hub.clone(),
        relay_server,
        admin_token: None,
        endpoints: AdvertisedEndpoints {
            signal_tcp_addr: "127.0.0.1:21116".into(),
            udp_probe_addr: "127.0.0.1:21116".into(),
            udp_probe_alt_addr: None,
            udp_probe_alt_ip_addr: None,
            tcp_relay_addr: "127.0.0.1:21117".into(),
        },
        cors_origins: Vec::new(),
        tls_enabled: false,
        web_dir: None,
        started_at: Instant::now(),
        auth_rate_limiter: Arc::new(AuthRateLimiter::default()),
        allow_unauthenticated_legacy_admin: false,
    };
    let app = router(state);

    // 1. Alice sends her own verified X-RC-Device-Id -> target reports wol_reachable=true, reason="self_lan",
    //    last_lan_addrs=["192.168.77.20"], lan_addrs=[], and online laptop reports power_control_capable=true.
    let req_alice = Request::builder()
        .uri("/api/v1/me/devices")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header("x-rc-device-id", &alice_caller_id)
        .body(Body::empty())
        .unwrap();
    let resp_alice = app.clone().oneshot(req_alice).await.unwrap();
    assert_eq!(resp_alice.status(), StatusCode::OK);
    let body_alice = axum::body::to_bytes(resp_alice.into_body(), 64 * 1024)
        .await
        .unwrap();
    let parsed_alice: MyDevicesResponse = serde_json::from_slice(&body_alice).unwrap();
    let target_view = parsed_alice
        .devices
        .iter()
        .find(|d| d.device_id == target.device_id)
        .unwrap();
    assert!(target_view.wol_capable);
    assert!(target_view.wol_reachable);
    assert_eq!(target_view.wol_reachability_reason, "self_lan");
    assert!(
        target_view.lan_addrs.is_empty(),
        "offline lan_addrs preserved empty"
    );
    assert_eq!(
        target_view.last_lan_addrs,
        vec!["192.168.77.20".to_string()]
    );
    assert!(!target_view.power_control_capable);

    let caller_view = parsed_alice
        .devices
        .iter()
        .find(|d| d.device_id == alice_caller_id)
        .unwrap();
    assert!(caller_view.online);
    assert!(caller_view.power_control_capable);
    assert_eq!(caller_view.wol_reachability_reason, "online");

    // 2. Bob tries to spoof Alice's online device_id in X-RC-Device-Id -> MUST NOT leak Alice's peer!
    let req_bob = Request::builder()
        .uri("/api/v1/me/devices")
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .header("x-rc-device-id", &alice_caller_id)
        .body(Body::empty())
        .unwrap();
    let resp_bob = app.oneshot(req_bob).await.unwrap();
    assert_eq!(resp_bob.status(), StatusCode::OK);
    let body_bob = axum::body::to_bytes(resp_bob.into_body(), 64 * 1024)
        .await
        .unwrap();
    let parsed_bob: MyDevicesResponse = serde_json::from_slice(&body_bob).unwrap();
    let bob_view = parsed_bob
        .devices
        .iter()
        .find(|d| d.device_id == bob_target.device_id)
        .unwrap();
    assert!(!bob_view.wol_reachable);
    assert_eq!(bob_view.wol_reachability_reason, "no_relay_peer");

    drop(alice_conn);
    signal_hub.shutdown_all().await;
    let _ = srv_task.await;
}
