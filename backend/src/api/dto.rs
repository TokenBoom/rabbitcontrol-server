use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::relay::RelaySessionInfo;
use crate::signal::ActiveControllerSummary;
use crate::store::{deserialize_null_default, DeviceRecord, UserRecord};

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub postgres: String,
    pub ephemeral_backend: String,
    pub cache_backend: String,
    pub relay_engine: String,
    pub tls_enabled: bool,
    pub ca_fingerprint_sha256: String,
    pub allow_registration: bool,
    pub uptime_sec: u64,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_alt_ip_addr: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PkiCaResponse {
    pub ca_cert_pem: String,
    pub ca_fingerprint_sha256: String,
    pub auth_pubkey_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthConfigResponse {
    pub allow_registration: bool,
}

#[derive(Debug, Deserialize)]
pub struct AuthRegisterRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub device_key: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub cpu_model: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub total_memory_mb: Option<u64>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub gpu_model: Option<String>,
    #[serde(default, alias = "group")]
    pub device_group: Option<String>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub client_info: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthLoginRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub device_key: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub cpu_model: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub total_memory_mb: Option<u64>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub gpu_model: Option<String>,
    #[serde(default, alias = "group")]
    pub device_group: Option<String>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub client_info: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthRefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct AuthLogoutRequest {
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicUserView {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub must_change_password: bool,
    pub token_version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

impl From<UserRecord> for PublicUserView {
    fn from(u: UserRecord) -> Self {
        Self {
            id: u.id,
            email: u.email,
            display_name: u.display_name,
            role: u.role,
            status: u.status,
            must_change_password: u.must_change_password,
            token_version: u.token_version,
            created_at: u.created_at,
            updated_at: u.updated_at,
            last_login_at: u.last_login_at,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_sec: u64,
    pub user: PublicUserView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshTokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_sec: u64,
    pub user: PublicUserView,
}

#[derive(Debug, Deserialize)]
pub struct BindDeviceRequest {
    #[serde(default)]
    pub device_id: Option<String>,
    pub device_key: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub cpu_model: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub total_memory_mb: Option<u64>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub gpu_model: Option<String>,
    #[serde(default, alias = "group")]
    pub device_group: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct UpdateMyDeviceRequest {
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub allow_remote_assist: Option<bool>,
    #[serde(default)]
    pub allow_remote_control: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MyDeviceView {
    pub device_id: String,
    pub formatted_id: String,
    pub hostname: String,
    pub os: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cpu_model: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mac_address: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub total_memory_mb: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub os_version: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub gpu_model: String,
    pub device_group: String,
    pub alias: String,
    pub allow_remote_assist: bool,
    #[serde(default = "default_true")]
    pub allow_remote_control: bool,
    #[serde(default)]
    pub wol_capable: bool,
    #[serde(default)]
    pub wol_reachable: bool,
    #[serde(default)]
    pub wol_reachability_reason: String,
    #[serde(default)]
    pub power_control_capable: bool,
    pub disabled: bool,
    pub online: bool,
    pub in_session: bool,
    #[serde(default)]
    pub active_controllers: Vec<ActiveControllerSummary>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_udp_addr: Option<String>,
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub last_lan_addrs: Vec<String>,
    pub bound_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MyDevicesResponse {
    pub devices: Vec<MyDeviceView>,
    pub total: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceBindingResponse {
    pub device: DeviceRecord,
}

#[derive(Debug, Deserialize)]
pub struct IssueCertRequest {
    pub device_id: String,
    #[serde(alias = "csr")]
    pub csr_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IssueCertResponse {
    pub serial_hex: String,
    pub user_id: Uuid,
    pub device_id: String,
    pub fingerprint_sha256: String,
    pub cert_pem: String,
    pub ca_cert_pem: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminSettingsResponse {
    pub allow_registration: bool,
    pub cache_backend: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminSettingsRequest {
    pub allow_registration: bool,
}

#[derive(Debug, Deserialize)]
pub struct AdminUsersQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminUserView {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub must_change_password: bool,
    pub token_version: i64,
    pub device_count: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminUsersResponse {
    pub users: Vec<AdminUserView>,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Deserialize)]
pub struct CreateAdminUserRequest {
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub must_change_password: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminUserRequest {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub reset_password: Option<String>,
    #[serde(default)]
    pub must_change_password: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminUserMutationResponse {
    pub user: AdminUserView,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub device_id: String,
    pub formatted_id: String,
    pub device_key: String,
    pub hostname: String,
    pub os: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cpu_model: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mac_address: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub total_memory_mb: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub os_version: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub gpu_model: String,
    pub device_group: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub signal_tcp_addr: String,
    pub udp_probe_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_alt_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_alt_ip_addr: Option<String>,
    pub tcp_relay_addr: String,
    pub relay_addr: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StatsResponse {
    pub online_count: usize,
    pub registered_count: u64,
    pub active_relay_sessions: usize,
    pub total_relay_sessions: u64,
    pub total_relay_bytes: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub punch_coord_count: u64,
    pub ephemeral_backend: String,
    pub relay_engine: String,
    pub uptime_sec: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_probe_alt_ip_addr: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DevicesQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceView {
    pub device_id: String,
    pub formatted_id: String,
    pub hostname: String,
    pub os: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cpu_model: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mac_address: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub total_memory_mb: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub os_version: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub gpu_model: String,
    pub device_group: String,
    #[serde(default)]
    pub alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    #[serde(default)]
    pub allow_remote_assist: bool,
    #[serde(default = "default_true")]
    pub allow_remote_control: bool,
    #[serde(default)]
    pub wol_capable: bool,
    pub disabled: bool,
    pub online: bool,
    pub in_session: bool,
    #[serde(default)]
    pub active_controllers: Vec<ActiveControllerSummary>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_udp_addr: Option<String>,
    pub lan_addrs: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DevicesResponse {
    pub devices: Vec<DeviceView>,
    pub total: usize,
    #[serde(default)]
    pub total_count: usize,
    #[serde(default)]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionsResponse {
    pub sessions: Vec<RelaySessionInfo>,
    pub total: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KickSessionResponse {
    pub status: String,
    pub session_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DisableDeviceResponse {
    pub status: String,
    pub device_id: String,
    pub kicked_signal: bool,
    pub kicked_sessions: usize,
}
