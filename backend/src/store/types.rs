use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::validation::normalize_mac_addr;

pub const MAX_DEVICE_KEY_LEN: usize = 256;
pub const MAX_HOSTNAME_LEN: usize = 128;
pub const MAX_OS_LEN: usize = 128;
pub const MAX_APP_VERSION_LEN: usize = 32;
pub const MAX_ARCH_LEN: usize = 32;
pub const MAX_CPU_MODEL_LEN: usize = 128;
pub const MAX_MAC_ADDRESS_LEN: usize = 64;
pub const MAX_OS_VERSION_LEN: usize = 128;
pub const MAX_GPU_MODEL_LEN: usize = 128;
pub const MAX_TOTAL_MEMORY_MB: u64 = i64::MAX as u64;
pub const MAX_DEVICE_GROUP_LEN: usize = 64;
pub const MAX_DEVICE_ALIAS_LEN: usize = 128;
pub const MAX_DEVICE_PUBKEY_LEN: usize = 256;
pub const MAX_MAC_ADDR_LEN: usize = 17;
pub const MAX_LAST_LAN_ADDRS: usize = 16;
pub const MAX_LAST_LAN_ADDR_LEN: usize = 64;
pub const MAX_LAST_PUBLIC_IP_LEN: usize = 64;
pub const MAX_EMAIL_LEN: usize = 254;
pub const MAX_DISPLAY_NAME_LEN: usize = 128;
pub const MAX_CLIENT_INFO_LEN: usize = 256;
pub const MAX_REVOKE_REASON_LEN: usize = 256;
pub const MAX_AUDIT_ACTION_LEN: usize = 128;
pub const DEFAULT_LIST_LIMIT: usize = 100;
pub const MAX_LIST_LIMIT: usize = 500;
pub(super) const MAX_ID_GENERATION_ATTEMPTS: usize = 64;

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";
pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_DISABLED: &str = "disabled";
pub const SETTING_ALLOW_REGISTRATION: &str = "allow_registration";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("device {0} is disabled")]
    DeviceDisabled(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("refresh token replay detected for family {family_id}")]
    TokenReplayDetected { family_id: Uuid, user_id: Uuid },
    #[error("failed to allocate unique 9-digit device_id after retries")]
    IdAllocationExhausted,
    #[error("cache error: {0}")]
    Cache(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
}

fn default_true() -> bool {
    true
}

/// Deserialize a field that may be omitted or explicitly `null` in JSON using `T::default()`.
pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// Default `allow_remote_control` value inferred from the device's `os` string.
/// Mobile platforms (`android` / `ios`) default to `false` (require explicit opt-in even for
/// same-account self-control); desktop platforms default to `true`.
pub fn default_allow_remote_control_for_os(os: &str) -> bool {
    let lower = os.to_ascii_lowercase();
    !(lower.contains("android") || lower.contains("ios"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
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
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    #[serde(default)]
    pub owner_user_id: Option<Uuid>,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub device_pubkey: String,
    #[serde(default)]
    pub allow_remote_assist: bool,
    #[serde(default = "default_true")]
    pub allow_remote_control: bool,
    #[serde(default)]
    pub bound_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing)]
    pub mac_addr: Option<String>,
    #[serde(default)]
    pub wol_enabled: bool,
    #[serde(default, skip_serializing)]
    pub last_lan_addrs: Vec<String>,
    #[serde(default, skip_serializing)]
    pub last_public_ip: String,
}

impl DeviceRecord {
    /// Returns `true` when Wake-on-LAN is enabled and a valid unicast MAC address is stored.
    pub fn wol_capable(&self) -> bool {
        self.wol_enabled
            && self
                .mac_addr
                .as_deref()
                .and_then(normalize_mac_addr)
                .is_some()
    }

    /// Returns the display hardware MAC address, falling back to the Wake-on-LAN `mac_addr`
    /// when `mac_address` has not been separately reported.
    pub fn effective_mac_address(&self) -> String {
        if !self.mac_address.is_empty() {
            self.mac_address.clone()
        } else {
            self.mac_addr.clone().unwrap_or_default()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterInput {
    pub device_key: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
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
    #[serde(default, alias = "group")]
    pub device_group: String,
    #[serde(default)]
    pub mac_addr: Option<String>,
    #[serde(default)]
    pub wol_enabled: Option<bool>,
    #[serde(default)]
    pub last_lan_addrs: Option<Vec<String>>,
    #[serde(default)]
    pub last_public_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySessionLog {
    pub session_id: String,
    pub host_id: String,
    pub client_id: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserRecord {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub status: String,
    pub must_change_password: bool,
    pub token_version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserWithDeviceCount {
    pub user: UserRecord,
    pub device_count: u64,
}

#[derive(Debug, Clone)]
pub struct CreateUserInput {
    pub email: String,
    pub display_name: String,
    pub password_hash: String,
    pub role: String,
    pub status: String,
    pub must_change_password: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateUserInput {
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub status: Option<String>,
    pub must_change_password: Option<bool>,
    pub password_hash: Option<String>,
    pub bump_token_version: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserSessionRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: Option<String>,
    pub family_id: Uuid,
    #[serde(skip_serializing)]
    pub token_hash: String,
    #[serde(skip_serializing)]
    pub prev_token_hash: Option<String>,
    pub prev_grace_until: Option<DateTime<Utc>>,
    pub rotated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub client_info: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateSessionInput {
    pub user_id: Uuid,
    pub device_id: Option<String>,
    pub family_id: Option<Uuid>,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub client_info: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKeyRecord {
    pub key_name: String,
    pub algorithm: String,
    pub private_key_der: Vec<u8>,
    pub public_key_der: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiCaRecord {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCertRecord {
    pub serial_hex: String,
    pub user_id: Uuid,
    pub device_id: String,
    pub fingerprint_sha256: String,
    pub cert_pem: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogRecord {
    pub id: i64,
    pub actor_user_id: Option<Uuid>,
    pub target_device_id: Option<String>,
    pub action: String,
    pub detail_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceHardwareUpdate<'a> {
    pub cpu_model: Option<&'a str>,
    pub mac_address: Option<&'a str>,
    pub total_memory_mb: Option<u64>,
    pub os_version: Option<&'a str>,
    pub gpu_model: Option<&'a str>,
}
