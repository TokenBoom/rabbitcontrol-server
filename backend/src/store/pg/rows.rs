use chrono::{DateTime, Utc};
use sqlx::FromRow;
use uuid::Uuid;

use crate::store::types::{
    AuditLogRecord, DeviceCertRecord, DeviceRecord, PkiCaRecord, ServerKeyRecord, UserRecord,
    UserSessionRecord, UserWithDeviceCount,
};
use crate::store::validation::normalize_mac_addr;

pub(super) const DEVICE_COLUMNS: &str =
    "device_id, device_key, hostname, os, app_version, arch, cpu_model, mac_address, \
    total_memory_mb, os_version, gpu_model, device_group, disabled, \
    created_at, last_seen_at, owner_user_id, alias, device_pubkey, allow_remote_assist, \
    allow_remote_control, bound_at, mac_addr, wol_enabled, last_lan_addrs, last_public_ip";

pub(super) const USER_COLUMNS: &str = "id, email, display_name, password_hash, role, status, \
    must_change_password, token_version, created_at, updated_at, last_login_at";

pub(super) const SESSION_COLUMNS: &str =
    "id, user_id, device_id, family_id, token_hash, prev_token_hash, \
    prev_grace_until, rotated_at, expires_at, revoked_at, client_info, created_at";

pub(super) const CERT_COLUMNS: &str =
    "serial_hex, user_id, device_id, fingerprint_sha256, cert_pem, \
    issued_at, expires_at, revoked_at, revoke_reason";

#[derive(Debug, FromRow)]
pub(super) struct DeviceRow {
    device_id: String,
    device_key: String,
    hostname: String,
    os: String,
    app_version: String,
    arch: String,
    cpu_model: String,
    mac_address: String,
    total_memory_mb: i64,
    os_version: String,
    gpu_model: String,
    device_group: String,
    disabled: bool,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    owner_user_id: Option<Uuid>,
    alias: String,
    device_pubkey: String,
    allow_remote_assist: bool,
    allow_remote_control: bool,
    bound_at: Option<DateTime<Utc>>,
    mac_addr: Option<String>,
    wol_enabled: bool,
    last_lan_addrs: String,
    last_public_ip: String,
}

impl From<DeviceRow> for DeviceRecord {
    fn from(row: DeviceRow) -> Self {
        let last_lan_addrs =
            serde_json::from_str::<Vec<String>>(&row.last_lan_addrs).unwrap_or_default();
        let mac_address = normalize_mac_addr(&row.mac_address).unwrap_or(row.mac_address);
        Self {
            device_id: row.device_id.trim().to_string(),
            device_key: row.device_key,
            hostname: row.hostname,
            os: row.os,
            app_version: row.app_version,
            arch: row.arch,
            cpu_model: row.cpu_model,
            mac_address,
            total_memory_mb: u64::try_from(row.total_memory_mb.max(0)).unwrap_or(0),
            os_version: row.os_version,
            gpu_model: row.gpu_model,
            device_group: row.device_group,
            disabled: row.disabled,
            created_at: row.created_at,
            last_seen_at: row.last_seen_at,
            owner_user_id: row.owner_user_id,
            alias: row.alias,
            device_pubkey: row.device_pubkey,
            allow_remote_assist: row.allow_remote_assist,
            allow_remote_control: row.allow_remote_control,
            bound_at: row.bound_at,
            mac_addr: row.mac_addr.and_then(|m| normalize_mac_addr(&m)),
            wol_enabled: row.wol_enabled,
            last_lan_addrs,
            last_public_ip: row.last_public_ip,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct UserRow {
    pub(super) id: Uuid,
    pub(super) email: String,
    pub(super) display_name: String,
    pub(super) password_hash: String,
    pub(super) role: String,
    pub(super) status: String,
    pub(super) must_change_password: bool,
    pub(super) token_version: i64,
    pub(super) created_at: DateTime<Utc>,
    pub(super) updated_at: DateTime<Utc>,
    pub(super) last_login_at: Option<DateTime<Utc>>,
}

impl From<UserRow> for UserRecord {
    fn from(row: UserRow) -> Self {
        Self {
            id: row.id,
            email: row.email,
            display_name: row.display_name,
            password_hash: row.password_hash,
            role: row.role,
            status: row.status,
            must_change_password: row.must_change_password,
            token_version: row.token_version,
            created_at: row.created_at,
            updated_at: row.updated_at,
            last_login_at: row.last_login_at,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct UserWithCountRow {
    id: Uuid,
    email: String,
    display_name: String,
    password_hash: String,
    role: String,
    status: String,
    must_change_password: bool,
    token_version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    last_login_at: Option<DateTime<Utc>>,
    device_count: i64,
}

impl From<UserWithCountRow> for UserWithDeviceCount {
    fn from(row: UserWithCountRow) -> Self {
        Self {
            user: UserRecord {
                id: row.id,
                email: row.email,
                display_name: row.display_name,
                password_hash: row.password_hash,
                role: row.role,
                status: row.status,
                must_change_password: row.must_change_password,
                token_version: row.token_version,
                created_at: row.created_at,
                updated_at: row.updated_at,
                last_login_at: row.last_login_at,
            },
            device_count: row.device_count.max(0) as u64,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct UserSessionRow {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) device_id: Option<String>,
    pub(super) family_id: Uuid,
    pub(super) token_hash: String,
    pub(super) prev_token_hash: Option<String>,
    pub(super) prev_grace_until: Option<DateTime<Utc>>,
    pub(super) rotated_at: DateTime<Utc>,
    pub(super) expires_at: DateTime<Utc>,
    pub(super) revoked_at: Option<DateTime<Utc>>,
    pub(super) client_info: String,
    pub(super) created_at: DateTime<Utc>,
}

impl From<UserSessionRow> for UserSessionRecord {
    fn from(row: UserSessionRow) -> Self {
        Self {
            id: row.id,
            user_id: row.user_id,
            device_id: row.device_id.map(|s| s.trim().to_string()),
            family_id: row.family_id,
            token_hash: row.token_hash.trim().to_string(),
            prev_token_hash: row.prev_token_hash.map(|s| s.trim().to_string()),
            prev_grace_until: row.prev_grace_until,
            rotated_at: row.rotated_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            client_info: row.client_info,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct ServerKeyRow {
    key_name: String,
    algorithm: String,
    private_key_der: Vec<u8>,
    public_key_der: Vec<u8>,
    created_at: DateTime<Utc>,
}

impl From<ServerKeyRow> for ServerKeyRecord {
    fn from(row: ServerKeyRow) -> Self {
        Self {
            key_name: row.key_name,
            algorithm: row.algorithm,
            private_key_der: row.private_key_der,
            public_key_der: row.public_key_der,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct PkiCaRow {
    cert_pem: String,
    key_pem: String,
    fingerprint_sha256: String,
    created_at: DateTime<Utc>,
}

impl From<PkiCaRow> for PkiCaRecord {
    fn from(row: PkiCaRow) -> Self {
        Self {
            cert_pem: row.cert_pem,
            key_pem: row.key_pem,
            fingerprint_sha256: row.fingerprint_sha256.trim().to_string(),
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct DeviceCertRow {
    serial_hex: String,
    user_id: Uuid,
    device_id: String,
    fingerprint_sha256: String,
    cert_pem: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    revoke_reason: Option<String>,
}

impl From<DeviceCertRow> for DeviceCertRecord {
    fn from(row: DeviceCertRow) -> Self {
        Self {
            serial_hex: row.serial_hex.trim().to_ascii_lowercase(),
            user_id: row.user_id,
            device_id: row.device_id.trim().to_string(),
            fingerprint_sha256: row.fingerprint_sha256.trim().to_ascii_lowercase(),
            cert_pem: row.cert_pem,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            revoke_reason: row.revoke_reason,
        }
    }
}

#[derive(Debug, FromRow)]
pub(super) struct AuditLogRow {
    id: i64,
    actor_user_id: Option<Uuid>,
    target_device_id: Option<String>,
    action: String,
    detail_json: serde_json::Value,
    created_at: DateTime<Utc>,
}

impl From<AuditLogRow> for AuditLogRecord {
    fn from(row: AuditLogRow) -> Self {
        Self {
            id: row.id,
            actor_user_id: row.actor_user_id,
            target_device_id: row.target_device_id.map(|s| s.trim().to_string()),
            action: row.action,
            detail_json: row.detail_json,
            created_at: row.created_at,
        }
    }
}
