mod device;
mod pki_settings_audit;
mod user;

use std::collections::HashMap;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::types::{
    AuditLogRecord, DeviceCertRecord, DeviceRecord, PkiCaRecord, RelaySessionLog, ServerKeyRecord,
    UserRecord, UserSessionRecord, SETTING_ALLOW_REGISTRATION,
};

#[derive(Debug)]
struct MemoryState {
    by_id: HashMap<String, DeviceRecord>,
    by_key: HashMap<String, String>,
    relay_logs: Vec<RelaySessionLog>,
    users_by_id: HashMap<Uuid, UserRecord>,
    user_id_by_email: HashMap<String, Uuid>,
    sessions_by_id: HashMap<Uuid, UserSessionRecord>,
    session_by_retired_hash: HashMap<String, Uuid>,
    settings: HashMap<String, serde_json::Value>,
    setting_updated_at: HashMap<String, DateTime<Utc>>,
    server_keys: HashMap<String, ServerKeyRecord>,
    pki_ca: Option<PkiCaRecord>,
    device_certs: HashMap<String, DeviceCertRecord>,
    audit_logs: Vec<AuditLogRecord>,
    next_audit_id: i64,
}

impl Default for MemoryState {
    fn default() -> Self {
        let mut settings = HashMap::new();
        settings.insert(
            SETTING_ALLOW_REGISTRATION.to_string(),
            serde_json::Value::Bool(true),
        );
        let mut setting_updated_at = HashMap::new();
        setting_updated_at.insert(SETTING_ALLOW_REGISTRATION.to_string(), Utc::now());
        Self {
            by_id: HashMap::new(),
            by_key: HashMap::new(),
            relay_logs: Vec::new(),
            users_by_id: HashMap::new(),
            user_id_by_email: HashMap::new(),
            sessions_by_id: HashMap::new(),
            session_by_retired_hash: HashMap::new(),
            settings,
            setting_updated_at,
            server_keys: HashMap::new(),
            pki_ca: None,
            device_certs: HashMap::new(),
            audit_logs: Vec::new(),
            next_audit_id: 1,
        }
    }
}

/// In-memory `AuthStore` (`DeviceStore` + `UserStore` + `SettingsStore` + `PkiStore` + `AuditStore`)
/// for fast offline unit and integration tests without PostgreSQL.
#[derive(Debug, Default)]
pub struct MemoryDeviceStore {
    state: RwLock<MemoryState>,
}

impl MemoryDeviceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn relay_logs(&self) -> Vec<RelaySessionLog> {
        self.state
            .read()
            .expect("MemoryDeviceStore lock poisoned")
            .relay_logs
            .clone()
    }
}
