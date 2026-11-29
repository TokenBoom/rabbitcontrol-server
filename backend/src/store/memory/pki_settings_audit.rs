use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::MemoryDeviceStore;
use crate::store::traits::{AuditStore, PkiStore, SettingsStore};
use crate::store::types::{
    AuditLogRecord, DeviceCertRecord, PkiCaRecord, ServerKeyRecord, StoreError,
    MAX_AUDIT_ACTION_LEN, MAX_LIST_LIMIT, MAX_REVOKE_REASON_LEN, SETTING_ALLOW_REGISTRATION,
};
use crate::store::validation::{
    is_valid_device_id, normalize_device_id, validate_optional_device_id, validate_sha256_hex,
    validate_text_field,
};

#[async_trait]
impl SettingsStore for MemoryDeviceStore {
    async fn get_setting(&self, key: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.settings.get(key.trim()).cloned())
    }

    async fn get_allow_registration_with_meta(
        &self,
    ) -> Result<(bool, Option<DateTime<Utc>>), StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let ts = guard
            .setting_updated_at
            .get(SETTING_ALLOW_REGISTRATION)
            .copied();
        let allowed = match guard.settings.get(SETTING_ALLOW_REGISTRATION) {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(other) => {
                return Err(StoreError::InvalidInput(format!(
                    "setting '{SETTING_ALLOW_REGISTRATION}' must be a JSON boolean, got {other}"
                )));
            }
            None => true,
        };
        Ok((allowed, ts))
    }

    async fn set_setting(
        &self,
        key: &str,
        value: serde_json::Value,
        _updated_by: Option<Uuid>,
    ) -> Result<(), StoreError> {
        let clean_key = validate_text_field(key, 128, "setting key")?;
        if clean_key.is_empty() {
            return Err(StoreError::InvalidInput(
                "setting key must not be empty".into(),
            ));
        }
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        guard.settings.insert(clean_key.clone(), value);
        guard.setting_updated_at.insert(clean_key, Utc::now());
        Ok(())
    }
}

#[async_trait]
impl PkiStore for MemoryDeviceStore {
    async fn get_server_key(&self, key_name: &str) -> Result<Option<ServerKeyRecord>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.server_keys.get(key_name).cloned())
    }

    async fn put_server_key_if_absent(
        &self,
        key: ServerKeyRecord,
    ) -> Result<ServerKeyRecord, StoreError> {
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let entry = guard.server_keys.entry(key.key_name.clone()).or_insert(key);
        Ok(entry.clone())
    }

    async fn get_pki_ca(&self) -> Result<Option<PkiCaRecord>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.pki_ca.clone())
    }

    async fn put_pki_ca_if_absent(&self, ca: PkiCaRecord) -> Result<PkiCaRecord, StoreError> {
        let fp = validate_sha256_hex(&ca.fingerprint_sha256, "fingerprint_sha256")?;
        let mut ca = ca;
        ca.fingerprint_sha256 = fp;
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(existing) = &guard.pki_ca {
            return Ok(existing.clone());
        }
        guard.pki_ca = Some(ca.clone());
        Ok(ca)
    }

    async fn insert_device_cert(&self, cert: DeviceCertRecord) -> Result<(), StoreError> {
        let norm_did = normalize_device_id(&cert.device_id);
        if !is_valid_device_id(&norm_did) {
            return Err(StoreError::InvalidInput(format!(
                "invalid device_id: {}",
                cert.device_id
            )));
        }
        let serial_hex = cert.serial_hex.trim().to_ascii_lowercase();
        if serial_hex.is_empty() || !serial_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::InvalidInput(
                "serial_hex must be non-empty hex".into(),
            ));
        }
        let fp = validate_sha256_hex(&cert.fingerprint_sha256, "fingerprint_sha256")?;

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if !guard.users_by_id.contains_key(&cert.user_id) {
            return Err(StoreError::NotFound(format!(
                "user {} not found",
                cert.user_id
            )));
        }
        if guard.device_certs.contains_key(&serial_hex) {
            return Err(StoreError::Conflict(format!(
                "certificate serial '{serial_hex}' already exists"
            )));
        }
        let mut normalized = cert;
        normalized.serial_hex = serial_hex.clone();
        normalized.device_id = norm_did;
        normalized.fingerprint_sha256 = fp;
        guard.device_certs.insert(serial_hex, normalized);
        Ok(())
    }

    async fn get_device_cert(
        &self,
        serial_hex: &str,
    ) -> Result<Option<DeviceCertRecord>, StoreError> {
        let norm = serial_hex.trim().to_ascii_lowercase();
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.device_certs.get(&norm).cloned())
    }

    async fn list_device_certs(
        &self,
        user_id: Option<Uuid>,
        device_id: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let norm_did = validate_optional_device_id(device_id)?;
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let mut list: Vec<DeviceCertRecord> = guard
            .device_certs
            .values()
            .filter(|c| user_id.is_none_or(|u| c.user_id == u))
            .filter(|c| norm_did.as_deref().is_none_or(|d| c.device_id == d))
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.issued_at));
        Ok(list)
    }

    async fn revoke_cert_by_serial(
        &self,
        serial_hex: &str,
        reason: Option<&str>,
    ) -> Result<Option<DeviceCertRecord>, StoreError> {
        let norm = serial_hex.trim().to_ascii_lowercase();
        let clean_reason = reason
            .map(|r| validate_text_field(r, MAX_REVOKE_REASON_LEN, "revoke_reason"))
            .transpose()?;
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(cert) = guard.device_certs.get_mut(&norm) {
            if cert.revoked_at.is_none() {
                cert.revoked_at = Some(Utc::now());
            }
            if cert.revoke_reason.is_none() {
                cert.revoke_reason = clean_reason;
            }
            return Ok(Some(cert.clone()));
        }
        Ok(None)
    }

    async fn revoke_user_certs(
        &self,
        user_id: Uuid,
        reason: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let clean_reason = reason
            .map(|r| validate_text_field(r, MAX_REVOKE_REASON_LEN, "revoke_reason"))
            .transpose()?;
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        let mut revoked = Vec::new();
        for cert in guard.device_certs.values_mut() {
            if cert.user_id == user_id && cert.revoked_at.is_none() {
                cert.revoked_at = Some(now);
                if cert.revoke_reason.is_none() {
                    cert.revoke_reason = clean_reason.clone();
                }
                revoked.push(cert.clone());
            }
        }
        Ok(revoked)
    }

    async fn revoke_device_certs(
        &self,
        device_id: &str,
        reason: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(Vec::new());
        }
        let clean_reason = reason
            .map(|r| validate_text_field(r, MAX_REVOKE_REASON_LEN, "revoke_reason"))
            .transpose()?;
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        let mut revoked = Vec::new();
        for cert in guard.device_certs.values_mut() {
            if cert.device_id == norm && cert.revoked_at.is_none() {
                cert.revoked_at = Some(now);
                if cert.revoke_reason.is_none() {
                    cert.revoke_reason = clean_reason.clone();
                }
                revoked.push(cert.clone());
            }
        }
        Ok(revoked)
    }

    async fn list_active_revoked_certs(&self) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let now = Utc::now();
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let mut list: Vec<DeviceCertRecord> = guard
            .device_certs
            .values()
            .filter(|c| c.revoked_at.is_some() && c.expires_at > now)
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.revoked_at));
        Ok(list)
    }
}

#[async_trait]
impl AuditStore for MemoryDeviceStore {
    async fn append_audit_log(
        &self,
        actor_user_id: Option<Uuid>,
        target_device_id: Option<&str>,
        action: &str,
        detail_json: serde_json::Value,
    ) -> Result<(), StoreError> {
        let clean_action = validate_text_field(action, MAX_AUDIT_ACTION_LEN, "action")?;
        if clean_action.is_empty() {
            return Err(StoreError::InvalidInput("action must not be empty".into()));
        }
        let norm_did = validate_optional_device_id(target_device_id)?;
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let id = guard.next_audit_id;
        guard.next_audit_id += 1;
        guard.audit_logs.push(AuditLogRecord {
            id,
            actor_user_id,
            target_device_id: norm_did,
            action: clean_action,
            detail_json,
            created_at: Utc::now(),
        });
        Ok(())
    }

    async fn list_audit_logs(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditLogRecord>, StoreError> {
        let limit = limit.clamp(1, MAX_LIST_LIMIT);
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard
            .audit_logs
            .iter()
            .rev()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }
}
