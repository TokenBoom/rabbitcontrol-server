use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::types::{
    AuditLogRecord, CreateSessionInput, CreateUserInput, DeviceCertRecord, DeviceHardwareUpdate,
    DeviceRecord, PkiCaRecord, RegisterInput, ServerKeyRecord, StoreError, UpdateUserInput,
    UserRecord, UserSessionRecord, UserWithDeviceCount, SETTING_ALLOW_REGISTRATION,
};

#[async_trait]
pub trait DeviceStore: Send + Sync {
    async fn register_or_get(&self, input: RegisterInput) -> Result<DeviceRecord, StoreError>;
    async fn get_by_id(&self, device_id: &str) -> Result<Option<DeviceRecord>, StoreError>;
    async fn get_by_key(&self, device_key: &str) -> Result<Option<DeviceRecord>, StoreError>;
    async fn verify_key(&self, device_id: &str, device_key: &str) -> Result<bool, StoreError>;
    async fn list_devices(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<DeviceRecord>, StoreError>;
    async fn count_devices_filtered(&self, query: Option<&str>) -> Result<u64, StoreError> {
        let _ = query;
        self.count_devices().await
    }
    async fn touch_last_seen(&self, device_id: &str) -> Result<(), StoreError>;
    async fn set_disabled(&self, device_id: &str, disabled: bool) -> Result<bool, StoreError>;
    async fn delete_device(&self, device_id: &str) -> Result<bool, StoreError>;
    async fn count_devices(&self) -> Result<u64, StoreError>;
    async fn health_check(&self) -> Result<(), StoreError>;
    #[allow(clippy::too_many_arguments)]
    async fn record_relay_end(
        &self,
        session_id: &str,
        host_id: &str,
        client_id: &str,
        bytes_up: u64,
        bytes_down: u64,
        started_at: DateTime<Utc>,
        ended_at: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Bind a device to `user_id`, automatically replacing any previous owner.
    async fn bind_device_to_user(
        &self,
        device_id: &str,
        user_id: Uuid,
        alias: Option<&str>,
        device_pubkey: Option<&str>,
    ) -> Result<Option<DeviceRecord>, StoreError> {
        Ok(self
            .bind_device_to_user_with_prev(device_id, user_id, alias, device_pubkey)
            .await?
            .map(|(rec, _)| rec))
    }

    /// Atomically bind a device to `user_id` and return `(updated_record, previous_owner_user_id)`.
    async fn bind_device_to_user_with_prev(
        &self,
        device_id: &str,
        user_id: Uuid,
        alias: Option<&str>,
        device_pubkey: Option<&str>,
    ) -> Result<Option<(DeviceRecord, Option<Uuid>)>, StoreError>;

    async fn list_user_devices(&self, user_id: Uuid) -> Result<Vec<DeviceRecord>, StoreError>;

    async fn update_device_alias(
        &self,
        device_id: &str,
        owner_user_id: Uuid,
        alias: &str,
    ) -> Result<bool, StoreError>;

    async fn unbind_device(&self, device_id: &str, owner_user_id: Uuid)
        -> Result<bool, StoreError>;

    async fn admin_unbind_device(&self, device_id: &str) -> Result<bool, StoreError>;

    async fn set_device_allow_remote_assist(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        allow: bool,
    ) -> Result<bool, StoreError>;

    async fn set_device_allow_remote_control(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        allow: bool,
    ) -> Result<bool, StoreError>;

    async fn get_device_owner(&self, device_id: &str) -> Result<Option<Uuid>, StoreError>;

    async fn set_device_pubkey(
        &self,
        device_id: &str,
        device_pubkey: &str,
    ) -> Result<bool, StoreError>;

    async fn update_device_wol_state(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        mac_addr: Option<&str>,
        wol_enabled: Option<bool>,
        last_lan_addrs: Option<&[String]>,
        last_public_ip: Option<&str>,
    ) -> Result<bool, StoreError>;

    async fn update_device_hardware_info(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        hardware: DeviceHardwareUpdate<'_>,
    ) -> Result<bool, StoreError>;
}

#[async_trait]
pub trait UserStore: Send + Sync {
    async fn create_user(&self, input: CreateUserInput) -> Result<UserRecord, StoreError>;
    async fn get_user_by_id(&self, user_id: Uuid) -> Result<Option<UserRecord>, StoreError>;
    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError>;
    async fn list_users(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<UserWithDeviceCount>, StoreError>;
    async fn count_users(&self, query: Option<&str>) -> Result<u64, StoreError>;
    async fn count_active_admins(&self) -> Result<u64, StoreError>;
    async fn update_user(
        &self,
        user_id: Uuid,
        input: UpdateUserInput,
    ) -> Result<Option<UserRecord>, StoreError>;
    async fn touch_user_last_login(&self, user_id: Uuid) -> Result<(), StoreError>;
    async fn delete_user(&self, user_id: Uuid) -> Result<bool, StoreError>;

    async fn create_user_session(
        &self,
        input: CreateSessionInput,
    ) -> Result<UserSessionRecord, StoreError>;
    async fn get_user_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<UserSessionRecord>, StoreError>;
    async fn list_user_sessions(&self, user_id: Uuid)
        -> Result<Vec<UserSessionRecord>, StoreError>;
    async fn rotate_refresh_token(
        &self,
        presented_token_hash: &str,
        new_token_hash: &str,
        new_expires_at: DateTime<Utc>,
        grace_period: Duration,
    ) -> Result<UserSessionRecord, StoreError>;
    async fn revoke_session(&self, session_id: Uuid) -> Result<bool, StoreError>;
    async fn get_active_session_by_refresh_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<UserSessionRecord>, StoreError>;
    async fn revoke_session_by_refresh_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<UserSessionRecord>, StoreError>;
    async fn revoke_session_family(&self, family_id: Uuid) -> Result<u64, StoreError>;
    async fn revoke_user_sessions(&self, user_id: Uuid) -> Result<u64, StoreError>;
    async fn revoke_device_sessions(
        &self,
        user_id: Uuid,
        device_id: &str,
    ) -> Result<u64, StoreError>;
}

#[async_trait]
pub trait SettingsStore: Send + Sync {
    async fn get_setting(&self, key: &str) -> Result<Option<serde_json::Value>, StoreError>;
    async fn set_setting(
        &self,
        key: &str,
        value: serde_json::Value,
        updated_by: Option<Uuid>,
    ) -> Result<(), StoreError>;

    async fn get_allow_registration(&self) -> Result<bool, StoreError> {
        match self.get_setting(SETTING_ALLOW_REGISTRATION).await? {
            Some(serde_json::Value::Bool(b)) => Ok(b),
            Some(other) => Err(StoreError::InvalidInput(format!(
                "setting '{SETTING_ALLOW_REGISTRATION}' must be a JSON boolean, got {other}"
            ))),
            None => Ok(true),
        }
    }

    async fn get_allow_registration_with_meta(
        &self,
    ) -> Result<(bool, Option<DateTime<Utc>>), StoreError> {
        Ok((self.get_allow_registration().await?, None))
    }

    async fn set_allow_registration(
        &self,
        allowed: bool,
        updated_by: Option<Uuid>,
    ) -> Result<(), StoreError> {
        self.set_setting(
            SETTING_ALLOW_REGISTRATION,
            serde_json::Value::Bool(allowed),
            updated_by,
        )
        .await
    }
}

#[async_trait]
pub trait PkiStore: Send + Sync {
    async fn get_server_key(&self, key_name: &str) -> Result<Option<ServerKeyRecord>, StoreError>;
    async fn put_server_key_if_absent(
        &self,
        key: ServerKeyRecord,
    ) -> Result<ServerKeyRecord, StoreError>;

    async fn get_pki_ca(&self) -> Result<Option<PkiCaRecord>, StoreError>;
    async fn put_pki_ca_if_absent(&self, ca: PkiCaRecord) -> Result<PkiCaRecord, StoreError>;

    async fn insert_device_cert(&self, cert: DeviceCertRecord) -> Result<(), StoreError>;
    async fn get_device_cert(
        &self,
        serial_hex: &str,
    ) -> Result<Option<DeviceCertRecord>, StoreError>;
    async fn list_device_certs(
        &self,
        user_id: Option<Uuid>,
        device_id: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError>;
    async fn revoke_cert_by_serial(
        &self,
        serial_hex: &str,
        reason: Option<&str>,
    ) -> Result<Option<DeviceCertRecord>, StoreError>;
    async fn revoke_user_certs(
        &self,
        user_id: Uuid,
        reason: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError>;
    async fn revoke_device_certs(
        &self,
        device_id: &str,
        reason: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError>;
    async fn list_active_revoked_certs(&self) -> Result<Vec<DeviceCertRecord>, StoreError>;
}

#[async_trait]
pub trait AuditStore: Send + Sync {
    async fn append_audit_log(
        &self,
        actor_user_id: Option<Uuid>,
        target_device_id: Option<&str>,
        action: &str,
        detail_json: serde_json::Value,
    ) -> Result<(), StoreError>;
    async fn list_audit_logs(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditLogRecord>, StoreError>;
}

pub trait AuthStore:
    DeviceStore + UserStore + SettingsStore + PkiStore + AuditStore + Send + Sync
{
}

impl<T> AuthStore for T where
    T: DeviceStore + UserStore + SettingsStore + PkiStore + AuditStore + Send + Sync
{
}
