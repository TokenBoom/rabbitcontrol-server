use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::rows::{AuditLogRow, DeviceCertRow, PkiCaRow, ServerKeyRow, CERT_COLUMNS};
use super::{is_pg_fk_violation, is_pg_unique_violation, PgDeviceStore};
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
impl SettingsStore for PgDeviceStore {
    async fn get_setting(&self, key: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let val: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value_json FROM system_settings WHERE key = $1")
                .bind(key.trim())
                .fetch_optional(&self.pool)
                .await?;
        Ok(val)
    }

    async fn get_allow_registration_with_meta(
        &self,
    ) -> Result<(bool, Option<DateTime<Utc>>), StoreError> {
        let row: Option<(serde_json::Value, DateTime<Utc>)> =
            sqlx::query_as("SELECT value_json, updated_at FROM system_settings WHERE key = $1")
                .bind(SETTING_ALLOW_REGISTRATION)
                .fetch_optional(&self.pool)
                .await?;
        match row {
            Some((serde_json::Value::Bool(b), ts)) => Ok((b, Some(ts))),
            Some((other, _)) => Err(StoreError::InvalidInput(format!(
                "setting '{SETTING_ALLOW_REGISTRATION}' must be a JSON boolean, got {other}"
            ))),
            None => Ok((true, None)),
        }
    }

    async fn set_setting(
        &self,
        key: &str,
        value: serde_json::Value,
        updated_by: Option<Uuid>,
    ) -> Result<(), StoreError> {
        let clean_key = validate_text_field(key, 128, "setting key")?;
        if clean_key.is_empty() {
            return Err(StoreError::InvalidInput(
                "setting key must not be empty".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO system_settings (key, value_json, updated_at, updated_by)
             VALUES ($1, $2, NOW(), $3)
             ON CONFLICT (key) DO UPDATE
             SET value_json = EXCLUDED.value_json,
                 updated_at = NOW(),
                 updated_by = EXCLUDED.updated_by",
        )
        .bind(&clean_key)
        .bind(value)
        .bind(updated_by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[async_trait]
impl PkiStore for PgDeviceStore {
    async fn get_server_key(&self, key_name: &str) -> Result<Option<ServerKeyRecord>, StoreError> {
        let row: Option<ServerKeyRow> = sqlx::query_as(
            "SELECT key_name, algorithm, private_key_der, public_key_der, created_at
             FROM server_keys WHERE key_name = $1",
        )
        .bind(key_name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn put_server_key_if_absent(
        &self,
        key: ServerKeyRecord,
    ) -> Result<ServerKeyRecord, StoreError> {
        let inserted: Option<ServerKeyRow> = sqlx::query_as(
            "INSERT INTO server_keys (key_name, algorithm, private_key_der, public_key_der, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (key_name) DO NOTHING
             RETURNING key_name, algorithm, private_key_der, public_key_der, created_at",
        )
        .bind(&key.key_name)
        .bind(&key.algorithm)
        .bind(&key.private_key_der)
        .bind(&key.public_key_der)
        .bind(key.created_at)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = inserted {
            return Ok(row.into());
        }
        self.get_server_key(&key.key_name)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("server key '{}' vanished", key.key_name)))
    }

    async fn get_pki_ca(&self) -> Result<Option<PkiCaRecord>, StoreError> {
        let row: Option<PkiCaRow> = sqlx::query_as(
            "SELECT cert_pem, key_pem, fingerprint_sha256, created_at FROM pki_ca WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn put_pki_ca_if_absent(&self, ca: PkiCaRecord) -> Result<PkiCaRecord, StoreError> {
        let fp = validate_sha256_hex(&ca.fingerprint_sha256, "fingerprint_sha256")?;
        let inserted: Option<PkiCaRow> = sqlx::query_as(
            "INSERT INTO pki_ca (id, cert_pem, key_pem, fingerprint_sha256, created_at)
             VALUES (1, $1, $2, $3, $4)
             ON CONFLICT (id) DO NOTHING
             RETURNING cert_pem, key_pem, fingerprint_sha256, created_at",
        )
        .bind(&ca.cert_pem)
        .bind(&ca.key_pem)
        .bind(&fp)
        .bind(ca.created_at)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = inserted {
            return Ok(row.into());
        }
        self.get_pki_ca()
            .await?
            .ok_or_else(|| StoreError::NotFound("pki_ca row vanished".into()))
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

        sqlx::query(
            "INSERT INTO device_certificates
                (serial_hex, user_id, device_id, fingerprint_sha256, cert_pem, issued_at, expires_at, revoked_at, revoke_reason)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&serial_hex)
        .bind(cert.user_id)
        .bind(&norm_did)
        .bind(&fp)
        .bind(&cert.cert_pem)
        .bind(cert.issued_at)
        .bind(cert.expires_at)
        .bind(cert.revoked_at)
        .bind(cert.revoke_reason.as_deref())
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_pg_unique_violation(&err) {
                StoreError::Conflict(format!("certificate serial '{serial_hex}' already exists"))
            } else if is_pg_fk_violation(&err) {
                StoreError::NotFound(format!("user {} not found", cert.user_id))
            } else {
                StoreError::Database(err)
            }
        })?;
        Ok(())
    }

    async fn get_device_cert(
        &self,
        serial_hex: &str,
    ) -> Result<Option<DeviceCertRecord>, StoreError> {
        let norm = serial_hex.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Ok(None);
        }
        let sql = format!("SELECT {CERT_COLUMNS} FROM device_certificates WHERE serial_hex = $1");
        let row: Option<DeviceCertRow> = sqlx::query_as(&sql)
            .bind(&norm)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn list_device_certs(
        &self,
        user_id: Option<Uuid>,
        device_id: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let norm_did = validate_optional_device_id(device_id)?;
        let sql = format!(
            "SELECT {CERT_COLUMNS}
             FROM device_certificates
             WHERE ($1::uuid IS NULL OR user_id = $1)
               AND ($2::char(9) IS NULL OR device_id = $2)
             ORDER BY issued_at DESC"
        );
        let rows: Vec<DeviceCertRow> = sqlx::query_as(&sql)
            .bind(user_id)
            .bind(norm_did.as_deref())
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn revoke_cert_by_serial(
        &self,
        serial_hex: &str,
        reason: Option<&str>,
    ) -> Result<Option<DeviceCertRecord>, StoreError> {
        let norm = serial_hex.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Ok(None);
        }
        let clean_reason = reason
            .map(|r| validate_text_field(r, MAX_REVOKE_REASON_LEN, "revoke_reason"))
            .transpose()?;
        let sql = format!(
            "UPDATE device_certificates
             SET revoked_at = COALESCE(revoked_at, NOW()),
                 revoke_reason = COALESCE(revoke_reason, $2)
             WHERE serial_hex = $1
             RETURNING {CERT_COLUMNS}"
        );
        let row: Option<DeviceCertRow> = sqlx::query_as(&sql)
            .bind(&norm)
            .bind(clean_reason.as_deref())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn revoke_user_certs(
        &self,
        user_id: Uuid,
        reason: Option<&str>,
    ) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let clean_reason = reason
            .map(|r| validate_text_field(r, MAX_REVOKE_REASON_LEN, "revoke_reason"))
            .transpose()?;
        let sql = format!(
            "UPDATE device_certificates
             SET revoked_at = NOW(),
                 revoke_reason = COALESCE(revoke_reason, $2)
             WHERE user_id = $1 AND revoked_at IS NULL
             RETURNING {CERT_COLUMNS}"
        );
        let rows: Vec<DeviceCertRow> = sqlx::query_as(&sql)
            .bind(user_id)
            .bind(clean_reason.as_deref())
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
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
        let sql = format!(
            "UPDATE device_certificates
             SET revoked_at = NOW(),
                 revoke_reason = COALESCE(revoke_reason, $2)
             WHERE device_id = $1 AND revoked_at IS NULL
             RETURNING {CERT_COLUMNS}"
        );
        let rows: Vec<DeviceCertRow> = sqlx::query_as(&sql)
            .bind(&norm)
            .bind(clean_reason.as_deref())
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_active_revoked_certs(&self) -> Result<Vec<DeviceCertRecord>, StoreError> {
        let sql = format!(
            "SELECT {CERT_COLUMNS}
             FROM device_certificates
             WHERE revoked_at IS NOT NULL AND expires_at > NOW()
             ORDER BY revoked_at DESC"
        );
        let rows: Vec<DeviceCertRow> = sqlx::query_as(&sql).fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}

#[async_trait]
impl AuditStore for PgDeviceStore {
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
        sqlx::query(
            "INSERT INTO audit_logs (actor_user_id, target_device_id, action, detail_json)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(actor_user_id)
        .bind(norm_did.as_deref())
        .bind(&clean_action)
        .bind(detail_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_audit_logs(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditLogRecord>, StoreError> {
        let limit_i64 = limit.clamp(1, MAX_LIST_LIMIT) as i64;
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);
        let rows: Vec<AuditLogRow> = sqlx::query_as(
            "SELECT id, actor_user_id, target_device_id, action, detail_json, created_at
             FROM audit_logs
             ORDER BY id DESC
             LIMIT $1 OFFSET $2",
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
