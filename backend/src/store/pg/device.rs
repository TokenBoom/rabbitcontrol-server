use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::rows::{DeviceRow, DEVICE_COLUMNS};
use super::{is_pg_fk_violation, PgDeviceStore};
use crate::store::traits::DeviceStore;
use crate::store::types::{
    default_allow_remote_control_for_os, DeviceHardwareUpdate, DeviceRecord, RegisterInput,
    StoreError, MAX_DEVICE_ALIAS_LEN, MAX_DEVICE_PUBKEY_LEN, MAX_ID_GENERATION_ATTEMPTS,
    MAX_LIST_LIMIT,
};
use crate::store::validation::{
    escape_like_pattern, generate_device_id, is_valid_device_id, normalize_device_id,
    validate_hardware_update, validate_optional_lan_addrs, validate_optional_mac_addr,
    validate_optional_public_ip, validate_register_input, validate_text_field,
};

#[async_trait]
impl DeviceStore for PgDeviceStore {
    async fn register_or_get(&self, input: RegisterInput) -> Result<DeviceRecord, StoreError> {
        let v = validate_register_input(&input)?;

        if let Some(updated) = self.update_existing_metadata(&v).await? {
            return Ok(updated);
        }

        let default_allow_rc = default_allow_remote_control_for_os(&v.os);
        let total_memory_i64 = i64::try_from(v.total_memory_mb).unwrap_or(i64::MAX);
        let insert_sql = format!(
            "INSERT INTO devices (
                device_id, device_key, hostname, os, app_version, arch,
                cpu_model, mac_address, total_memory_mb, os_version, gpu_model,
                device_group, allow_remote_control, mac_addr, wol_enabled,
                last_lan_addrs, last_public_ip
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
             ON CONFLICT DO NOTHING
             RETURNING {DEVICE_COLUMNS}"
        );

        for _ in 0..MAX_ID_GENERATION_ATTEMPTS {
            let candidate_id = generate_device_id();
            let inserted: Option<DeviceRow> = sqlx::query_as(&insert_sql)
                .bind(&candidate_id)
                .bind(&v.device_key)
                .bind(&v.hostname)
                .bind(&v.os)
                .bind(&v.app_version)
                .bind(&v.arch)
                .bind(&v.cpu_model)
                .bind(&v.mac_address)
                .bind(total_memory_i64)
                .bind(&v.os_version)
                .bind(&v.gpu_model)
                .bind(&v.device_group)
                .bind(default_allow_rc)
                .bind(v.mac_addr.as_deref())
                .bind(v.wol_enabled.unwrap_or(false))
                .bind(v.last_lan_addrs_json.as_deref().unwrap_or("[]"))
                .bind(v.last_public_ip.as_deref().unwrap_or(""))
                .fetch_optional(&self.pool)
                .await?;

            if let Some(row) = inserted {
                return Ok(row.into());
            }

            // Conflict could be a concurrent register with the same device_key or a 9-digit ID collision.
            if let Some(updated) = self.update_existing_metadata(&v).await? {
                return Ok(updated);
            }
        }

        Err(StoreError::IdAllocationExhausted)
    }

    async fn get_by_id(&self, device_id: &str) -> Result<Option<DeviceRecord>, StoreError> {
        let norm = normalize_device_id(device_id);
        if norm.len() != 9 {
            return Ok(None);
        }
        let sql = format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE device_id = $1");
        let row: Option<DeviceRow> = sqlx::query_as(&sql)
            .bind(&norm)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn get_by_key(&self, device_key: &str) -> Result<Option<DeviceRecord>, StoreError> {
        let clean = device_key.trim();
        if clean.is_empty() {
            return Ok(None);
        }
        let sql = format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE device_key = $1");
        let row: Option<DeviceRow> = sqlx::query_as(&sql)
            .bind(clean)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn verify_key(&self, device_id: &str, device_key: &str) -> Result<bool, StoreError> {
        let Some(rec) = self.get_by_id(device_id).await? else {
            return Ok(false);
        };
        Ok(rec.device_key == device_key.trim())
    }

    async fn list_devices(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<DeviceRecord>, StoreError> {
        let limit_i64 = limit.clamp(1, MAX_LIST_LIMIT) as i64;
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows: Vec<DeviceRow> = match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => {
                let pattern = format!("%{}%", escape_like_pattern(q));
                let norm_q = normalize_device_id(q);
                let norm_pattern =
                    (!norm_q.is_empty()).then(|| format!("%{}%", escape_like_pattern(&norm_q)));
                let sql = format!(
                    "SELECT {DEVICE_COLUMNS}
                     FROM devices
                     WHERE ($1::text IS NOT NULL AND device_id ILIKE $1 ESCAPE '\\')
                        OR hostname ILIKE $2 ESCAPE '\\'
                        OR os ILIKE $2 ESCAPE '\\'
                        OR device_group ILIKE $2 ESCAPE '\\'
                        OR alias ILIKE $2 ESCAPE '\\'
                        OR EXISTS (
                            SELECT 1 FROM users u
                            WHERE u.id = devices.owner_user_id
                              AND u.email ILIKE $2 ESCAPE '\\'
                        )
                     ORDER BY last_seen_at DESC, device_id ASC
                     LIMIT $3 OFFSET $4"
                );
                sqlx::query_as(&sql)
                    .bind(norm_pattern.as_deref())
                    .bind(&pattern)
                    .bind(limit_i64)
                    .bind(offset_i64)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                let sql = format!(
                    "SELECT {DEVICE_COLUMNS}
                     FROM devices
                     ORDER BY last_seen_at DESC, device_id ASC
                     LIMIT $1 OFFSET $2"
                );
                sqlx::query_as(&sql)
                    .bind(limit_i64)
                    .bind(offset_i64)
                    .fetch_all(&self.pool)
                    .await?
            }
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn count_devices_filtered(&self, query: Option<&str>) -> Result<u64, StoreError> {
        let count: i64 = match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => {
                let pattern = format!("%{}%", escape_like_pattern(q));
                let norm_q = normalize_device_id(q);
                let norm_pattern =
                    (!norm_q.is_empty()).then(|| format!("%{}%", escape_like_pattern(&norm_q)));
                sqlx::query_scalar(
                    "SELECT COUNT(*)
                     FROM devices
                     WHERE ($1::text IS NOT NULL AND device_id ILIKE $1 ESCAPE '\\')
                        OR hostname ILIKE $2 ESCAPE '\\'
                        OR os ILIKE $2 ESCAPE '\\'
                        OR device_group ILIKE $2 ESCAPE '\\'
                        OR alias ILIKE $2 ESCAPE '\\'
                        OR EXISTS (
                            SELECT 1 FROM users u
                            WHERE u.id = devices.owner_user_id
                              AND u.email ILIKE $2 ESCAPE '\\'
                        )",
                )
                .bind(norm_pattern.as_deref())
                .bind(&pattern)
                .fetch_one(&self.pool)
                .await?
            }
            None => {
                sqlx::query_scalar("SELECT COUNT(*) FROM devices")
                    .fetch_one(&self.pool)
                    .await?
            }
        };
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn touch_last_seen(&self, device_id: &str) -> Result<(), StoreError> {
        let norm = normalize_device_id(device_id);
        if norm.len() != 9 {
            return Ok(());
        }
        sqlx::query("UPDATE devices SET last_seen_at = NOW() WHERE device_id = $1")
            .bind(&norm)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn set_disabled(&self, device_id: &str, disabled: bool) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if norm.len() != 9 {
            return Ok(false);
        }
        let res = sqlx::query("UPDATE devices SET disabled = $1 WHERE device_id = $2")
            .bind(disabled)
            .bind(&norm)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete_device(&self, device_id: &str) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if norm.len() != 9 {
            return Ok(false);
        }
        let res = sqlx::query("DELETE FROM devices WHERE device_id = $1")
            .bind(&norm)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn count_devices(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&self.pool)
            .await?;
        Ok(count.max(0) as u64)
    }

    async fn health_check(&self) -> Result<(), StoreError> {
        let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    async fn record_relay_end(
        &self,
        session_id: &str,
        host_id: &str,
        client_id: &str,
        bytes_up: u64,
        bytes_down: u64,
        started_at: DateTime<Utc>,
        ended_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let norm_host = normalize_device_id(host_id);
        let norm_client = normalize_device_id(client_id);
        if !is_valid_device_id(&norm_host) {
            return Err(StoreError::InvalidInput(format!(
                "invalid host_id: {host_id}"
            )));
        }
        if !is_valid_device_id(&norm_client) {
            return Err(StoreError::InvalidInput(format!(
                "invalid client_id: {client_id}"
            )));
        }
        sqlx::query(
            "INSERT INTO relay_sessions_log (session_id, host_id, client_id, bytes_up, bytes_down, started_at, ended_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(session_id)
        .bind(&norm_host)
        .bind(&norm_client)
        .bind(i64::try_from(bytes_up).unwrap_or(i64::MAX))
        .bind(i64::try_from(bytes_down).unwrap_or(i64::MAX))
        .bind(started_at)
        .bind(ended_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn bind_device_to_user_with_prev(
        &self,
        device_id: &str,
        user_id: Uuid,
        alias: Option<&str>,
        device_pubkey: Option<&str>,
    ) -> Result<Option<(DeviceRecord, Option<Uuid>)>, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(None);
        }
        let alias = alias
            .map(|a| validate_text_field(a, MAX_DEVICE_ALIAS_LEN, "alias"))
            .transpose()?;
        let pubkey = device_pubkey
            .map(|k| validate_text_field(k, MAX_DEVICE_PUBKEY_LEN, "device_pubkey"))
            .transpose()?;

        let mut tx = self.pool.begin().await?;
        let prev_row: Option<(Option<Uuid>,)> =
            sqlx::query_as("SELECT owner_user_id FROM devices WHERE device_id = $1 FOR UPDATE")
                .bind(&norm)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((prev_owner,)) = prev_row else {
            return Ok(None);
        };

        let sql = format!(
            "UPDATE devices
             SET alias = COALESCE($3, CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN '' ELSE alias END),
                 allow_remote_assist = CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN FALSE ELSE allow_remote_assist END,
                 allow_remote_control = CASE
                     WHEN owner_user_id IS DISTINCT FROM $2 THEN
                         CASE WHEN LOWER(os) LIKE '%android%' OR LOWER(os) LIKE '%ios%' THEN FALSE ELSE TRUE END
                     ELSE allow_remote_control
                 END,
                 mac_addr = CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN NULL ELSE mac_addr END,
                 wol_enabled = CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN FALSE ELSE wol_enabled END,
                 last_lan_addrs = CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN '[]' ELSE last_lan_addrs END,
                 last_public_ip = CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN '' ELSE last_public_ip END,
                 device_pubkey = COALESCE($4, CASE WHEN owner_user_id IS DISTINCT FROM $2 THEN '' ELSE device_pubkey END),
                 owner_user_id = $2,
                 bound_at = NOW()
             WHERE device_id = $1
             RETURNING {DEVICE_COLUMNS}"
        );
        let row: Option<DeviceRow> = sqlx::query_as(&sql)
            .bind(&norm)
            .bind(user_id)
            .bind(alias.as_deref())
            .bind(pubkey.as_deref())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| {
                if is_pg_fk_violation(&err) {
                    StoreError::NotFound(format!("user {user_id} not found"))
                } else {
                    StoreError::Database(err)
                }
            })?;
        tx.commit().await?;
        Ok(row.map(|r| (r.into(), prev_owner)))
    }

    async fn list_user_devices(&self, user_id: Uuid) -> Result<Vec<DeviceRecord>, StoreError> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS}
             FROM devices
             WHERE owner_user_id = $1
             ORDER BY last_seen_at DESC, device_id ASC"
        );
        let rows: Vec<DeviceRow> = sqlx::query_as(&sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update_device_alias(
        &self,
        device_id: &str,
        owner_user_id: Uuid,
        alias: &str,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let clean = validate_text_field(alias, MAX_DEVICE_ALIAS_LEN, "alias")?;
        let res = sqlx::query(
            "UPDATE devices SET alias = $1 WHERE device_id = $2 AND owner_user_id = $3",
        )
        .bind(&clean)
        .bind(&norm)
        .bind(owner_user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn unbind_device(
        &self,
        device_id: &str,
        owner_user_id: Uuid,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let res = sqlx::query(
            "UPDATE devices
             SET owner_user_id = NULL,
                 bound_at = NULL,
                 alias = '',
                 allow_remote_assist = FALSE,
                 allow_remote_control = CASE WHEN LOWER(os) LIKE '%android%' OR LOWER(os) LIKE '%ios%' THEN FALSE ELSE TRUE END,
                 mac_addr = NULL,
                 wol_enabled = FALSE,
                 last_lan_addrs = '[]',
                 last_public_ip = ''
             WHERE device_id = $1 AND owner_user_id = $2",
        )
        .bind(&norm)
        .bind(owner_user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn admin_unbind_device(&self, device_id: &str) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let res = sqlx::query(
            "UPDATE devices
             SET owner_user_id = NULL,
                 bound_at = NULL,
                 alias = '',
                 allow_remote_assist = FALSE,
                 allow_remote_control = CASE WHEN LOWER(os) LIKE '%android%' OR LOWER(os) LIKE '%ios%' THEN FALSE ELSE TRUE END,
                 mac_addr = NULL,
                 wol_enabled = FALSE,
                 last_lan_addrs = '[]',
                 last_public_ip = ''
             WHERE device_id = $1 AND owner_user_id IS NOT NULL",
        )
        .bind(&norm)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn set_device_allow_remote_assist(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        allow: bool,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let res = match owner_user_id {
            Some(uid) => {
                sqlx::query(
                    "UPDATE devices SET allow_remote_assist = $1 WHERE device_id = $2 AND owner_user_id = $3",
                )
                .bind(allow)
                .bind(&norm)
                .bind(uid)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query("UPDATE devices SET allow_remote_assist = $1 WHERE device_id = $2")
                    .bind(allow)
                    .bind(&norm)
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(res.rows_affected() > 0)
    }

    async fn set_device_allow_remote_control(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        allow: bool,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let res = match owner_user_id {
            Some(uid) => {
                sqlx::query(
                    "UPDATE devices SET allow_remote_control = $1 WHERE device_id = $2 AND owner_user_id = $3",
                )
                .bind(allow)
                .bind(&norm)
                .bind(uid)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query("UPDATE devices SET allow_remote_control = $1 WHERE device_id = $2")
                    .bind(allow)
                    .bind(&norm)
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(res.rows_affected() > 0)
    }

    async fn get_device_owner(&self, device_id: &str) -> Result<Option<Uuid>, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(None);
        }
        let owner: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT owner_user_id FROM devices WHERE device_id = $1")
                .bind(&norm)
                .fetch_optional(&self.pool)
                .await?;
        Ok(owner.flatten())
    }

    async fn set_device_pubkey(
        &self,
        device_id: &str,
        device_pubkey: &str,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let clean = validate_text_field(device_pubkey, MAX_DEVICE_PUBKEY_LEN, "device_pubkey")?;
        let res = sqlx::query("UPDATE devices SET device_pubkey = $1 WHERE device_id = $2")
            .bind(&clean)
            .bind(&norm)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn update_device_wol_state(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        mac_addr: Option<&str>,
        wol_enabled: Option<bool>,
        last_lan_addrs: Option<&[String]>,
        last_public_ip: Option<&str>,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let norm_mac = validate_optional_mac_addr(mac_addr)?;
        let lan_json = validate_optional_lan_addrs(last_lan_addrs)?.map(|(_, json)| json);
        let norm_public_ip = validate_optional_public_ip(last_public_ip)?;

        let res = match owner_user_id {
            Some(uid) => {
                sqlx::query(
                    "UPDATE devices
                     SET mac_addr = COALESCE($1, mac_addr),
                         wol_enabled = COALESCE($2, wol_enabled),
                         last_lan_addrs = COALESCE($3, last_lan_addrs),
                         last_public_ip = COALESCE($4, last_public_ip)
                     WHERE device_id = $5 AND owner_user_id = $6",
                )
                .bind(norm_mac.as_deref())
                .bind(wol_enabled)
                .bind(lan_json.as_deref())
                .bind(norm_public_ip.as_deref())
                .bind(&norm)
                .bind(uid)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "UPDATE devices
                     SET mac_addr = COALESCE($1, mac_addr),
                         wol_enabled = COALESCE($2, wol_enabled),
                         last_lan_addrs = COALESCE($3, last_lan_addrs),
                         last_public_ip = COALESCE($4, last_public_ip)
                     WHERE device_id = $5 AND owner_user_id IS NULL",
                )
                .bind(norm_mac.as_deref())
                .bind(wol_enabled)
                .bind(lan_json.as_deref())
                .bind(norm_public_ip.as_deref())
                .bind(&norm)
                .execute(&self.pool)
                .await?
            }
        };
        Ok(res.rows_affected() > 0)
    }

    async fn update_device_hardware_info(
        &self,
        device_id: &str,
        owner_user_id: Option<Uuid>,
        hardware: DeviceHardwareUpdate<'_>,
    ) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let v = validate_hardware_update(&hardware)?;

        let res = match owner_user_id {
            Some(uid) => {
                sqlx::query(
                    "UPDATE devices
                     SET cpu_model = COALESCE($1, cpu_model),
                         mac_address = COALESCE($2, mac_address),
                         total_memory_mb = COALESCE($3, total_memory_mb),
                         os_version = COALESCE($4, os_version),
                         gpu_model = COALESCE($5, gpu_model)
                     WHERE device_id = $6 AND owner_user_id = $7",
                )
                .bind(v.cpu_model.as_deref())
                .bind(v.mac_address.as_deref())
                .bind(v.total_memory_mb)
                .bind(v.os_version.as_deref())
                .bind(v.gpu_model.as_deref())
                .bind(&norm)
                .bind(uid)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "UPDATE devices
                     SET cpu_model = COALESCE($1, cpu_model),
                         mac_address = COALESCE($2, mac_address),
                         total_memory_mb = COALESCE($3, total_memory_mb),
                         os_version = COALESCE($4, os_version),
                         gpu_model = COALESCE($5, gpu_model)
                     WHERE device_id = $6 AND owner_user_id IS NULL",
                )
                .bind(v.cpu_model.as_deref())
                .bind(v.mac_address.as_deref())
                .bind(v.total_memory_mb)
                .bind(v.os_version.as_deref())
                .bind(v.gpu_model.as_deref())
                .bind(&norm)
                .execute(&self.pool)
                .await?
            }
        };
        Ok(res.rows_affected() > 0)
    }
}
