mod device;
mod pki_settings_audit;
mod rows;
mod user;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use self::rows::{DeviceRow, DEVICE_COLUMNS};
use super::types::{DeviceRecord, StoreError};
use super::validation::ValidatedRegisterInput;

fn is_pg_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505")
    )
}

fn is_pg_fk_violation(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23503")
    )
}

/// PostgreSQL-backed persistent store using `sqlx`.
#[derive(Debug, Clone)]
pub struct PgDeviceStore {
    pool: PgPool,
}

impl PgDeviceStore {
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(database_url)
            .await?;
        let store = Self { pool };
        store.run_migrations().await?;
        Ok(store)
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn run_migrations(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    async fn fetch_by_key(&self, device_key: &str) -> Result<Option<DeviceRecord>, StoreError> {
        let sql = format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE device_key = $1");
        let row: Option<DeviceRow> = sqlx::query_as(&sql)
            .bind(device_key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn update_existing_metadata(
        &self,
        v: &ValidatedRegisterInput,
    ) -> Result<Option<DeviceRecord>, StoreError> {
        let total_memory_i64 = i64::try_from(v.total_memory_mb).unwrap_or(i64::MAX);
        let sql = format!(
            "UPDATE devices
             SET hostname = COALESCE(NULLIF($1, ''), hostname),
                 os = COALESCE(NULLIF($2, ''), os),
                 app_version = COALESCE(NULLIF($3, ''), app_version),
                 arch = COALESCE(NULLIF($4, ''), arch),
                 cpu_model = COALESCE(NULLIF($5, ''), cpu_model),
                 mac_address = COALESCE(NULLIF($6, ''), mac_address),
                 total_memory_mb = CASE WHEN $7 > 0 THEN $7 ELSE total_memory_mb END,
                 os_version = COALESCE(NULLIF($8, ''), os_version),
                 gpu_model = COALESCE(NULLIF($9, ''), gpu_model),
                 device_group = COALESCE(NULLIF($10, ''), device_group),
                 allow_remote_control = CASE
                     WHEN os = '' AND $2 <> '' AND (LOWER($2) LIKE '%android%' OR LOWER($2) LIKE '%ios%') THEN FALSE
                     ELSE allow_remote_control
                 END,
                 mac_addr = COALESCE($11, mac_addr),
                 wol_enabled = COALESCE($12, wol_enabled),
                 last_lan_addrs = COALESCE($13, last_lan_addrs),
                 last_public_ip = COALESCE($14, last_public_ip),
                 last_seen_at = NOW()
             WHERE device_key = $15 AND disabled = FALSE
             RETURNING {DEVICE_COLUMNS}"
        );
        let row: Option<DeviceRow> = sqlx::query_as(&sql)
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
            .bind(v.mac_addr.as_deref())
            .bind(v.wol_enabled)
            .bind(v.last_lan_addrs_json.as_deref())
            .bind(v.last_public_ip.as_deref())
            .bind(&v.device_key)
            .fetch_optional(&self.pool)
            .await?;

        if let Some(updated) = row {
            return Ok(Some(updated.into()));
        }

        // Distinguish disabled device from concurrently deleted/absent device.
        if let Some(existing) = self.fetch_by_key(&v.device_key).await? {
            if existing.disabled {
                return Err(StoreError::DeviceDisabled(existing.device_id));
            }
        }
        Ok(None)
    }
}
