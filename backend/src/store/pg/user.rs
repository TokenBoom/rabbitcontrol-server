use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::rows::{UserRow, UserSessionRow, UserWithCountRow, SESSION_COLUMNS, USER_COLUMNS};
use super::{is_pg_fk_violation, is_pg_unique_violation, PgDeviceStore};
use crate::store::traits::UserStore;
use crate::store::types::{
    CreateSessionInput, CreateUserInput, StoreError, UpdateUserInput, UserRecord,
    UserSessionRecord, UserWithDeviceCount, MAX_CLIENT_INFO_LEN, MAX_DISPLAY_NAME_LEN,
    MAX_LIST_LIMIT, ROLE_ADMIN, STATUS_ACTIVE,
};
use crate::store::validation::{
    escape_like_pattern, is_valid_device_id, normalize_device_id, normalize_email, validate_email,
    validate_optional_device_id, validate_role, validate_sha256_hex, validate_status,
    validate_text_field,
};

#[async_trait]
impl UserStore for PgDeviceStore {
    async fn create_user(&self, input: CreateUserInput) -> Result<UserRecord, StoreError> {
        let email = validate_email(&input.email)?;
        let display_name =
            validate_text_field(&input.display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
        let role = validate_role(&input.role)?;
        let status = validate_status(&input.status)?;
        if input.password_hash.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "password_hash must not be empty".into(),
            ));
        }

        let id = Uuid::new_v4();
        let sql = format!(
            "INSERT INTO users (id, email, display_name, password_hash, role, status, must_change_password)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING {USER_COLUMNS}"
        );
        let row: UserRow = sqlx::query_as(&sql)
            .bind(id)
            .bind(&email)
            .bind(&display_name)
            .bind(&input.password_hash)
            .bind(&role)
            .bind(&status)
            .bind(input.must_change_password)
            .fetch_one(&self.pool)
            .await
            .map_err(|err| {
                if is_pg_unique_violation(&err) {
                    StoreError::Conflict(format!("email '{email}' is already registered"))
                } else {
                    StoreError::Database(err)
                }
            })?;
        Ok(row.into())
    }

    async fn get_user_by_id(&self, user_id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        let sql = format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1");
        let row: Option<UserRow> = sqlx::query_as(&sql)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError> {
        let norm = normalize_email(email);
        if norm.is_empty() {
            return Ok(None);
        }
        let sql = format!("SELECT {USER_COLUMNS} FROM users WHERE email = $1");
        let row: Option<UserRow> = sqlx::query_as(&sql)
            .bind(&norm)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn list_users(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<UserWithDeviceCount>, StoreError> {
        let limit_i64 = limit.clamp(1, MAX_LIST_LIMIT) as i64;
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows: Vec<UserWithCountRow> = match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => {
                let pattern = format!("%{}%", escape_like_pattern(q));
                sqlx::query_as(
                    "SELECT u.id, u.email, u.display_name, u.password_hash, u.role, u.status,
                            u.must_change_password, u.token_version, u.created_at, u.updated_at,
                            u.last_login_at, COUNT(d.device_id) AS device_count
                     FROM users u
                     LEFT JOIN devices d ON d.owner_user_id = u.id
                     WHERE u.email ILIKE $1 ESCAPE '\\'
                        OR u.display_name ILIKE $1 ESCAPE '\\'
                     GROUP BY u.id
                     ORDER BY u.created_at DESC, u.email ASC
                     LIMIT $2 OFFSET $3",
                )
                .bind(&pattern)
                .bind(limit_i64)
                .bind(offset_i64)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT u.id, u.email, u.display_name, u.password_hash, u.role, u.status,
                            u.must_change_password, u.token_version, u.created_at, u.updated_at,
                            u.last_login_at, COUNT(d.device_id) AS device_count
                     FROM users u
                     LEFT JOIN devices d ON d.owner_user_id = u.id
                     GROUP BY u.id
                     ORDER BY u.created_at DESC, u.email ASC
                     LIMIT $1 OFFSET $2",
                )
                .bind(limit_i64)
                .bind(offset_i64)
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn count_users(&self, query: Option<&str>) -> Result<u64, StoreError> {
        let count: i64 = match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => {
                let pattern = format!("%{}%", escape_like_pattern(q));
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM users
                     WHERE email ILIKE $1 ESCAPE '\\' OR display_name ILIKE $1 ESCAPE '\\'",
                )
                .bind(&pattern)
                .fetch_one(&self.pool)
                .await?
            }
            None => {
                sqlx::query_scalar("SELECT COUNT(*) FROM users")
                    .fetch_one(&self.pool)
                    .await?
            }
        };
        Ok(count.max(0) as u64)
    }

    async fn count_active_admins(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(count.max(0) as u64)
    }

    async fn update_user(
        &self,
        user_id: Uuid,
        input: UpdateUserInput,
    ) -> Result<Option<UserRecord>, StoreError> {
        let email = input.email.as_deref().map(validate_email).transpose()?;
        let display_name = input
            .display_name
            .as_deref()
            .map(|n| validate_text_field(n, MAX_DISPLAY_NAME_LEN, "display_name"))
            .transpose()?;
        let role = input.role.as_deref().map(validate_role).transpose()?;
        let status = input.status.as_deref().map(validate_status).transpose()?;
        if let Some(ref hash) = input.password_hash {
            if hash.trim().is_empty() {
                return Err(StoreError::InvalidInput(
                    "password_hash must not be empty".into(),
                ));
            }
        }

        let mut tx = self.pool.begin().await?;
        let select_sql = format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1 FOR UPDATE");
        let Some(existing): Option<UserRow> = sqlx::query_as(&select_sql)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?
        else {
            tx.rollback().await?;
            return Ok(None);
        };

        let next_role = role.as_deref().unwrap_or(&existing.role);
        let next_status = status.as_deref().unwrap_or(&existing.status);
        let was_active_admin = existing.role == ROLE_ADMIN && existing.status == STATUS_ACTIVE;
        let stays_active_admin = next_role == ROLE_ADMIN && next_status == STATUS_ACTIVE;

        if was_active_admin && !stays_active_admin {
            let active_admins: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM users WHERE role = 'admin' AND status = 'active' ORDER BY id FOR UPDATE",
            )
            .fetch_all(&mut *tx)
            .await?;
            if !active_admins.iter().any(|&id| id != user_id) {
                return Err(StoreError::Forbidden(
                    "cannot demote or disable the last active admin".into(),
                ));
            }
        }

        let update_sql = format!(
            "UPDATE users
             SET email = COALESCE($2, email),
                 display_name = COALESCE($3, display_name),
                 role = COALESCE($4, role),
                 status = COALESCE($5, status),
                 must_change_password = COALESCE($6, must_change_password),
                 password_hash = COALESCE($7, password_hash),
                 token_version = token_version + CASE WHEN $8 THEN 1 ELSE 0 END,
                 updated_at = NOW()
             WHERE id = $1
             RETURNING {USER_COLUMNS}"
        );
        let updated: UserRow = sqlx::query_as(&update_sql)
            .bind(user_id)
            .bind(email.as_deref())
            .bind(display_name.as_deref())
            .bind(role.as_deref())
            .bind(status.as_deref())
            .bind(input.must_change_password)
            .bind(input.password_hash.as_deref())
            .bind(input.bump_token_version)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| {
                if is_pg_unique_violation(&err) {
                    StoreError::Conflict("email is already in use".into())
                } else {
                    StoreError::Database(err)
                }
            })?;

        tx.commit().await?;
        Ok(Some(updated.into()))
    }

    async fn touch_user_last_login(&self, user_id: Uuid) -> Result<(), StoreError> {
        sqlx::query("UPDATE users SET last_login_at = NOW() WHERE id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let select_sql = format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1 FOR UPDATE");
        let Some(existing): Option<UserRow> = sqlx::query_as(&select_sql)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?
        else {
            tx.rollback().await?;
            return Ok(false);
        };

        if existing.role == ROLE_ADMIN && existing.status == STATUS_ACTIVE {
            let active_admins: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM users WHERE role = 'admin' AND status = 'active' ORDER BY id FOR UPDATE",
            )
            .fetch_all(&mut *tx)
            .await?;
            if !active_admins.iter().any(|&id| id != user_id) {
                return Err(StoreError::Forbidden(
                    "cannot delete the last active admin".into(),
                ));
            }
        }

        // Clear bound metadata before ON DELETE SET NULL clears owner_user_id.
        sqlx::query(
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
             WHERE owner_user_id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        let res = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_user_session(
        &self,
        input: CreateSessionInput,
    ) -> Result<UserSessionRecord, StoreError> {
        let token_hash = validate_sha256_hex(&input.token_hash, "token_hash")?;
        let device_id = validate_optional_device_id(input.device_id.as_deref())?;
        let client_info =
            validate_text_field(&input.client_info, MAX_CLIENT_INFO_LEN, "client_info")?;

        let id = Uuid::new_v4();
        let family_id = input.family_id.unwrap_or_else(Uuid::new_v4);
        let sql = format!(
            "INSERT INTO user_sessions (id, user_id, device_id, family_id, token_hash, expires_at, client_info)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING {SESSION_COLUMNS}"
        );
        let row: UserSessionRow = sqlx::query_as(&sql)
            .bind(id)
            .bind(input.user_id)
            .bind(device_id.as_deref())
            .bind(family_id)
            .bind(&token_hash)
            .bind(input.expires_at)
            .bind(&client_info)
            .fetch_one(&self.pool)
            .await
            .map_err(|err| {
                if is_pg_fk_violation(&err) {
                    StoreError::NotFound(format!("user {} not found", input.user_id))
                } else {
                    StoreError::Database(err)
                }
            })?;
        Ok(row.into())
    }

    async fn get_user_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<UserSessionRecord>, StoreError> {
        let sql = format!("SELECT {SESSION_COLUMNS} FROM user_sessions WHERE id = $1");
        let row: Option<UserSessionRow> = sqlx::query_as(&sql)
            .bind(session_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn list_user_sessions(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<UserSessionRecord>, StoreError> {
        let sql = format!(
            "SELECT {SESSION_COLUMNS} FROM user_sessions WHERE user_id = $1 ORDER BY created_at DESC"
        );
        let rows: Vec<UserSessionRow> = sqlx::query_as(&sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn rotate_refresh_token(
        &self,
        presented_token_hash: &str,
        new_token_hash: &str,
        new_expires_at: DateTime<Utc>,
        grace_period: Duration,
    ) -> Result<UserSessionRecord, StoreError> {
        let presented = validate_sha256_hex(presented_token_hash, "presented_token_hash")?;
        let replacement = validate_sha256_hex(new_token_hash, "new_token_hash")?;
        if presented == replacement {
            return Err(StoreError::InvalidInput(
                "new_token_hash must differ from presented_token_hash".into(),
            ));
        }

        let grace_chrono = chrono::Duration::from_std(grace_period)
            .map_err(|_| StoreError::InvalidInput("grace_period out of range".into()))?;
        let now = Utc::now();

        let mut tx = self.pool.begin().await?;
        let select_sql = format!(
            "SELECT {SESSION_COLUMNS}
             FROM user_sessions
             WHERE token_hash = $1 OR prev_token_hash = $1 OR $1 = ANY(retired_token_hashes)
             FOR UPDATE"
        );
        let Some(row): Option<UserSessionRow> = sqlx::query_as(&select_sql)
            .bind(&presented)
            .fetch_optional(&mut *tx)
            .await?
        else {
            tx.rollback().await?;
            return Err(StoreError::Unauthorized("invalid refresh token".into()));
        };

        let current_hash = row.token_hash.trim();
        let prev_hash = row.prev_token_hash.as_deref().map(str::trim);

        if current_hash == presented {
            if row.revoked_at.is_some() {
                tx.rollback().await?;
                return Err(StoreError::Unauthorized("session has been revoked".into()));
            }
            if row.expires_at <= now {
                tx.rollback().await?;
                return Err(StoreError::Unauthorized("refresh token expired".into()));
            }

            let grace_until = now + grace_chrono;
            let update_sql = format!(
                "UPDATE user_sessions
                 SET retired_token_hashes = CASE
                         WHEN prev_token_hash IS NOT NULL THEN
                             (array_append(retired_token_hashes, prev_token_hash))[
                                 GREATEST(1, COALESCE(array_length(retired_token_hashes, 1), 0) - 62):
                             ]
                         ELSE retired_token_hashes
                     END,
                     prev_token_hash = token_hash,
                     prev_grace_until = $2,
                     token_hash = $3,
                     rotated_at = $4,
                     expires_at = $5
                 WHERE id = $1
                 RETURNING {SESSION_COLUMNS}"
            );
            let updated: UserSessionRow = sqlx::query_as(&update_sql)
                .bind(row.id)
                .bind(grace_until)
                .bind(&replacement)
                .bind(now)
                .bind(new_expires_at)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(updated.into());
        }

        if prev_hash == Some(presented.as_str()) {
            let within_grace = row.revoked_at.is_none()
                && row.expires_at > now
                && row
                    .prev_grace_until
                    .map(|until| now <= until)
                    .unwrap_or(false);

            if within_grace {
                // One-shot grace retry: consume `prev_grace_until` immediately and retire replaced
                // current `token_hash` so any second reuse triggers family-wide replay revocation.
                let update_sql = format!(
                    "UPDATE user_sessions
                     SET retired_token_hashes = (array_append(retired_token_hashes, token_hash))[
                             GREATEST(1, COALESCE(array_length(retired_token_hashes, 1), 0) - 62):
                         ],
                         prev_grace_until = NULL,
                         token_hash = $2,
                         rotated_at = $3,
                         expires_at = $4
                     WHERE id = $1
                     RETURNING {SESSION_COLUMNS}"
                );
                let updated: UserSessionRow = sqlx::query_as(&update_sql)
                    .bind(row.id)
                    .bind(&replacement)
                    .bind(now)
                    .bind(new_expires_at)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                return Ok(updated.into());
            }
        }

        // Outside grace window, duplicate grace reuse, retired token replay, or already revoked:
        // revoke entire token family!
        sqlx::query(
            "UPDATE user_sessions
             SET revoked_at = COALESCE(revoked_at, $2)
             WHERE family_id = $1",
        )
        .bind(row.family_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Err(StoreError::TokenReplayDetected {
            family_id: row.family_id,
            user_id: row.user_id,
        })
    }

    async fn revoke_session(&self, session_id: Uuid) -> Result<bool, StoreError> {
        let res = sqlx::query(
            "UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, NOW()) WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn get_active_session_by_refresh_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<UserSessionRecord>, StoreError> {
        let clean_hash = validate_sha256_hex(token_hash, "token_hash")?;
        let sql = format!(
            "SELECT {SESSION_COLUMNS}
             FROM user_sessions
             WHERE (
                 token_hash = $1
                 OR (prev_token_hash = $1 AND prev_grace_until IS NOT NULL AND prev_grace_until >= NOW())
             )
               AND revoked_at IS NULL
               AND expires_at > NOW()"
        );
        let row: Option<UserSessionRow> = sqlx::query_as(&sql)
            .bind(&clean_hash)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn revoke_session_by_refresh_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<UserSessionRecord>, StoreError> {
        let clean_hash = validate_sha256_hex(token_hash, "token_hash")?;
        let sql = format!(
            "UPDATE user_sessions
             SET revoked_at = NOW()
             WHERE (
                 token_hash = $1
                 OR (prev_token_hash = $1 AND prev_grace_until IS NOT NULL AND prev_grace_until >= NOW())
             )
               AND revoked_at IS NULL
               AND expires_at > NOW()
             RETURNING {SESSION_COLUMNS}"
        );
        let row: Option<UserSessionRow> = sqlx::query_as(&sql)
            .bind(&clean_hash)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn revoke_session_family(&self, family_id: Uuid) -> Result<u64, StoreError> {
        let res = sqlx::query(
            "UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, NOW()) WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn revoke_user_sessions(&self, user_id: Uuid) -> Result<u64, StoreError> {
        let res = sqlx::query(
            "UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, NOW()) WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn revoke_device_sessions(
        &self,
        user_id: Uuid,
        device_id: &str,
    ) -> Result<u64, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(0);
        }
        let res = sqlx::query(
            "UPDATE user_sessions
             SET revoked_at = COALESCE(revoked_at, NOW())
             WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(&norm)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }
}
