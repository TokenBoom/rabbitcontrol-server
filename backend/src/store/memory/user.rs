use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::MemoryDeviceStore;
use crate::store::traits::UserStore;
use crate::store::types::{
    default_allow_remote_control_for_os, CreateSessionInput, CreateUserInput, StoreError,
    UpdateUserInput, UserRecord, UserSessionRecord, UserWithDeviceCount, MAX_CLIENT_INFO_LEN,
    MAX_DISPLAY_NAME_LEN, MAX_LIST_LIMIT, ROLE_ADMIN, STATUS_ACTIVE,
};
use crate::store::validation::{
    is_valid_device_id, normalize_device_id, normalize_email, validate_email,
    validate_optional_device_id, validate_role, validate_sha256_hex, validate_status,
    validate_text_field,
};

#[async_trait]
impl UserStore for MemoryDeviceStore {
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

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if guard.user_id_by_email.contains_key(&email) {
            return Err(StoreError::Conflict(format!(
                "email '{email}' is already registered"
            )));
        }

        let now = Utc::now();
        let record = UserRecord {
            id: Uuid::new_v4(),
            email: email.clone(),
            display_name,
            password_hash: input.password_hash,
            role,
            status,
            must_change_password: input.must_change_password,
            token_version: 1,
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };
        guard.user_id_by_email.insert(email, record.id);
        guard.users_by_id.insert(record.id, record.clone());
        Ok(record)
    }

    async fn get_user_by_id(&self, user_id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.users_by_id.get(&user_id).cloned())
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError> {
        let norm = normalize_email(email);
        if norm.is_empty() {
            return Ok(None);
        }
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard
            .user_id_by_email
            .get(&norm)
            .and_then(|id| guard.users_by_id.get(id))
            .cloned())
    }

    async fn list_users(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<UserWithDeviceCount>, StoreError> {
        let limit = limit.clamp(1, MAX_LIST_LIMIT);
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let q_lower = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);

        let mut counts: HashMap<Uuid, u64> = HashMap::new();
        for dev in guard.by_id.values() {
            if let Some(uid) = dev.owner_user_id {
                *counts.entry(uid).or_insert(0) += 1;
            }
        }

        let mut list: Vec<UserWithDeviceCount> = guard
            .users_by_id
            .values()
            .filter(|u| match &q_lower {
                Some(q) => u.email.contains(q) || u.display_name.to_lowercase().contains(q),
                None => true,
            })
            .map(|u| UserWithDeviceCount {
                user: u.clone(),
                device_count: counts.get(&u.id).copied().unwrap_or(0),
            })
            .collect();

        list.sort_by(|a, b| {
            b.user
                .created_at
                .cmp(&a.user.created_at)
                .then_with(|| a.user.email.cmp(&b.user.email))
        });
        Ok(list.into_iter().skip(offset).take(limit).collect())
    }

    async fn count_users(&self, query: Option<&str>) -> Result<u64, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let q_lower = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let count = guard
            .users_by_id
            .values()
            .filter(|u| match &q_lower {
                Some(q) => u.email.contains(q) || u.display_name.to_lowercase().contains(q),
                None => true,
            })
            .count();
        Ok(count as u64)
    }

    async fn count_active_admins(&self) -> Result<u64, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let count = guard
            .users_by_id
            .values()
            .filter(|u| u.role == ROLE_ADMIN && u.status == STATUS_ACTIVE)
            .count();
        Ok(count as u64)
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

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let Some(existing) = guard.users_by_id.get(&user_id).cloned() else {
            return Ok(None);
        };

        if let Some(ref next_email) = email {
            if let Some(&owner_id) = guard.user_id_by_email.get(next_email) {
                if owner_id != user_id {
                    return Err(StoreError::Conflict("email is already in use".into()));
                }
            }
        }

        let next_role = role.as_deref().unwrap_or(&existing.role);
        let next_status = status.as_deref().unwrap_or(&existing.status);
        let was_active_admin = existing.role == ROLE_ADMIN && existing.status == STATUS_ACTIVE;
        let stays_active_admin = next_role == ROLE_ADMIN && next_status == STATUS_ACTIVE;
        if was_active_admin && !stays_active_admin {
            let other_admins = guard
                .users_by_id
                .values()
                .filter(|u| u.id != user_id && u.role == ROLE_ADMIN && u.status == STATUS_ACTIVE)
                .count();
            if other_admins == 0 {
                return Err(StoreError::Forbidden(
                    "cannot demote or disable the last active admin".into(),
                ));
            }
        }

        if let Some(ref next_email) = email {
            if next_email != &existing.email {
                guard.user_id_by_email.remove(&existing.email);
                guard.user_id_by_email.insert(next_email.clone(), user_id);
            }
        }

        let user = guard
            .users_by_id
            .get_mut(&user_id)
            .expect("verified user exists");
        if let Some(e) = email {
            user.email = e;
        }
        if let Some(n) = display_name {
            user.display_name = n;
        }
        if let Some(r) = role {
            user.role = r;
        }
        if let Some(s) = status {
            user.status = s;
        }
        if let Some(m) = input.must_change_password {
            user.must_change_password = m;
        }
        if let Some(h) = input.password_hash {
            user.password_hash = h;
        }
        if input.bump_token_version {
            user.token_version += 1;
        }
        user.updated_at = Utc::now();
        Ok(Some(user.clone()))
    }

    async fn touch_user_last_login(&self, user_id: Uuid) -> Result<(), StoreError> {
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(user) = guard.users_by_id.get_mut(&user_id) {
            user.last_login_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn delete_user(&self, user_id: Uuid) -> Result<bool, StoreError> {
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let Some(existing) = guard.users_by_id.get(&user_id).cloned() else {
            return Ok(false);
        };

        if existing.role == ROLE_ADMIN && existing.status == STATUS_ACTIVE {
            let other_admins = guard
                .users_by_id
                .values()
                .filter(|u| u.id != user_id && u.role == ROLE_ADMIN && u.status == STATUS_ACTIVE)
                .count();
            if other_admins == 0 {
                return Err(StoreError::Forbidden(
                    "cannot delete the last active admin".into(),
                ));
            }
        }

        guard.users_by_id.remove(&user_id);
        guard.user_id_by_email.remove(&existing.email);
        guard.sessions_by_id.retain(|_, s| s.user_id != user_id);
        let remaining_sessions: std::collections::HashSet<Uuid> =
            guard.sessions_by_id.keys().copied().collect();
        guard
            .session_by_retired_hash
            .retain(|_, sid| remaining_sessions.contains(sid));
        guard.device_certs.retain(|_, c| c.user_id != user_id);
        for dev in guard.by_id.values_mut() {
            if dev.owner_user_id == Some(user_id) {
                dev.owner_user_id = None;
                dev.bound_at = None;
                dev.alias.clear();
                dev.allow_remote_assist = false;
                dev.allow_remote_control = default_allow_remote_control_for_os(&dev.os);
                dev.mac_addr = None;
                dev.wol_enabled = false;
                dev.last_lan_addrs.clear();
                dev.last_public_ip.clear();
            }
        }
        Ok(true)
    }

    async fn create_user_session(
        &self,
        input: CreateSessionInput,
    ) -> Result<UserSessionRecord, StoreError> {
        let token_hash = validate_sha256_hex(&input.token_hash, "token_hash")?;
        let device_id = validate_optional_device_id(input.device_id.as_deref())?;
        let client_info =
            validate_text_field(&input.client_info, MAX_CLIENT_INFO_LEN, "client_info")?;

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if !guard.users_by_id.contains_key(&input.user_id) {
            return Err(StoreError::NotFound(format!(
                "user {} not found",
                input.user_id
            )));
        }
        if guard
            .sessions_by_id
            .values()
            .any(|s| s.token_hash == token_hash)
        {
            return Err(StoreError::Conflict("duplicate session token_hash".into()));
        }

        let now = Utc::now();
        let rec = UserSessionRecord {
            id: Uuid::new_v4(),
            user_id: input.user_id,
            device_id,
            family_id: input.family_id.unwrap_or_else(Uuid::new_v4),
            token_hash,
            prev_token_hash: None,
            prev_grace_until: None,
            rotated_at: now,
            expires_at: input.expires_at,
            revoked_at: None,
            client_info,
            created_at: now,
        };
        guard.sessions_by_id.insert(rec.id, rec.clone());
        Ok(rec)
    }

    async fn get_user_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<UserSessionRecord>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.sessions_by_id.get(&session_id).cloned())
    }

    async fn list_user_sessions(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<UserSessionRecord>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let mut list: Vec<UserSessionRecord> = guard
            .sessions_by_id
            .values()
            .filter(|s| s.user_id == user_id)
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(list)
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

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(&sid) = guard.session_by_retired_hash.get(&presented) {
            if let Some((family_id, user_id)) = guard
                .sessions_by_id
                .get(&sid)
                .map(|s| (s.family_id, s.user_id))
            {
                for session in guard.sessions_by_id.values_mut() {
                    if session.family_id == family_id && session.revoked_at.is_none() {
                        session.revoked_at = Some(now);
                    }
                }
                return Err(StoreError::TokenReplayDetected { family_id, user_id });
            }
        }

        let matched_id = guard
            .sessions_by_id
            .iter()
            .find(|(_, s)| {
                s.token_hash == presented || s.prev_token_hash.as_deref() == Some(&presented)
            })
            .map(|(&id, _)| id);

        let Some(sid) = matched_id else {
            return Err(StoreError::Unauthorized("invalid refresh token".into()));
        };

        let existing = guard
            .sessions_by_id
            .get(&sid)
            .cloned()
            .expect("session exists");

        if existing.token_hash == presented {
            if existing.revoked_at.is_some() {
                return Err(StoreError::Unauthorized("session has been revoked".into()));
            }
            if existing.expires_at <= now {
                return Err(StoreError::Unauthorized("refresh token expired".into()));
            }
            if let Some(old_prev) = existing.prev_token_hash.clone() {
                guard.session_by_retired_hash.insert(old_prev, sid);
            }
            let session = guard.sessions_by_id.get_mut(&sid).unwrap();
            session.prev_token_hash = Some(session.token_hash.clone());
            session.prev_grace_until = Some(now + grace_chrono);
            session.token_hash = replacement;
            session.rotated_at = now;
            session.expires_at = new_expires_at;
            return Ok(session.clone());
        }

        // Matched prev_token_hash
        let within_grace = existing.revoked_at.is_none()
            && existing.expires_at > now
            && existing
                .prev_grace_until
                .map(|until| now <= until)
                .unwrap_or(false);

        if within_grace {
            guard
                .session_by_retired_hash
                .insert(existing.token_hash.clone(), sid);
            let session = guard.sessions_by_id.get_mut(&sid).unwrap();
            // One-shot grace consumption: clear prev_grace_until so a second replay revokes family.
            session.prev_grace_until = None;
            session.token_hash = replacement;
            session.rotated_at = now;
            session.expires_at = new_expires_at;
            return Ok(session.clone());
        }

        let family_id = existing.family_id;
        let user_id = existing.user_id;
        for session in guard.sessions_by_id.values_mut() {
            if session.family_id == family_id && session.revoked_at.is_none() {
                session.revoked_at = Some(now);
            }
        }
        Err(StoreError::TokenReplayDetected { family_id, user_id })
    }

    async fn revoke_session(&self, session_id: Uuid) -> Result<bool, StoreError> {
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(s) = guard.sessions_by_id.get_mut(&session_id) {
            if s.revoked_at.is_none() {
                s.revoked_at = Some(Utc::now());
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn get_active_session_by_refresh_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<UserSessionRecord>, StoreError> {
        let clean_hash = validate_sha256_hex(token_hash, "token_hash")?;
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        for s in guard.sessions_by_id.values() {
            if s.revoked_at.is_some() || s.expires_at <= now {
                continue;
            }
            let matches_curr = s.token_hash == clean_hash;
            let matches_prev_grace = s.prev_token_hash.as_deref() == Some(clean_hash.as_str())
                && s.prev_grace_until.is_some_and(|u| u >= now);
            if matches_curr || matches_prev_grace {
                return Ok(Some(s.clone()));
            }
        }
        Ok(None)
    }

    async fn revoke_session_by_refresh_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<UserSessionRecord>, StoreError> {
        let clean_hash = validate_sha256_hex(token_hash, "token_hash")?;
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        for s in guard.sessions_by_id.values_mut() {
            if s.revoked_at.is_some() || s.expires_at <= now {
                continue;
            }
            let matches_curr = s.token_hash == clean_hash;
            let matches_prev_grace = s.prev_token_hash.as_deref() == Some(clean_hash.as_str())
                && s.prev_grace_until.is_some_and(|u| u >= now);
            if matches_curr || matches_prev_grace {
                s.revoked_at = Some(now);
                return Ok(Some(s.clone()));
            }
        }
        Ok(None)
    }

    async fn revoke_session_family(&self, family_id: Uuid) -> Result<u64, StoreError> {
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        let mut count = 0;
        for s in guard.sessions_by_id.values_mut() {
            if s.family_id == family_id && s.revoked_at.is_none() {
                s.revoked_at = Some(now);
                count += 1;
            }
        }
        Ok(count)
    }

    async fn revoke_user_sessions(&self, user_id: Uuid) -> Result<u64, StoreError> {
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        let mut count = 0;
        for s in guard.sessions_by_id.values_mut() {
            if s.user_id == user_id && s.revoked_at.is_none() {
                s.revoked_at = Some(now);
                count += 1;
            }
        }
        Ok(count)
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let now = Utc::now();
        let mut count = 0;
        for s in guard.sessions_by_id.values_mut() {
            if s.user_id == user_id
                && s.device_id.as_deref() == Some(norm.as_str())
                && s.revoked_at.is_none()
            {
                s.revoked_at = Some(now);
                count += 1;
            }
        }
        Ok(count)
    }
}
