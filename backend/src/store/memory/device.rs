use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{MemoryDeviceStore, MemoryState};
use crate::store::traits::DeviceStore;
use crate::store::types::{
    default_allow_remote_control_for_os, DeviceHardwareUpdate, DeviceRecord, RegisterInput,
    RelaySessionLog, StoreError, MAX_DEVICE_ALIAS_LEN, MAX_DEVICE_PUBKEY_LEN,
    MAX_ID_GENERATION_ATTEMPTS, MAX_LIST_LIMIT,
};
use crate::store::validation::{
    generate_device_id, is_valid_device_id, normalize_device_id, validate_hardware_update,
    validate_optional_lan_addrs, validate_optional_mac_addr, validate_optional_public_ip,
    validate_register_input, validate_text_field,
};

fn memory_device_matches(
    guard: &MemoryState,
    rec: &DeviceRecord,
    q_lower: Option<&str>,
    q_norm: Option<&str>,
) -> bool {
    match (q_lower, q_norm) {
        (Some(q), Some(qn)) => {
            let email_match = rec
                .owner_user_id
                .and_then(|uid| guard.users_by_id.get(&uid))
                .is_some_and(|u| u.email.to_lowercase().contains(q));
            (!qn.is_empty() && rec.device_id.contains(qn))
                || rec.hostname.to_lowercase().contains(q)
                || rec.os.to_lowercase().contains(q)
                || rec.device_group.to_lowercase().contains(q)
                || rec.alias.to_lowercase().contains(q)
                || email_match
        }
        _ => true,
    }
}

#[async_trait]
impl DeviceStore for MemoryDeviceStore {
    async fn register_or_get(&self, input: RegisterInput) -> Result<DeviceRecord, StoreError> {
        let v = validate_register_input(&input)?;
        let now = Utc::now();

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(existing_id) = guard.by_key.get(&v.device_key).cloned() {
            if let Some(existing) = guard.by_id.get_mut(&existing_id) {
                if existing.disabled {
                    return Err(StoreError::DeviceDisabled(existing.device_id.clone()));
                }
                if !v.hostname.is_empty() {
                    existing.hostname = v.hostname;
                }
                let prev_os_empty = existing.os.is_empty();
                if !v.os.is_empty() {
                    existing.os = v.os;
                    if prev_os_empty && !default_allow_remote_control_for_os(&existing.os) {
                        existing.allow_remote_control = false;
                    }
                }
                if !v.app_version.is_empty() {
                    existing.app_version = v.app_version;
                }
                if !v.arch.is_empty() {
                    existing.arch = v.arch;
                }
                if !v.cpu_model.is_empty() {
                    existing.cpu_model = v.cpu_model;
                }
                if !v.mac_address.is_empty() {
                    existing.mac_address = v.mac_address;
                }
                if v.total_memory_mb > 0 {
                    existing.total_memory_mb = v.total_memory_mb;
                }
                if !v.os_version.is_empty() {
                    existing.os_version = v.os_version;
                }
                if !v.gpu_model.is_empty() {
                    existing.gpu_model = v.gpu_model;
                }
                if !v.device_group.is_empty() {
                    existing.device_group = v.device_group;
                }
                if let Some(mac) = v.mac_addr {
                    existing.mac_addr = Some(mac);
                }
                if let Some(wol) = v.wol_enabled {
                    existing.wol_enabled = wol;
                }
                if let Some(addrs) = v.last_lan_addrs {
                    existing.last_lan_addrs = addrs;
                }
                if let Some(pub_ip) = v.last_public_ip {
                    existing.last_public_ip = pub_ip;
                }
                existing.last_seen_at = now;
                return Ok(existing.clone());
            }
        }

        let default_allow_rc = default_allow_remote_control_for_os(&v.os);
        for _ in 0..MAX_ID_GENERATION_ATTEMPTS {
            let candidate_id = generate_device_id();
            if !guard.by_id.contains_key(&candidate_id) {
                let record = DeviceRecord {
                    device_id: candidate_id.clone(),
                    device_key: v.device_key.clone(),
                    hostname: v.hostname,
                    os: v.os,
                    app_version: v.app_version,
                    arch: v.arch,
                    cpu_model: v.cpu_model,
                    mac_address: v.mac_address,
                    total_memory_mb: v.total_memory_mb,
                    os_version: v.os_version,
                    gpu_model: v.gpu_model,
                    device_group: v.device_group,
                    disabled: false,
                    created_at: now,
                    last_seen_at: now,
                    owner_user_id: None,
                    alias: String::new(),
                    device_pubkey: String::new(),
                    allow_remote_assist: false,
                    allow_remote_control: default_allow_rc,
                    bound_at: None,
                    mac_addr: v.mac_addr,
                    wol_enabled: v.wol_enabled.unwrap_or(false),
                    last_lan_addrs: v.last_lan_addrs.unwrap_or_default(),
                    last_public_ip: v.last_public_ip.unwrap_or_default(),
                };
                guard.by_key.insert(v.device_key, candidate_id.clone());
                guard.by_id.insert(candidate_id, record.clone());
                return Ok(record);
            }
        }

        Err(StoreError::IdAllocationExhausted)
    }

    async fn get_by_id(&self, device_id: &str) -> Result<Option<DeviceRecord>, StoreError> {
        let norm = normalize_device_id(device_id);
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.by_id.get(&norm).cloned())
    }

    async fn get_by_key(&self, device_key: &str) -> Result<Option<DeviceRecord>, StoreError> {
        let clean = device_key.trim();
        if clean.is_empty() {
            return Ok(None);
        }
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard
            .by_key
            .get(clean)
            .and_then(|id| guard.by_id.get(id))
            .cloned())
    }

    async fn verify_key(&self, device_id: &str, device_key: &str) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard
            .by_id
            .get(&norm)
            .map(|r| r.device_key == device_key.trim())
            .unwrap_or(false))
    }

    async fn list_devices(
        &self,
        query: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<DeviceRecord>, StoreError> {
        let limit = limit.clamp(1, MAX_LIST_LIMIT);
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let q_lower = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let q_norm = q_lower.as_deref().map(normalize_device_id);

        let mut list: Vec<DeviceRecord> = guard
            .by_id
            .values()
            .filter(|rec| memory_device_matches(&guard, rec, q_lower.as_deref(), q_norm.as_deref()))
            .cloned()
            .collect();

        list.sort_by(|a, b| {
            b.last_seen_at
                .cmp(&a.last_seen_at)
                .then_with(|| a.device_id.cmp(&b.device_id))
        });
        Ok(list.into_iter().skip(offset).take(limit).collect())
    }

    async fn count_devices_filtered(&self, query: Option<&str>) -> Result<u64, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let q_lower = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let q_norm = q_lower.as_deref().map(normalize_device_id);
        let count = guard
            .by_id
            .values()
            .filter(|rec| memory_device_matches(&guard, rec, q_lower.as_deref(), q_norm.as_deref()))
            .count();
        Ok(count as u64)
    }

    async fn touch_last_seen(&self, device_id: &str) -> Result<(), StoreError> {
        let norm = normalize_device_id(device_id);
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            rec.last_seen_at = Utc::now();
        }
        Ok(())
    }

    async fn set_disabled(&self, device_id: &str, disabled: bool) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            rec.disabled = disabled;
            return Ok(true);
        }
        Ok(false)
    }

    async fn delete_device(&self, device_id: &str) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(removed) = guard.by_id.remove(&norm) {
            guard.by_key.remove(&removed.device_key);
            return Ok(true);
        }
        Ok(false)
    }

    async fn count_devices(&self) -> Result<u64, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.by_id.len() as u64)
    }

    async fn health_check(&self) -> Result<(), StoreError> {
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        guard.relay_logs.push(RelaySessionLog {
            session_id: session_id.to_string(),
            host_id: norm_host,
            client_id: norm_client,
            bytes_up,
            bytes_down,
            started_at,
            ended_at,
        });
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

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        let Some(rec) = guard.by_id.get_mut(&norm) else {
            return Ok(None);
        };
        let prev_owner = rec.owner_user_id;
        if rec.owner_user_id != Some(user_id) {
            rec.allow_remote_assist = false;
            rec.allow_remote_control = default_allow_remote_control_for_os(&rec.os);
            rec.mac_addr = None;
            rec.wol_enabled = false;
            rec.last_lan_addrs.clear();
            rec.last_public_ip.clear();
            if alias.is_none() {
                rec.alias.clear();
            }
            if pubkey.is_none() {
                rec.device_pubkey.clear();
            }
        }
        if let Some(a) = alias {
            rec.alias = a;
        }
        if let Some(pk) = pubkey {
            rec.device_pubkey = pk;
        }
        rec.owner_user_id = Some(user_id);
        rec.bound_at = Some(Utc::now());
        Ok(Some((rec.clone(), prev_owner)))
    }

    async fn list_user_devices(&self, user_id: Uuid) -> Result<Vec<DeviceRecord>, StoreError> {
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        let mut list: Vec<DeviceRecord> = guard
            .by_id
            .values()
            .filter(|rec| rec.owner_user_id == Some(user_id))
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.last_seen_at
                .cmp(&a.last_seen_at)
                .then_with(|| a.device_id.cmp(&b.device_id))
        });
        Ok(list)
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            if rec.owner_user_id == Some(owner_user_id) {
                rec.alias = clean;
                return Ok(true);
            }
        }
        Ok(false)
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            if rec.owner_user_id == Some(owner_user_id) {
                rec.owner_user_id = None;
                rec.bound_at = None;
                rec.alias.clear();
                rec.allow_remote_assist = false;
                rec.allow_remote_control = default_allow_remote_control_for_os(&rec.os);
                rec.mac_addr = None;
                rec.wol_enabled = false;
                rec.last_lan_addrs.clear();
                rec.last_public_ip.clear();
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn admin_unbind_device(&self, device_id: &str) -> Result<bool, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(false);
        }
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            if rec.owner_user_id.is_some() {
                rec.owner_user_id = None;
                rec.bound_at = None;
                rec.alias.clear();
                rec.allow_remote_assist = false;
                rec.allow_remote_control = default_allow_remote_control_for_os(&rec.os);
                rec.mac_addr = None;
                rec.wol_enabled = false;
                rec.last_lan_addrs.clear();
                rec.last_public_ip.clear();
                return Ok(true);
            }
        }
        Ok(false)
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            if owner_user_id.is_none() || rec.owner_user_id == owner_user_id {
                rec.allow_remote_assist = allow;
                return Ok(true);
            }
        }
        Ok(false)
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            if owner_user_id.is_none() || rec.owner_user_id == owner_user_id {
                rec.allow_remote_control = allow;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn get_device_owner(&self, device_id: &str) -> Result<Option<Uuid>, StoreError> {
        let norm = normalize_device_id(device_id);
        if !is_valid_device_id(&norm) {
            return Ok(None);
        }
        let guard = self.state.read().expect("MemoryDeviceStore lock poisoned");
        Ok(guard.by_id.get(&norm).and_then(|r| r.owner_user_id))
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
        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            rec.device_pubkey = clean;
            return Ok(true);
        }
        Ok(false)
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
        let lan_addrs = validate_optional_lan_addrs(last_lan_addrs)?.map(|(vec, _)| vec);
        let norm_public_ip = validate_optional_public_ip(last_public_ip)?;

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            let owner_matches = match owner_user_id {
                Some(uid) => rec.owner_user_id == Some(uid),
                None => rec.owner_user_id.is_none(),
            };
            if owner_matches {
                if let Some(mac) = norm_mac {
                    rec.mac_addr = Some(mac);
                }
                if let Some(wol) = wol_enabled {
                    rec.wol_enabled = wol;
                }
                if let Some(addrs) = lan_addrs {
                    rec.last_lan_addrs = addrs;
                }
                if let Some(pub_ip) = norm_public_ip {
                    rec.last_public_ip = pub_ip;
                }
                return Ok(true);
            }
        }
        Ok(false)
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

        let mut guard = self.state.write().expect("MemoryDeviceStore lock poisoned");
        if let Some(rec) = guard.by_id.get_mut(&norm) {
            let owner_matches = match owner_user_id {
                Some(uid) => rec.owner_user_id == Some(uid),
                None => rec.owner_user_id.is_none(),
            };
            if owner_matches {
                if let Some(cpu_model) = v.cpu_model {
                    rec.cpu_model = cpu_model;
                }
                if let Some(mac_address) = v.mac_address {
                    rec.mac_address = mac_address;
                }
                if let Some(mem) = v.total_memory_mb {
                    rec.total_memory_mb = u64::try_from(mem.max(0)).unwrap_or(0);
                }
                if let Some(os_version) = v.os_version {
                    rec.os_version = os_version;
                }
                if let Some(gpu_model) = v.gpu_model {
                    rec.gpu_model = gpu_model;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
}
