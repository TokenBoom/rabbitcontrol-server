use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::store::{
    normalize_display_mac_address, normalize_mac_addr, validate_text_field,
    validate_total_memory_mb, MAX_CPU_MODEL_LEN, MAX_GPU_MODEL_LEN, MAX_OS_VERSION_LEN,
};

use super::codec_udp::canonical_socket_addr;
use super::types::{
    ActiveControllerSummary, MAX_ACTIVE_CONTROLLERS, MAX_APP_VERSION_LEN, MAX_ARCH_LEN,
    MAX_CONTROLLER_DEVICE_ID_LEN, MAX_CONTROLLER_MODE_LEN, MAX_DEVICE_GROUP_LEN, MAX_HOSTNAME_LEN,
    MAX_LAN_ADDRS, MAX_LAN_ADDR_LEN, MAX_NONCE_LEN, MAX_OS_LEN, MAX_PUBLIC_TCP_ADDRS,
    MAX_PUBLIC_TCP_ADDR_LEN, MAX_SESSION_ID_LEN,
};

const MAX_RATE_LIMIT_TRACKED_KEYS: usize = 16_384;

pub(super) fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub(super) fn validate_optional_signal_mac_addr(
    mac_addr: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let Some(raw) = mac_addr else {
        return Ok(None);
    };
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err("mac_addr must not contain NUL or control characters");
    }
    if raw.trim().is_empty() {
        return Ok(None);
    }
    normalize_mac_addr(raw)
        .map(Some)
        .ok_or("invalid unicast mac_addr")
}

pub(super) fn validate_ascii_token(
    val: &str,
    max_len: usize,
    field: &'static str,
) -> Result<(), String> {
    if val.len() > max_len {
        return Err(format!("{field} exceeds maximum length of {max_len} bytes"));
    }
    if !val.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{field} must contain only printable ASCII non-whitespace characters"
        ));
    }
    Ok(())
}

pub(super) fn resolve_optional_ascii_token(
    opt: Option<String>,
    max_len: usize,
    default_bytes: usize,
    field: &'static str,
) -> Result<String, String> {
    match opt {
        None => Ok(random_hex(default_bytes)),
        Some(s) if s.is_empty() => Ok(random_hex(default_bytes)),
        Some(s) => {
            validate_ascii_token(&s, max_len, field)?;
            Ok(s)
        }
    }
}

pub(super) fn validate_optional_tcp_punch_nonce(
    nonce: Option<String>,
) -> Result<Option<String>, String> {
    let Some(raw) = nonce else {
        return Ok(None);
    };
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err("nonce must not contain NUL or control characters".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("nonce must not be empty".into());
    }
    validate_ascii_token(trimmed, MAX_NONCE_LEN, "nonce")?;
    Ok(Some(trimmed.to_string()))
}

pub(super) fn validate_lan_addrs(addrs: &[String]) -> Result<(), String> {
    if addrs.len() > MAX_LAN_ADDRS {
        return Err(format!(
            "lan_addrs exceeds maximum of {MAX_LAN_ADDRS} entries"
        ));
    }
    for addr in addrs {
        if addr.is_empty() || addr.len() > MAX_LAN_ADDR_LEN {
            return Err(format!(
                "each lan_addrs entry must be 1..={MAX_LAN_ADDR_LEN} bytes"
            ));
        }
        if !addr.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "lan_addrs entries must contain only printable ASCII non-whitespace characters"
                    .into(),
            );
        }
    }
    Ok(())
}

pub(super) fn validate_public_tcp_addrs(addrs: &[String]) -> Result<Vec<String>, String> {
    if addrs.len() > MAX_PUBLIC_TCP_ADDRS {
        return Err(format!(
            "public_tcp_addrs exceeds maximum of {MAX_PUBLIC_TCP_ADDRS} entries"
        ));
    }
    let mut out = Vec::with_capacity(addrs.len());
    for raw in addrs {
        if raw.is_empty() || raw.len() > MAX_PUBLIC_TCP_ADDR_LEN {
            return Err(format!(
                "each public_tcp_addrs entry must be 1..={MAX_PUBLIC_TCP_ADDR_LEN} bytes"
            ));
        }
        let parsed: SocketAddr = raw
            .parse()
            .map_err(|_| "each public_tcp_addrs entry must be a valid SocketAddr".to_string())?;
        let canonical = canonical_socket_addr(parsed);
        if canonical.port() == 0 {
            return Err("public_tcp_addrs port must be non-zero".into());
        }
        if canonical.ip().is_unspecified() {
            return Err("public_tcp_addrs IP must not be unspecified".into());
        }
        let formatted = canonical.to_string();
        if !out.contains(&formatted) {
            out.push(formatted);
        }
    }
    Ok(out)
}

pub(super) fn validate_metadata_field(
    val: &str,
    max_len: usize,
    field: &'static str,
) -> Result<(), String> {
    if val.len() > max_len {
        return Err(format!("{field} exceeds maximum length of {max_len} bytes"));
    }
    if val.contains('\0') || val.chars().any(char::is_control) {
        return Err(format!(
            "{field} must not contain NUL or control characters"
        ));
    }
    Ok(())
}

pub(super) struct RegisterMetadataFields<'a> {
    pub(super) hostname: &'a str,
    pub(super) os: &'a str,
    pub(super) app_version: &'a str,
    pub(super) arch: &'a str,
    pub(super) cpu_model: &'a str,
    pub(super) mac_address: &'a str,
    pub(super) total_memory_mb: u64,
    pub(super) os_version: &'a str,
    pub(super) gpu_model: &'a str,
    pub(super) device_group: &'a str,
    pub(super) lan_addrs: &'a [String],
}

pub(super) fn validate_register_fields(
    fields: RegisterMetadataFields<'_>,
) -> Result<String, String> {
    validate_metadata_field(fields.hostname, MAX_HOSTNAME_LEN, "hostname")?;
    validate_metadata_field(fields.os, MAX_OS_LEN, "os")?;
    validate_metadata_field(fields.app_version, MAX_APP_VERSION_LEN, "app_version")?;
    validate_metadata_field(fields.arch, MAX_ARCH_LEN, "arch")?;
    validate_metadata_field(fields.cpu_model, MAX_CPU_MODEL_LEN, "cpu_model")?;
    let norm_mac_address =
        normalize_display_mac_address(fields.mac_address).map_err(|e| e.to_string())?;
    validate_total_memory_mb(fields.total_memory_mb).map_err(|e| e.to_string())?;
    validate_metadata_field(fields.os_version, MAX_OS_VERSION_LEN, "os_version")?;
    validate_metadata_field(fields.gpu_model, MAX_GPU_MODEL_LEN, "gpu_model")?;
    validate_metadata_field(fields.device_group, MAX_DEVICE_GROUP_LEN, "device_group")?;
    validate_lan_addrs(fields.lan_addrs)?;
    Ok(norm_mac_address)
}

pub(super) fn validate_optional_signal_text(
    raw: Option<&str>,
    max_len: usize,
    field: &'static str,
) -> Result<Option<String>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let cleaned = validate_text_field(val, max_len, field).map_err(|e| e.to_string())?;
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

pub(super) fn validate_optional_signal_mac_address(
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let cleaned = normalize_display_mac_address(val).map_err(|e| e.to_string())?;
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

pub(super) fn validate_optional_signal_total_memory_mb(
    raw: Option<u64>,
) -> Result<Option<u64>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let checked = validate_total_memory_mb(val).map_err(|e| e.to_string())?;
    if checked == 0 {
        Ok(None)
    } else {
        Ok(Some(checked))
    }
}

pub(super) fn non_empty_opt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(super) fn validate_active_controllers(items: &[ActiveControllerSummary]) -> Result<(), String> {
    if items.len() > MAX_ACTIVE_CONTROLLERS {
        return Err(format!(
            "active_controllers exceeds maximum of {MAX_ACTIVE_CONTROLLERS} entries"
        ));
    }
    for item in items {
        if item.session_id.is_empty() {
            return Err("active_controllers session_id must not be empty".into());
        }
        validate_ascii_token(&item.session_id, MAX_SESSION_ID_LEN, "session_id")?;
        validate_metadata_field(
            &item.controller_device_id,
            MAX_CONTROLLER_DEVICE_ID_LEN,
            "controller_device_id",
        )?;
        validate_metadata_field(
            &item.controller_device_name,
            MAX_HOSTNAME_LEN,
            "controller_device_name",
        )?;
        validate_metadata_field(&item.controller_os, MAX_OS_LEN, "controller_os")?;
        validate_metadata_field(&item.mode, MAX_CONTROLLER_MODE_LEN, "mode")?;
    }
    Ok(())
}

pub(super) fn check_sliding_window_rate_limit<K>(
    table: &DashMap<K, VecDeque<Instant>>,
    key: K,
    max_requests: usize,
    window: Duration,
) -> bool
where
    K: Eq + std::hash::Hash + Clone,
{
    if max_requests == 0 {
        return false;
    }
    let now = Instant::now();
    if table.len() >= MAX_RATE_LIMIT_TRACKED_KEYS && !table.contains_key(&key) {
        table.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= window)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
        if table.len() >= MAX_RATE_LIMIT_TRACKED_KEYS {
            let evict_keys: Vec<K> = table
                .iter()
                .take(256)
                .map(|entry| entry.key().clone())
                .collect();
            for k in evict_keys {
                table.remove(&k);
            }
        }
    }

    let mut entry = table.entry(key).or_default();
    let queue = entry.value_mut();
    while queue
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= window)
    {
        queue.pop_front();
    }
    if queue.len() >= max_requests {
        return false;
    }
    queue.push_back(now);
    true
}
