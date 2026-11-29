use rand::rngs::OsRng;
use rand::Rng;

use super::types::{
    DeviceHardwareUpdate, RegisterInput, StoreError, MAX_APP_VERSION_LEN, MAX_ARCH_LEN,
    MAX_CPU_MODEL_LEN, MAX_DEVICE_GROUP_LEN, MAX_DEVICE_KEY_LEN, MAX_EMAIL_LEN, MAX_GPU_MODEL_LEN,
    MAX_HOSTNAME_LEN, MAX_LAST_LAN_ADDRS, MAX_LAST_LAN_ADDR_LEN, MAX_LAST_PUBLIC_IP_LEN,
    MAX_MAC_ADDRESS_LEN, MAX_MAC_ADDR_LEN, MAX_OS_LEN, MAX_OS_VERSION_LEN, MAX_TOTAL_MEMORY_MB,
    ROLE_ADMIN, ROLE_USER, STATUS_ACTIVE, STATUS_DISABLED,
};

/// Normalize a device ID by stripping ASCII whitespace and dashes.
pub fn normalize_device_id(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect()
}

/// Check whether `id` is a valid 9-digit numeric device ID in `100000000..=999999999`.
pub fn is_valid_device_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 9 && (b'1'..=b'9').contains(&bytes[0]) && bytes.iter().all(u8::is_ascii_digit)
}

/// Format a 9-digit device ID as `"123 456 789"`.
pub fn format_device_id(id: &str) -> String {
    if id.len() == 9 && id.is_ascii() {
        format!("{} {} {}", &id[0..3], &id[3..6], &id[6..9])
    } else {
        id.to_string()
    }
}

/// Generate a cryptographically random 9-digit device ID in `100000000..=999999999`.
pub fn generate_device_id() -> String {
    let code: u32 = OsRng.gen_range(100_000_000..=999_999_999);
    format!("{code:09}")
}

/// Escape SQL `LIKE`/`ILIKE` wildcard characters (`\`, `%`, `_`) using `\` as the escape char.
pub fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Normalize an email address by trimming whitespace and lowercasing ASCII characters.
pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Validate and normalize an email address.
pub fn validate_email(raw: &str) -> Result<String, StoreError> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "email must not contain NUL or control characters".into(),
        ));
    }
    let norm = normalize_email(raw);
    if norm.is_empty() || norm.len() > MAX_EMAIL_LEN {
        return Err(StoreError::InvalidInput(format!(
            "email must be 1..={MAX_EMAIL_LEN} bytes"
        )));
    }
    let Some((local, domain)) = norm.split_once('@') else {
        return Err(StoreError::InvalidInput(
            "email must contain a single '@'".into(),
        ));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || norm.chars().any(char::is_whitespace)
    {
        return Err(StoreError::InvalidInput("invalid email format".into()));
    }
    Ok(norm)
}

pub fn validate_role(raw: &str) -> Result<String, StoreError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        ROLE_ADMIN | ROLE_USER => Ok(norm),
        _ => Err(StoreError::InvalidInput(format!(
            "invalid role '{raw}' (expected 'admin' or 'user')"
        ))),
    }
}

pub fn validate_status(raw: &str) -> Result<String, StoreError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        STATUS_ACTIVE | STATUS_DISABLED => Ok(norm),
        _ => Err(StoreError::InvalidInput(format!(
            "invalid status '{raw}' (expected 'active' or 'disabled')"
        ))),
    }
}

pub fn validate_sha256_hex(raw: &str, field: &'static str) -> Result<String, StoreError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StoreError::InvalidInput(format!(
            "{field} must be a 64-character hex string"
        )));
    }
    Ok(norm)
}

pub fn validate_text_field(
    raw: &str,
    max_len: usize,
    field: &'static str,
) -> Result<String, StoreError> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(format!(
            "{field} must not contain NUL or control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.len() > max_len {
        return Err(StoreError::InvalidInput(format!(
            "{field} exceeds maximum length of {max_len} bytes"
        )));
    }
    Ok(trimmed.to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly parse a 6-byte unicast Ethernet MAC address delimited by `:` or `-`.
///
/// Rejects mixed separators, malformed lengths, non-hex characters, all-zero
/// (`00:00:00:00:00:00`), broadcast (`ff:ff:ff:ff:ff:ff`), and multicast
/// (`(b0 & 0x01) != 0`) MAC addresses.
pub fn parse_mac_addr_bytes(raw: &str) -> Option<[u8; 6]> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != MAX_MAC_ADDR_LEN {
        return None;
    }
    let sep = bytes[2];
    if sep != b':' && sep != b'-' {
        return None;
    }
    if bytes[5] != sep || bytes[8] != sep || bytes[11] != sep || bytes[14] != sep {
        return None;
    }
    let mut octets = [0u8; 6];
    for (i, slot) in octets.iter_mut().enumerate() {
        let base = i * 3;
        let hi = hex_nibble(bytes[base])?;
        let lo = hex_nibble(bytes[base + 1])?;
        *slot = (hi << 4) | lo;
    }
    if octets == [0u8; 6] || octets == [0xFFu8; 6] || (octets[0] & 0x01) != 0 {
        return None;
    }
    Some(octets)
}

/// Validate and normalize a unicast MAC address (`:` or `-` delimited) into lowercase
/// `aa:bb:cc:dd:ee:ff` form.
pub fn normalize_mac_addr(raw: &str) -> Option<String> {
    let b = parse_mac_addr_bytes(raw)?;
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    ))
}

pub(super) fn validate_optional_mac_addr(raw: Option<&str>) -> Result<Option<String>, StoreError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.contains('\0') || s.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "mac_addr must not contain NUL or control characters".into(),
        ));
    }
    if s.trim().is_empty() {
        return Ok(None);
    }
    normalize_mac_addr(s)
        .map(Some)
        .ok_or_else(|| StoreError::InvalidInput("invalid unicast mac_addr".into()))
}

pub(super) fn validate_optional_lan_addrs(
    raw: Option<&[String]>,
) -> Result<Option<(Vec<String>, String)>, StoreError> {
    let Some(addrs) = raw else {
        return Ok(None);
    };
    if addrs.is_empty() {
        return Ok(None);
    }
    if addrs.len() > MAX_LAST_LAN_ADDRS {
        return Err(StoreError::InvalidInput(format!(
            "last_lan_addrs exceeds maximum of {MAX_LAST_LAN_ADDRS} entries"
        )));
    }
    for addr in addrs {
        if addr.is_empty() || addr.len() > MAX_LAST_LAN_ADDR_LEN {
            return Err(StoreError::InvalidInput(format!(
                "each last_lan_addrs entry must be 1..={MAX_LAST_LAN_ADDR_LEN} bytes"
            )));
        }
        if !addr.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(StoreError::InvalidInput(
                "last_lan_addrs entries must contain only printable ASCII non-whitespace characters"
                    .into(),
            ));
        }
    }
    let json = serde_json::to_string(addrs).map_err(|err| {
        StoreError::InvalidInput(format!("failed to encode last_lan_addrs: {err}"))
    })?;
    Ok(Some((addrs.to_vec(), json)))
}

pub(super) fn validate_optional_public_ip(raw: Option<&str>) -> Result<Option<String>, StoreError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.contains('\0') || s.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "last_public_ip must not contain NUL or control characters".into(),
        ));
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_LAST_PUBLIC_IP_LEN {
        return Err(StoreError::InvalidInput(format!(
            "last_public_ip exceeds maximum length of {MAX_LAST_PUBLIC_IP_LEN} bytes"
        )));
    }
    let parsed: std::net::IpAddr = trimmed
        .parse()
        .map_err(|_| StoreError::InvalidInput("invalid last_public_ip".into()))?;
    let canonical = match parsed {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    };
    Ok(Some(canonical.to_string()))
}

pub fn normalize_display_mac_address(raw: &str) -> Result<String, StoreError> {
    let cleaned = validate_text_field(raw, MAX_MAC_ADDRESS_LEN, "mac_address")?;
    if cleaned.is_empty() {
        return Ok(String::new());
    }
    Ok(normalize_mac_addr(&cleaned).unwrap_or(cleaned))
}

pub fn validate_total_memory_mb(val: u64) -> Result<u64, StoreError> {
    if val > MAX_TOTAL_MEMORY_MB {
        return Err(StoreError::InvalidInput(
            "total_memory_mb exceeds maximum supported value".into(),
        ));
    }
    Ok(val)
}

pub(super) struct ValidatedHardwareUpdate {
    pub(super) cpu_model: Option<String>,
    pub(super) mac_address: Option<String>,
    pub(super) total_memory_mb: Option<i64>,
    pub(super) os_version: Option<String>,
    pub(super) gpu_model: Option<String>,
}

fn validate_optional_non_empty_text(
    raw: Option<&str>,
    max_len: usize,
    field: &'static str,
) -> Result<Option<String>, StoreError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let cleaned = validate_text_field(val, max_len, field)?;
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

pub(super) fn validate_hardware_update(
    update: &DeviceHardwareUpdate<'_>,
) -> Result<ValidatedHardwareUpdate, StoreError> {
    let cpu_model =
        validate_optional_non_empty_text(update.cpu_model, MAX_CPU_MODEL_LEN, "cpu_model")?;
    let mac_address = match update.mac_address {
        Some(raw) => {
            let norm = normalize_display_mac_address(raw)?;
            if norm.is_empty() {
                None
            } else {
                Some(norm)
            }
        }
        None => None,
    };
    let total_memory_mb = match update.total_memory_mb {
        Some(val) => {
            let checked = validate_total_memory_mb(val)?;
            if checked == 0 {
                None
            } else {
                Some(i64::try_from(checked).map_err(|_| {
                    StoreError::InvalidInput(
                        "total_memory_mb exceeds maximum supported value".into(),
                    )
                })?)
            }
        }
        None => None,
    };
    let os_version =
        validate_optional_non_empty_text(update.os_version, MAX_OS_VERSION_LEN, "os_version")?;
    let gpu_model =
        validate_optional_non_empty_text(update.gpu_model, MAX_GPU_MODEL_LEN, "gpu_model")?;
    Ok(ValidatedHardwareUpdate {
        cpu_model,
        mac_address,
        total_memory_mb,
        os_version,
        gpu_model,
    })
}

pub(super) struct ValidatedRegisterInput {
    pub(super) device_key: String,
    pub(super) hostname: String,
    pub(super) os: String,
    pub(super) app_version: String,
    pub(super) arch: String,
    pub(super) cpu_model: String,
    pub(super) mac_address: String,
    pub(super) total_memory_mb: u64,
    pub(super) os_version: String,
    pub(super) gpu_model: String,
    pub(super) device_group: String,
    pub(super) mac_addr: Option<String>,
    pub(super) wol_enabled: Option<bool>,
    pub(super) last_lan_addrs: Option<Vec<String>>,
    pub(super) last_lan_addrs_json: Option<String>,
    pub(super) last_public_ip: Option<String>,
}

pub(super) fn validate_register_input(
    input: &RegisterInput,
) -> Result<ValidatedRegisterInput, StoreError> {
    let device_key = validate_text_field(&input.device_key, MAX_DEVICE_KEY_LEN, "device_key")?;
    if device_key.is_empty() {
        return Err(StoreError::InvalidInput(format!(
            "device_key must be 1..={MAX_DEVICE_KEY_LEN} bytes"
        )));
    }
    let hostname = validate_text_field(&input.hostname, MAX_HOSTNAME_LEN, "hostname")?;
    let os = validate_text_field(&input.os, MAX_OS_LEN, "os")?;
    let app_version = validate_text_field(&input.app_version, MAX_APP_VERSION_LEN, "app_version")?;
    let arch = validate_text_field(&input.arch, MAX_ARCH_LEN, "arch")?;
    let cpu_model = validate_text_field(&input.cpu_model, MAX_CPU_MODEL_LEN, "cpu_model")?;
    let mac_address = normalize_display_mac_address(&input.mac_address)?;
    let total_memory_mb = validate_total_memory_mb(input.total_memory_mb)?;
    let os_version = validate_text_field(&input.os_version, MAX_OS_VERSION_LEN, "os_version")?;
    let gpu_model = validate_text_field(&input.gpu_model, MAX_GPU_MODEL_LEN, "gpu_model")?;
    let device_group =
        validate_text_field(&input.device_group, MAX_DEVICE_GROUP_LEN, "device_group")?;
    let mac_addr = validate_optional_mac_addr(input.mac_addr.as_deref())?;
    let (last_lan_addrs, last_lan_addrs_json) =
        match validate_optional_lan_addrs(input.last_lan_addrs.as_deref())? {
            Some((vec, json)) => (Some(vec), Some(json)),
            None => (None, None),
        };
    let last_public_ip = validate_optional_public_ip(input.last_public_ip.as_deref())?;
    Ok(ValidatedRegisterInput {
        device_key,
        hostname,
        os,
        app_version,
        arch,
        cpu_model,
        mac_address,
        total_memory_mb,
        os_version,
        gpu_model,
        device_group,
        mac_addr,
        wol_enabled: input.wol_enabled,
        last_lan_addrs,
        last_lan_addrs_json,
        last_public_ip,
    })
}

pub(super) fn validate_optional_device_id(raw: Option<&str>) -> Result<Option<String>, StoreError> {
    match raw {
        Some(did) => {
            let norm = normalize_device_id(did);
            if !is_valid_device_id(&norm) {
                return Err(StoreError::InvalidInput(format!(
                    "invalid device_id: {did}"
                )));
            }
            Ok(Some(norm))
        }
        None => Ok(None),
    }
}
