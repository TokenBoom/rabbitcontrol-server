mod memory;
mod pg;
mod traits;
mod types;
mod validation;

#[cfg(test)]
mod tests;

pub use memory::MemoryDeviceStore;
pub use pg::PgDeviceStore;
pub use traits::{AuditStore, AuthStore, DeviceStore, PkiStore, SettingsStore, UserStore};
pub use types::{
    default_allow_remote_control_for_os, deserialize_null_default, AuditLogRecord,
    CreateSessionInput, CreateUserInput, DeviceCertRecord, DeviceHardwareUpdate, DeviceRecord,
    PkiCaRecord, RegisterInput, RelaySessionLog, ServerKeyRecord, StoreError, UpdateUserInput,
    UserRecord, UserSessionRecord, UserWithDeviceCount, DEFAULT_LIST_LIMIT, MAX_APP_VERSION_LEN,
    MAX_ARCH_LEN, MAX_AUDIT_ACTION_LEN, MAX_CLIENT_INFO_LEN, MAX_CPU_MODEL_LEN,
    MAX_DEVICE_ALIAS_LEN, MAX_DEVICE_GROUP_LEN, MAX_DEVICE_KEY_LEN, MAX_DEVICE_PUBKEY_LEN,
    MAX_DISPLAY_NAME_LEN, MAX_EMAIL_LEN, MAX_GPU_MODEL_LEN, MAX_HOSTNAME_LEN, MAX_LAST_LAN_ADDRS,
    MAX_LAST_LAN_ADDR_LEN, MAX_LAST_PUBLIC_IP_LEN, MAX_LIST_LIMIT, MAX_MAC_ADDRESS_LEN,
    MAX_MAC_ADDR_LEN, MAX_OS_LEN, MAX_OS_VERSION_LEN, MAX_REVOKE_REASON_LEN, MAX_TOTAL_MEMORY_MB,
    ROLE_ADMIN, ROLE_USER, SETTING_ALLOW_REGISTRATION, STATUS_ACTIVE, STATUS_DISABLED,
};
pub use validation::{
    escape_like_pattern, format_device_id, generate_device_id, is_valid_device_id,
    normalize_device_id, normalize_display_mac_address, normalize_email, normalize_mac_addr,
    parse_mac_addr_bytes, validate_email, validate_role, validate_sha256_hex, validate_status,
    validate_text_field, validate_total_memory_mb,
};
