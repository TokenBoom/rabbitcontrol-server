use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::auth::OwnerGrantTicket;
use crate::ephemeral::DEFAULT_MAX_RELAY_TOKENS;
use crate::store::deserialize_null_default;

pub const UDP_PROBE_MAGIC: &[u8; 4] = b"RCSP";
pub const UDP_ANSWER_MAGIC: &[u8; 4] = b"RCSA";
pub const UDP_PROTO_VERSION: u8 = 1;
pub const UDP_PROTO_VERSION_V2: u8 = 2;
pub const UDP_PROTO_VERSION_V3: u8 = 3;
pub const UDP_PROBE_LEN: usize = 22;
pub const UDP_PROBE_TOKEN_LEN: usize = 16;
pub const UDP_PROBE_V2_LEN: usize = 38;
pub const UDP_PROBE_V3_LEN: usize = 39;
pub const UDP_PROBE_V3_FLAG_REPLY_ALT_PORT: u8 = 0x01;
pub const UDP_PROBE_V3_FLAG_REPLY_ALT_IP: u8 = 0x02;
pub const UDP_PROBE_V3_FLAG_NO_PERSIST: u8 = 0x04;
pub const UDP_PROBE_V3_ALLOWED_FLAGS_MASK: u8 = UDP_PROBE_V3_FLAG_REPLY_ALT_PORT
    | UDP_PROBE_V3_FLAG_REPLY_ALT_IP
    | UDP_PROBE_V3_FLAG_NO_PERSIST;
pub const PUNCH_SECRET_LEN: usize = 16;
pub const PUNCH_START_AFTER_MAX_MS: u16 = 500;
pub const DEFAULT_RELAY_FALLBACK_AFTER_MS: u16 = 400;
pub const PEER_RTT_MAX_MS: u32 = 10_000;
pub const ANONYMOUS_DEVICE_ID: &str = "000000000";
pub const NAT_PORT_DELTA_MIN: i16 = -1024;
pub const NAT_PORT_DELTA_MAX: i16 = 1024;

pub const MAX_SIGNAL_FRAME_LEN: usize = 65_536;
pub const MAX_SESSION_ID_LEN: usize = 64;
pub const MAX_NONCE_LEN: usize = 64;
pub const MAX_LAN_ADDRS: usize = 16;
pub const MAX_LAN_ADDR_LEN: usize = 64;
pub const MAX_PUBLIC_TCP_ADDRS: usize = 4;
pub const MAX_PUBLIC_TCP_ADDR_LEN: usize = 64;
pub const MAX_HOSTNAME_LEN: usize = crate::store::MAX_HOSTNAME_LEN;
pub const MAX_OS_LEN: usize = crate::store::MAX_OS_LEN;
pub const MAX_APP_VERSION_LEN: usize = crate::store::MAX_APP_VERSION_LEN;
pub const MAX_ARCH_LEN: usize = crate::store::MAX_ARCH_LEN;
pub const MAX_DEVICE_GROUP_LEN: usize = crate::store::MAX_DEVICE_GROUP_LEN;
pub const MAX_ACTIVE_CONTROLLERS: usize = 32;
pub const MAX_CONTROLLER_DEVICE_ID_LEN: usize = 64;
pub const MAX_CONTROLLER_MODE_LEN: usize = 32;

pub const DEFAULT_MAX_SIGNAL_CONNECTIONS: usize = 8_192;
pub const DEFAULT_CONNECT_RATE_LIMIT_MAX: usize = 20;
pub const DEFAULT_CONNECT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
pub const DEFAULT_UDP_RATE_LIMIT_MAX: usize = 30;
pub const DEFAULT_UDP_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
pub const DEFAULT_WOL_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(5);
pub const DEFAULT_WOL_CALLER_RATE_LIMIT_MAX: usize = 10;
pub const DEFAULT_WOL_CALLER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
pub const DEFAULT_POWER_CALLER_RATE_LIMIT_MAX: usize = 5;
pub const DEFAULT_POWER_CALLER_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(30);
pub const DEFAULT_POWER_TARGET_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(15);
pub const DEFAULT_POWER_ACK_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_PENDING_POWER_ACTIONS: usize = 2_048;
pub const MAX_POWER_ACTION_DELAY_SECS: u16 = 300;
pub const POWER_COUNTDOWN_TTL_GRACE: Duration = Duration::from_secs(30);
pub const MAX_POWER_PENDING_TTL: Duration = Duration::from_secs(360);
pub const MAX_POWER_MESSAGE_LEN: usize = 256;
pub const DEFAULT_TCP_PUNCH_PENDING_TTL: Duration = Duration::from_secs(15);
pub const DEFAULT_MAX_PENDING_TCP_PUNCHES: usize = 4_096;
pub const DEFAULT_OFFLINE_CONTROLLER_GRACE_TTL: Duration = Duration::from_secs(15);
pub(super) const DEFAULT_RECENT_CONNECT_SESSION_TTL: Duration = Duration::from_secs(120);
pub(super) const MAX_RECENT_CONNECT_SESSIONS: usize = 4_096;
pub const WOL_MAGIC_PACKET_LEN: usize = 102;
pub const WOL_UDP_PORT: u16 = 9;
pub const WOL_METHOD_ALREADY_ONLINE: &str = "already_online";
pub const WOL_METHOD_LAN_PEER: &str = "lan_peer";
pub const WOL_METHOD_SELF_LAN: &str = "self_lan";
pub const WOL_METHOD_SERVER: &str = "server";
pub const WOL_METHOD_NONE: &str = "none";

pub(super) const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Debug, Error)]
pub enum SignalError {
    #[error("invalid UDP packet: {0}")]
    InvalidUdpPacket(&'static str),
    #[error("invalid TCP frame: {0}")]
    InvalidFrame(String),
    #[error("frame length {0} exceeds maximum {MAX_SIGNAL_FRAME_LEN}")]
    FrameTooLarge(usize),
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn default_true() -> bool {
    true
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveControllerSummary {
    pub session_id: String,
    #[serde(default)]
    pub controller_device_id: String,
    #[serde(default)]
    pub controller_device_name: String,
    #[serde(default)]
    pub controller_os: String,
    #[serde(default)]
    pub is_owner: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub connected_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMsg {
    Register {
        #[serde(default)]
        device_id: Option<String>,
        device_key: String,
        #[serde(default)]
        hostname: String,
        #[serde(default)]
        os: String,
        #[serde(default)]
        app_version: String,
        #[serde(default)]
        arch: String,
        #[serde(default, deserialize_with = "deserialize_null_default")]
        cpu_model: String,
        #[serde(default, deserialize_with = "deserialize_null_default")]
        mac_address: String,
        #[serde(default, deserialize_with = "deserialize_null_default")]
        total_memory_mb: u64,
        #[serde(default, deserialize_with = "deserialize_null_default")]
        os_version: String,
        #[serde(default, deserialize_with = "deserialize_null_default")]
        gpu_model: String,
        #[serde(default, alias = "group")]
        device_group: String,
        #[serde(default)]
        lan_addrs: Vec<String>,
        #[serde(default)]
        access_token: Option<String>,
        #[serde(default)]
        device_pubkey: Option<String>,
        #[serde(default)]
        allow_remote_assist: Option<bool>,
        #[serde(default)]
        allow_remote_control: Option<bool>,
        #[serde(default)]
        mac_addr: Option<String>,
        #[serde(default)]
        wol_enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_range: Option<[u16; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_filtering: Option<String>,
        #[serde(default)]
        rcp2_v2: bool,
        #[serde(default)]
        tcp_punch: bool,
        #[serde(default)]
        power_control_capable: Option<bool>,
    },
    TcpProbe {
        device_id: String,
        probe_token: String,
        nonce: String,
    },
    TcpProbeAck {
        observed_tcp_addr: String,
        nonce: String,
    },
    Registered {
        device_id: String,
        formatted_id: String,
        server_time: DateTime<Utc>,
        udp_probe_addr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_probe_alt_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_probe_alt_ip_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_probe_token: Option<String>,
        relay_addr: String,
    },
    Heartbeat {
        #[serde(default)]
        lan_addrs: Vec<String>,
        #[serde(default)]
        mac_addr: Option<String>,
        #[serde(default)]
        wol_enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_range: Option<[u16; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_filtering: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rtt_ms: Option<u32>,
    },
    HeartbeatAck {
        server_time: DateTime<Utc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_udp_addr: Option<String>,
        online_peers: usize,
    },
    UpdateAssistState {
        #[serde(default)]
        allow_remote_assist: Option<bool>,
        #[serde(default)]
        allow_remote_control: Option<bool>,
        #[serde(default)]
        mac_addr: Option<String>,
        #[serde(default)]
        wol_enabled: Option<bool>,
        #[serde(default)]
        cpu_model: Option<String>,
        #[serde(default)]
        mac_address: Option<String>,
        #[serde(default)]
        total_memory_mb: Option<u64>,
        #[serde(default)]
        os_version: Option<String>,
        #[serde(default)]
        gpu_model: Option<String>,
        #[serde(default)]
        power_control_capable: Option<bool>,
    },
    DeviceStatusChanged {
        device_id: String,
        online: bool,
        hostname: String,
        alias: String,
        os: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        app_version: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        arch: String,
        #[serde(
            default,
            skip_serializing_if = "String::is_empty",
            deserialize_with = "deserialize_null_default"
        )]
        cpu_model: String,
        #[serde(
            default,
            skip_serializing_if = "String::is_empty",
            deserialize_with = "deserialize_null_default"
        )]
        mac_address: String,
        #[serde(
            default,
            skip_serializing_if = "is_zero_u64",
            deserialize_with = "deserialize_null_default"
        )]
        total_memory_mb: u64,
        #[serde(
            default,
            skip_serializing_if = "String::is_empty",
            deserialize_with = "deserialize_null_default"
        )]
        os_version: String,
        #[serde(
            default,
            skip_serializing_if = "String::is_empty",
            deserialize_with = "deserialize_null_default"
        )]
        gpu_model: String,
        allow_remote_assist: bool,
        #[serde(default = "default_true")]
        allow_remote_control: bool,
        #[serde(default)]
        wol_capable: bool,
        #[serde(default)]
        power_control_capable: bool,
    },
    ControlStateReport {
        #[serde(default)]
        active_controllers: Vec<ActiveControllerSummary>,
    },
    DeviceControlStateChanged {
        device_id: String,
        #[serde(default)]
        active_controllers: Vec<ActiveControllerSummary>,
    },
    ForceDisconnectRequest {
        target_id: String,
        #[serde(default)]
        controller_device_id: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
    },
    ForceDisconnect {
        requester_device_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    ConnectRequest {
        target_id: String,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        lan_addrs: Vec<String>,
        #[serde(default)]
        nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_range: Option<[u16; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_filtering: Option<String>,
        #[serde(default)]
        takeover: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection_mode: Option<String>,
    },
    ConnectCancel {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_id: Option<String>,
    },
    PunchCoord {
        session_id: String,
        role: String,
        peer_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer_public_udp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_public_udp_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        self_public_udp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        self_public_udp_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_nat_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        self_nat_port_range: Option<[u16; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_nat_port_range: Option<[u16; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_nat_filtering: Option<String>,
        peer_lan_addrs: Vec<String>,
        nonce: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        punch_secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_after_ms: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_fallback_after_ms: Option<u16>,
        relay_token: String,
        relay_addr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_grant: Option<OwnerGrantTicket>,
        #[serde(default)]
        is_owner_connection: bool,
        #[serde(default)]
        takeover: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_hostname: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_os: Option<String>,
    },
    TcpPunchOffer {
        target_id: String,
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        #[serde(default)]
        public_tcp_addrs: Vec<String>,
        #[serde(default)]
        lan_tcp_addrs: Vec<String>,
    },
    TcpPunchRequest {
        session_id: String,
        peer_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_public_tcp_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_lan_tcp_addrs: Vec<String>,
    },
    TcpPunchCoord {
        session_id: String,
        role: String,
        peer_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_public_tcp_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_lan_tcp_addrs: Vec<String>,
        punch_secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_after_ms: Option<u16>,
    },
    RelayAlloc {
        target_id: String,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        takeover: bool,
    },
    RelayReady {
        session_id: String,
        role: String,
        peer_id: String,
        relay_token: String,
        relay_addr: String,
        expires_in_sec: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_grant: Option<OwnerGrantTicket>,
        #[serde(default)]
        is_owner_connection: bool,
        #[serde(default)]
        takeover: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_hostname: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_os: Option<String>,
    },
    PeerOffline {
        target_id: String,
        session_id: String,
    },
    WolRequest {
        #[serde(default)]
        request_id: Option<String>,
        target_device_id: String,
        #[serde(default)]
        supports_self_lan: bool,
    },
    WolRelay {
        request_id: String,
        target_device_id: String,
        mac_addr: String,
        #[serde(default)]
        target_lan_addrs: Vec<String>,
    },
    WolAck {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        target_device_id: String,
        ok: bool,
        method: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mac_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        target_lan_addrs: Vec<String>,
    },
    PowerActionRequest {
        request_id: String,
        target_device_id: String,
        action: String,
        #[serde(default)]
        delay_secs: u16,
        #[serde(default)]
        force: bool,
    },
    PowerAction {
        request_id: String,
        requester_device_id: String,
        #[serde(default)]
        requester_hostname: String,
        action: String,
        #[serde(default)]
        delay_secs: u16,
        #[serde(default)]
        force: bool,
    },
    PowerActionAck {
        request_id: String,
        target_device_id: String,
        ok: bool,
        status: String,
        #[serde(default)]
        effective_delay_secs: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default)]
        message: String,
    },
    PowerActionCancel {
        request_id: String,
        target_device_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requester_device_id: Option<String>,
    },
    PowerActionStatus {
        request_id: String,
        target_device_id: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default)]
        message: String,
    },
    Kicked {
        reason: String,
    },
    Error {
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct SignalConfig {
    pub online_ttl: Duration,
    pub udp_ttl: Duration,
    pub relay_token_ttl: Duration,
    pub handshake_timeout: Duration,
    pub read_idle_timeout: Duration,
    pub write_timeout: Duration,
    pub channel_capacity: usize,
    pub max_connections: usize,
    pub max_relay_tokens: usize,
    pub connect_rate_limit_max: usize,
    pub connect_rate_limit_window: Duration,
    pub udp_rate_limit_max: usize,
    pub udp_rate_limit_window: Duration,
    pub wol_rate_limit_window: Duration,
    pub wol_caller_rate_limit_max: usize,
    pub wol_caller_rate_limit_window: Duration,
    pub power_caller_rate_limit_max: usize,
    pub power_caller_rate_limit_window: Duration,
    pub power_target_rate_limit_window: Duration,
    pub power_ack_timeout: Duration,
    pub max_pending_power_actions: usize,
    pub allow_server_wol: bool,
    pub public_udp_probe_addr: String,
    pub public_udp_probe_alt_addr: Option<String>,
    pub public_udp_probe_alt_ip_addr: Option<String>,
    pub public_relay_addr: String,
    pub relay_fallback_after_ms: u16,
    pub tcp_punch_pending_ttl: Duration,
    pub max_pending_tcp_punches: usize,
    pub offline_controller_grace_ttl: Duration,
    pub require_auth: bool,
}

impl Default for SignalConfig {
    fn default() -> Self {
        Self {
            online_ttl: Duration::from_secs(150),
            udp_ttl: Duration::from_secs(120),
            relay_token_ttl: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(10),
            read_idle_timeout: Duration::from_secs(120),
            write_timeout: Duration::from_secs(5),
            channel_capacity: 64,
            max_connections: DEFAULT_MAX_SIGNAL_CONNECTIONS,
            max_relay_tokens: DEFAULT_MAX_RELAY_TOKENS,
            connect_rate_limit_max: DEFAULT_CONNECT_RATE_LIMIT_MAX,
            connect_rate_limit_window: DEFAULT_CONNECT_RATE_LIMIT_WINDOW,
            udp_rate_limit_max: DEFAULT_UDP_RATE_LIMIT_MAX,
            udp_rate_limit_window: DEFAULT_UDP_RATE_LIMIT_WINDOW,
            wol_rate_limit_window: DEFAULT_WOL_RATE_LIMIT_WINDOW,
            wol_caller_rate_limit_max: DEFAULT_WOL_CALLER_RATE_LIMIT_MAX,
            wol_caller_rate_limit_window: DEFAULT_WOL_CALLER_RATE_LIMIT_WINDOW,
            power_caller_rate_limit_max: DEFAULT_POWER_CALLER_RATE_LIMIT_MAX,
            power_caller_rate_limit_window: DEFAULT_POWER_CALLER_RATE_LIMIT_WINDOW,
            power_target_rate_limit_window: DEFAULT_POWER_TARGET_RATE_LIMIT_WINDOW,
            power_ack_timeout: DEFAULT_POWER_ACK_TIMEOUT,
            max_pending_power_actions: MAX_PENDING_POWER_ACTIONS,
            allow_server_wol: false,
            public_udp_probe_addr: "127.0.0.1:21116".to_string(),
            public_udp_probe_alt_addr: None,
            public_udp_probe_alt_ip_addr: None,
            public_relay_addr: "127.0.0.1:21117".to_string(),
            relay_fallback_after_ms: DEFAULT_RELAY_FALLBACK_AFTER_MS,
            tcp_punch_pending_ttl: DEFAULT_TCP_PUNCH_PENDING_TTL,
            max_pending_tcp_punches: DEFAULT_MAX_PENDING_TCP_PUNCHES,
            offline_controller_grace_ttl: DEFAULT_OFFLINE_CONTROLLER_GRACE_TTL,
            require_auth: true,
        }
    }
}
