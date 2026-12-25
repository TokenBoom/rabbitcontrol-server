mod codec_tcp;
mod codec_udp;
mod connect;
mod connection;
mod control;
mod hub;
mod peer_handlers;
mod power;
mod register;
mod state;
mod types;
mod udp_probe;
mod validation;
mod wol;

#[cfg(test)]
mod tests;

pub use codec_tcp::{
    decode_signal_frame, encode_signal_frame, read_signal_frame, write_signal_frame,
};
pub use codec_udp::{
    canonical_ip, canonical_socket_addr, compute_punch_start_after_ms, constant_time_eq_bytes,
    normalize_nat_filtering, normalize_nat_port_delta, normalize_nat_port_range,
    normalize_nat_type, select_legacy_public_udp_pair, update_smoothed_rtt_ms, DecodedUdpProbe,
    UdpProbeRequest, UdpProbeRequestV2, UdpProbeRequestV3, UdpProbeResponse,
};
pub use hub::SignalHub;
pub use types::{
    ActiveControllerSummary, SignalConfig, SignalError, SignalMsg, ANONYMOUS_DEVICE_ID,
    DEFAULT_CONNECT_RATE_LIMIT_MAX, DEFAULT_CONNECT_RATE_LIMIT_WINDOW,
    DEFAULT_MAX_PENDING_TCP_PUNCHES, DEFAULT_MAX_SIGNAL_CONNECTIONS, DEFAULT_POWER_ACK_TIMEOUT,
    DEFAULT_POWER_CALLER_RATE_LIMIT_MAX, DEFAULT_POWER_CALLER_RATE_LIMIT_WINDOW,
    DEFAULT_POWER_TARGET_RATE_LIMIT_WINDOW, DEFAULT_RELAY_FALLBACK_AFTER_MS,
    DEFAULT_TCP_PUNCH_PENDING_TTL, DEFAULT_UDP_RATE_LIMIT_MAX, DEFAULT_UDP_RATE_LIMIT_WINDOW,
    DEFAULT_WOL_CALLER_RATE_LIMIT_MAX, DEFAULT_WOL_CALLER_RATE_LIMIT_WINDOW,
    DEFAULT_WOL_RATE_LIMIT_WINDOW, MAX_ACTIVE_CONTROLLERS, MAX_APP_VERSION_LEN, MAX_ARCH_LEN,
    MAX_CONTROLLER_DEVICE_ID_LEN, MAX_CONTROLLER_MODE_LEN, MAX_DEVICE_GROUP_LEN, MAX_HOSTNAME_LEN,
    MAX_LAN_ADDRS, MAX_LAN_ADDR_LEN, MAX_NONCE_LEN, MAX_OS_LEN, MAX_PENDING_POWER_ACTIONS,
    MAX_POWER_ACTION_DELAY_SECS, MAX_POWER_MESSAGE_LEN, MAX_POWER_PENDING_TTL,
    MAX_PUBLIC_TCP_ADDRS, MAX_PUBLIC_TCP_ADDR_LEN, MAX_SESSION_ID_LEN, MAX_SIGNAL_FRAME_LEN,
    NAT_PORT_DELTA_MAX, NAT_PORT_DELTA_MIN, PEER_RTT_MAX_MS, POWER_COUNTDOWN_TTL_GRACE,
    PUNCH_SECRET_LEN, PUNCH_START_AFTER_MAX_MS, UDP_ANSWER_MAGIC, UDP_PROBE_LEN, UDP_PROBE_MAGIC,
    UDP_PROBE_TOKEN_LEN, UDP_PROBE_V2_LEN, UDP_PROBE_V3_ALLOWED_FLAGS_MASK,
    UDP_PROBE_V3_FLAG_NO_PERSIST, UDP_PROBE_V3_FLAG_REPLY_ALT_IP, UDP_PROBE_V3_FLAG_REPLY_ALT_PORT,
    UDP_PROBE_V3_LEN, UDP_PROTO_VERSION, UDP_PROTO_VERSION_V2, UDP_PROTO_VERSION_V3,
    WOL_MAGIC_PACKET_LEN, WOL_METHOD_ALREADY_ONLINE, WOL_METHOD_LAN_PEER, WOL_METHOD_NONE,
    WOL_METHOD_SELF_LAN, WOL_METHOD_SERVER, WOL_UDP_PORT,
};
pub use wol::{
    build_wol_magic_packet, sanitize_private_lan_ips, wol_broadcast_targets, WolReachability,
};
