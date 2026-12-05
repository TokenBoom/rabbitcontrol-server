use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::types::{
    SignalError, NAT_PORT_DELTA_MAX, NAT_PORT_DELTA_MIN, PEER_RTT_MAX_MS, PUNCH_START_AFTER_MAX_MS,
    UDP_ANSWER_MAGIC, UDP_PROBE_LEN, UDP_PROBE_MAGIC, UDP_PROBE_TOKEN_LEN, UDP_PROBE_V2_LEN,
    UDP_PROBE_V3_ALLOWED_FLAGS_MASK, UDP_PROBE_V3_FLAG_REPLY_ALT_IP,
    UDP_PROBE_V3_FLAG_REPLY_ALT_PORT, UDP_PROBE_V3_LEN, UDP_PROTO_VERSION, UDP_PROTO_VERSION_V2,
    UDP_PROTO_VERSION_V3,
};

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to native `IpAddr::V4`.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Canonicalize a `SocketAddr`'s IP (converting IPv4-mapped IPv6 to IPv4).
pub fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

/// Constant-time byte-slice equality check for UDP probe authentication tokens.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let lhs = a.get(i).copied().unwrap_or(0);
        let rhs = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    std::hint::black_box(diff) == 0
}

/// Normalize client-reported NAT type to the canonical lowercase whitelist.
/// Unknown or malformed values are safely ignored (`None`) to maintain backward compatibility.
pub fn normalize_nat_type(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "unknown" => Some("unknown".to_string()),
        "public" => Some("public".to_string()),
        "cone" => Some("cone".to_string()),
        "cone_verified" => Some("cone_verified".to_string()),
        "cone_unverified" => Some("cone_unverified".to_string()),
        "symmetric_seq" => Some("symmetric_seq".to_string()),
        "symmetric_random" => Some("symmetric_random".to_string()),
        "adm_seq" => Some("adm_seq".to_string()),
        "adm_random" => Some("adm_random".to_string()),
        "apdm_seq" => Some("apdm_seq".to_string()),
        "apdm_random" => Some("apdm_random".to_string()),
        "udp_blocked" => Some("udp_blocked".to_string()),
        _ => None,
    }
}

/// Clamp client-reported NAT port delta to `[-1024, 1024]`.
pub fn normalize_nat_port_delta(raw: Option<i16>) -> Option<i16> {
    raw.map(|d| d.clamp(NAT_PORT_DELTA_MIN, NAT_PORT_DELTA_MAX))
}

/// Validate client-reported NAT port range `[min, max]` (`1 <= min <= max <= 65535`).
/// Invalid or zero-port ranges are safely ignored as `None`.
pub fn normalize_nat_port_range(raw: Option<[u16; 2]>) -> Option<[u16; 2]> {
    let [min_port, max_port] = raw?;
    if min_port == 0 || max_port == 0 || min_port > max_port {
        return None;
    }
    Some([min_port, max_port])
}

/// Normalize client-reported NAT filtering behavior to the canonical lowercase whitelist.
/// Unknown or malformed values are safely ignored (`None`) to maintain backward compatibility.
pub fn normalize_nat_filtering(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "unknown" => Some("unknown".to_string()),
        "endpoint_independent" => Some("endpoint_independent".to_string()),
        "port_independent" => Some("port_independent".to_string()),
        "address_port_dependent" => Some("address_port_dependent".to_string()),
        _ => None,
    }
}

/// Update EWMA smoothed RTT estimate in milliseconds (`(3 * prev + sample + 2) / 4`),
/// clamping each sample to `0..=PEER_RTT_MAX_MS`.
pub fn update_smoothed_rtt_ms(prev: Option<u32>, sample_ms: u32) -> u32 {
    let clamped = sample_ms.min(PEER_RTT_MAX_MS);
    match prev {
        Some(old) => (old.saturating_mul(3).saturating_add(clamped) + 2) / 4,
        None => clamped,
    }
}

/// Compute synchronized punch delay `start_after_ms` for a peer:
/// faster peer waits `clamp((peer_rtt - self_rtt) / 2, 0, 500)`, slower peer starts immediately (`0`).
pub fn compute_punch_start_after_ms(self_rtt_ms: u32, peer_rtt_ms: u32) -> u16 {
    if self_rtt_ms >= peer_rtt_ms {
        0
    } else {
        let half_diff = (peer_rtt_ms - self_rtt_ms) / 2;
        u16::try_from(half_diff)
            .unwrap_or(PUNCH_START_AFTER_MAX_MS)
            .min(PUNCH_START_AFTER_MAX_MS)
    }
}

/// Select the legacy single-field `public_udp_addr` pair (`(a_addr, b_addr)`) for `PunchCoord`.
///
/// 1. When both peers have an IPv4 endpoint in `*_all`, both legacy fields (`peer_public_udp_addr`
///    and `self_public_udp_addr`) are pinned to IPv4 so older clients receive IPv4 and
///    `same_public_ip` can perform same-family IPv4-vs-IPv4 comparison even if IPv6 probed last.
/// 2. Otherwise, when both peers have an IPv6 endpoint in `*_all` (e.g. dual-stack ↔ IPv6-only),
///    both legacy fields are pinned to IPv6 so the IPv6-only peer receives a reachable address.
/// 3. Otherwise, each side prefers IPv4 from `*_all`, falling back to `*_fallback` or `*_all.first()`.
pub fn select_legacy_public_udp_pair(
    a_all: &[SocketAddr],
    a_fallback: Option<SocketAddr>,
    b_all: &[SocketAddr],
    b_fallback: Option<SocketAddr>,
) -> (Option<String>, Option<String>) {
    let a_v4 = a_all.iter().copied().find(SocketAddr::is_ipv4);
    let b_v4 = b_all.iter().copied().find(SocketAddr::is_ipv4);
    if let (Some(a), Some(b)) = (a_v4, b_v4) {
        return (Some(a.to_string()), Some(b.to_string()));
    }
    let a_v6 = a_all.iter().copied().find(SocketAddr::is_ipv6);
    let b_v6 = b_all.iter().copied().find(SocketAddr::is_ipv6);
    if let (Some(a), Some(b)) = (a_v6, b_v6) {
        return (Some(a.to_string()), Some(b.to_string()));
    }
    let pick = |all: &[SocketAddr], fallback: Option<SocketAddr>| -> Option<String> {
        all.iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .or(fallback)
            .or_else(|| all.first().copied())
            .map(|addr| addr.to_string())
    };
    (pick(a_all, a_fallback), pick(b_all, b_fallback))
}

// ─────────────────────────────────────────────────────────────────────────────
// UDP STUN-lite Codec (`RCSP` / `RCSA`)
// ─────────────────────────────────────────────────────────────────────────────

/// Wire layout (22 bytes fixed):
/// `[b"RCSP" (4B)][ver=1 (1B)][device_id: 9B ASCII][nonce: 8B]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpProbeRequest {
    pub device_id: String,
    pub nonce: [u8; 8],
}

impl UdpProbeRequest {
    pub fn encode(&self) -> Result<[u8; UDP_PROBE_LEN], SignalError> {
        let id_bytes = self.device_id.as_bytes();
        if id_bytes.len() != 9 || !id_bytes.iter().all(u8::is_ascii_digit) {
            return Err(SignalError::InvalidUdpPacket(
                "device_id must be exactly 9 ASCII digits",
            ));
        }
        let mut out = [0u8; UDP_PROBE_LEN];
        out[0..4].copy_from_slice(UDP_PROBE_MAGIC);
        out[4] = UDP_PROTO_VERSION;
        out[5..14].copy_from_slice(id_bytes);
        out[14..22].copy_from_slice(&self.nonce);
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SignalError> {
        if buf.len() != UDP_PROBE_LEN {
            return Err(SignalError::InvalidUdpPacket(
                "RCSP packet must be exactly 22 bytes",
            ));
        }
        if &buf[0..4] != UDP_PROBE_MAGIC {
            return Err(SignalError::InvalidUdpPacket("bad RCSP magic"));
        }
        if buf[4] != UDP_PROTO_VERSION {
            return Err(SignalError::InvalidUdpPacket("unsupported RCSP version"));
        }
        let id_bytes = &buf[5..14];
        if !id_bytes.iter().all(u8::is_ascii_digit) {
            return Err(SignalError::InvalidUdpPacket(
                "device_id must be 9 ASCII digits",
            ));
        }
        let device_id = std::str::from_utf8(id_bytes)
            .map_err(|_| SignalError::InvalidUdpPacket("invalid UTF-8 device_id"))?
            .to_string();
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&buf[14..22]);
        Ok(Self { device_id, nonce })
    }
}

/// Wire layout (38 bytes fixed):
/// `[b"RCSP" (4B)][ver=2 (1B)][device_id: 9B ASCII][nonce: 8B][token: 16B raw]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpProbeRequestV2 {
    pub device_id: String,
    pub nonce: [u8; 8],
    pub token: [u8; UDP_PROBE_TOKEN_LEN],
}

impl UdpProbeRequestV2 {
    pub fn encode(&self) -> Result<[u8; UDP_PROBE_V2_LEN], SignalError> {
        let id_bytes = self.device_id.as_bytes();
        if id_bytes.len() != 9 || !id_bytes.iter().all(u8::is_ascii_digit) {
            return Err(SignalError::InvalidUdpPacket(
                "device_id must be exactly 9 ASCII digits",
            ));
        }
        let mut out = [0u8; UDP_PROBE_V2_LEN];
        out[0..4].copy_from_slice(UDP_PROBE_MAGIC);
        out[4] = UDP_PROTO_VERSION_V2;
        out[5..14].copy_from_slice(id_bytes);
        out[14..22].copy_from_slice(&self.nonce);
        out[22..38].copy_from_slice(&self.token);
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SignalError> {
        if buf.len() != UDP_PROBE_V2_LEN {
            return Err(SignalError::InvalidUdpPacket(
                "RCSP v2 packet must be exactly 38 bytes",
            ));
        }
        if &buf[0..4] != UDP_PROBE_MAGIC {
            return Err(SignalError::InvalidUdpPacket("bad RCSP magic"));
        }
        if buf[4] != UDP_PROTO_VERSION_V2 {
            return Err(SignalError::InvalidUdpPacket("unsupported RCSP version"));
        }
        let id_bytes = &buf[5..14];
        if !id_bytes.iter().all(u8::is_ascii_digit) {
            return Err(SignalError::InvalidUdpPacket(
                "device_id must be 9 ASCII digits",
            ));
        }
        let device_id = std::str::from_utf8(id_bytes)
            .map_err(|_| SignalError::InvalidUdpPacket("invalid UTF-8 device_id"))?
            .to_string();
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&buf[14..22]);
        let mut token = [0u8; UDP_PROBE_TOKEN_LEN];
        token.copy_from_slice(&buf[22..38]);
        Ok(Self {
            device_id,
            nonce,
            token,
        })
    }
}

fn validate_v3_flags(flags: u8) -> Result<(), SignalError> {
    if (flags & !UDP_PROBE_V3_ALLOWED_FLAGS_MASK) != 0 {
        return Err(SignalError::InvalidUdpPacket(
            "unknown reserved RCSP v3 flags",
        ));
    }
    let conflicting_alt = UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_REPLY_ALT_IP;
    if (flags & conflicting_alt) == conflicting_alt {
        return Err(SignalError::InvalidUdpPacket(
            "conflicting RCSP v3 reply alt flags",
        ));
    }
    Ok(())
}

/// Wire layout (39 bytes fixed):
/// `[b"RCSP" (4B)][ver=3 (1B)][device_id: 9B ASCII][nonce: 8B][token: 16B raw][flags: 1B]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpProbeRequestV3 {
    pub device_id: String,
    pub nonce: [u8; 8],
    pub token: [u8; UDP_PROBE_TOKEN_LEN],
    pub flags: u8,
}

impl UdpProbeRequestV3 {
    pub fn encode(&self) -> Result<[u8; UDP_PROBE_V3_LEN], SignalError> {
        let id_bytes = self.device_id.as_bytes();
        if id_bytes.len() != 9 || !id_bytes.iter().all(u8::is_ascii_digit) {
            return Err(SignalError::InvalidUdpPacket(
                "device_id must be exactly 9 ASCII digits",
            ));
        }
        validate_v3_flags(self.flags)?;
        let mut out = [0u8; UDP_PROBE_V3_LEN];
        out[0..4].copy_from_slice(UDP_PROBE_MAGIC);
        out[4] = UDP_PROTO_VERSION_V3;
        out[5..14].copy_from_slice(id_bytes);
        out[14..22].copy_from_slice(&self.nonce);
        out[22..38].copy_from_slice(&self.token);
        out[38] = self.flags;
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SignalError> {
        if buf.len() != UDP_PROBE_V3_LEN {
            return Err(SignalError::InvalidUdpPacket(
                "RCSP v3 packet must be exactly 39 bytes",
            ));
        }
        if &buf[0..4] != UDP_PROBE_MAGIC {
            return Err(SignalError::InvalidUdpPacket("bad RCSP magic"));
        }
        if buf[4] != UDP_PROTO_VERSION_V3 {
            return Err(SignalError::InvalidUdpPacket("unsupported RCSP version"));
        }
        let id_bytes = &buf[5..14];
        if !id_bytes.iter().all(u8::is_ascii_digit) {
            return Err(SignalError::InvalidUdpPacket(
                "device_id must be 9 ASCII digits",
            ));
        }
        let flags = buf[38];
        validate_v3_flags(flags)?;
        let device_id = std::str::from_utf8(id_bytes)
            .map_err(|_| SignalError::InvalidUdpPacket("invalid UTF-8 device_id"))?
            .to_string();
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&buf[14..22]);
        let mut token = [0u8; UDP_PROBE_TOKEN_LEN];
        token.copy_from_slice(&buf[22..38]);
        Ok(Self {
            device_id,
            nonce,
            token,
            flags,
        })
    }
}

/// Versioned RCSP request decoded by the UDP STUN-lite listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedUdpProbe {
    V1(UdpProbeRequest),
    V2(UdpProbeRequestV2),
    V3(UdpProbeRequestV3),
}

impl DecodedUdpProbe {
    pub fn decode(buf: &[u8]) -> Result<Self, SignalError> {
        if buf.len() < 5 {
            return Err(SignalError::InvalidUdpPacket("RCSP packet too short"));
        }
        if &buf[0..4] != UDP_PROBE_MAGIC {
            return Err(SignalError::InvalidUdpPacket("bad RCSP magic"));
        }
        match buf[4] {
            UDP_PROTO_VERSION => Ok(Self::V1(UdpProbeRequest::decode(buf)?)),
            UDP_PROTO_VERSION_V2 => Ok(Self::V2(UdpProbeRequestV2::decode(buf)?)),
            UDP_PROTO_VERSION_V3 => Ok(Self::V3(UdpProbeRequestV3::decode(buf)?)),
            _ => Err(SignalError::InvalidUdpPacket("unsupported RCSP version")),
        }
    }

    pub fn device_id(&self) -> &str {
        match self {
            Self::V1(req) => &req.device_id,
            Self::V2(req) => &req.device_id,
            Self::V3(req) => &req.device_id,
        }
    }

    pub fn nonce(&self) -> [u8; 8] {
        match self {
            Self::V1(req) => req.nonce,
            Self::V2(req) => req.nonce,
            Self::V3(req) => req.nonce,
        }
    }
}

/// Wire layout (20 bytes IPv4 / 32 bytes IPv6):
/// `[b"RCSA" (4B)][ver=1 (1B)][ip_len: 1B (4 or 16)][ip_bytes][port: u16 BE][nonce: 8B]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpProbeResponse {
    pub observed_addr: SocketAddr,
    pub nonce: [u8; 8],
}

impl UdpProbeResponse {
    pub fn encode(&self) -> Vec<u8> {
        let canonical = canonical_socket_addr(self.observed_addr);
        let mut out = match canonical.ip() {
            IpAddr::V4(v4) => {
                let mut buf = Vec::with_capacity(20);
                buf.extend_from_slice(UDP_ANSWER_MAGIC);
                buf.push(UDP_PROTO_VERSION);
                buf.push(4);
                buf.extend_from_slice(&v4.octets());
                buf
            }
            IpAddr::V6(v6) => {
                let mut buf = Vec::with_capacity(32);
                buf.extend_from_slice(UDP_ANSWER_MAGIC);
                buf.push(UDP_PROTO_VERSION);
                buf.push(16);
                buf.extend_from_slice(&v6.octets());
                buf
            }
        };
        out.extend_from_slice(&canonical.port().to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SignalError> {
        if buf.len() < 6 {
            return Err(SignalError::InvalidUdpPacket("RCSA packet too short"));
        }
        if &buf[0..4] != UDP_ANSWER_MAGIC {
            return Err(SignalError::InvalidUdpPacket("bad RCSA magic"));
        }
        if buf[4] != UDP_PROTO_VERSION {
            return Err(SignalError::InvalidUdpPacket("unsupported RCSA version"));
        }
        let ip_len = buf[5] as usize;
        let expected_len = 6 + ip_len + 2 + 8;
        if (ip_len != 4 && ip_len != 16) || buf.len() != expected_len {
            return Err(SignalError::InvalidUdpPacket(
                "invalid RCSA ip_len or packet length",
            ));
        }
        let ip = if ip_len == 4 {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&buf[6..10]);
            IpAddr::V4(Ipv4Addr::from(octets))
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[6..22]);
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        let port_offset = 6 + ip_len;
        let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&buf[port_offset + 2..port_offset + 10]);
        Ok(Self {
            observed_addr: SocketAddr::new(ip, port),
            nonce,
        })
    }
}
