use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::generated::error_codes::wire as err_code;
use crate::store::{
    is_valid_device_id, normalize_device_id, normalize_mac_addr, parse_mac_addr_bytes, DeviceRecord,
};
use uuid::Uuid;

use super::codec_udp::canonical_ip;
use super::hub::SignalHub;
use super::state::PeerCancel;
use super::types::{
    SignalMsg, MAX_SESSION_ID_LEN, WOL_MAGIC_PACKET_LEN, WOL_METHOD_ALREADY_ONLINE,
    WOL_METHOD_LAN_PEER, WOL_METHOD_NONE, WOL_METHOD_SELF_LAN, WOL_METHOD_SERVER, WOL_UDP_PORT,
};
use super::validation::{check_sliding_window_rate_limit, random_hex, validate_ascii_token};

/// Build a standard 102-byte Wake-on-LAN magic packet (`6×0xFF + 16×MAC`).
/// Returns `None` if `mac_addr` is not a valid unicast MAC address.
pub fn build_wol_magic_packet(mac_addr: &str) -> Option<[u8; WOL_MAGIC_PACKET_LEN]> {
    let mac_bytes = parse_mac_addr_bytes(mac_addr)?;
    let mut pkt = [0u8; WOL_MAGIC_PACKET_LEN];
    pkt[0..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        pkt[start..start + 6].copy_from_slice(&mac_bytes);
    }
    Some(pkt)
}

fn extract_private_ipv4(addr: &str) -> Option<Ipv4Addr> {
    let trimmed = addr.trim();
    let ip = trimmed
        .parse::<SocketAddr>()
        .map(|sa| canonical_ip(sa.ip()))
        .or_else(|_| trimmed.parse::<IpAddr>().map(canonical_ip))
        .ok()?;
    match ip {
        IpAddr::V4(v4) if v4.is_private() => Some(v4),
        _ => None,
    }
}

pub(super) fn share_private_ipv4_slash24(a: &[String], b: &[String]) -> bool {
    let a_nets: Vec<[u8; 3]> = a
        .iter()
        .filter_map(|s| extract_private_ipv4(s))
        .map(|v4| {
            let o = v4.octets();
            [o[0], o[1], o[2]]
        })
        .collect();
    if a_nets.is_empty() {
        return false;
    }
    b.iter().filter_map(|s| extract_private_ipv4(s)).any(|v4| {
        let o = v4.octets();
        a_nets.contains(&[o[0], o[1], o[2]])
    })
}

fn is_routable_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    let is_this_network = o[0] == 0;
    let is_reserved_class_e = o[0] >= 240;
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
        || is_this_network
        || is_reserved_class_e)
}

/// Extract the `/64` prefix ONLY for true Global Unicast IPv6 addresses (`2000::/3`),
/// excluding special-purpose allocations inside `2000::/3` (Teredo `2001:0000::/32`,
/// Benchmarking `2001:0002::/48`, ORCHID `2001:0010::/28` & `2001:0020::/28`, and
/// 6to4 `2002::/16`). Rejects ULA (`fc00::/7`), link-local (`fe80::/10`), site-local
/// (`fec0::/10`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), SIIT (`::ffff:0:0:0/96`),
/// deprecated IPv4-compatible (`::/96`), loopback, unspecified, discard, and multicast.
fn ipv6_site_slash64(ip: IpAddr) -> Option<[u16; 4]> {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if (s[0] & 0xe000) != 0x2000 {
                return None;
            }
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
            let is_benchmarking = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000;
            let is_orchid =
                s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020);
            let is_6to4 = s[0] == 0x2002;
            if is_teredo || is_benchmarking || is_orchid || is_6to4 {
                return None;
            }
            Some([s[0], s[1], s[2], s[3]])
        }
        IpAddr::V4(_) => None,
    }
}

/// Extract embedded IPv4 from RFC 6052 well-known NAT64/SIIT (`64:ff9b::/96`) or
/// RFC 2765 IPv4-translated (`::ffff:0:0:0/96`) addresses.
fn embedded_nat64_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if matches!(s, [0x0064, 0xff9b, 0, 0, 0, 0, _, _]) || matches!(s, [0, 0, 0, 0, 0xffff, 0, _, _])
    {
        let o = v6.octets();
        Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else {
        None
    }
}

fn is_routable_public_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => is_routable_public_ipv4(v4),
        IpAddr::V6(v6) => {
            ipv6_site_slash64(IpAddr::V6(v6)).is_some()
                || embedded_nat64_ipv4(v6).is_some_and(is_routable_public_ipv4)
        }
    }
}

fn extract_lan_ipv6_slash64(addr: &str) -> Option<[u16; 4]> {
    let trimmed = addr.trim();
    let ip = trimmed
        .parse::<SocketAddr>()
        .map(|sa| sa.ip())
        .or_else(|_| trimmed.parse::<IpAddr>())
        .ok()?;
    ipv6_site_slash64(ip)
}

fn share_ipv6_slash64(
    target_ip: Option<IpAddr>,
    target_lan_addrs: &[String],
    peer_ip: IpAddr,
    peer_lan_addrs: &[String],
) -> bool {
    let mut target_nets: Vec<[u16; 4]> = target_lan_addrs
        .iter()
        .filter_map(|s| extract_lan_ipv6_slash64(s))
        .collect();
    if let Some(prefix) = target_ip.and_then(ipv6_site_slash64) {
        if !target_nets.contains(&prefix) {
            target_nets.push(prefix);
        }
    }
    if target_nets.is_empty() {
        return false;
    }
    if let Some(peer_prefix) = ipv6_site_slash64(peer_ip) {
        if target_nets.contains(&peer_prefix) {
            return true;
        }
    }
    peer_lan_addrs
        .iter()
        .filter_map(|s| extract_lan_ipv6_slash64(s))
        .any(|prefix| target_nets.contains(&prefix))
}

fn same_public_site(a: IpAddr, b: IpAddr) -> Option<bool> {
    let a = canonical_ip(a);
    let b = canonical_ip(b);
    if !is_routable_public_ip(a) || !is_routable_public_ip(b) {
        return None;
    }
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => Some(va == vb),
        (IpAddr::V6(va), IpAddr::V6(vb)) => {
            if va == vb {
                Some(true)
            } else if let (Some(pa), Some(pb)) = (ipv6_site_slash64(a), ipv6_site_slash64(b)) {
                Some(pa == pb)
            } else {
                Some(false)
            }
        }
        // Cross-family (public IPv4 vs public IPv6) cannot prove distinct sites on its own.
        _ => None,
    }
}

/// Score a same-account online candidate peer for Wake-on-LAN LAN relay.
///
/// Priority:
/// - `3`: same public site (exact IPv4 or same routable IPv6 `/64`, or shared IPv6 `/64` LAN)
///   AND shared RFC 1918 IPv4 `/24` private subnet
/// - `2`: same public site (same IPv4 NAT or same IPv6 `/64` prefix)
/// - `1`: shared RFC 1918 IPv4 `/24` private subnet fallback (ONLY when public site is not
///   proven distinct — i.e., `target_public_ip` is empty, at least one side is non-public,
///   or peers used opposite signaling address families; strictly `0` when both sides have
///   distinct same-family routable public sites)
/// - `0`: ineligible
pub(super) fn score_wol_relay_candidate(
    target_public_ip_raw: &str,
    target_lan_addrs: &[String],
    peer_remote_ip: IpAddr,
    peer_lan_addrs: &[String],
) -> u8 {
    let target_ip = target_public_ip_raw
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(canonical_ip);
    let peer_ip = canonical_ip(peer_remote_ip);
    let public_site = target_ip.and_then(|tip| same_public_site(tip, peer_ip));
    if public_site == Some(false) {
        return 0;
    }

    let same_site = public_site == Some(true)
        || share_ipv6_slash64(target_ip, target_lan_addrs, peer_ip, peer_lan_addrs);
    let same_lan_subnet = share_private_ipv4_slash24(peer_lan_addrs, target_lan_addrs);
    match (same_site, same_lan_subnet) {
        (true, true) => 3,
        (true, false) => 2,
        (false, true) => 1,
        (false, false) => 0,
    }
}

/// Authoritative Wake-on-LAN reachability evaluation for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WolReachability {
    pub reachable: bool,
    pub reason: &'static str,
}

/// Sanitize a device's historical LAN addresses to a deduplicated list of private RFC 1918 IPv4
/// strings without ports (for owner-scoped REST visibility and `self_lan` WoL responses).
pub fn sanitize_private_lan_ips(raw_addrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in raw_addrs {
        let Some(v4) = extract_private_ipv4(raw) else {
            continue;
        };
        let ip_str = v4.to_string();
        if !out.contains(&ip_str) {
            out.push(ip_str);
        }
    }
    out
}

/// Compute directed `/24` subnet broadcast destinations (port 9) for all private IPv4 LAN
/// addresses, followed by the limited broadcast address `255.255.255.255:9`.
pub fn wol_broadcast_targets(target_lan_addrs: &[String]) -> Vec<SocketAddr> {
    let mut targets = Vec::new();
    for raw in target_lan_addrs {
        if let Some(v4) = extract_private_ipv4(raw) {
            let o = v4.octets();
            let bcast = SocketAddr::from((Ipv4Addr::new(o[0], o[1], o[2], 255), WOL_UDP_PORT));
            if !targets.contains(&bcast) {
                targets.push(bcast);
            }
        }
    }
    let global = SocketAddr::from((Ipv4Addr::BROADCAST, WOL_UDP_PORT));
    if !targets.contains(&global) {
        targets.push(global);
    }
    targets
}

async fn send_server_wol_magic_packet(
    mac_addr: &str,
    target_lan_addrs: &[String],
) -> io::Result<()> {
    let packet = build_wol_magic_packet(mac_addr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid unicast mac_addr"))?;
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
    socket.set_broadcast(true)?;
    let destinations = wol_broadcast_targets(target_lan_addrs);
    let mut sent_ok = 0usize;
    let mut last_err: Option<io::Error> = None;
    for dest in destinations {
        match socket.send_to(&packet, dest).await {
            Ok(_) => sent_ok += 1,
            Err(err) => {
                debug!(%dest, error = %err, "server WoL broadcast send_to failed");
                last_err = Some(err);
            }
        }
    }
    if sent_ok > 0 {
        Ok(())
    } else {
        Err(last_err
            .unwrap_or_else(|| io::Error::other("no Wake-on-LAN broadcast destination succeeded")))
    }
}

impl SignalHub {
    /// Evaluate authoritative Wake-on-LAN reachability for `target_rec` under `owner_user_id`,
    /// reusing the exact same `score_wol_relay_candidate` logic as `handle_wol_request`.
    ///
    /// `verified_caller_device_id` MUST already be validated to belong to `owner_user_id`.
    pub fn evaluate_device_wol_reachability(
        &self,
        target_rec: &DeviceRecord,
        target_online: bool,
        owner_user_id: Uuid,
        verified_caller_device_id: Option<&str>,
    ) -> WolReachability {
        if target_online {
            return WolReachability {
                reachable: false,
                reason: "online",
            };
        }
        if target_rec.disabled {
            return WolReachability {
                reachable: false,
                reason: "device_disabled",
            };
        }
        if !target_rec.wol_capable() {
            return WolReachability {
                reachable: false,
                reason: "wol_disabled",
            };
        }

        let mut has_other_lan_peer = false;
        let mut has_self_lan = false;
        for entry in &self.peers {
            let peer_id = entry.key().as_str();
            if peer_id == target_rec.device_id {
                continue;
            }
            let peer = entry.value();
            if peer.owner_user_id != Some(owner_user_id) {
                continue;
            }
            let score = score_wol_relay_candidate(
                &target_rec.last_public_ip,
                &target_rec.last_lan_addrs,
                peer.remote_addr.ip(),
                &peer.lan_addrs,
            );
            if score == 0 {
                continue;
            }
            if verified_caller_device_id == Some(peer_id) {
                has_self_lan = true;
            } else {
                has_other_lan_peer = true;
                break;
            }
        }

        if has_other_lan_peer {
            WolReachability {
                reachable: true,
                reason: WOL_METHOD_LAN_PEER,
            }
        } else if has_self_lan {
            WolReachability {
                reachable: true,
                reason: WOL_METHOD_SELF_LAN,
            }
        } else if self.config.allow_server_wol {
            WolReachability {
                reachable: true,
                reason: WOL_METHOD_SERVER,
            }
        } else {
            WolReachability {
                reachable: false,
                reason: "no_relay_peer",
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_wol_request(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        request_id: Option<String>,
        target_device_id: String,
        supports_self_lan: bool,
    ) {
        let target_norm = normalize_device_id(&target_device_id);
        let caller_request_id = match request_id {
            Some(rid) if !rid.is_empty() => {
                if let Err(reason) = validate_ascii_token(&rid, MAX_SESSION_ID_LEN, "request_id") {
                    Self::send_nonblocking(
                        self_tx,
                        device_id,
                        SignalMsg::WolAck {
                            request_id: None,
                            target_device_id: target_norm,
                            ok: false,
                            method: WOL_METHOD_NONE.into(),
                            code: Some(err_code::INVALID_INPUT.into()),
                            message: reason,
                            mac_addr: None,
                            target_lan_addrs: Vec::new(),
                        },
                    );
                    return;
                }
                Some(rid)
            }
            _ => None,
        };

        let send_err = |code: &'static str, message: String| {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::WolAck {
                    request_id: caller_request_id.clone(),
                    target_device_id: target_norm.clone(),
                    ok: false,
                    method: WOL_METHOD_NONE.into(),
                    code: Some(code.into()),
                    message,
                    mac_addr: None,
                    target_lan_addrs: Vec::new(),
                },
            );
        };

        if !is_valid_device_id(&target_norm) {
            send_err(err_code::INVALID_INPUT, "invalid target_device_id".into());
            return;
        }

        // Security gate 1: Caller must be authenticated with an active owner session.
        let caller_uid = match self
            .peers
            .get(device_id)
            .filter(|p| p.conn_id == conn_id)
            .and_then(|p| p.owner_user_id)
        {
            Some(uid) => uid,
            None => {
                send_err(
                    err_code::UNAUTHORIZED,
                    "authentication required for wake-on-lan".into(),
                );
                return;
            }
        };

        // Security gate 1b: Bounded per-caller rate limit BEFORE any DB/ephemeral lookups
        // to prevent device ID enumeration and DB read amplification.
        if !check_sliding_window_rate_limit(
            &self.wol_caller_rate_limits,
            device_id.to_string(),
            self.config.wol_caller_rate_limit_max,
            self.config.wol_caller_rate_limit_window,
        ) {
            send_err(
                err_code::RATE_LIMITED,
                "too many wake-on-lan requests from this caller".into(),
            );
            return;
        }

        match self.device_store.get_by_id(device_id).await {
            Ok(Some(rec)) => {
                if rec.disabled {
                    send_err(
                        err_code::DEVICE_DISABLED,
                        "caller device is disabled".into(),
                    );
                    return;
                }
                if rec.owner_user_id != Some(caller_uid) {
                    send_err(
                        err_code::UNAUTHORIZED,
                        "caller device ownership changed".into(),
                    );
                    return;
                }
            }
            Ok(None) => {
                send_err(
                    err_code::UNAUTHORIZED,
                    "caller device is not registered".into(),
                );
                return;
            }
            Err(err) => {
                warn!(caller = %device_id, error = %err, "failed to verify caller device for WoL");
                send_err(
                    err_code::INTERNAL_ERROR,
                    "failed to verify caller device".into(),
                );
                return;
            }
        }

        if !self
            .refresh_online_under_lock(device_id, conn_id, cancel, None)
            .await
        {
            return;
        }

        // Security gate 2: Target must exist, belong to the exact same owner account, and not be disabled.
        let target_rec = match self.device_store.get_by_id(&target_norm).await {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                send_err(err_code::DEVICE_NOT_FOUND, "target device not found".into());
                return;
            }
            Err(err) => {
                warn!(target = %target_norm, error = %err, "failed to load target device for WoL");
                send_err(
                    err_code::INTERNAL_ERROR,
                    "failed to load target device".into(),
                );
                return;
            }
        };

        if target_rec.owner_user_id != Some(caller_uid) {
            send_err(
                err_code::FORBIDDEN,
                "target device is not owned by the authenticated user".into(),
            );
            return;
        }
        if target_rec.disabled {
            send_err(
                err_code::DEVICE_DISABLED,
                "target device is disabled".into(),
            );
            return;
        }

        // Security gate 3: Bounded per-target rate limit (1 request per 5 seconds).
        if !check_sliding_window_rate_limit(
            &self.wol_rate_limits,
            target_norm.clone(),
            1,
            self.config.wol_rate_limit_window,
        ) {
            send_err(
                err_code::RATE_LIMITED,
                "too many wake-on-lan requests for this target device".into(),
            );
            return;
        }

        // Security gate 4: Target must have WoL enabled with a valid unicast MAC address.
        let valid_mac = if target_rec.wol_enabled {
            target_rec.mac_addr.as_deref().and_then(normalize_mac_addr)
        } else {
            None
        };
        let Some(mac_addr) = valid_mac else {
            send_err(
                err_code::WOL_DISABLED,
                "wake-on-lan is disabled or no valid MAC address is configured for target device"
                    .into(),
            );
            return;
        };

        if !self.is_active_conn(device_id, conn_id, cancel) {
            return;
        }

        // Route 1: Target device is already online.
        if self.peers.contains_key(&target_norm) {
            Self::send_nonblocking(
                self_tx,
                device_id,
                SignalMsg::WolAck {
                    request_id: caller_request_id,
                    target_device_id: target_norm,
                    ok: true,
                    method: WOL_METHOD_ALREADY_ONLINE.into(),
                    code: None,
                    message: "target device is already online".into(),
                    mac_addr: None,
                    target_lan_addrs: Vec::new(),
                },
            );
            return;
        }

        // Route 2: Relay via another currently online peer under the same account on the same LAN.
        let mut candidates: Vec<(u8, String, mpsc::Sender<SignalMsg>)> = self
            .peers
            .iter()
            .filter(|entry| {
                let peer_id = entry.key().as_str();
                peer_id != target_norm
                    && peer_id != device_id
                    && entry.value().owner_user_id == Some(caller_uid)
            })
            .filter_map(|entry| {
                let peer = entry.value();
                let score = score_wol_relay_candidate(
                    &target_rec.last_public_ip,
                    &target_rec.last_lan_addrs,
                    peer.remote_addr.ip(),
                    &peer.lan_addrs,
                );
                if score > 0 {
                    Some((score, entry.key().clone(), peer.tx.clone()))
                } else {
                    None
                }
            })
            .collect();

        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let relay_request_id = caller_request_id.clone().unwrap_or_else(|| random_hex(12));
        let relay_msg = SignalMsg::WolRelay {
            request_id: relay_request_id,
            target_device_id: target_norm.clone(),
            mac_addr: mac_addr.clone(),
            target_lan_addrs: target_rec.last_lan_addrs.clone(),
        };

        for (_, peer_id, peer_tx) in candidates {
            if Self::try_enqueue_checked(&peer_tx, &peer_id, relay_msg.clone()).is_ok() {
                info!(
                    caller = %device_id,
                    target = %target_norm,
                    relay_peer = %peer_id,
                    "relayed Wake-on-LAN request via same-account LAN peer"
                );
                Self::send_nonblocking(
                    self_tx,
                    device_id,
                    SignalMsg::WolAck {
                        request_id: caller_request_id,
                        target_device_id: target_norm,
                        ok: true,
                        method: WOL_METHOD_LAN_PEER.into(),
                        code: None,
                        message: "wake-on-lan magic packet relayed via same-LAN peer".into(),
                        mac_addr: None,
                        target_lan_addrs: Vec::new(),
                    },
                );
                return;
            }
        }

        // Route 3: Caller-self local broadcast when caller explicitly declares `supports_self_lan`
        // and passes the exact same cross-site / same-LAN scoring check.
        if supports_self_lan {
            let caller_eligible = self
                .peers
                .get(device_id)
                .filter(|p| p.conn_id == conn_id && p.owner_user_id == Some(caller_uid))
                .is_some_and(|caller_peer| {
                    score_wol_relay_candidate(
                        &target_rec.last_public_ip,
                        &target_rec.last_lan_addrs,
                        caller_peer.remote_addr.ip(),
                        &caller_peer.lan_addrs,
                    ) > 0
                });
            if caller_eligible {
                let sanitized_lan_ips = sanitize_private_lan_ips(&target_rec.last_lan_addrs);
                info!(
                    caller = %device_id,
                    target = %target_norm,
                    "authorizing caller self_lan Wake-on-LAN broadcast"
                );
                Self::send_nonblocking(
                    self_tx,
                    device_id,
                    SignalMsg::WolAck {
                        request_id: caller_request_id,
                        target_device_id: target_norm,
                        ok: true,
                        method: WOL_METHOD_SELF_LAN.into(),
                        code: None,
                        message:
                            "wake-on-lan magic packet authorized for caller local LAN broadcast"
                                .into(),
                        mac_addr: Some(mac_addr),
                        target_lan_addrs: sanitized_lan_ips,
                    },
                );
                return;
            }
        }

        // Route 4: Direct UDP broadcast from server when explicitly enabled via ALLOW_SERVER_WOL=true.
        if self.config.allow_server_wol {
            match send_server_wol_magic_packet(&mac_addr, &target_rec.last_lan_addrs).await {
                Ok(()) => {
                    info!(
                        caller = %device_id,
                        target = %target_norm,
                        "broadcast Wake-on-LAN magic packet directly from server"
                    );
                    Self::send_nonblocking(
                        self_tx,
                        device_id,
                        SignalMsg::WolAck {
                            request_id: caller_request_id,
                            target_device_id: target_norm,
                            ok: true,
                            method: WOL_METHOD_SERVER.into(),
                            code: None,
                            message: "wake-on-lan magic packet broadcast by server".into(),
                            mac_addr: None,
                            target_lan_addrs: Vec::new(),
                        },
                    );
                }
                Err(err) => {
                    warn!(
                        caller = %device_id,
                        target = %target_norm,
                        error = %err,
                        "server Wake-on-LAN UDP broadcast failed"
                    );
                    send_err(
                        err_code::WOL_SEND_FAILED,
                        format!("failed to send wake-on-lan magic packet: {err}"),
                    );
                }
            }
            return;
        }

        // Route 5: No relay peer available and server-side WoL disabled.
        send_err(
            err_code::WOL_NO_RELAY_PEER,
            "no online same-LAN peer available to relay wake-on-lan packet".into(),
        );
    }
}
