use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::generated::error_codes::wire as err_code;
use crate::store::{
    is_valid_device_id, normalize_device_id, normalize_mac_addr, parse_mac_addr_bytes,
};

use super::codec_udp::canonical_ip;
use super::hub::SignalHub;
use super::state::PeerCancel;
use super::types::{
    SignalMsg, MAX_SESSION_ID_LEN, WOL_MAGIC_PACKET_LEN, WOL_METHOD_ALREADY_ONLINE,
    WOL_METHOD_LAN_PEER, WOL_METHOD_NONE, WOL_METHOD_SERVER, WOL_UDP_PORT,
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

fn is_routable_public_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

/// Score a same-account online candidate peer for Wake-on-LAN LAN relay.
///
/// Priority:
/// - `3`: same public IP AND shared RFC 1918 IPv4 `/24` private subnet
/// - `2`: same public IP (same NAT site)
/// - `1`: shared RFC 1918 IPv4 `/24` private subnet fallback (ONLY when `target_public_ip` is
///   empty or at least one side is private/loopback/non-public; strictly `0` when both sides
///   have distinct routable public IPs to avoid cross-site misrouting on `192.168.1.0/24`)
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
    let same_public_ip = target_ip.is_some_and(|tip| tip == peer_ip);
    let both_distinct_public_ips = target_ip.is_some_and(|tip| {
        tip != peer_ip && is_routable_public_ip(tip) && is_routable_public_ip(peer_ip)
    });

    if both_distinct_public_ips {
        return 0;
    }

    let same_lan_subnet = share_private_ipv4_slash24(peer_lan_addrs, target_lan_addrs);
    match (same_public_ip, same_lan_subnet) {
        (true, true) => 3,
        (true, false) => 2,
        (false, true) => 1,
        (false, false) => 0,
    }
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
    pub(super) async fn handle_wol_request(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        self_tx: &mpsc::Sender<SignalMsg>,
        request_id: Option<String>,
        target_device_id: String,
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
                    },
                );
                return;
            }
        }

        // Route 3: Direct UDP broadcast from server when explicitly enabled via ALLOW_SERVER_WOL=true.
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

        // Route 4: No relay peer available and server-side WoL disabled.
        send_err(
            err_code::WOL_NO_RELAY_PEER,
            "no online same-LAN peer available to relay wake-on-lan packet".into(),
        );
    }
}
