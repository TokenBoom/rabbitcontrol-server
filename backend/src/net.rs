use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, warn};

/// Default TCP listen backlog (breaks std/mio's hardcoded 128 cap so burst
/// connection spikes are absorbed cleanly without SYN retransmission stalls;
/// clamped by kernel `somaxconn`).
pub const DEFAULT_TCP_LISTEN_BACKLOG: u32 = 4096;

/// Maximum number of already-queued TCP connections drained per accept loop wakeup
/// to prevent accept-task starvation during reconnect storms.
pub const ACCEPT_BURST_CAP: usize = 32;

/// Default TCP keepalive settings for HTTPS API connections.
pub const HTTPS_TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
pub const HTTPS_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub const HTTPS_TCP_KEEPALIVE_RETRIES: u32 = 3;

/// Configure `TCP_NODELAY` and `SO_KEEPALIVE` with explicit idle/interval parameters on an
/// accepted TCP socket. Always sets `with_interval` (not only on Linux/macOS) so Windows
/// `SIO_KEEPALIVE_VALS` never receives an implicit 0 ms interval.
pub fn configure_tcp_keepalive_and_nodelay(
    stream: &TcpStream,
    peer_addr: SocketAddr,
    idle: Duration,
    interval: Duration,
    #[allow(unused_variables)] retries: u32,
    label: &'static str,
) {
    let sock = SockRef::from(stream);
    if let Err(err) = sock.set_tcp_nodelay(true) {
        debug!(%peer_addr, error = %err, socket = label, "failed to set TCP_NODELAY");
    }
    if let Err(err) = sock.set_keepalive(true) {
        debug!(%peer_addr, error = %err, socket = label, "failed to set SO_KEEPALIVE");
    }
    let keepalive = TcpKeepalive::new().with_time(idle).with_interval(interval);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive.with_retries(retries);
    if let Err(err) = sock.set_tcp_keepalive(&keepalive) {
        debug!(
            %peer_addr,
            error = %err,
            socket = label,
            "failed to configure TCP keepalive parameters"
        );
    }
}

/// Bind a TCP listener on `addr` with an explicit kernel listen `backlog`.
///
/// When `addr` is the unspecified IPv6 address (`[::]:port`), explicitly clears
/// `IPV6_V6ONLY` so both IPv6 and IPv4 clients are accepted consistently across
/// Linux (`bindv6only=1`), macOS, BSD, and Windows.
pub fn bind_tcp_listener(addr: SocketAddr, backlog: u32) -> io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    let clamped_backlog = i32::try_from(backlog).unwrap_or(i32::MAX);
    socket.listen(clamped_backlog)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// Bind a TCP listener, automatically falling back from dual-stack `[::]:port`
/// to IPv4 `0.0.0.0:port` when `allow_v4_fallback` is true and IPv6/dual-stack
/// is unavailable on the host (never masks `AddrInUse` port conflicts).
pub fn bind_tcp_listener_with_fallback(
    addr: SocketAddr,
    allow_v4_fallback: bool,
    backlog: u32,
) -> io::Result<TcpListener> {
    match bind_tcp_listener(addr, backlog) {
        Ok(listener) => Ok(listener),
        Err(err)
            if allow_v4_fallback
                && addr.is_ipv6()
                && addr.ip().is_unspecified()
                && err.kind() != io::ErrorKind::AddrInUse =>
        {
            let fallback = SocketAddr::from(([0, 0, 0, 0], addr.port()));
            warn!(
                requested = %addr,
                %fallback,
                error = %err,
                "dual-stack IPv6 TCP bind unavailable; falling back to IPv4"
            );
            bind_tcp_listener(fallback, backlog)
        }
        Err(err) => Err(err),
    }
}

/// Bind a UDP socket on `addr`.
///
/// When `addr` is the unspecified IPv6 address (`[::]:port`), explicitly clears
/// `IPV6_V6ONLY` so both IPv6 and IPv4 probes are accepted on the same socket.
pub fn bind_udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    let std_udp: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_udp)
}

/// Bind a UDP socket, automatically falling back from dual-stack `[::]:port`
/// to IPv4 `0.0.0.0:port` when `allow_v4_fallback` is true and IPv6/dual-stack
/// is unavailable on the host (never masks `AddrInUse` port conflicts).
pub fn bind_udp_socket_with_fallback(
    addr: SocketAddr,
    allow_v4_fallback: bool,
) -> io::Result<UdpSocket> {
    match bind_udp_socket(addr) {
        Ok(sock) => Ok(sock),
        Err(err)
            if allow_v4_fallback
                && addr.is_ipv6()
                && addr.ip().is_unspecified()
                && err.kind() != io::ErrorKind::AddrInUse =>
        {
            let fallback = SocketAddr::from(([0, 0, 0, 0], addr.port()));
            warn!(
                requested = %addr,
                %fallback,
                error = %err,
                "dual-stack IPv6 UDP bind unavailable; falling back to IPv4"
            );
            bind_udp_socket(fallback)
        }
        Err(err) => Err(err),
    }
}

/// Normalize a client IP into a rate-limit bucket key.
///
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is canonicalized to `IpAddr::V4` FIRST
///   so IPv4 clients arriving on a dual-stack socket are never collapsed into a
///   single bucket.
/// - IPv4 keeps per-`/32` granularity.
/// - Loopback (`::1`), unspecified (`::`), RFC 6052 well-known NAT64/SIIT
///   (`64:ff9b::/96`), and RFC 2765 IPv4-translated (`::ffff:0:0:0/96`) prefixes
///   keep their full `/128` verbatim as `IpAddr::V6` so distinct translated IPv4
///   clients never collapse into a shared bucket or collide with native IPv4.
/// - All other IPv6 addresses are masked to their `/64` prefix so a single IPv6
///   host cannot rotate interface IDs to bypass rate limits or thrash bounded
///   tracking maps.
pub fn rate_limit_ip_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let preserve_full_v6 = v6.is_loopback()
                || v6.is_unspecified()
                || matches!(s, [0x0064, 0xff9b, 0, 0, 0, 0, _, _])
                || matches!(s, [0, 0, 0, 0, 0xffff, 0, _, _]);
            if preserve_full_v6 {
                IpAddr::V6(v6)
            } else {
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
