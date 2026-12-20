use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::net::TcpStream;

#[test]
fn rate_limit_ip_key_canonicalizes_mapped_v4_before_masking_v6_slash64() {
    // Plain IPv4 and IPv4-mapped IPv6 stay distinct per-/32 IPv4 keys (never collapse into ::ffff:0:0).
    let v4_a: IpAddr = "198.51.100.10".parse().unwrap();
    let mapped_v4_a: IpAddr = "::ffff:198.51.100.10".parse().unwrap();
    let mapped_v4_b: IpAddr = "::ffff:203.0.113.20".parse().unwrap();
    assert_eq!(rate_limit_ip_key(v4_a), v4_a);
    assert_eq!(rate_limit_ip_key(mapped_v4_a), v4_a);
    assert_eq!(
        rate_limit_ip_key(mapped_v4_b),
        "203.0.113.20".parse::<IpAddr>().unwrap()
    );
    assert_ne!(
        rate_limit_ip_key(mapped_v4_a),
        rate_limit_ip_key(mapped_v4_b)
    );

    // True IPv6 addresses in the same /64 collapse to the /64 prefix; different /64 stays distinct.
    let v6_a1: IpAddr = "2001:db8:abcd:1::10".parse().unwrap();
    let v6_a2: IpAddr = "2001:db8:abcd:1:ffff:1234:5678:9abc".parse().unwrap();
    let v6_b: IpAddr = "2001:db8:abcd:2::10".parse().unwrap();
    let expected_a: IpAddr = "2001:db8:abcd:1::".parse().unwrap();
    assert_eq!(rate_limit_ip_key(v6_a1), expected_a);
    assert_eq!(rate_limit_ip_key(v6_a2), expected_a);
    assert_ne!(rate_limit_ip_key(v6_a1), rate_limit_ip_key(v6_b));

    // Loopback ::1 and unspecified :: are preserved verbatim.
    let loopback_v6: IpAddr = "::1".parse().unwrap();
    let unspec_v6: IpAddr = "::".parse().unwrap();
    assert_eq!(rate_limit_ip_key(loopback_v6), loopback_v6);
    assert_eq!(rate_limit_ip_key(unspec_v6), unspec_v6);
    assert_ne!(rate_limit_ip_key(loopback_v6), rate_limit_ip_key(unspec_v6));

    // RFC 6052 NAT64/SIIT (64:ff9b::/96) and RFC 2765 IPv4-translated (::ffff:0:0:0/96)
    // preserve full /128 as IPv6 without collapsing into one bucket or colliding with native IPv4/::.
    let nat64_a: IpAddr = "64:ff9b::198.51.100.10".parse().unwrap();
    let nat64_b: IpAddr = "64:ff9b::203.0.113.20".parse().unwrap();
    assert_eq!(rate_limit_ip_key(nat64_a), nat64_a);
    assert_eq!(rate_limit_ip_key(nat64_b), nat64_b);
    assert_ne!(rate_limit_ip_key(nat64_a), rate_limit_ip_key(nat64_b));
    assert_ne!(rate_limit_ip_key(nat64_a), v4_a);

    let trans_a: IpAddr = "::ffff:0:198.51.100.10".parse().unwrap();
    let trans_b: IpAddr = "::ffff:0:203.0.113.20".parse().unwrap();
    assert_eq!(rate_limit_ip_key(trans_a), trans_a);
    assert_eq!(rate_limit_ip_key(trans_b), trans_b);
    assert_ne!(rate_limit_ip_key(trans_a), rate_limit_ip_key(trans_b));
    assert_ne!(rate_limit_ip_key(trans_a), unspec_v6);

    // AuthRateLimiter enforces /64 shared quota across rotated IPv6 interface IDs
    // while keeping distinct IPv4-mapped peers isolated.
    let limiter = crate::api::AuthRateLimiter::new(2, 10, std::time::Duration::from_secs(60));
    assert!(limiter.check_ip(Some(v6_a1)));
    assert!(limiter.check_ip(Some(v6_a2)));
    assert!(!limiter.check_ip(Some("2001:db8:abcd:1::dead:beef".parse().unwrap())));
    assert!(limiter.check_ip(Some(v6_b)));
    assert!(limiter.check_ip(Some(mapped_v4_a)));
    assert!(limiter.check_ip(Some(mapped_v4_b)));
}

#[tokio::test]
async fn bind_tcp_listener_accepts_ipv4_connection() {
    let listener =
        bind_tcp_listener("127.0.0.1:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG).unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });
    let _client = TcpStream::connect(addr).await.unwrap();
    assert!(accept.await.unwrap().is_ok());
}

#[tokio::test]
async fn bind_tcp_listener_accepts_ipv6_loopback_if_available() {
    let Ok(listener) = bind_tcp_listener("[::1]:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG)
    else {
        return;
    };
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });
    let Ok(_client) = TcpStream::connect(addr).await else {
        return;
    };
    assert!(accept.await.unwrap().is_ok());
}

#[tokio::test]
async fn bind_tcp_listener_dual_stack_accepts_both_ipv4_and_ipv6() {
    let Ok(listener) = bind_tcp_listener("[::]:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG)
    else {
        return;
    };
    let port = listener.local_addr().unwrap().port();

    // IPv4 client must connect to dual-stack `[::]` listener (IPV6_V6ONLY=false).
    let accept_both = tokio::spawn(async move {
        let (_, peer_v4) = listener.accept().await.unwrap();
        let (_, peer_v6) = listener.accept().await.unwrap();
        (peer_v4, peer_v6)
    });

    let _c4 = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .unwrap();
    let _c6 = TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
        .await
        .unwrap();

    let (peer_v4, peer_v6) = accept_both.await.unwrap();
    assert_eq!(peer_v4.ip().to_canonical(), Ipv4Addr::LOCALHOST);
    assert_eq!(peer_v6.ip().to_canonical(), Ipv6Addr::LOCALHOST);
}

#[tokio::test]
async fn bind_udp_socket_dual_stack_receives_both_ipv4_and_ipv6() {
    let Ok(server) = bind_udp_socket("[::]:0".parse().unwrap()) else {
        return;
    };
    let port = server.local_addr().unwrap().port();

    let c4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c4.send_to(b"v4", SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let (n, src4) = server.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"v4");
    assert_eq!(src4.ip().to_canonical(), Ipv4Addr::LOCALHOST);
    // Reply to raw src4 (::ffff:127.0.0.1) must reach IPv4 client.
    server.send_to(b"ok4", src4).await.unwrap();
    let (n, _) = c4.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ok4");

    let c6 = UdpSocket::bind("[::1]:0").await.unwrap();
    c6.send_to(b"v6", SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
        .await
        .unwrap();
    let (n, src6) = server.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"v6");
    assert_eq!(src6.ip().to_canonical(), Ipv6Addr::LOCALHOST);
    server.send_to(b"ok6", src6).await.unwrap();
    let (n, _) = c6.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ok6");
}

#[tokio::test]
async fn bind_tcp_listener_with_fallback_does_not_mask_addr_in_use() {
    let Ok(first) = bind_tcp_listener("[::]:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG) else {
        return;
    };
    let port = first.local_addr().unwrap().port();
    let err = bind_tcp_listener_with_fallback(
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        true,
        DEFAULT_TCP_LISTEN_BACKLOG,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
}

#[tokio::test]
async fn bind_udp_socket_with_fallback_does_not_mask_addr_in_use() {
    let Ok(first) = bind_udp_socket("[::]:0".parse().unwrap()) else {
        return;
    };
    let port = first.local_addr().unwrap().port();
    let err = bind_udp_socket_with_fallback(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)), true)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bind_tcp_listener_applies_high_backlog_capped_by_somaxconn() {
    let Ok(raw) = std::fs::read_to_string("/proc/sys/net/core/somaxconn") else {
        eprintln!("cannot read /proc/sys/net/core/somaxconn, skipping test");
        return;
    };
    let Ok(somaxconn) = raw.trim().parse::<u32>() else {
        eprintln!("non-numeric somaxconn: {raw:?}, skipping test");
        return;
    };
    let listener =
        bind_tcp_listener("127.0.0.1:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG).unwrap();
    let port = listener.local_addr().unwrap().port();
    let Ok(out) = std::process::Command::new("ss")
        .args(["-ltnH", &format!("sport = :{port}")])
        .output()
    else {
        eprintln!("ss command unavailable, skipping test");
        return;
    };
    if !out.status.success() {
        eprintln!("ss exited with {}, skipping test", out.status);
        return;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let Some(send_q) = line
        .lines()
        .next()
        .and_then(|row| row.split_whitespace().nth(2))
        .and_then(|q| q.parse::<u32>().ok())
    else {
        eprintln!("could not parse Send-Q from ss output: {line:?}, skipping test");
        return;
    };
    let expected_min = DEFAULT_TCP_LISTEN_BACKLOG.min(somaxconn);
    assert!(
        send_q >= expected_min,
        "expected Send-Q >= min({DEFAULT_TCP_LISTEN_BACKLOG}, somaxconn={somaxconn})={expected_min}, got {send_q}"
    );
    drop(listener);
}

#[tokio::test]
async fn configure_tcp_keepalive_and_nodelay_enables_socket_options() {
    let listener =
        bind_tcp_listener("127.0.0.1:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG).unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (server, peer) = accept.await.unwrap();

    configure_tcp_keepalive_and_nodelay(
        &server,
        peer,
        HTTPS_TCP_KEEPALIVE_TIME,
        HTTPS_TCP_KEEPALIVE_INTERVAL,
        HTTPS_TCP_KEEPALIVE_RETRIES,
        "test",
    );

    let sock = socket2::SockRef::from(&server);
    assert!(
        sock.tcp_nodelay().unwrap(),
        "TCP_NODELAY must be enabled on tuned sockets"
    );
    assert!(
        sock.keepalive().unwrap(),
        "SO_KEEPALIVE must be enabled on tuned sockets"
    );
    drop(client);
}
