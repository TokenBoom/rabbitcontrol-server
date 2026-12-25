use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore};
use crate::signal::*;
use crate::store::MemoryDeviceStore;

use super::{register_peer_helper, SlowUdpEphemeralStore};

#[tokio::test]
async fn udp_probe_listener_roundtrip_stores_public_addr() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig::default(),
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));

    // Authenticate and register online over TCP signaling first (required by H4).
    let mut sig = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut sig,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:udp-probe-key".into(),
            hostname: "udp-box".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "".into(),
            lan_addrs: vec![],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let device_id = match read_signal_frame(&mut sig).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };

    let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = server_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(server_sock));

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_sock.local_addr().unwrap();

    let req = UdpProbeRequest {
        device_id: device_id.clone(),
        nonce: *b"rc-nonce",
    };
    client_sock
        .send_to(&req.encode().unwrap(), server_addr)
        .await
        .unwrap();

    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let resp = UdpProbeResponse::decode(&buf[..n]).unwrap();
    assert_eq!(resp.observed_addr, client_addr);
    assert_eq!(resp.nonce, *b"rc-nonce");

    // Wait briefly for the bounded background UDP update worker to persist the endpoint.
    let mut stored = None;
    for _ in 0..100 {
        stored = ephemeral.get_public_udp(&device_id).await.unwrap();
        if stored.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(stored, Some(client_addr));

    drop(sig);
    hub.shutdown_all().await;
    let _ = udp_task.await;
    let _ = tcp_task.await;
}

#[tokio::test]
async fn h4_udp_spoof_offline_invalid_id_and_ip_mismatch_rejected() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            udp_rate_limit_max: 4,
            udp_rate_limit_window: Duration::from_secs(10),
            ..SignalConfig::default()
        },
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();

    // Register a victim peer whose recorded TCP remote IP is 198.51.100.99 (different from 127.0.0.1!).
    let mut victim_client = TcpStream::connect(tcp_addr).await.unwrap();
    let (victim_srv, _) = tcp_listener.accept().await.unwrap();
    let spoofed_remote: SocketAddr = "198.51.100.99:44444".parse().unwrap();
    let victim_task = tokio::spawn(
        hub.clone()
            .handle_tcp_connection(victim_srv, spoofed_remote),
    );
    write_signal_frame(
        &mut victim_client,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:h4-victim".into(),
            hostname: "victim".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "".into(),
            lan_addrs: vec![],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let victim_id = match read_signal_frame(&mut victim_client)
        .await
        .unwrap()
        .unwrap()
    {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };

    let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = server_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(server_sock));

    let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 64];

    // 1. Invalid device_id ("012345678", starts with 0 and is not ANONYMOUS_DEVICE_ID) -> dropped.
    let invalid_req = UdpProbeRequest {
        device_id: "012345678".into(),
        nonce: *b"bad00001",
    };
    attacker_sock
        .send_to(&invalid_req.encode().unwrap(), server_addr)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), attacker_sock.recv_from(&mut buf))
            .await
            .is_err(),
        "invalid device_id RCSP must be dropped without RCSA"
    );
    assert_eq!(ephemeral.get_public_udp("012345678").await.unwrap(), None);

    // 2. Offline valid device_id -> echoes RCSA, but MUST NOT store public_udp!
    let offline_req = UdpProbeRequest {
        device_id: "987654321".into(),
        nonce: *b"off00002",
    };
    attacker_sock
        .send_to(&offline_req.encode().unwrap(), server_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), attacker_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"off00002"
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(ephemeral.get_public_udp("987654321").await.unwrap(), None);

    // 3. Online victim_id probed from mismatched IP (127.0.0.1 != 198.51.100.99) -> spoof rejected!
    let spoof_req = UdpProbeRequest {
        device_id: victim_id.clone(),
        nonce: *b"spf00003",
    };
    attacker_sock
        .send_to(&spoof_req.encode().unwrap(), server_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), attacker_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"spf00003"
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        ephemeral.get_public_udp(&victim_id).await.unwrap(),
        None,
        "mismatched-IP UDP probe must NOT poison victim's public_udp"
    );

    // 4. Anonymous probe consumes 4th rate-limit slot, then 5th probe is rate-limited!
    let anon_req = UdpProbeRequest {
        device_id: ANONYMOUS_DEVICE_ID.into(),
        nonce: *b"ann00004",
    };
    attacker_sock
        .send_to(&anon_req.encode().unwrap(), server_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), attacker_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"ann00004"
    );

    // 5th packet from same IP exceeds udp_rate_limit_max (4) -> dropped!
    attacker_sock
        .send_to(&anon_req.encode().unwrap(), server_addr)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), attacker_sock.recv_from(&mut buf))
            .await
            .is_err(),
        "UDP probe exceeding per-IP rate limit must be dropped"
    );

    drop(victim_client);
    hub.shutdown_all().await;
    let _ = victim_task.await;
    let _ = udp_task.await;
}

#[tokio::test]
async fn m5_ipv4_mapped_ipv6_canonicalized_and_slow_backend_does_not_block_udp() {
    // 1. Canonicalization of IPv4-mapped IPv6 addresses in helper & RCSA wire encoding.
    let mapped: SocketAddr = "[::ffff:203.0.113.42]:54321".parse().unwrap();
    let expected_v4: SocketAddr = "203.0.113.42:54321".parse().unwrap();
    assert_eq!(canonical_socket_addr(mapped), expected_v4);

    let encoded = UdpProbeResponse {
        observed_addr: mapped,
        nonce: *b"12345678",
    }
    .encode();
    assert_eq!(
        encoded.len(),
        20,
        "IPv4-mapped IPv6 must encode as 20B IPv4"
    );
    let decoded = UdpProbeResponse::decode(&encoded).unwrap();
    assert_eq!(decoded.observed_addr, expected_v4);

    // 2. Slow ephemeral backend must NEVER head-of-line block UDP RCSA replies.
    let store = Arc::new(MemoryDeviceStore::new());
    let slow_ephemeral = Arc::new(SlowUdpEphemeralStore {
        inner: MemoryEphemeralStore::new(),
        udp_delay: Duration::from_secs(2),
    });
    let hub = Arc::new(SignalHub::new(
        store,
        slow_ephemeral,
        SignalConfig::default(),
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));
    let (sig, device_id) = register_peer_helper(tcp_addr, "ed25519:m5-slow", vec![]).await;

    let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = server_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(server_sock));

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let started = Instant::now();
    let mut buf = [0u8; 64];
    for i in 0u8..5 {
        let req = UdpProbeRequest {
            device_id: device_id.clone(),
            nonce: [i; 8],
        };
        client_sock
            .send_to(&req.encode().unwrap(), server_addr)
            .await
            .unwrap();
        let (n, _) =
            tokio::time::timeout(Duration::from_millis(200), client_sock.recv_from(&mut buf))
                .await
                .expect("RCSA must not be head-of-line blocked by slow ephemeral store")
                .unwrap();
        assert_eq!(UdpProbeResponse::decode(&buf[..n]).unwrap().nonce, [i; 8]);
    }
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "5 RCSA roundtrips should complete rapidly without waiting for 2s backend delay"
    );

    drop(sig);
    hub.shutdown_all().await;
    let _ = udp_task.await;
    let _ = tcp_task.await;
}

#[tokio::test]
async fn rcsp_v2_cross_ip_token_verification_and_alt_port_no_overwrite() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());

    let primary_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let primary_addr = primary_udp.local_addr().unwrap();
    let alt_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let alt_addr = alt_udp.local_addr().unwrap();

    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            public_udp_probe_addr: primary_addr.to_string(),
            public_udp_probe_alt_addr: Some(alt_addr.to_string()),
            ..SignalConfig::default()
        },
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));
    let primary_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(primary_udp));
    let alt_task = tokio::spawn(hub.clone().serve_udp_probe_alt_on_socket(alt_udp));

    let mut sig = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut sig,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:v2-probe-key".into(),
            hostname: "v2-box".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec![],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("Cone".into()),
            nat_port_delta: Some(0),
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();

    let (device_id, probe_token_hex) = match read_signal_frame(&mut sig).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_alt_addr,
            udp_probe_token,
            ..
        } => {
            assert_eq!(
                udp_probe_alt_addr.as_deref(),
                Some(alt_addr.to_string().as_str())
            );
            let tok = udp_probe_token.expect("udp_probe_token must be issued");
            assert_eq!(tok.len(), 32);
            assert!(tok
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            (device_id, tok)
        }
        other => panic!("expected Registered, got {other:?}"),
    };
    let mut token_bytes = [0u8; UDP_PROBE_TOKEN_LEN];
    hex::decode_to_slice(&probe_token_hex, &mut token_bytes).unwrap();

    // Simulate TCP connection from a different public IP (multi-egress NAT / IPv6 TCP + IPv4 UDP).
    hub.peers.get_mut(&device_id).unwrap().remote_addr = "198.51.100.99:55555".parse().unwrap();

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_sock.local_addr().unwrap();
    let mut buf = [0u8; 64];

    // 1. RCSP v1 from mismatched IP (127.0.0.1 != 198.51.100.99) replies RCSA but does NOT store.
    let v1_req = UdpProbeRequest {
        device_id: device_id.clone(),
        nonce: *b"v1mismat",
    };
    client_sock
        .send_to(&v1_req.encode().unwrap(), primary_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let rcsa_v1 = UdpProbeResponse::decode(&buf[..n]).unwrap();
    assert_eq!(rcsa_v1.observed_addr, client_addr);
    assert_eq!(rcsa_v1.nonce, *b"v1mismat");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(ephemeral.get_public_udp(&device_id).await.unwrap(), None);

    // 2. RCSP v2 with WRONG token replies RCSA but does NOT store.
    let mut wrong_token = token_bytes;
    wrong_token[0] ^= 0xFF;
    let bad_v2_req = UdpProbeRequestV2 {
        device_id: device_id.clone(),
        nonce: *b"v2wrongt",
        token: wrong_token,
    };
    client_sock
        .send_to(&bad_v2_req.encode().unwrap(), primary_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"v2wrongt"
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(ephemeral.get_public_udp(&device_id).await.unwrap(), None);

    // 3. RCSP v2 with CORRECT token succeeds even when TCP IP != UDP IP!
    let good_v2_req = UdpProbeRequestV2 {
        device_id: device_id.clone(),
        nonce: *b"v2goodok",
        token: token_bytes,
    };
    client_sock
        .send_to(&good_v2_req.encode().unwrap(), primary_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let rcsa_v2 = UdpProbeResponse::decode(&buf[..n]).unwrap();
    assert_eq!(rcsa_v2.observed_addr, client_addr);
    assert_eq!(rcsa_v2.nonce, *b"v2goodok");

    let mut stored = None;
    for _ in 0..100 {
        stored = ephemeral.get_public_udp(&device_id).await.unwrap();
        if stored.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(stored, Some(client_addr));

    // 4. Secondary alt UDP port echoes RCSA from a distinct client socket/port but NEVER overwrites EphemeralStore!
    let alt_client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alt_client_addr = alt_client_sock.local_addr().unwrap();
    assert_ne!(alt_client_addr, client_addr);
    let alt_req = UdpProbeRequestV2 {
        device_id: device_id.clone(),
        nonce: *b"altprobe",
        token: token_bytes,
    };
    alt_client_sock
        .send_to(&alt_req.encode().unwrap(), alt_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), alt_client_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let alt_resp = UdpProbeResponse::decode(&buf[..n]).unwrap();
    assert_eq!(alt_resp.observed_addr, alt_client_addr);
    assert_eq!(alt_resp.nonce, *b"altprobe");

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        ephemeral.get_public_udp(&device_id).await.unwrap(),
        Some(client_addr)
    );
    assert_eq!(
        ephemeral.get_public_udp_all(&device_id).await.unwrap(),
        vec![client_addr]
    );

    drop(sig);
    hub.shutdown_all().await;
    let _ = primary_task.await;
    let _ = alt_task.await;
    let _ = tcp_task.await;
}

#[tokio::test]
async fn dual_stack_udp_and_nat_fields_propagate_in_punch_coord() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig::default(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // Host registers with mixed-case nat_type="Symmetric_Seq" and nat_port_delta=3.
    let mut host = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut host,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:ds-host".into(),
            hostname: "ds-host".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.10.2:50000".into()],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("Symmetric_Seq".into()),
            nat_port_delta: Some(3),
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let host_id = match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for host, got {other:?}"),
    };

    // Client registers with invalid nat_type (ignored -> None) and oversized delta (clamped -> 1024).
    let mut client = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut client,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:ds-client".into(),
            hostname: "ds-client".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.20.2:50001".into()],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("bogus_nat".into()),
            nat_port_delta: Some(9999),
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let client_id = match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for client, got {other:?}"),
    };
    {
        let client_peer = hub.peers.get(&client_id).unwrap();
        assert_eq!(client_peer.nat_type, None);
        assert_eq!(client_peer.nat_port_delta, Some(NAT_PORT_DELTA_MAX));
    }

    // Client updates via Heartbeat to "CONE" / 0.
    write_signal_frame(
        &mut client,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("CONE".into()),
            nat_port_delta: Some(0),
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut client).await.unwrap().unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));

    // Seed dual-stack endpoints for host (v6 + v4) and single v4 for client.
    let host_v6: SocketAddr = "[2001:db8::20]:50002".parse().unwrap();
    let host_v4: SocketAddr = "198.51.100.20:50001".parse().unwrap();
    let client_v4: SocketAddr = "203.0.113.10:40001".parse().unwrap();
    ephemeral
        .set_public_udp(&host_id, host_v6, Duration::from_secs(60))
        .await
        .unwrap();
    ephemeral
        .set_public_udp(&host_id, host_v4, Duration::from_secs(60))
        .await
        .unwrap();
    ephemeral
        .set_public_udp(&client_id, client_v4, Duration::from_secs(60))
        .await
        .unwrap();

    // Client updates NAT profile in ConnectRequest (clamped to -1024).
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-ds-1".into()),
            lan_addrs: vec![],
            nonce: Some("dsnonce1".into()),
            nat_type: Some("symmetric_random".into()),
            nat_port_delta: Some(-5000),
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
    )
    .await
    .unwrap();

    let client_punch = read_signal_frame(&mut client).await.unwrap().unwrap();
    let host_punch = read_signal_frame(&mut host).await.unwrap().unwrap();

    match client_punch {
        SignalMsg::PunchCoord {
            peer_public_udp_addr,
            peer_public_udp_addrs,
            self_public_udp_addr,
            peer_nat_type,
            peer_nat_port_delta,
            ..
        } => {
            assert_eq!(peer_public_udp_addr.as_deref(), Some("198.51.100.20:50001"));
            assert_eq!(
                peer_public_udp_addrs,
                vec![
                    "[2001:db8::20]:50002".to_string(),
                    "198.51.100.20:50001".to_string()
                ]
            );
            assert_eq!(self_public_udp_addr.as_deref(), Some("203.0.113.10:40001"));
            assert_eq!(peer_nat_type.as_deref(), Some("symmetric_seq"));
            assert_eq!(peer_nat_port_delta, Some(3));
        }
        other => panic!("expected PunchCoord for client, got {other:?}"),
    }

    match host_punch {
        SignalMsg::PunchCoord {
            peer_public_udp_addr,
            peer_public_udp_addrs,
            self_public_udp_addr,
            peer_nat_type,
            peer_nat_port_delta,
            ..
        } => {
            assert_eq!(peer_public_udp_addr.as_deref(), Some("203.0.113.10:40001"));
            assert_eq!(
                peer_public_udp_addrs,
                vec!["203.0.113.10:40001".to_string()]
            );
            assert_eq!(self_public_udp_addr.as_deref(), Some("198.51.100.20:50001"));
            assert_eq!(peer_nat_type.as_deref(), Some("symmetric_random"));
            assert_eq!(peer_nat_port_delta, Some(-1024));
        }
        other => panic!("expected PunchCoord for host, got {other:?}"),
    }

    drop(client);
    drop(host);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn rcsp_v2_ipv4_then_ipv6_keeps_legacy_punch_coord_ipv4_while_preserving_dual_stack_addrs() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());

    let udp_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_v4_addr = udp_v4.local_addr().unwrap();
    let udp_v6 = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
    let udp_v6_addr = udp_v6.local_addr().unwrap();

    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            public_udp_probe_addr: udp_v4_addr.to_string(),
            ..SignalConfig::default()
        },
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));
    let udp_v4_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(udp_v4));
    let udp_v6_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(udp_v6));

    // Peer A registers over TCP.
    let mut peer_a = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:peer-a-dual".into(),
            hostname: "peer-a".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec![],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("cone".into()),
            nat_port_delta: Some(0),
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let (peer_a_id, peer_a_tok_hex) = match read_signal_frame(&mut peer_a).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_token,
            ..
        } => (
            device_id,
            udp_probe_token.expect("peer_a udp_probe_token must be issued"),
        ),
        other => panic!("expected Registered for peer A, got {other:?}"),
    };
    let mut peer_a_tok = [0u8; UDP_PROBE_TOKEN_LEN];
    hex::decode_to_slice(&peer_a_tok_hex, &mut peer_a_tok).unwrap();

    // Peer B registers over TCP.
    let mut peer_b = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:peer-b-v4".into(),
            hostname: "peer-b".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec![],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("cone".into()),
            nat_port_delta: Some(0),
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let (peer_b_id, peer_b_tok_hex) = match read_signal_frame(&mut peer_b).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_token,
            ..
        } => (
            device_id,
            udp_probe_token.expect("peer_b udp_probe_token must be issued"),
        ),
        other => panic!("expected Registered for peer B, got {other:?}"),
    };
    let mut peer_b_tok = [0u8; UDP_PROBE_TOKEN_LEN];
    hex::decode_to_slice(&peer_b_tok_hex, &mut peer_b_tok).unwrap();

    let mut buf = [0u8; 64];

    // Peer A probes IPv4 FIRST via RCSP v2.
    let peer_a_v4_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_a_v4_addr = peer_a_v4_sock.local_addr().unwrap();
    let req_a_v4 = UdpProbeRequestV2 {
        device_id: peer_a_id.clone(),
        nonce: *b"peera_v4",
        token: peer_a_tok,
    };
    peer_a_v4_sock
        .send_to(&req_a_v4.encode().unwrap(), udp_v4_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_a_v4_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().observed_addr,
        peer_a_v4_addr
    );
    for _ in 0..100 {
        if ephemeral.get_public_udp(&peer_a_id).await.unwrap() == Some(peer_a_v4_addr) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        ephemeral.get_public_udp(&peer_a_id).await.unwrap(),
        Some(peer_a_v4_addr)
    );

    // Peer A probes IPv6 SECOND via RCSP v2 (so legacy get_public_udp becomes IPv6).
    let peer_a_v6_sock = UdpSocket::bind("[::1]:0").await.unwrap();
    let peer_a_v6_addr = peer_a_v6_sock.local_addr().unwrap();
    let req_a_v6 = UdpProbeRequestV2 {
        device_id: peer_a_id.clone(),
        nonce: *b"peera_v6",
        token: peer_a_tok,
    };
    peer_a_v6_sock
        .send_to(&req_a_v6.encode().unwrap(), udp_v6_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_a_v6_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().observed_addr,
        peer_a_v6_addr
    );
    for _ in 0..100 {
        if ephemeral.get_public_udp(&peer_a_id).await.unwrap() == Some(peer_a_v6_addr) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        ephemeral.get_public_udp(&peer_a_id).await.unwrap(),
        Some(peer_a_v6_addr)
    );

    // Peer B probes IPv4 ONLY via RCSP v2.
    let peer_b_v4_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b_v4_addr = peer_b_v4_sock.local_addr().unwrap();
    let req_b_v4 = UdpProbeRequestV2 {
        device_id: peer_b_id.clone(),
        nonce: *b"peerb_v4",
        token: peer_b_tok,
    };
    peer_b_v4_sock
        .send_to(&req_b_v4.encode().unwrap(), udp_v4_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_b_v4_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().observed_addr,
        peer_b_v4_addr
    );
    for _ in 0..100 {
        if ephemeral.get_public_udp(&peer_b_id).await.unwrap() == Some(peer_b_v4_addr) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        ephemeral.get_public_udp(&peer_b_id).await.unwrap(),
        Some(peer_b_v4_addr)
    );

    // Peer B sends ConnectRequest to Peer A.
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::ConnectRequest {
            target_id: peer_a_id.clone(),
            session_id: Some("sess-v4-v6-legacy".into()),
            lan_addrs: vec![],
            nonce: Some("v4v6nonce".into()),
            nat_type: Some("cone".into()),
            nat_port_delta: Some(0),
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
    )
    .await
    .unwrap();

    let peer_b_punch = read_signal_frame(&mut peer_b).await.unwrap().unwrap();
    let peer_a_punch = read_signal_frame(&mut peer_a).await.unwrap().unwrap();

    match peer_b_punch {
        SignalMsg::PunchCoord {
            peer_public_udp_addr,
            peer_public_udp_addrs,
            self_public_udp_addr,
            self_public_udp_addrs,
            ..
        } => {
            assert_eq!(
                peer_public_udp_addr.as_deref(),
                Some(peer_a_v4_addr.to_string().as_str())
            );
            assert_eq!(
                self_public_udp_addr.as_deref(),
                Some(peer_b_v4_addr.to_string().as_str())
            );
            assert_eq!(self_public_udp_addrs, vec![peer_b_v4_addr.to_string()]);
            assert!(
                peer_public_udp_addrs.contains(&peer_a_v6_addr.to_string())
                    && peer_public_udp_addrs.contains(&peer_a_v4_addr.to_string()),
                "expected both IPv6 and IPv4 endpoints for Peer A, got {peer_public_udp_addrs:?}"
            );
            assert_eq!(peer_public_udp_addrs.len(), 2);
        }
        other => panic!("expected PunchCoord for Peer B, got {other:?}"),
    }

    match peer_a_punch {
        SignalMsg::PunchCoord {
            peer_public_udp_addr,
            peer_public_udp_addrs,
            self_public_udp_addr,
            self_public_udp_addrs,
            ..
        } => {
            assert_eq!(
                peer_public_udp_addr.as_deref(),
                Some(peer_b_v4_addr.to_string().as_str())
            );
            assert_eq!(
                self_public_udp_addr.as_deref(),
                Some(peer_a_v4_addr.to_string().as_str())
            );
            assert_eq!(peer_public_udp_addrs, vec![peer_b_v4_addr.to_string()]);
            assert!(
                self_public_udp_addrs.contains(&peer_a_v6_addr.to_string())
                    && self_public_udp_addrs.contains(&peer_a_v4_addr.to_string()),
                "expected both IPv6 and IPv4 self endpoints for Peer A, got {self_public_udp_addrs:?}"
            );
            assert_eq!(self_public_udp_addrs.len(), 2);
        }
        other => panic!("expected PunchCoord for Peer A, got {other:?}"),
    }

    drop(peer_a);
    drop(peer_b);
    hub.shutdown_all().await;
    let _ = udp_v4_task.await;
    let _ = udp_v6_task.await;
    let _ = tcp_task.await;
}
