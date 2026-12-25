use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore};
use crate::signal::*;
use crate::store::MemoryDeviceStore;

use super::register_peer_helper;

#[tokio::test]
async fn multi_egress_alt_port_auth_punch_coord_and_register_clear() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());

    let primary_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let primary_addr = primary_udp.local_addr().unwrap();
    let alt_udp_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let alt_addr_v4 = alt_udp_v4.local_addr().unwrap();
    let alt_udp_v6 = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
    let alt_addr_v6 = alt_udp_v6.local_addr().unwrap();

    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            public_udp_probe_addr: primary_addr.to_string(),
            public_udp_probe_alt_addr: Some(alt_addr_v4.to_string()),
            ..SignalConfig::default()
        },
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));
    let primary_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(primary_udp));
    let alt_v4_task = tokio::spawn(hub.clone().serve_udp_probe_alt_on_socket(alt_udp_v4));
    let alt_v6_task = tokio::spawn(hub.clone().serve_udp_probe_alt_on_socket(alt_udp_v6));

    // Register Host and extract udp_probe_token.
    let mut host = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut host,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:multi-egress-host".into(),
            hostname: "me-host".into(),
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
            nat_type: Some("symmetric_random".into()),
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: true,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let (host_id, host_tok_hex) = match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_token,
            ..
        } => (
            device_id,
            udp_probe_token.expect("host udp_probe_token must be issued"),
        ),
        other => panic!("expected Registered for host, got {other:?}"),
    };
    let mut host_tok = [0u8; UDP_PROBE_TOKEN_LEN];
    hex::decode_to_slice(&host_tok_hex, &mut host_tok).unwrap();

    // Register Client.
    let (mut client, client_id) =
        register_peer_helper(tcp_addr, "ed25519:multi-egress-client", vec![]).await;

    // Seed primary IPv4 for Host (egress A) and Client.
    let host_primary_v4: SocketAddr = "198.51.100.10:50000".parse().unwrap();
    let client_primary_v4: SocketAddr = "203.0.113.10:40000".parse().unwrap();
    ephemeral
        .set_public_udp(&host_id, host_primary_v4, Duration::from_secs(60))
        .await
        .unwrap();
    ephemeral
        .set_public_udp(&client_id, client_primary_v4, Duration::from_secs(60))
        .await
        .unwrap();

    let host_alt_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host_alt_addr = host_alt_sock.local_addr().unwrap();
    let mut buf = [0u8; 64];

    // 1. Anonymous RCSP v1 on alt port echoes RCSA but does NOT write extra_v4.
    let anon_req = UdpProbeRequest {
        device_id: ANONYMOUS_DEVICE_ID.into(),
        nonce: *b"altanon1",
    };
    host_alt_sock
        .send_to(&anon_req.encode().unwrap(), alt_addr_v4)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_alt_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"altanon1"
    );

    // 2. Non-anonymous RCSP v1 on alt port echoes RCSA but does NOT write extra_v4.
    let v1_req = UdpProbeRequest {
        device_id: host_id.clone(),
        nonce: *b"altv1no1",
    };
    host_alt_sock
        .send_to(&v1_req.encode().unwrap(), alt_addr_v4)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_alt_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"altv1no1"
    );

    // 3. RCSP v2 with invalid token on alt port echoes RCSA but does NOT write extra_v4.
    let mut bad_tok = host_tok;
    bad_tok[0] ^= 0xAA;
    let bad_v2_req = UdpProbeRequestV2 {
        device_id: host_id.clone(),
        nonce: *b"altbadtk",
        token: bad_tok,
    };
    host_alt_sock
        .send_to(&bad_v2_req.encode().unwrap(), alt_addr_v4)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_alt_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"altbadtk"
    );

    // 4. RCSP v2 over IPv6 on alt port echoes RCSA but does NOT write extra_v4.
    let host_v6_sock = UdpSocket::bind("[::1]:0").await.unwrap();
    let v6_v2_req = UdpProbeRequestV2 {
        device_id: host_id.clone(),
        nonce: *b"altv6ign",
        token: host_tok,
    };
    host_v6_sock
        .send_to(&v6_v2_req.encode().unwrap(), alt_addr_v6)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_v6_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().nonce,
        *b"altv6ign"
    );

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        ephemeral.get_public_udp_all(&host_id).await.unwrap(),
        vec![host_primary_v4],
        "anonymous/v1/bad-token/IPv6 probes on alt port must not write extra_v4"
    );

    // 5. Authenticated RCSP v2 over IPv4 on alt port from a distinct egress IP (127.0.0.1 != 198.51.100.10)
    //    stores extra_v4 without overwriting primary.
    let good_alt_req = UdpProbeRequestV2 {
        device_id: host_id.clone(),
        nonce: *b"altgood1",
        token: host_tok,
    };
    host_alt_sock
        .send_to(&good_alt_req.encode().unwrap(), alt_addr_v4)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_alt_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().observed_addr,
        host_alt_addr
    );

    let mut host_addrs = Vec::new();
    for _ in 0..100 {
        host_addrs = ephemeral.get_public_udp_all(&host_id).await.unwrap();
        if host_addrs.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(host_addrs, vec![host_primary_v4, host_alt_addr]);
    assert_eq!(
        ephemeral.get_public_udp(&host_id).await.unwrap(),
        Some(host_primary_v4),
        "primary public UDP must remain untouched by alt port probe"
    );

    // 6. ConnectRequest delivers both public IPv4 egresses in PunchCoord.peer_public_udp_addrs.
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-multi-egress".into()),
            lan_addrs: vec![],
            nonce: Some("menonce1".into()),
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

    let client_punch = read_signal_frame(&mut client).await.unwrap().unwrap();
    let host_punch = read_signal_frame(&mut host).await.unwrap().unwrap();

    match client_punch {
        SignalMsg::PunchCoord {
            peer_public_udp_addr,
            peer_public_udp_addrs,
            ..
        } => {
            assert_eq!(
                peer_public_udp_addr.as_deref(),
                Some(host_primary_v4.to_string().as_str())
            );
            assert_eq!(
                peer_public_udp_addrs,
                vec![host_primary_v4.to_string(), host_alt_addr.to_string()]
            );
        }
        other => panic!("expected PunchCoord for client, got {other:?}"),
    }
    match host_punch {
        SignalMsg::PunchCoord {
            self_public_udp_addrs,
            ..
        } => {
            assert_eq!(
                self_public_udp_addrs,
                vec![host_primary_v4.to_string(), host_alt_addr.to_string()]
            );
        }
        other => panic!("expected PunchCoord for host, got {other:?}"),
    }

    // 7. Single-egress same-IP different-port protection: primary observes 127.0.0.1:P1,
    //    then alt port observes 127.0.0.1:P2 -> must NOT add 127.0.0.1:P2 as extra_v4.
    let host_pri_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host_pri_addr = host_pri_sock.local_addr().unwrap();
    let pri_req = UdpProbeRequestV2 {
        device_id: host_id.clone(),
        nonce: *b"pridrift",
        token: host_tok,
    };
    host_pri_sock
        .send_to(&pri_req.encode().unwrap(), primary_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_pri_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().observed_addr,
        host_pri_addr
    );
    for _ in 0..100 {
        if ephemeral.get_public_udp(&host_id).await.unwrap() == Some(host_pri_addr) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        ephemeral.get_public_udp_all(&host_id).await.unwrap(),
        vec![host_pri_addr, host_primary_v4],
        "drifting primary to 127.0.0.1 must deduplicate old 127.0.0.1 extra and demote 198.51.100.10"
    );

    let same_ip_alt_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let same_ip_alt_addr = same_ip_alt_sock.local_addr().unwrap();
    let same_ip_req = UdpProbeRequestV2 {
        device_id: host_id.clone(),
        nonce: *b"sameipno",
        token: host_tok,
    };
    same_ip_alt_sock
        .send_to(&same_ip_req.encode().unwrap(), alt_addr_v4)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), same_ip_alt_sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n]).unwrap().observed_addr,
        same_ip_alt_addr
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        ephemeral.get_public_udp_all(&host_id).await.unwrap(),
        vec![host_pri_addr, host_primary_v4],
        "same IP on alt port must NOT be appended as extra_v4"
    );

    // 8. Re-registering Host on a new TCP connection clears stale extra_v4.
    let mut host_reconn = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut host_reconn,
        &SignalMsg::Register {
            device_id: Some(host_id.clone()),
            device_key: "ed25519:multi-egress-host".into(),
            hostname: "me-host".into(),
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
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: true,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut host_reconn).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));
    assert_eq!(
        ephemeral.get_public_udp_all(&host_id).await.unwrap(),
        vec![host_pri_addr],
        "re-register must clear stale extra_v4 entries"
    );

    drop(host);
    drop(host_reconn);
    drop(client);
    hub.shutdown_all().await;
    let _ = primary_task.await;
    let _ = alt_v4_task.await;
    let _ = alt_v6_task.await;
    let _ = tcp_task.await;
}
