use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore};
use crate::signal::udp_probe::adapt_target_for_udp_socket;
use crate::signal::*;
use crate::store::MemoryDeviceStore;

async fn register_peer_with_nat_and_token(
    tcp_addr: SocketAddr,
    device_key: &str,
    hostname: &str,
    nat_type: Option<&str>,
    nat_filtering: Option<&str>,
) -> (TcpStream, String, [u8; UDP_PROBE_TOKEN_LEN]) {
    let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut stream,
        &SignalMsg::Register {
            device_id: None,
            device_key: device_key.into(),
            hostname: hostname.into(),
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
            nat_type: nat_type.map(str::to_string),
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: nat_filtering.map(str::to_string),
            rcp2_v2: true,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let (device_id, tok_hex) = match read_signal_frame(&mut stream).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_token,
            ..
        } => (device_id, udp_probe_token.unwrap()),
        other => panic!("expected Registered, got {other:?}"),
    };
    let mut token = [0u8; UDP_PROBE_TOKEN_LEN];
    hex::decode_to_slice(&tok_hex, &mut token).unwrap();
    (stream, device_id, token)
}

#[test]
fn rcsp_v3_codec_valid_flags_and_strict_rejections() {
    let token = [0xA5u8; UDP_PROBE_TOKEN_LEN];
    let nonce = *b"v3nonce!";

    // All valid flag combinations round-trip cleanly at fixed 39 bytes.
    let valid_flags = [
        0,
        UDP_PROBE_V3_FLAG_NO_PERSIST,
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT,
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
        UDP_PROBE_V3_FLAG_REPLY_ALT_IP,
        UDP_PROBE_V3_FLAG_REPLY_ALT_IP | UDP_PROBE_V3_FLAG_NO_PERSIST,
    ];
    for flags in valid_flags {
        let req = UdpProbeRequestV3 {
            device_id: "123456789".into(),
            nonce,
            token,
            flags,
        };
        let encoded = req.encode().expect("valid v3 flags should encode");
        assert_eq!(encoded.len(), UDP_PROBE_V3_LEN);
        assert_eq!(encoded.len(), 39);
        assert_eq!(&encoded[0..4], UDP_PROBE_MAGIC);
        assert_eq!(encoded[4], UDP_PROTO_VERSION_V3);
        assert_eq!(encoded[38], flags);

        let decoded = UdpProbeRequestV3::decode(&encoded).expect("valid v3 packet should decode");
        assert_eq!(decoded, req);

        let wrapped = DecodedUdpProbe::decode(&encoded).expect("versioned decode v3");
        assert_eq!(wrapped.device_id(), "123456789");
        assert_eq!(wrapped.nonce(), nonce);
        assert_eq!(wrapped, DecodedUdpProbe::V3(req));
    }

    // Zero-amplification invariant: RCSA replies (20B IPv4, 32B IPv6) are strictly smaller than 39B.
    let rcsa_v4 = UdpProbeResponse {
        observed_addr: "203.0.113.10:50000".parse().unwrap(),
        nonce,
    }
    .encode();
    let rcsa_v6 = UdpProbeResponse {
        observed_addr: "[2001:db8::10]:50000".parse().unwrap(),
        nonce,
    }
    .encode();
    assert_eq!(rcsa_v4.len(), 20);
    assert_eq!(rcsa_v6.len(), 32);
    assert!(rcsa_v4.len() < UDP_PROBE_V3_LEN);
    assert!(rcsa_v6.len() < UDP_PROBE_V3_LEN);

    // Reject unknown reserved bits.
    let base_encoded = UdpProbeRequestV3 {
        device_id: "123456789".into(),
        nonce,
        token,
        flags: 0,
    }
    .encode()
    .unwrap();
    for bad_flags in [0x08u8, 0x10, 0x40, 0x80, 0xFF, 0x04 | 0x08] {
        let bad_req = UdpProbeRequestV3 {
            device_id: "123456789".into(),
            nonce,
            token,
            flags: bad_flags,
        };
        assert!(
            bad_req.encode().is_err(),
            "encode must reject 0x{bad_flags:02x}"
        );

        let mut wire = base_encoded;
        wire[38] = bad_flags;
        assert!(
            DecodedUdpProbe::decode(&wire).is_err(),
            "decode must reject unknown flag 0x{bad_flags:02x}"
        );
    }

    // Reject mutually exclusive ALT_PORT | ALT_IP bits.
    for conflicting in [
        UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_REPLY_ALT_IP,
        UDP_PROBE_V3_ALLOWED_FLAGS_MASK,
    ] {
        let bad_req = UdpProbeRequestV3 {
            device_id: "123456789".into(),
            nonce,
            token,
            flags: conflicting,
        };
        assert!(bad_req.encode().is_err());

        let mut wire = base_encoded;
        wire[38] = conflicting;
        assert!(DecodedUdpProbe::decode(&wire).is_err());
    }

    // Reject bad lengths, versions, magic, and device_id.
    assert!(UdpProbeRequestV3::decode(&base_encoded[..38]).is_err());
    let mut too_long = base_encoded.to_vec();
    too_long.push(0);
    assert!(DecodedUdpProbe::decode(&too_long).is_err());

    let mut bad_ver = base_encoded;
    bad_ver[4] = 4;
    assert!(DecodedUdpProbe::decode(&bad_ver).is_err());

    let mut bad_magic = base_encoded;
    bad_magic[0] = b'X';
    assert!(DecodedUdpProbe::decode(&bad_magic).is_err());

    let mut bad_id = base_encoded;
    bad_id[5] = b'a';
    assert!(DecodedUdpProbe::decode(&bad_id).is_err());
}

#[test]
fn adapt_target_for_udp_socket_handles_v4_dual_stack_and_v6_unicast() {
    let v4_alt: SocketAddr = "127.0.0.1:21119".parse().unwrap();
    let v6_unspecified: SocketAddr = "[::]:21119".parse().unwrap();
    let v6_loopback: SocketAddr = "[::1]:21119".parse().unwrap();
    let v6_unicast: SocketAddr = "[2001:db8::99]:21119".parse().unwrap();

    let src_v4: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let src_v4_mapped: SocketAddr = "[::ffff:203.0.113.10]:54321".parse().unwrap();
    let src_v6: SocketAddr = "[2001:db8::10]:54322".parse().unwrap();

    // V4 alt socket: V4 (and v4-mapped) pass, pure V6 safely skipped.
    assert_eq!(adapt_target_for_udp_socket(v4_alt, src_v4), Some(src_v4));
    assert_eq!(
        adapt_target_for_udp_socket(v4_alt, src_v4_mapped),
        Some(src_v4)
    );
    assert_eq!(adapt_target_for_udp_socket(v4_alt, src_v6), None);

    // Dual-stack unspecified [::] alt socket: V6 passes directly, V4 maps to v4-mapped V6.
    assert_eq!(
        adapt_target_for_udp_socket(v6_unspecified, src_v6),
        Some(src_v6)
    );
    assert_eq!(
        adapt_target_for_udp_socket(v6_unspecified, src_v4),
        Some(src_v4_mapped)
    );

    // Explicit V6 unicast bindings (::1 or global unicast): V6 passes, V4 safely skipped.
    assert_eq!(adapt_target_for_udp_socket(v6_loopback, src_v4), None);
    assert_eq!(adapt_target_for_udp_socket(v6_unicast, src_v4), None);
    assert_eq!(
        adapt_target_for_udp_socket(v6_loopback, src_v6),
        Some(src_v6)
    );
}

#[tokio::test]
async fn alt_reply_socket_raii_clears_on_shutdown_abort_and_preserves_replacement() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));

    assert!(hub.udp_alt_reply_socket_snapshot().is_none());

    // 1. Graceful shutdown clears slot back to None.
    let sock1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (tx1, rx1) = watch::channel(false);
    let task1 = tokio::spawn(
        hub.clone()
            .serve_udp_probe_alt_on_socket_with_shutdown(Arc::clone(&sock1), rx1),
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if hub
                .udp_alt_reply_socket_snapshot()
                .is_some_and(|s| Arc::ptr_eq(&s, &sock1))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sock1 must register");

    tx1.send(true).unwrap();
    task1.await.unwrap().unwrap();
    assert!(
        hub.udp_alt_reply_socket_snapshot().is_none(),
        "graceful shutdown must clear udp_alt_reply_socket"
    );

    // 2. Aborting the task also invokes Drop and clears the slot.
    let sock2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let task2 = tokio::spawn(
        hub.clone()
            .serve_udp_probe_alt_on_socket(Arc::clone(&sock2)),
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if hub
                .udp_alt_reply_socket_snapshot()
                .is_some_and(|s| Arc::ptr_eq(&s, &sock2))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sock2 must register");

    task2.abort();
    let _ = task2.await;
    assert!(
        hub.udp_alt_reply_socket_snapshot().is_none(),
        "aborted alt UDP listener must clear udp_alt_reply_socket via RAII Drop"
    );

    // 3. Replacing sock3 with sock4 and stopping sock3 must NOT wipe sock4.
    let sock3 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (tx3, rx3) = watch::channel(false);
    let task3 = tokio::spawn(
        hub.clone()
            .serve_udp_probe_alt_on_socket_with_shutdown(Arc::clone(&sock3), rx3),
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if hub
                .udp_alt_reply_socket_snapshot()
                .is_some_and(|s| Arc::ptr_eq(&s, &sock3))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sock3 must register");

    let sock4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (tx4, rx4) = watch::channel(false);
    let task4 = tokio::spawn(
        hub.clone()
            .serve_udp_probe_alt_on_socket_with_shutdown(Arc::clone(&sock4), rx4),
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if hub
                .udp_alt_reply_socket_snapshot()
                .is_some_and(|s| Arc::ptr_eq(&s, &sock4))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sock4 must supersede sock3");

    tx3.send(true).unwrap();
    task3.await.unwrap().unwrap();
    let cur = hub
        .udp_alt_reply_socket_snapshot()
        .expect("old guard must not clear newer alt socket");
    assert!(Arc::ptr_eq(&cur, &sock4));

    tx4.send(true).unwrap();
    task4.await.unwrap().unwrap();
    assert!(hub.udp_alt_reply_socket_snapshot().is_none());
}

#[tokio::test]
async fn rcsp_v3_security_unauthenticated_and_anonymous_receive_zero_replies() {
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
            udp_rate_limit_max: 200,
            ..SignalConfig::default()
        },
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));
    let primary_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(primary_udp));
    let alt_task = tokio::spawn(hub.clone().serve_udp_probe_alt_on_socket(alt_udp));

    // Wait until alt reply socket is registered.
    tokio::time::timeout(Duration::from_secs(1), async {
        while hub.udp_alt_reply_socket_snapshot().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Register one online device to obtain a real device_id and token.
    let (_peer_tcp, device_id, valid_tok) =
        register_peer_with_nat_and_token(tcp_addr, "ed25519:v3-sec-peer", "v3-sec", None, None)
            .await;
    let mut wrong_tok = valid_tok;
    wrong_tok[0] ^= 0x01;

    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 64];

    // Send unauthorized / anonymous / offline / malformed V3 probes across both echo & alt-port flags.
    let bad_packets: Vec<[u8; UDP_PROBE_V3_LEN]> = vec![
        // 1. Anonymous 000000000 (echo & alt-port)
        UdpProbeRequestV3 {
            device_id: ANONYMOUS_DEVICE_ID.into(),
            nonce: *b"anon0001",
            token: valid_tok,
            flags: UDP_PROBE_V3_FLAG_NO_PERSIST,
        }
        .encode()
        .unwrap(),
        UdpProbeRequestV3 {
            device_id: ANONYMOUS_DEVICE_ID.into(),
            nonce: *b"anon0002",
            token: valid_tok,
            flags: UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
        }
        .encode()
        .unwrap(),
        // 2. Offline / unknown device_id
        UdpProbeRequestV3 {
            device_id: "999888777".into(),
            nonce: *b"offl0001",
            token: valid_tok,
            flags: UDP_PROBE_V3_FLAG_NO_PERSIST,
        }
        .encode()
        .unwrap(),
        UdpProbeRequestV3 {
            device_id: "999888777".into(),
            nonce: *b"offl0002",
            token: valid_tok,
            flags: UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
        }
        .encode()
        .unwrap(),
        // 3. Online device_id with wrong token (1-bit flip)
        UdpProbeRequestV3 {
            device_id: device_id.clone(),
            nonce: *b"badtok01",
            token: wrong_tok,
            flags: UDP_PROBE_V3_FLAG_NO_PERSIST,
        }
        .encode()
        .unwrap(),
        UdpProbeRequestV3 {
            device_id: device_id.clone(),
            nonce: *b"badtok02",
            token: wrong_tok,
            flags: UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
        }
        .encode()
        .unwrap(),
        // 4. Raw wire packet with reserved flag bit set (even with valid token)
        {
            let mut raw = UdpProbeRequestV3 {
                device_id: device_id.clone(),
                nonce: *b"badflg01",
                token: valid_tok,
                flags: 0,
            }
            .encode()
            .unwrap();
            raw[38] = 0x08;
            raw
        },
        // 5. Raw wire packet with ALT_PORT | ALT_IP conflicting bits (even with valid token)
        {
            let mut raw = UdpProbeRequestV3 {
                device_id: device_id.clone(),
                nonce: *b"badflg02",
                token: valid_tok,
                flags: 0,
            }
            .encode()
            .unwrap();
            raw[38] = UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_REPLY_ALT_IP;
            raw
        },
    ];

    for pkt in &bad_packets {
        attacker.send_to(pkt, primary_addr).await.unwrap();
        attacker.send_to(pkt, alt_addr).await.unwrap();
    }

    // Strict zero-reply check across both primary and alt sockets.
    let recv_res =
        tokio::time::timeout(Duration::from_millis(120), attacker.recv_from(&mut buf)).await;
    assert!(
        recv_res.is_err(),
        "unauthenticated/anonymous/invalid RCSP v3 packets must trigger ZERO replies, got {recv_res:?}"
    );
    assert!(
        ephemeral
            .get_public_udp_all(&device_id)
            .await
            .unwrap()
            .is_empty(),
        "rejected V3 probes must never pollute EphemeralStore"
    );

    // Sanity check: a legitimate authenticated V3 packet still works immediately.
    let good = UdpProbeRequestV3 {
        device_id: device_id.clone(),
        nonce: *b"goodv301",
        token: valid_tok,
        flags: UDP_PROBE_V3_FLAG_NO_PERSIST,
    }
    .encode()
    .unwrap();
    attacker.send_to(&good, primary_addr).await.unwrap();
    let (n, from) = tokio::time::timeout(Duration::from_secs(1), attacker.recv_from(&mut buf))
        .await
        .expect("valid V3 probe should reply")
        .unwrap();
    assert_eq!(from, primary_addr);
    let ans = UdpProbeResponse::decode(&buf[..n]).unwrap();
    assert_eq!(ans.nonce, *b"goodv301");

    hub.shutdown_all().await;
    let _ = tcp_task.await;
    let _ = primary_task.await;
    let _ = alt_task.await;
}

#[tokio::test]
async fn rcsp_v3_two_step_filtering_probe_and_persist_semantics() {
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

    tokio::time::timeout(Duration::from_secs(1), async {
        while hub.udp_alt_reply_socket_snapshot().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let (_peer_tcp, device_id, token) = register_peer_with_nat_and_token(
        tcp_addr,
        "ed25519:v3-twostep-peer",
        "v3-twostep",
        None,
        None,
    )
    .await;

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_udp_addr = client_udp.local_addr().unwrap();
    let mut buf = [0u8; 64];

    // Step 1: Capability handshake V3(FLAG_NO_PERSIST) -> replies from PRIMARY and does NOT persist.
    let step1 = UdpProbeRequestV3 {
        device_id: device_id.clone(),
        nonce: *b"step1ok!",
        token,
        flags: UDP_PROBE_V3_FLAG_NO_PERSIST,
    }
    .encode()
    .unwrap();
    client_udp.send_to(&step1, primary_addr).await.unwrap();
    let (n1, from1) = tokio::time::timeout(Duration::from_secs(1), client_udp.recv_from(&mut buf))
        .await
        .expect("Step 1 must receive RCSA")
        .unwrap();
    assert_eq!(from1, primary_addr, "Step 1 must reply from primary socket");
    let ans1 = UdpProbeResponse::decode(&buf[..n1]).unwrap();
    assert_eq!(ans1.nonce, *b"step1ok!");
    assert_eq!(ans1.observed_addr, client_udp_addr);

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        ephemeral
            .get_public_udp_all(&device_id)
            .await
            .unwrap()
            .is_empty(),
        "Step 1 FLAG_NO_PERSIST must not write to EphemeralStore"
    );

    // Step 2: Cross-port filtering probe V3(FLAG_REPLY_ALT_PORT | FLAG_NO_PERSIST)
    // -> replies ONLY from ALT socket with matching nonce, primary stays silent, no persistence.
    let step2 = UdpProbeRequestV3 {
        device_id: device_id.clone(),
        nonce: *b"step2alt",
        token,
        flags: UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
    }
    .encode()
    .unwrap();
    client_udp.send_to(&step2, primary_addr).await.unwrap();
    let (n2, from2) = tokio::time::timeout(Duration::from_secs(1), client_udp.recv_from(&mut buf))
        .await
        .expect("Step 2 must receive RCSA from alt port")
        .unwrap();
    assert_eq!(
        from2, alt_addr,
        "Step 2 must reply from secondary alt-port socket"
    );
    let ans2 = UdpProbeResponse::decode(&buf[..n2]).unwrap();
    assert_eq!(ans2.nonce, *b"step2alt");
    assert_eq!(ans2.observed_addr, client_udp_addr);

    // Primary socket must NOT send a duplicate reply.
    let extra =
        tokio::time::timeout(Duration::from_millis(80), client_udp.recv_from(&mut buf)).await;
    assert!(
        extra.is_err(),
        "Step 2 must NOT produce a duplicate reply from primary socket, got {extra:?}"
    );
    assert!(
        ephemeral
            .get_public_udp_all(&device_id)
            .await
            .unwrap()
            .is_empty(),
        "Step 2 alt-port reply must not write to EphemeralStore"
    );

    // Sending authenticated V3(FLAG_REPLY_ALT_PORT | FLAG_NO_PERSIST) directly to the
    // secondary alt port must be silently ignored (0 replies, 0 persistence) to strictly
    // preserve cross-port semantics.
    let alt_self_req = UdpProbeRequestV3 {
        device_id: device_id.clone(),
        nonce: *b"altself1",
        token,
        flags: UDP_PROBE_V3_FLAG_REPLY_ALT_PORT | UDP_PROBE_V3_FLAG_NO_PERSIST,
    }
    .encode()
    .unwrap();
    client_udp.send_to(&alt_self_req, alt_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), client_udp.recv_from(&mut buf))
            .await
            .is_err(),
        "authenticated V3(FLAG_REPLY_ALT_PORT) sent to alt port must receive ZERO replies"
    );
    assert!(
        ephemeral
            .get_public_udp_all(&device_id)
            .await
            .unwrap()
            .is_empty(),
        "authenticated V3(FLAG_REPLY_ALT_PORT) sent to alt port must not write to EphemeralStore"
    );

    // Reserved FLAG_REPLY_ALT_IP is safely ignored with zero reply and zero persistence.
    let alt_ip_req = UdpProbeRequestV3 {
        device_id: device_id.clone(),
        nonce: *b"altip001",
        token,
        flags: UDP_PROBE_V3_FLAG_REPLY_ALT_IP | UDP_PROBE_V3_FLAG_NO_PERSIST,
    }
    .encode()
    .unwrap();
    client_udp.send_to(&alt_ip_req, primary_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), client_udp.recv_from(&mut buf))
            .await
            .is_err(),
        "FLAG_REPLY_ALT_IP must be silently ignored when no alt-ip socket exists"
    );

    // Standard authenticated V3 with flags=0 replies on primary AND persists endpoint.
    let persist_req = UdpProbeRequestV3 {
        device_id: device_id.clone(),
        nonce: *b"persist1",
        token,
        flags: 0,
    }
    .encode()
    .unwrap();
    client_udp
        .send_to(&persist_req, primary_addr)
        .await
        .unwrap();
    let (n3, from3) = tokio::time::timeout(Duration::from_secs(1), client_udp.recv_from(&mut buf))
        .await
        .expect("V3 flags=0 must reply")
        .unwrap();
    assert_eq!(from3, primary_addr);
    assert_eq!(
        UdpProbeResponse::decode(&buf[..n3]).unwrap().nonce,
        *b"persist1"
    );

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if ephemeral.get_public_udp(&device_id).await.unwrap() == Some(client_udp_addr) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("V3 flags=0 on primary must persist public UDP endpoint");

    hub.shutdown_all().await;
    let _ = tcp_task.await;
    let _ = primary_task.await;
    let _ = alt_task.await;
}

#[test]
fn nat_filtering_whitelist_and_serde_backward_compatibility() {
    assert_eq!(
        normalize_nat_filtering(Some("unknown")),
        Some("unknown".into())
    );
    assert_eq!(
        normalize_nat_filtering(Some("  Endpoint_Independent \t")),
        Some("endpoint_independent".into())
    );
    assert_eq!(
        normalize_nat_filtering(Some("PORT_INDEPENDENT")),
        Some("port_independent".into())
    );
    assert_eq!(
        normalize_nat_filtering(Some("Address_Port_Dependent\n")),
        Some("address_port_dependent".into())
    );

    for invalid in ["", "   ", "cone", "full_cone", "restricted", "symmetric"] {
        assert_eq!(
            normalize_nat_filtering(Some(invalid)),
            None,
            "invalid filtering value {invalid:?} must normalize to None"
        );
    }
    assert_eq!(normalize_nat_filtering(None), None);

    // Serialization omits nat_filtering / peer_nat_filtering when None.
    let reg = SignalMsg::Register {
        device_id: None,
        device_key: "ed25519:compat-k".into(),
        hostname: "h".into(),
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
        rcp2_v2: false,
        tcp_punch: false,
        power_control_capable: None,
    };
    let reg_json = serde_json::to_string(&reg).unwrap();
    assert!(!reg_json.contains("nat_filtering"));

    let hb = SignalMsg::Heartbeat {
        lan_addrs: vec![],
        mac_addr: None,
        wol_enabled: None,
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        nat_filtering: None,
        rtt_ms: None,
    };
    assert!(!serde_json::to_string(&hb)
        .unwrap()
        .contains("nat_filtering"));

    let req = SignalMsg::ConnectRequest {
        target_id: "123456789".into(),
        session_id: None,
        lan_addrs: vec![],
        nonce: None,
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        nat_filtering: None,
        takeover: false,
        connection_mode: None,
    };
    assert!(!serde_json::to_string(&req)
        .unwrap()
        .contains("nat_filtering"));

    let coord = SignalMsg::PunchCoord {
        session_id: "s1".into(),
        role: "client".into(),
        peer_id: "123456789".into(),
        peer_public_udp_addr: None,
        peer_public_udp_addrs: vec![],
        self_public_udp_addr: None,
        self_public_udp_addrs: vec![],
        peer_nat_type: None,
        peer_nat_port_delta: None,
        self_nat_port_range: None,
        peer_nat_port_range: None,
        peer_nat_filtering: None,
        peer_lan_addrs: vec![],
        nonce: "n1".into(),
        punch_secret: None,
        start_after_ms: None,
        relay_fallback_after_ms: None,
        relay_token: "tok".into(),
        relay_addr: "127.0.0.1:21117".into(),
        owner_grant: None,
        is_owner_connection: false,
        takeover: false,
        peer_hostname: None,
        peer_os: None,
    };
    let coord_json = serde_json::to_string(&coord).unwrap();
    assert!(!coord_json.contains("peer_nat_filtering"));

    // Deserializing legacy PunchCoord without peer_nat_filtering defaults to None.
    let decoded_coord: SignalMsg = serde_json::from_str(&coord_json).unwrap();
    assert_eq!(decoded_coord, coord);
}

#[tokio::test]
async fn nat_filtering_propagates_across_register_heartbeat_connect_request_and_punch_coord() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // Host registers with valid mixed-case nat_filtering.
    let (mut host, host_id, _) = register_peer_with_nat_and_token(
        addr,
        "ed25519:nf-host",
        "nf-host",
        Some("cone"),
        Some("  Port_Independent "),
    )
    .await;

    // Client registers with invalid nat_filtering -> safely normalized to None.
    let (mut client, _client_id, _) = register_peer_with_nat_and_token(
        addr,
        "ed25519:nf-client",
        "nf-client",
        Some("apdm_random"),
        Some("bogus_filter_value"),
    )
    .await;

    // Round 1: ConnectRequest without nat_filtering -> client gets host's port_independent, host gets None.
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("nf-sess-1".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
    )
    .await
    .unwrap();
    match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::PunchCoord {
            peer_nat_filtering, ..
        } => assert_eq!(peer_nat_filtering.as_deref(), Some("port_independent")),
        other => panic!("expected PunchCoord for client, got {other:?}"),
    }
    match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::PunchCoord {
            peer_nat_filtering, ..
        } => assert_eq!(peer_nat_filtering, None),
        other => panic!("expected PunchCoord for host, got {other:?}"),
    }

    // Round 2: Client updates nat_filtering via Heartbeat, then ConnectRequest omitting nat_filtering preserves it.
    write_signal_frame(
        &mut client,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("apdm_random".into()),
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: Some("ADDRESS_PORT_DEPENDENT".into()),
            rtt_ms: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut client).await.unwrap().unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));

    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("nf-sess-2".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: Some("apdm_random".into()),
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
    )
    .await
    .unwrap();
    let _ = read_signal_frame(&mut client).await.unwrap().unwrap();
    match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::PunchCoord {
            peer_nat_filtering, ..
        } => assert_eq!(
            peer_nat_filtering.as_deref(),
            Some("address_port_dependent")
        ),
        other => panic!("expected PunchCoord for host, got {other:?}"),
    }

    // Round 3: Client updates nat_filtering directly in ConnectRequest.
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("nf-sess-3".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: Some("endpoint_independent".into()),
            takeover: false,
            connection_mode: None,
        },
    )
    .await
    .unwrap();
    let _ = read_signal_frame(&mut client).await.unwrap().unwrap();
    match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::PunchCoord {
            peer_nat_filtering, ..
        } => assert_eq!(peer_nat_filtering.as_deref(), Some("endpoint_independent")),
        other => panic!("expected PunchCoord for host, got {other:?}"),
    }

    hub.shutdown_all().await;
    let _ = tcp_task.await;
}
