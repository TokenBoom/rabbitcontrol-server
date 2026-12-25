use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use crate::auth::AuthAuthority;
use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore};
use crate::generated::error_codes::wire as err_code;
use crate::pki::PkiAuthority;
use crate::signal::state::{canonical_tcp_punch_key, PendingTcpPunchInsert, PendingTcpPunchStore};
use crate::signal::*;
use crate::store::MemoryDeviceStore;

use super::create_test_authed_user;

async fn spawn_tcp_hub(
    hub: Arc<SignalHub>,
) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move {
            let _ = hub
                .serve_tcp_signaling_on_listener_with_shutdown(listener, shutdown_rx)
                .await;
        }
    });
    (addr, shutdown_tx, task)
}

#[allow(clippy::too_many_arguments)]
async fn register_peer_with_opts(
    addr: SocketAddr,
    device_key: &str,
    access_token: Option<&str>,
    allow_remote_assist: Option<bool>,
    allow_remote_control: Option<bool>,
    tcp_punch: bool,
) -> (TcpStream, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut stream,
        &SignalMsg::Register {
            device_id: None,
            device_key: device_key.into(),
            hostname: "tcp-punch-host".into(),
            os: "linux".into(),
            app_version: "0.3.0".into(),
            arch: "arm64".into(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "test".into(),
            lan_addrs: vec![],
            access_token: access_token.map(str::to_string),
            device_pubkey: None,
            allow_remote_assist,
            allow_remote_control,
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: true,
            tcp_punch,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    match read_signal_frame(&mut stream).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_token,
            ..
        } => (
            stream,
            device_id,
            udp_probe_token.expect("udp_probe_token must be issued on Registered"),
        ),
        other => panic!("expected Registered, got {other:?}"),
    }
}

async fn read_next_msg_timeout(stream: &mut TcpStream) -> SignalMsg {
    tokio::time::timeout(Duration::from_secs(2), read_signal_frame(stream))
        .await
        .expect("timed out waiting for signal frame")
        .unwrap()
        .expect("unexpected EOF waiting for signal frame")
}

#[test]
fn legacy_register_defaults_tcp_punch_false_and_wire_codec_roundtrip() {
    let legacy_reg_json = br#"{"type":"register","device_key":"ed25519:legacy-tcp"}"#;
    let reg: SignalMsg = serde_json::from_slice(legacy_reg_json).unwrap();
    assert!(matches!(
        reg,
        SignalMsg::Register {
            tcp_punch: false,
            ..
        }
    ));

    let modern_reg_json =
        br#"{"type":"register","device_key":"ed25519:modern-tcp","tcp_punch":true}"#;
    let reg_true: SignalMsg = serde_json::from_slice(modern_reg_json).unwrap();
    assert!(matches!(
        reg_true,
        SignalMsg::Register {
            tcp_punch: true,
            ..
        }
    ));

    let probe = SignalMsg::TcpProbe {
        device_id: "123456789".into(),
        probe_token: "0123456789abcdef0123456789abcdef".into(),
        nonce: "probe-nonce-1".into(),
    };
    let probe_val = serde_json::to_value(&probe).unwrap();
    assert_eq!(probe_val["type"], "tcp_probe");
    assert_eq!(
        serde_json::from_value::<SignalMsg>(probe_val).unwrap(),
        probe
    );

    let ack = SignalMsg::TcpProbeAck {
        observed_tcp_addr: "203.0.113.10:54321".into(),
        nonce: "probe-nonce-1".into(),
    };
    let ack_val = serde_json::to_value(&ack).unwrap();
    assert_eq!(ack_val["type"], "tcp_probe_ack");
    assert_eq!(serde_json::from_value::<SignalMsg>(ack_val).unwrap(), ack);

    let offer_min: SignalMsg = serde_json::from_slice(
        br#"{"type":"tcp_punch_offer","target_id":"987654321","session_id":"s1"}"#,
    )
    .unwrap();
    assert_eq!(
        offer_min,
        SignalMsg::TcpPunchOffer {
            target_id: "987654321".into(),
            session_id: "s1".into(),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec![],
        }
    );

    let req_empty = SignalMsg::TcpPunchRequest {
        session_id: "s1".into(),
        peer_id: "123456789".into(),
        nonce: None,
        peer_public_tcp_addrs: vec![],
        peer_lan_tcp_addrs: vec![],
    };
    let req_str = serde_json::to_string(&req_empty).unwrap();
    assert!(!req_str.contains("nonce"));
    assert!(!req_str.contains("peer_public_tcp_addrs"));
    assert!(!req_str.contains("peer_lan_tcp_addrs"));
    assert_eq!(
        serde_json::from_str::<SignalMsg>(&req_str).unwrap(),
        req_empty
    );

    let coord_min = SignalMsg::TcpPunchCoord {
        session_id: "s1".into(),
        role: "client".into(),
        peer_id: "987654321".into(),
        nonce: None,
        peer_public_tcp_addrs: vec![],
        peer_lan_tcp_addrs: vec![],
        punch_secret: "a".repeat(32),
        start_after_ms: None,
    };
    let coord_str = serde_json::to_string(&coord_min).unwrap();
    assert!(!coord_str.contains("nonce"));
    assert!(!coord_str.contains("peer_public_tcp_addrs"));
    assert!(!coord_str.contains("peer_lan_tcp_addrs"));
    assert!(!coord_str.contains("start_after_ms"));
    assert_eq!(
        serde_json::from_str::<SignalMsg>(&coord_str).unwrap(),
        coord_min
    );

    let coord_with_nonce = SignalMsg::TcpPunchCoord {
        session_id: "s1".into(),
        role: "host".into(),
        peer_id: "123456789".into(),
        nonce: Some("track-a-01".into()),
        peer_public_tcp_addrs: vec![],
        peer_lan_tcp_addrs: vec![],
        punch_secret: "b".repeat(32),
        start_after_ms: Some(25),
    };
    let coord_nonce_val = serde_json::to_value(&coord_with_nonce).unwrap();
    assert_eq!(coord_nonce_val["nonce"], "track-a-01");
    assert_eq!(
        serde_json::from_value::<SignalMsg>(coord_nonce_val).unwrap(),
        coord_with_nonce
    );
}

#[tokio::test]
async fn tcp_probe_happy_path_preserves_peer_and_no_kick() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig::default(),
    ));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_stream, device_id, probe_token) =
        register_peer_with_opts(addr, "ed25519:tcp-probe-peer", None, None, None, true).await;
    let orig_remote = hub.peer_remote_addr(&device_id).unwrap();
    assert_eq!(hub.online_count(), 1);
    assert!(ephemeral
        .get_public_udp(&device_id)
        .await
        .unwrap()
        .is_none());

    // Open short-lived probe connection and send TcpProbe as first frame.
    let mut probe_stream = TcpStream::connect(addr).await.unwrap();
    let expected_probe_addr = canonical_socket_addr(probe_stream.local_addr().unwrap());
    assert_ne!(expected_probe_addr, orig_remote);

    write_signal_frame(
        &mut probe_stream,
        &SignalMsg::TcpProbe {
            device_id: format!(
                "{} {} {}",
                &device_id[0..3],
                &device_id[3..6],
                &device_id[6..9]
            ),
            probe_token,
            nonce: "nonce-tcp-probe-1".into(),
        },
    )
    .await
    .unwrap();

    match read_next_msg_timeout(&mut probe_stream).await {
        SignalMsg::TcpProbeAck {
            observed_tcp_addr,
            nonce,
        } => {
            assert_eq!(observed_tcp_addr, expected_probe_addr.to_string());
            assert_eq!(nonce, "nonce-tcp-probe-1");
        }
        other => panic!("expected TcpProbeAck, got {other:?}"),
    }

    // Stream must shut down cleanly (EOF) after TcpProbeAck.
    let eof = tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut probe_stream))
        .await
        .expect("probe stream should close promptly")
        .unwrap();
    assert!(eof.is_none(), "expected clean EOF after TcpProbeAck");

    // Primary signaling session must be completely unaffected (not kicked, same remote_addr,
    // EphemeralStore untouched).
    assert_eq!(hub.online_count(), 1);
    assert_eq!(hub.peer_remote_addr(&device_id), Some(orig_remote));
    assert!(ephemeral
        .get_public_udp(&device_id)
        .await
        .unwrap()
        .is_none());

    write_signal_frame(
        &mut peer_stream,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_stream).await,
        SignalMsg::HeartbeatAck { .. }
    ));

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_probe_rejects_bad_token_unknown_peer_invalid_fields_and_unexpected_first_frame() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_stream, device_id, valid_token) =
        register_peer_with_opts(addr, "ed25519:tcp-probe-auth", None, None, None, true).await;

    // 1. Bad token (valid 32-hex format, wrong value) -> UNAUTHORIZED + EOF
    let wrong_token = if let Some(rest) = valid_token.strip_prefix('0') {
        format!("f{rest}")
    } else {
        format!("0{}", &valid_token[1..])
    };
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::TcpProbe {
                device_id: device_id.clone(),
                probe_token: wrong_token,
                nonce: "n-bad-tok".into(),
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut s).await {
            SignalMsg::Error { code, .. } => assert_eq!(code, err_code::UNAUTHORIZED),
            other => panic!("expected UNAUTHORIZED, got {other:?}"),
        }
        assert!(read_signal_frame(&mut s).await.unwrap().is_none());
    }

    // 2. Unknown / offline 9-digit peer -> UNAUTHORIZED + EOF
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::TcpProbe {
                device_id: "999888777".into(),
                probe_token: valid_token.clone(),
                nonce: "n-unknown".into(),
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut s).await {
            SignalMsg::Error { code, .. } => assert_eq!(code, err_code::UNAUTHORIZED),
            other => panic!("expected UNAUTHORIZED, got {other:?}"),
        }
        assert!(read_signal_frame(&mut s).await.unwrap().is_none());
    }

    // 3. Invalid device_id, empty nonce, whitespace nonce, malformed probe_token -> INVALID_PAYLOAD
    let invalid_cases = vec![
        ("12345", valid_token.clone(), "n1"),
        (device_id.as_str(), valid_token.clone(), ""),
        (device_id.as_str(), valid_token.clone(), "bad nonce"),
        (device_id.as_str(), "not-32-hex".into(), "n2"),
        (
            device_id.as_str(),
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
            "n3",
        ),
    ];
    for (did, tok, nonce) in invalid_cases {
        let mut s = TcpStream::connect(addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::TcpProbe {
                device_id: did.into(),
                probe_token: tok,
                nonce: nonce.into(),
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut s).await {
            SignalMsg::Error { code, .. } => assert_eq!(code, err_code::INVALID_PAYLOAD),
            other => panic!("expected INVALID_PAYLOAD, got {other:?}"),
        }
        assert!(read_signal_frame(&mut s).await.unwrap().is_none());
    }

    // 4. Other invalid first frame still returns EXPECTED_REGISTER + EOF
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::Heartbeat {
                lan_addrs: vec![],
                mac_addr: None,
                wol_enabled: None,
                nat_type: None,
                nat_port_delta: None,
                nat_port_range: None,
                nat_filtering: None,
                rtt_ms: None,
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut s).await {
            SignalMsg::Error { code, .. } => assert_eq!(code, err_code::EXPECTED_REGISTER),
            other => panic!("expected EXPECTED_REGISTER, got {other:?}"),
        }
        assert!(read_signal_frame(&mut s).await.unwrap().is_none());
    }

    // Original peer is still alive and un-kicked.
    write_signal_frame(
        &mut peer_stream,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_stream).await,
        SignalMsg::HeartbeatAck { .. }
    ));

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_probe_rate_limited_before_authentication() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral,
        SignalConfig {
            udp_rate_limit_max: 2,
            udp_rate_limit_window: Duration::from_secs(60),
            ..SignalConfig::default()
        },
    ));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (_peer, device_id, valid_token) =
        register_peer_with_opts(addr, "ed25519:tcp-probe-rl", None, None, None, true).await;

    // Two unauthenticated probes consume the per-IP budget (fail with UNAUTHORIZED).
    for i in 0..2 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::TcpProbe {
                device_id: "999888777".into(),
                probe_token: "0".repeat(32),
                nonce: format!("rl-{i}"),
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut s).await {
            SignalMsg::Error { code, .. } => assert_eq!(code, err_code::UNAUTHORIZED),
            other => panic!("expected UNAUTHORIZED, got {other:?}"),
        }
    }

    // Third probe from the same IP is rate-limited BEFORE auth even with valid credentials.
    let mut s = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut s,
        &SignalMsg::TcpProbe {
            device_id,
            probe_token: valid_token,
            nonce: "rl-blocked".into(),
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut s).await {
        SignalMsg::Error { code, .. } => assert_eq!(code, err_code::RATE_LIMITED),
        other => panic!("expected RATE_LIMITED, got {other:?}"),
    }
    assert!(read_signal_frame(&mut s).await.unwrap().is_none());

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_probe_works_over_tls_listener() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let pki = PkiAuthority::load_or_create(&*store).await.unwrap();
    let server_cert = pki
        .issue_default_server_tls_cert(Some("127.0.0.1"), &[])
        .unwrap();
    let server_tls = pki.build_server_tls_config(&server_cert, false).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = pki.ca_cert_pem();
    let mut ca_reader = std::io::BufReader::new(ca_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(client_tls);

    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move {
            let _ = hub
                .serve_tls_signaling_on_listener_with_shutdown(listener, server_tls, shutdown_rx)
                .await;
        }
    });

    // Register peer A over TLS.
    let raw_reg = TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut tls_reg = connector
        .connect(server_name.clone(), raw_reg)
        .await
        .unwrap();
    write_signal_frame(
        &mut tls_reg,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:tls-probe-peer".into(),
            hostname: "tls-host".into(),
            os: "macos".into(),
            app_version: "0.3.0".into(),
            arch: "arm64".into(),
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
            tcp_punch: true,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let (device_id, probe_token) = match read_signal_frame(&mut tls_reg).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_token,
            ..
        } => (device_id, udp_probe_token.unwrap()),
        other => panic!("expected Registered, got {other:?}"),
    };

    // Short-lived TLS TcpProbe connection.
    let raw_probe = TcpStream::connect(addr).await.unwrap();
    let expected_addr = canonical_socket_addr(raw_probe.local_addr().unwrap());
    let mut tls_probe = connector.connect(server_name, raw_probe).await.unwrap();
    write_signal_frame(
        &mut tls_probe,
        &SignalMsg::TcpProbe {
            device_id: device_id.clone(),
            probe_token,
            nonce: "tls-nonce-1".into(),
        },
    )
    .await
    .unwrap();
    match read_signal_frame(&mut tls_probe).await.unwrap().unwrap() {
        SignalMsg::TcpProbeAck {
            observed_tcp_addr,
            nonce,
        } => {
            assert_eq!(observed_tcp_addr, expected_addr.to_string());
            assert_eq!(nonce, "tls-nonce-1");
        }
        other => panic!("expected TcpProbeAck, got {other:?}"),
    }
    assert!(read_signal_frame(&mut tls_probe).await.unwrap().is_none());

    // Registered TLS peer remains healthy.
    write_signal_frame(
        &mut tls_reg,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut tls_reg).await.unwrap().unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_happy_path_multi_addr_canonicalization_and_rtt_alignment() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_a, id_a, _) =
        register_peer_with_opts(addr, "ed25519:tcp-punch-a", None, None, None, true).await;
    let (mut peer_b, id_b, _) =
        register_peer_with_opts(addr, "ed25519:tcp-punch-b", None, None, None, true).await;

    // Seed asymmetric RTTs: A = 20ms (faster), B = 120ms (slower).
    // Expected: A waits (120 - 20) / 2 = 50ms, B starts immediately (0ms).
    for (stream, rtt) in [(&mut peer_a, 20u32), (&mut peer_b, 120u32)] {
        write_signal_frame(
            stream,
            &SignalMsg::Heartbeat {
                lan_addrs: vec![],
                mac_addr: None,
                wol_enabled: None,
                nat_type: None,
                nat_port_delta: None,
                nat_port_range: None,
                nat_filtering: None,
                rtt_ms: Some(rtt),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_next_msg_timeout(stream).await,
            SignalMsg::HeartbeatAck { .. }
        ));
    }

    // Step 1: A sends TcpPunchOffer with IPv4-mapped IPv6 duplicate + native IPv6 + LAN addr.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "sess-tcp-1".into(),
            nonce: None,
            public_tcp_addrs: vec![
                "[::ffff:203.0.113.10]:40001".into(),
                "203.0.113.10:40001".into(),
                "[2001:db8::10]:40002".into(),
            ],
            lan_tcp_addrs: vec!["192.168.1.10:50001".into()],
        },
    )
    .await
    .unwrap();

    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchRequest {
            session_id,
            peer_id,
            nonce,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
        } => {
            assert_eq!(session_id, "sess-tcp-1");
            assert_eq!(peer_id, id_a);
            assert_eq!(nonce, None);
            assert_eq!(
                peer_public_tcp_addrs,
                vec![
                    "203.0.113.10:40001".to_string(),
                    "[2001:db8::10]:40002".to_string(),
                ]
            );
            assert_eq!(peer_lan_tcp_addrs, vec!["192.168.1.10:50001".to_string()]);
        }
        other => panic!("expected TcpPunchRequest on B, got {other:?}"),
    }
    assert_eq!(hub.pending_tcp_punch_count(), 1);

    // Step 2: B sends matching TcpPunchOffer.
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "sess-tcp-1".into(),
            nonce: None,
            public_tcp_addrs: vec![
                "198.51.100.20:51001".into(),
                "[::ffff:198.51.100.20]:51001".into(),
                "[2001:db8::20]:51002".into(),
            ],
            lan_tcp_addrs: vec!["192.168.1.20:50002".into()],
        },
    )
    .await
    .unwrap();

    let (secret_a, start_a) = match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::TcpPunchCoord {
            session_id,
            role,
            peer_id,
            nonce,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            punch_secret,
            start_after_ms,
        } => {
            assert_eq!(session_id, "sess-tcp-1");
            assert_eq!(role, "client");
            assert_eq!(peer_id, id_b);
            assert_eq!(nonce, None);
            assert_eq!(
                peer_public_tcp_addrs,
                vec![
                    "198.51.100.20:51001".to_string(),
                    "[2001:db8::20]:51002".to_string(),
                ]
            );
            assert_eq!(peer_lan_tcp_addrs, vec!["192.168.1.20:50002".to_string()]);
            assert_eq!(punch_secret.len(), PUNCH_SECRET_LEN * 2);
            assert!(punch_secret.bytes().all(|b| b.is_ascii_hexdigit()));
            (punch_secret, start_after_ms)
        }
        other => panic!("expected TcpPunchCoord on A, got {other:?}"),
    };

    let (secret_b, start_b) = match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchCoord {
            session_id,
            role,
            peer_id,
            nonce,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            punch_secret,
            start_after_ms,
        } => {
            assert_eq!(session_id, "sess-tcp-1");
            assert_eq!(role, "host");
            assert_eq!(peer_id, id_a);
            assert_eq!(nonce, None);
            assert_eq!(
                peer_public_tcp_addrs,
                vec![
                    "203.0.113.10:40001".to_string(),
                    "[2001:db8::10]:40002".to_string(),
                ]
            );
            assert_eq!(peer_lan_tcp_addrs, vec!["192.168.1.10:50001".to_string()]);
            (punch_secret, start_after_ms)
        }
        other => panic!("expected TcpPunchCoord on B, got {other:?}"),
    };

    assert_eq!(secret_a, secret_b);
    assert_eq!(start_a, Some(50));
    assert_eq!(start_b, Some(0));
    assert_eq!(hub.pending_tcp_punch_count(), 0);

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_bilateral_capability_gate_and_offline_target() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_cap, id_cap, _) =
        register_peer_with_opts(addr, "ed25519:tcp-cap-true", None, None, None, true).await;
    let (mut peer_nocap, id_nocap, _) =
        register_peer_with_opts(addr, "ed25519:tcp-cap-false", None, None, None, false).await;

    // Capable -> incapable rejected with INVALID_PAYLOAD
    write_signal_frame(
        &mut peer_cap,
        &SignalMsg::TcpPunchOffer {
            target_id: id_nocap.clone(),
            session_id: "cap-1".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:10001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_cap).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::INVALID_PAYLOAD);
            assert_eq!(session_id.as_deref(), Some("cap-1"));
        }
        other => panic!("expected INVALID_PAYLOAD, got {other:?}"),
    }

    // Incapable -> capable rejected with INVALID_PAYLOAD
    write_signal_frame(
        &mut peer_nocap,
        &SignalMsg::TcpPunchOffer {
            target_id: id_cap.clone(),
            session_id: "cap-2".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.2:10002".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_nocap).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::INVALID_PAYLOAD);
            assert_eq!(session_id.as_deref(), Some("cap-2"));
        }
        other => panic!("expected INVALID_PAYLOAD, got {other:?}"),
    }

    // Target offline -> PEER_OFFLINE
    write_signal_frame(
        &mut peer_cap,
        &SignalMsg::TcpPunchOffer {
            target_id: "999888777".into(),
            session_id: "offline-1".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:10001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_cap).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::PEER_OFFLINE);
            assert_eq!(session_id.as_deref(), Some("offline-1"));
        }
        other => panic!("expected PEER_OFFLINE, got {other:?}"),
    }

    assert_eq!(hub.pending_tcp_punch_count(), 0);

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_validation_errors() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_a, id_a, _) =
        register_peer_with_opts(addr, "ed25519:tcp-val-a", None, None, None, true).await;
    let (_peer_b, id_b, _) =
        register_peer_with_opts(addr, "ed25519:tcp-val-b", None, None, None, true).await;

    // Self connect -> SELF_CONNECT
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "self-1".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:12345".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::SELF_CONNECT);
            assert_eq!(session_id.as_deref(), Some("self-1"));
        }
        other => panic!("expected SELF_CONNECT, got {other:?}"),
    }

    let invalid_offers = vec![
        // Invalid target_id
        SignalMsg::TcpPunchOffer {
            target_id: "012345678".into(),
            session_id: "s1".into(),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec![],
        },
        SignalMsg::TcpPunchOffer {
            target_id: "bad-id".into(),
            session_id: "s1".into(),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec![],
        },
        // Invalid session_id
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: String::new(),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec![],
        },
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "bad session".into(),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec![],
        },
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "x".repeat(MAX_SESSION_ID_LEN + 1),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec![],
        },
        // Too many public_tcp_addrs (>4)
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-many".into(),
            nonce: None,
            public_tcp_addrs: vec![
                "203.0.113.1:1001".into(),
                "203.0.113.1:1002".into(),
                "203.0.113.1:1003".into(),
                "203.0.113.1:1004".into(),
                "203.0.113.1:1005".into(),
            ],
            lan_tcp_addrs: vec![],
        },
        // Malformed SocketAddr
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-bad-addr".into(),
            nonce: None,
            public_tcp_addrs: vec!["not-an-addr".into()],
            lan_tcp_addrs: vec![],
        },
        // Port 0
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-port0".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:0".into()],
            lan_tcp_addrs: vec![],
        },
        // Unspecified IPv4 / IPv6 / v4-mapped IPv6
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-unspec4".into(),
            nonce: None,
            public_tcp_addrs: vec!["0.0.0.0:1234".into()],
            lan_tcp_addrs: vec![],
        },
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-unspec6".into(),
            nonce: None,
            public_tcp_addrs: vec!["[::]:1234".into()],
            lan_tcp_addrs: vec![],
        },
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-unspec-mapped".into(),
            nonce: None,
            public_tcp_addrs: vec!["[::ffff:0.0.0.0]:1234".into()],
            lan_tcp_addrs: vec![],
        },
        // Invalid lan_tcp_addrs
        SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "s-bad-lan".into(),
            nonce: None,
            public_tcp_addrs: vec![],
            lan_tcp_addrs: vec!["192.168.1.1:1000 bad".into()],
        },
    ];

    for offer in invalid_offers {
        write_signal_frame(&mut peer_a, &offer).await.unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::Error { code, .. } => assert_eq!(code, err_code::INVALID_PAYLOAD),
            other => panic!("expected INVALID_PAYLOAD for {offer:?}, got {other:?}"),
        }
    }

    assert_eq!(hub.pending_tcp_punch_count(), 0);

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_enforces_auth_policy_in_initiator_to_responder_direction() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(&*store).await.unwrap());
    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral,
        auth_authority.clone(),
        SignalConfig {
            require_auth: true,
            ..SignalConfig::default()
        },
    ));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (_u1, tok1) = create_test_authed_user(&store, &auth_authority, "u1@example.com").await;
    let (_u2, tok2) = create_test_authed_user(&store, &auth_authority, "u2@example.com").await;

    // A (user1, controller-only: allow_remote_control=false, allow_remote_assist=false)
    let (mut peer_a, id_a, _) = register_peer_with_opts(
        addr,
        "ed25519:auth-a",
        Some(&tok1),
        Some(false),
        Some(false),
        true,
    )
    .await;
    // C (user1, same-account host: allow_remote_control=true, allow_remote_assist=false)
    let (mut peer_c, id_c, _) = register_peer_with_opts(
        addr,
        "ed25519:auth-c",
        Some(&tok1),
        Some(false),
        Some(true),
        true,
    )
    .await;
    // B (user2, cross-account host allowing assist: allow_remote_control=true, allow_remote_assist=true)
    let (mut peer_b, id_b, _) = register_peer_with_opts(
        addr,
        "ed25519:auth-b",
        Some(&tok2),
        Some(true),
        Some(true),
        true,
    )
    .await;
    // D (user2, disallowing assist)
    let (_peer_d, id_d, _) = register_peer_with_opts(
        addr,
        "ed25519:auth-d",
        Some(&tok2),
        Some(false),
        Some(true),
        true,
    )
    .await;
    // E (user2, disallowing remote control altogether)
    let (_peer_e, id_e, _) = register_peer_with_opts(
        addr,
        "ed25519:auth-e",
        Some(&tok2),
        Some(true),
        Some(false),
        true,
    )
    .await;

    // Drain initial DeviceStatusChanged notifications on A/C so subsequent reads are deterministic.
    // A received DeviceStatusChanged when C came online.
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::DeviceStatusChanged { .. }
    ));

    // 1. Cross-account A -> D fails with ASSIST_DISABLED.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_d.clone(),
            session_id: "auth-assist-deny".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:1001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::ASSIST_DISABLED);
            assert_eq!(session_id.as_deref(), Some("auth-assist-deny"));
        }
        other => panic!("expected ASSIST_DISABLED, got {other:?}"),
    }

    // 2. Cross-account A -> E fails with REMOTE_CONTROL_DISABLED.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_e.clone(),
            session_id: "auth-rc-deny".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:1001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::REMOTE_CONTROL_DISABLED);
            assert_eq!(session_id.as_deref(), Some("auth-rc-deny"));
        }
        other => panic!("expected REMOTE_CONTROL_DISABLED, got {other:?}"),
    }

    // 3. Same-account A -> C succeeds, AND C's response to A succeeds even though A has
    // allow_remote_control=false (authorization is evaluated in (initiator=A, responder=C) direction).
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_c.clone(),
            session_id: "auth-owner-ok".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:2001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_c).await,
        SignalMsg::TcpPunchRequest { ref session_id, .. } if session_id == "auth-owner-ok"
    ));

    write_signal_frame(
        &mut peer_c,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "auth-owner-ok".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.2:2002".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::TcpPunchCoord { ref role, .. } if role == "client"
    ));
    assert!(matches!(
        read_next_msg_timeout(&mut peer_c).await,
        SignalMsg::TcpPunchCoord { ref role, .. } if role == "host"
    ));

    // 4. Cross-account A -> B succeeds (B allows assist & remote control), and B's matching
    // response succeeds even though A disallows both remote control and assist!
    // First drain DeviceStatusChanged notifications on B (from D and E registering under user2).
    for _ in 0..2 {
        assert!(matches!(
            read_next_msg_timeout(&mut peer_b).await,
            SignalMsg::DeviceStatusChanged { .. }
        ));
    }

    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "auth-assist-ok".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:3001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_b).await,
        SignalMsg::TcpPunchRequest { ref session_id, .. } if session_id == "auth-assist-ok"
    ));

    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "auth-assist-ok".into(),
            nonce: None,
            public_tcp_addrs: vec!["198.51.100.2:3002".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::TcpPunchCoord { ref role, .. } if role == "client"
    ));
    assert!(matches!(
        read_next_msg_timeout(&mut peer_b).await,
        SignalMsg::TcpPunchCoord { ref role, .. } if role == "host"
    ));

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_duplicate_same_side_updates_in_place_without_self_pairing() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_a, id_a, _) =
        register_peer_with_opts(addr, "ed25519:tcp-dup-a", None, None, None, true).await;
    let (mut peer_b, id_b, _) =
        register_peer_with_opts(addr, "ed25519:tcp-dup-b", None, None, None, true).await;

    // First offer from A
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "dup-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.10:1111".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchRequest {
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            ..
        } => {
            assert_eq!(peer_public_tcp_addrs, vec!["203.0.113.10:1111".to_string()]);
            assert!(peer_lan_tcp_addrs.is_empty());
        }
        other => panic!("expected first TcpPunchRequest, got {other:?}"),
    }

    // Second (duplicate) offer from A updates addrs in place and re-notifies B without self-pairing.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "dup-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.10:2222".into()],
            lan_tcp_addrs: vec!["192.168.1.10:3333".into()],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchRequest {
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            ..
        } => {
            assert_eq!(peer_public_tcp_addrs, vec!["203.0.113.10:2222".to_string()]);
            assert_eq!(peer_lan_tcp_addrs, vec!["192.168.1.10:3333".to_string()]);
        }
        other => panic!("expected updated TcpPunchRequest, got {other:?}"),
    }
    assert_eq!(hub.pending_tcp_punch_count(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(80), read_signal_frame(&mut peer_a))
            .await
            .is_err(),
        "duplicate offer from A must NOT self-pair"
    );

    // B responds -> receives A's UPDATED addresses in TcpPunchCoord.
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "dup-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["198.51.100.20:4444".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchCoord {
            role,
            peer_public_tcp_addrs,
            peer_lan_tcp_addrs,
            ..
        } => {
            assert_eq!(role, "host");
            assert_eq!(peer_public_tcp_addrs, vec!["203.0.113.10:2222".to_string()]);
            assert_eq!(peer_lan_tcp_addrs, vec!["192.168.1.10:3333".to_string()]);
        }
        other => panic!("expected TcpPunchCoord on B, got {other:?}"),
    }
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::TcpPunchCoord { ref role, .. } if role == "client"
    ));

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_ttl_expiry_and_capacity_eviction() {
    // Part A: TTL expiry purges stale pending entry before matching.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral,
            SignalConfig {
                tcp_punch_pending_ttl: Duration::from_millis(60),
                ..SignalConfig::default()
            },
        ));
        let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

        let (mut peer_a, id_a, _) =
            register_peer_with_opts(addr, "ed25519:ttl-a", None, None, None, true).await;
        let (mut peer_b, id_b, _) =
            register_peer_with_opts(addr, "ed25519:ttl-b", None, None, None, true).await;

        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_b.clone(),
                session_id: "ttl-sess".into(),
                nonce: None,
                public_tcp_addrs: vec!["203.0.113.1:1001".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_next_msg_timeout(&mut peer_b).await,
            SignalMsg::TcpPunchRequest { .. }
        ));
        assert_eq!(hub.pending_tcp_punch_count(), 1);

        tokio::time::sleep(Duration::from_millis(100)).await;

        // B offers after A's pending entry expired -> becomes a new initiator pushing TcpPunchRequest to A.
        write_signal_frame(
            &mut peer_b,
            &SignalMsg::TcpPunchOffer {
                target_id: id_a.clone(),
                session_id: "ttl-sess".into(),
                nonce: None,
                public_tcp_addrs: vec!["198.51.100.2:2002".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::TcpPunchRequest {
                session_id,
                peer_id,
                ..
            } => {
                assert_eq!(session_id, "ttl-sess");
                assert_eq!(peer_id, id_b);
            }
            other => panic!("expected TcpPunchRequest after TTL expiry, got {other:?}"),
        }

        let _ = shutdown_tx.send(true);
        hub.shutdown_all().await;
        let _ = task.await;
    }

    // Part B: Capacity eviction removes oldest entry when max_pending_tcp_punches is exceeded.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral,
            SignalConfig {
                max_pending_tcp_punches: 2,
                tcp_punch_pending_ttl: Duration::from_secs(30),
                ..SignalConfig::default()
            },
        ));
        let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

        let (mut peer_a, id_a, _) =
            register_peer_with_opts(addr, "ed25519:cap-a", None, None, None, true).await;
        let (mut peer_b, id_b, _) =
            register_peer_with_opts(addr, "ed25519:cap-b", None, None, None, true).await;

        for sess in ["cap-1", "cap-2", "cap-3"] {
            write_signal_frame(
                &mut peer_a,
                &SignalMsg::TcpPunchOffer {
                    target_id: id_b.clone(),
                    session_id: sess.into(),
                    nonce: None,
                    public_tcp_addrs: vec!["203.0.113.1:5000".into()],
                    lan_tcp_addrs: vec![],
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                read_next_msg_timeout(&mut peer_b).await,
                SignalMsg::TcpPunchRequest { ref session_id, .. } if session_id == sess
            ));
        }

        // Only 2 entries kept: cap-1 (oldest) evicted, cap-2 and cap-3 remain.
        assert_eq!(hub.pending_tcp_punch_count(), 2);

        // Responding to cap-2 succeeds and produces TcpPunchCoord on both peers.
        write_signal_frame(
            &mut peer_b,
            &SignalMsg::TcpPunchOffer {
                target_id: id_a.clone(),
                session_id: "cap-2".into(),
                nonce: None,
                public_tcp_addrs: vec!["198.51.100.2:6000".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_next_msg_timeout(&mut peer_a).await,
            SignalMsg::TcpPunchCoord { ref session_id, ref role, .. }
                if session_id == "cap-2" && role == "client"
        ));
        assert!(matches!(
            read_next_msg_timeout(&mut peer_b).await,
            SignalMsg::TcpPunchCoord { ref session_id, ref role, .. }
                if session_id == "cap-2" && role == "host"
        ));

        // Responding to evicted cap-1 does NOT match; instead A receives TcpPunchRequest.
        write_signal_frame(
            &mut peer_b,
            &SignalMsg::TcpPunchOffer {
                target_id: id_a.clone(),
                session_id: "cap-1".into(),
                nonce: None,
                public_tcp_addrs: vec!["198.51.100.2:6001".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_next_msg_timeout(&mut peer_a).await,
            SignalMsg::TcpPunchRequest { ref session_id, ref peer_id, .. }
                if session_id == "cap-1" && peer_id == &id_b
        ));

        let _ = shutdown_tx.send(true);
        hub.shutdown_all().await;
        let _ = task.await;
    }
}

#[tokio::test]
async fn tcp_punch_disconnect_cleanup_purges_pending_entries() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_a, id_a, _) =
        register_peer_with_opts(addr, "ed25519:disc-a", None, None, None, true).await;
    let (mut peer_b, id_b, _) =
        register_peer_with_opts(addr, "ed25519:disc-b", None, None, None, true).await;

    // A initiates sess-a -> B, and B initiates sess-b -> A.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "disc-a".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.1:7001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_b).await,
        SignalMsg::TcpPunchRequest { .. }
    ));

    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "disc-b".into(),
            nonce: None,
            public_tcp_addrs: vec!["198.51.100.2:7002".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::TcpPunchRequest { .. }
    ));
    assert_eq!(hub.pending_tcp_punch_count(), 2);

    // Disconnect peer A -> all pending entries involving A (as initiator or target) are purged.
    drop(peer_a);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while hub.is_peer_connected(&id_a) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!hub.is_peer_connected(&id_a));
    assert_eq!(hub.pending_tcp_punch_count(), 0);

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_errors_carry_scoped_session_id_and_empty_session_mentions_tcp_punch() {
    // Part A: Validation, empty/whitespace session_id, nonce validation, rate limit.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral,
            SignalConfig {
                connect_rate_limit_max: 1,
                connect_rate_limit_window: Duration::from_secs(60),
                ..SignalConfig::default()
            },
        ));
        let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

        let (mut peer_a, id_a, _) =
            register_peer_with_opts(addr, "ed25519:err-sid-a", None, None, None, true).await;
        let (_peer_b, id_b, _) =
            register_peer_with_opts(addr, "ed25519:err-sid-b", None, None, None, true).await;

        // Invalid target_id carries trimmed session_id.
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: "invalid".into(),
                session_id: "  sid-bad-target  ".into(),
                nonce: None,
                public_tcp_addrs: vec![],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::Error {
                code, session_id, ..
            } => {
                assert_eq!(code, err_code::INVALID_PAYLOAD);
                assert_eq!(session_id.as_deref(), Some("sid-bad-target"));
            }
            other => panic!("expected INVALID_PAYLOAD, got {other:?}"),
        }

        // Empty and whitespace-only session_id emit session_id: None and message mentions "tcp_punch".
        for empty_sid in ["", "   "] {
            write_signal_frame(
                &mut peer_a,
                &SignalMsg::TcpPunchOffer {
                    target_id: id_b.clone(),
                    session_id: empty_sid.into(),
                    nonce: None,
                    public_tcp_addrs: vec![],
                    lan_tcp_addrs: vec![],
                },
            )
            .await
            .unwrap();
            match read_next_msg_timeout(&mut peer_a).await {
                SignalMsg::Error {
                    code,
                    message,
                    session_id,
                } => {
                    assert_eq!(code, err_code::INVALID_PAYLOAD);
                    assert_eq!(session_id, None);
                    assert!(
                        message.contains("tcp_punch"),
                        "empty session_id error must mention tcp_punch, got: {message}"
                    );
                }
                other => panic!("expected INVALID_PAYLOAD, got {other:?}"),
            }
        }

        // Invalid nonces are rejected with scoped session_id.
        for bad_nonce in [
            String::new(),
            "   ".to_string(),
            "ctrl\nchar".to_string(),
            "has space".to_string(),
            "n".repeat(MAX_NONCE_LEN + 1),
        ] {
            write_signal_frame(
                &mut peer_a,
                &SignalMsg::TcpPunchOffer {
                    target_id: id_b.clone(),
                    session_id: "sid-bad-nonce".into(),
                    nonce: Some(bad_nonce),
                    public_tcp_addrs: vec![],
                    lan_tcp_addrs: vec![],
                },
            )
            .await
            .unwrap();
            match read_next_msg_timeout(&mut peer_a).await {
                SignalMsg::Error {
                    code, session_id, ..
                } => {
                    assert_eq!(code, err_code::INVALID_PAYLOAD);
                    assert_eq!(session_id.as_deref(), Some("sid-bad-nonce"));
                }
                other => panic!("expected INVALID_PAYLOAD for bad nonce, got {other:?}"),
            }
        }

        // First valid offer consumes connect_rate_limit_max=1; second triggers RATE_LIMITED with session_id.
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_b.clone(),
                session_id: "sid-rl-1".into(),
                nonce: Some("ok-nonce".into()),
                public_tcp_addrs: vec!["203.0.113.1:1001".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_b.clone(),
                session_id: "sid-rl-2".into(),
                nonce: Some("ok-nonce-2".into()),
                public_tcp_addrs: vec!["203.0.113.1:1002".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::Error {
                code, session_id, ..
            } => {
                assert_eq!(code, err_code::RATE_LIMITED);
                assert_eq!(session_id.as_deref(), Some("sid-rl-2"));
            }
            other => panic!("expected RATE_LIMITED, got {other:?}"),
        }

        let _ = id_a;
        let _ = shutdown_tx.send(true);
        hub.shutdown_all().await;
        let _ = task.await;
    }

    // Part B: Zero capacity returns SERVICE_UNAVAILABLE with scoped session_id.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral,
            SignalConfig {
                max_pending_tcp_punches: 0,
                ..SignalConfig::default()
            },
        ));
        let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

        let (mut peer_a, _id_a, _) =
            register_peer_with_opts(addr, "ed25519:cap0-a", None, None, None, true).await;
        let (_peer_b, id_b, _) =
            register_peer_with_opts(addr, "ed25519:cap0-b", None, None, None, true).await;

        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_b,
                session_id: "sid-cap-zero".into(),
                nonce: None,
                public_tcp_addrs: vec!["203.0.113.1:2001".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::Error {
                code, session_id, ..
            } => {
                assert_eq!(code, err_code::SERVICE_UNAVAILABLE);
                assert_eq!(session_id.as_deref(), Some("sid-cap-zero"));
            }
            other => panic!("expected SERVICE_UNAVAILABLE, got {other:?}"),
        }

        let _ = shutdown_tx.send(true);
        hub.shutdown_all().await;
        let _ = task.await;
    }
}

#[tokio::test]
async fn tcp_punch_nonce_isolates_concurrent_tracks_and_echoes_verbatim() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_a, id_a, _) =
        register_peer_with_opts(addr, "ed25519:nonce-a", None, None, None, true).await;
    let (mut peer_b, id_b, _) =
        register_peer_with_opts(addr, "ed25519:nonce-b", None, None, None, true).await;

    // A submits Track A (with outer spaces that get trimmed), Track B, and legacy None on the SAME session_id.
    for (nonce, addr_a) in [
        (Some("  track-a_01  ".to_string()), "203.0.113.10:41001"),
        (Some("track-b_02".to_string()), "203.0.113.10:41002"),
        (None, "203.0.113.10:41003"),
    ] {
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_b.clone(),
                session_id: "dual-track-sess".into(),
                nonce,
                public_tcp_addrs: vec![addr_a.into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
    }

    for (expected_nonce, expected_addr) in [
        (Some("track-a_01"), "203.0.113.10:41001"),
        (Some("track-b_02"), "203.0.113.10:41002"),
        (None, "203.0.113.10:41003"),
    ] {
        match read_next_msg_timeout(&mut peer_b).await {
            SignalMsg::TcpPunchRequest {
                session_id,
                peer_id,
                nonce,
                peer_public_tcp_addrs,
                ..
            } => {
                assert_eq!(session_id, "dual-track-sess");
                assert_eq!(peer_id, id_a);
                assert_eq!(nonce.as_deref(), expected_nonce);
                assert_eq!(peer_public_tcp_addrs, vec![expected_addr.to_string()]);
            }
            other => panic!("expected TcpPunchRequest on B, got {other:?}"),
        }
    }
    assert_eq!(hub.pending_tcp_punch_count(), 3);

    // B replies to Track B first -> matches ONLY Track B and echoes nonce = Some("track-b_02").
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "dual-track-sess".into(),
            nonce: Some("track-b_02".into()),
            public_tcp_addrs: vec!["198.51.100.20:51002".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();

    match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::TcpPunchCoord {
            role,
            nonce,
            peer_public_tcp_addrs,
            ..
        } => {
            assert_eq!(role, "client");
            assert_eq!(nonce.as_deref(), Some("track-b_02"));
            assert_eq!(
                peer_public_tcp_addrs,
                vec!["198.51.100.20:51002".to_string()]
            );
        }
        other => panic!("expected Track B TcpPunchCoord on A, got {other:?}"),
    }
    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchCoord {
            role,
            nonce,
            peer_public_tcp_addrs,
            ..
        } => {
            assert_eq!(role, "host");
            assert_eq!(nonce.as_deref(), Some("track-b_02"));
            assert_eq!(
                peer_public_tcp_addrs,
                vec!["203.0.113.10:41002".to_string()]
            );
        }
        other => panic!("expected Track B TcpPunchCoord on B, got {other:?}"),
    }
    assert_eq!(hub.pending_tcp_punch_count(), 2);

    // B replies to Track A -> matches ONLY Track A and echoes nonce = Some("track-a_01").
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "dual-track-sess".into(),
            nonce: Some("track-a_01".into()),
            public_tcp_addrs: vec!["198.51.100.20:51001".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::TcpPunchCoord {
            role,
            nonce,
            peer_public_tcp_addrs,
            ..
        } => {
            assert_eq!(role, "client");
            assert_eq!(nonce.as_deref(), Some("track-a_01"));
            assert_eq!(
                peer_public_tcp_addrs,
                vec!["198.51.100.20:51001".to_string()]
            );
        }
        other => panic!("expected Track A TcpPunchCoord on A, got {other:?}"),
    }
    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::TcpPunchCoord {
            role,
            nonce,
            peer_public_tcp_addrs,
            ..
        } => {
            assert_eq!(role, "host");
            assert_eq!(nonce.as_deref(), Some("track-a_01"));
            assert_eq!(
                peer_public_tcp_addrs,
                vec!["203.0.113.10:41001".to_string()]
            );
        }
        other => panic!("expected Track A TcpPunchCoord on B, got {other:?}"),
    }
    assert_eq!(hub.pending_tcp_punch_count(), 1);

    // B replies to legacy None track -> matches remaining entry with nonce = None.
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "dual-track-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["198.51.100.20:51003".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::TcpPunchCoord {
            ref role,
            nonce: None,
            ..
        } if role == "client"
    ));
    assert!(matches!(
        read_next_msg_timeout(&mut peer_b).await,
        SignalMsg::TcpPunchCoord {
            ref role,
            nonce: None,
            ..
        } if role == "host"
    ));
    assert_eq!(hub.pending_tcp_punch_count(), 0);

    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_stale_initiator_conn_id_not_matched_after_reconnect_or_kick() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

    let (mut peer_a, id_a, _) =
        register_peer_with_opts(addr, "ed25519:stale-a", None, None, None, true).await;
    let (mut peer_b, id_b, _) =
        register_peer_with_opts(addr, "ed25519:stale-b", None, None, None, true).await;

    // 1. Seed a stale pending entry with an outdated initiator_conn_id for peer A.
    let stale_conn_id = hub.peers.get(&id_a).unwrap().conn_id + 999;
    let stale_key = canonical_tcp_punch_key("stale-sess", Some("n1"), &id_a, &id_b);
    {
        let mut pending = hub.pending_tcp_punches.lock().unwrap();
        pending
            .insert_with_capacity(
                PendingTcpPunchInsert {
                    key: stale_key,
                    initiator_id: id_a.clone(),
                    initiator_conn_id: stale_conn_id,
                    public_tcp_addrs: vec!["203.0.113.99:9999".into()],
                    lan_tcp_addrs: vec![],
                    expires_at: Instant::now() + Duration::from_secs(30),
                },
                16,
                Instant::now(),
            )
            .unwrap();
    }
    assert_eq!(hub.pending_tcp_punch_count(), 1);

    // B submits an offer for the same (session_id, nonce): MUST NOT match stale entry;
    // instead B overwrites it as a fresh initiator and pushes TcpPunchRequest to A.
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "stale-sess".into(),
            nonce: Some("n1".into()),
            public_tcp_addrs: vec!["198.51.100.5:5555".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_a).await {
        SignalMsg::TcpPunchRequest {
            session_id,
            peer_id,
            nonce,
            peer_public_tcp_addrs,
            ..
        } => {
            assert_eq!(session_id, "stale-sess");
            assert_eq!(peer_id, id_b);
            assert_eq!(nonce.as_deref(), Some("n1"));
            assert_eq!(peer_public_tcp_addrs, vec!["198.51.100.5:5555".to_string()]);
        }
        other => panic!("expected fresh TcpPunchRequest on A, got {other:?}"),
    }
    assert_eq!(hub.pending_tcp_punch_count(), 1);

    // A responds to B's fresh offer -> now matches cleanly with B as client, A as host.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "stale-sess".into(),
            nonce: Some("n1".into()),
            public_tcp_addrs: vec!["203.0.113.10:6666".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_b).await,
        SignalMsg::TcpPunchCoord {
            ref role,
            ref nonce,
            ..
        } if role == "client" && nonce.as_deref() == Some("n1")
    ));
    assert!(matches!(
        read_next_msg_timeout(&mut peer_a).await,
        SignalMsg::TcpPunchCoord {
            ref role,
            ref nonce,
            ..
        } if role == "host" && nonce.as_deref() == Some("n1")
    ));
    assert_eq!(hub.pending_tcp_punch_count(), 0);

    // 2. A initiates, then reconnects with a new connection (replacing old conn_id).
    // Pending entry is purged on replacement and B's late offer becomes a fresh initiator.
    write_signal_frame(
        &mut peer_a,
        &SignalMsg::TcpPunchOffer {
            target_id: id_b.clone(),
            session_id: "reconn-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["203.0.113.10:7777".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_msg_timeout(&mut peer_b).await,
        SignalMsg::TcpPunchRequest { ref session_id, .. } if session_id == "reconn-sess"
    ));
    assert_eq!(hub.pending_tcp_punch_count(), 1);

    let (mut peer_a_new, id_a_new, _) =
        register_peer_with_opts(addr, "ed25519:stale-a", None, None, None, true).await;
    assert_eq!(id_a_new, id_a);
    assert_eq!(hub.pending_tcp_punch_count(), 0);

    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "reconn-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["198.51.100.5:8888".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_a_new).await {
        SignalMsg::TcpPunchRequest {
            session_id,
            peer_id,
            ..
        } => {
            assert_eq!(session_id, "reconn-sess");
            assert_eq!(peer_id, id_b);
        }
        other => panic!("expected TcpPunchRequest on reconnected A, got {other:?}"),
    }

    // 3. Target cancel kicked right before B's reply prevents delivering host TcpPunchCoord.
    hub.peers
        .get(&id_a)
        .unwrap()
        .cancel
        .kick(err_code::DISABLED_BY_ADMIN);
    write_signal_frame(
        &mut peer_b,
        &SignalMsg::TcpPunchOffer {
            target_id: id_a.clone(),
            session_id: "kicked-target-sess".into(),
            nonce: None,
            public_tcp_addrs: vec!["198.51.100.5:9999".into()],
            lan_tcp_addrs: vec![],
        },
    )
    .await
    .unwrap();
    match read_next_msg_timeout(&mut peer_b).await {
        SignalMsg::Error {
            code, session_id, ..
        } => {
            assert_eq!(code, err_code::PEER_OFFLINE);
            assert_eq!(session_id.as_deref(), Some("kicked-target-sess"));
        }
        other => panic!("expected PEER_OFFLINE when target is kicked, got {other:?}"),
    }

    let _ = peer_a;
    let _ = shutdown_tx.send(true);
    hub.shutdown_all().await;
    let _ = task.await;
}

#[tokio::test]
async fn tcp_punch_o1_purge_for_peer_and_closed_target_queue_rollback_on_insert_and_refresh() {
    // Part A: Unit-test PendingTcpPunchStore O(1) purge_for_peer and lazy TTL / FIFO eviction.
    {
        let mut store = PendingTcpPunchStore::new();
        let now = Instant::now();
        let ttl = Duration::from_secs(15);

        let k_ab = canonical_tcp_punch_key("s1", Some("n1"), "111111111", "222222222");
        let k_ac = canonical_tcp_punch_key("s2", Some("n2"), "111111111", "333333333");
        let k_de = canonical_tcp_punch_key("s3", None, "444444444", "555555555");

        for (key, init) in [
            (k_ab.clone(), "111111111"),
            (k_ac.clone(), "111111111"),
            (k_de.clone(), "444444444"),
        ] {
            store
                .insert_with_capacity(
                    PendingTcpPunchInsert {
                        key,
                        initiator_id: init.into(),
                        initiator_conn_id: 1,
                        public_tcp_addrs: vec!["203.0.113.1:1000".into()],
                        lan_tcp_addrs: vec![],
                        expires_at: now + ttl,
                    },
                    16,
                    now,
                )
                .unwrap();
        }
        assert_eq!(store.len(), 3);

        // O(1) no-op for peer with no indexed entries.
        assert_eq!(store.purge_for_peer("999999999"), 0);
        assert_eq!(store.len(), 3);

        // Purging 111111111 removes ONLY (111,222) and (111,333), unindexing 222 & 333 too.
        assert_eq!(store.purge_for_peer("111111111"), 2);
        assert_eq!(store.len(), 1);
        assert_eq!(store.purge_for_peer("222222222"), 0);
        assert_eq!(store.purge_for_peer("333333333"), 0);
        assert!(store.get_live(&k_de, now).is_some());
    }

    // Part B: Closed target queue rolls back pending entry on BOTH fresh insert and refresh branches.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
        let (addr, shutdown_tx, task) = spawn_tcp_hub(Arc::clone(&hub)).await;

        let (mut peer_a, _id_a, _) =
            register_peer_with_opts(addr, "ed25519:rb-a", None, None, None, true).await;
        let (_peer_b, id_b, _) =
            register_peer_with_opts(addr, "ed25519:rb-b", None, None, None, true).await;
        let (mut peer_c, id_c, _) =
            register_peer_with_opts(addr, "ed25519:rb-c", None, None, None, true).await;

        // 1. Fresh insert rollback when target_tx is closed.
        {
            let (closed_tx, closed_rx) = mpsc::channel(1);
            drop(closed_rx);
            hub.peers.get_mut(&id_b).unwrap().tx = closed_tx;
        }
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_b,
                session_id: "closed-fresh".into(),
                nonce: Some("nf".into()),
                public_tcp_addrs: vec!["203.0.113.1:3001".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::Error {
                code, session_id, ..
            } => {
                assert_eq!(code, err_code::PEER_OFFLINE);
                assert_eq!(session_id.as_deref(), Some("closed-fresh"));
            }
            other => panic!("expected PEER_OFFLINE on closed fresh insert, got {other:?}"),
        }
        assert_eq!(hub.pending_tcp_punch_count(), 0);

        // 2. Refresh branch rollback when target_tx closes before the second (refresh) offer.
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_c.clone(),
                session_id: "closed-refresh".into(),
                nonce: Some("nr".into()),
                public_tcp_addrs: vec!["203.0.113.1:3002".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_next_msg_timeout(&mut peer_c).await,
            SignalMsg::TcpPunchRequest { ref session_id, .. } if session_id == "closed-refresh"
        ));
        assert_eq!(hub.pending_tcp_punch_count(), 1);

        {
            let (closed_tx, closed_rx) = mpsc::channel(1);
            drop(closed_rx);
            hub.peers.get_mut(&id_c).unwrap().tx = closed_tx;
        }
        write_signal_frame(
            &mut peer_a,
            &SignalMsg::TcpPunchOffer {
                target_id: id_c,
                session_id: "closed-refresh".into(),
                nonce: Some("nr".into()),
                public_tcp_addrs: vec!["203.0.113.1:3003".into()],
                lan_tcp_addrs: vec![],
            },
        )
        .await
        .unwrap();
        match read_next_msg_timeout(&mut peer_a).await {
            SignalMsg::Error {
                code, session_id, ..
            } => {
                assert_eq!(code, err_code::PEER_OFFLINE);
                assert_eq!(session_id.as_deref(), Some("closed-refresh"));
            }
            other => panic!("expected PEER_OFFLINE on closed refresh, got {other:?}"),
        }
        assert_eq!(
            hub.pending_tcp_punch_count(),
            0,
            "refresh branch must roll back pending entry when target queue is closed"
        );

        let _ = shutdown_tx.send(true);
        hub.shutdown_all().await;
        let _ = task.await;
    }
}
