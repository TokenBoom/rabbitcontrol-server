use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore, RelayTokenRecord};
use crate::signal::state::{ActivePeer, PeerCancel};
use crate::signal::validation::{validate_register_fields, RegisterMetadataFields};
use crate::signal::*;
use crate::store::{DeviceStore, MemoryDeviceStore, RegisterInput, MAX_OS_LEN};

use super::{accept_and_spawn_one, register_peer_helper, GatedEphemeralStore};

#[tokio::test]
async fn kick_during_inflight_register_and_heartbeat_clears_ephemeral_online() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(GatedEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store.clone(),
        ephemeral.clone(),
        SignalConfig::default(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    // Pre-register device so we know its device_id before Register's `set_online` completes.
    let rec = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:race-key".into(),
            hostname: "race-box".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Sub-case A: Kick arrives while Register's `set_online` is in flight.
    ephemeral.enable_gate(true);
    let mut conn1 = TcpStream::connect(tcp_addr).await.unwrap();
    let conn1_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut conn1,
        &SignalMsg::Register {
            device_id: Some(rec.device_id.clone()),
            device_key: "ed25519:race-key".into(),
            hostname: "race-box".into(),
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

    tokio::time::timeout(Duration::from_secs(2), ephemeral.entered.notified())
        .await
        .expect("register must enter set_online");

    // M4 stripe lock serializes kick_device behind the in-flight Register transition;
    // spawn kick concurrently, then release the gate so kick executes immediately after.
    let kick_task1 = tokio::spawn({
        let hub = hub.clone();
        let id = rec.device_id.clone();
        async move { hub.kick_device(&id, "kick_during_register").await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    ephemeral.release.notify_one();

    assert!(tokio::time::timeout(Duration::from_secs(2), kick_task1)
        .await
        .expect("kick_device must complete after register releases stripe lock")
        .unwrap());

    tokio::time::timeout(Duration::from_secs(2), conn1_task)
        .await
        .expect("kicked conn1 must exit promptly")
        .unwrap();
    assert!(!hub.is_peer_connected(&rec.device_id));
    assert!(
        !ephemeral.is_online(&rec.device_id).await.unwrap(),
        "device must not remain falsely online after kick during Register"
    );

    // Sub-case B: Kick arrives while Heartbeat's `set_online` is in flight.
    let mut conn2 = TcpStream::connect(tcp_addr).await.unwrap();
    let conn2_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut conn2,
        &SignalMsg::Register {
            device_id: Some(rec.device_id.clone()),
            device_key: "ed25519:race-key".into(),
            hostname: "race-box".into(),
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
    assert!(matches!(
        read_signal_frame(&mut conn2).await.unwrap().unwrap(),
        SignalMsg::Registered { device_id, .. } if device_id == rec.device_id
    ));

    ephemeral.enable_gate(true);
    write_signal_frame(
        &mut conn2,
        &SignalMsg::Heartbeat {
            lan_addrs: vec!["10.0.0.5:5000".into()],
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

    tokio::time::timeout(Duration::from_secs(2), ephemeral.entered.notified())
        .await
        .expect("heartbeat must enter set_online");

    let kick_task2 = tokio::spawn({
        let hub = hub.clone();
        let id = rec.device_id.clone();
        async move { hub.kick_device(&id, "kick_during_heartbeat").await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    ephemeral.release.notify_one();

    assert!(tokio::time::timeout(Duration::from_secs(2), kick_task2)
        .await
        .expect("kick_device must complete after heartbeat releases stripe lock")
        .unwrap());

    tokio::time::timeout(Duration::from_secs(2), conn2_task)
        .await
        .expect("kicked conn2 must exit promptly")
        .unwrap();
    assert!(!hub.is_peer_connected(&rec.device_id));
    assert!(
        !ephemeral.is_online(&rec.device_id).await.unwrap(),
        "device must not remain falsely online after kick during Heartbeat"
    );
}

#[tokio::test]
async fn h5_oversized_fields_rejected_without_kicking_victim_and_writer_skips_bad_frames() {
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

    // 1. Register with oversized hostname / NUL in os / >16 lan_addrs is rejected.
    for bad_reg in [
        SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:bad-host".into(),
            hostname: "h".repeat(MAX_HOSTNAME_LEN + 1),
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
        SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:bad-os".into(),
            hostname: "ok".into(),
            os: "lin\0ux".into(),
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
        SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:bad-lan".into(),
            hostname: "ok".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "".into(),
            lan_addrs: vec!["10.0.0.1:5000".into(); MAX_LAN_ADDRS + 1],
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
    ] {
        let mut s = TcpStream::connect(tcp_addr).await.unwrap();
        write_signal_frame(&mut s, &bad_reg).await.unwrap();
        assert!(matches!(
            read_signal_frame(&mut s).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "invalid_payload"
        ));
    }

    // 2. Register victim and attacker.
    let (mut victim, victim_id) =
        register_peer_helper(tcp_addr, "ed25519:h5-victim", vec!["10.0.0.2:5000".into()]).await;
    let (mut attacker, _) = register_peer_helper(tcp_addr, "ed25519:h5-attacker", vec![]).await;

    // Attacker sends oversized/control-char ConnectRequest & RelayAlloc payloads.
    for bad_msg in [
        SignalMsg::ConnectRequest {
            target_id: victim_id.clone(),
            session_id: Some("a".repeat(MAX_SESSION_ID_LEN + 1)),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
        SignalMsg::ConnectRequest {
            target_id: victim_id.clone(),
            session_id: Some("bad\nsess".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
        SignalMsg::ConnectRequest {
            target_id: victim_id.clone(),
            session_id: Some("ok-sess".into()),
            lan_addrs: vec![],
            nonce: Some("n".repeat(MAX_NONCE_LEN + 1)),
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
        SignalMsg::ConnectRequest {
            target_id: victim_id.clone(),
            session_id: Some("ok-sess".into()),
            lan_addrs: vec!["10.0.0.9:5000".into(); MAX_LAN_ADDRS + 1],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
        SignalMsg::ConnectRequest {
            target_id: victim_id.clone(),
            session_id: Some("ok-sess".into()),
            lan_addrs: vec!["x".repeat(MAX_LAN_ADDR_LEN + 1)],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: None,
        },
        SignalMsg::RelayAlloc {
            target_id: victim_id.clone(),
            session_id: Some("r".repeat(MAX_SESSION_ID_LEN + 1)),
            takeover: false,
        },
    ] {
        write_signal_frame(&mut attacker, &bad_msg).await.unwrap();
        assert!(matches!(
            read_signal_frame(&mut attacker).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "invalid_payload"
        ));
    }
    assert_eq!(ephemeral.active_token_count(), 0);

    // 3. Directly enqueue an oversized frame (>64 KiB) to victim's channel to prove the
    // writer task logs and skips SignalError::FrameTooLarge WITHOUT kicking the victim!
    {
        let victim_tx = hub.peers.get(&victim_id).unwrap().tx.clone();
        victim_tx
            .try_send(SignalMsg::Error {
                code: "oversized_test".into(),
                message: "Z".repeat(MAX_SIGNAL_FRAME_LEN + 1024),
                session_id: None,
            })
            .unwrap();
    }

    // Victim must remain connected and receive a normal HeartbeatAck!
    write_signal_frame(
        &mut victim,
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
        tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut victim))
            .await
            .expect("victim must stay alive after writer skips oversized frame")
            .unwrap()
            .unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));
    assert!(hub.is_peer_connected(&victim_id));

    drop(victim);
    drop(attacker);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn h6_rate_limit_token_cap_and_failed_delivery_token_cleanup() {
    // Sub-case A: Per-peer rate limit on ConnectRequest & RelayAlloc.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral.clone(),
            SignalConfig {
                connect_rate_limit_max: 2,
                connect_rate_limit_window: Duration::from_secs(10),
                ..SignalConfig::default()
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

        let (mut host, host_id) = register_peer_helper(tcp_addr, "ed25519:rl-host", vec![]).await;
        let (mut client, _) = register_peer_helper(tcp_addr, "ed25519:rl-client", vec![]).await;

        // Request 1 (ConnectRequest) -> succeeds.
        write_signal_frame(
            &mut client,
            &SignalMsg::ConnectRequest {
                target_id: host_id.clone(),
                session_id: Some("s1".into()),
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
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::PunchCoord { .. }
        ));
        assert!(matches!(
            read_signal_frame(&mut host).await.unwrap().unwrap(),
            SignalMsg::PunchCoord { .. }
        ));

        // Request 2 (RelayAlloc) -> succeeds.
        write_signal_frame(
            &mut client,
            &SignalMsg::RelayAlloc {
                target_id: host_id.clone(),
                session_id: Some("s2".into()),
                takeover: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::RelayReady { .. }
        ));
        assert!(matches!(
            read_signal_frame(&mut host).await.unwrap().unwrap(),
            SignalMsg::RelayReady { .. }
        ));
        assert_eq!(ephemeral.active_token_count(), 2);

        // Request 3 -> rejected with rate_limited and NO token allocated!
        write_signal_frame(
            &mut client,
            &SignalMsg::RelayAlloc {
                target_id: host_id.clone(),
                session_id: Some("s3".into()),
                takeover: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "rate_limited"
        ));
        assert_eq!(ephemeral.active_token_count(), 2);

        drop(host);
        drop(client);
        hub.shutdown_all().await;
        let _ = server_task.await;
    }

    // Sub-case B: Global active relay token cap enforced in SignalHub & MemoryEphemeralStore.
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::with_max_relay_tokens(2));
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral.clone(),
            SignalConfig {
                max_relay_tokens: 2,
                connect_rate_limit_max: 20,
                ..SignalConfig::default()
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

        let (mut host, host_id) = register_peer_helper(tcp_addr, "ed25519:cap-host", vec![]).await;
        let (mut client, _) = register_peer_helper(tcp_addr, "ed25519:cap-client", vec![]).await;

        for i in 1..=2 {
            write_signal_frame(
                &mut client,
                &SignalMsg::RelayAlloc {
                    target_id: host_id.clone(),
                    session_id: Some(format!("cap-{i}")),
                    takeover: false,
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                read_signal_frame(&mut client).await.unwrap().unwrap(),
                SignalMsg::RelayReady { .. }
            ));
            assert!(matches!(
                read_signal_frame(&mut host).await.unwrap().unwrap(),
                SignalMsg::RelayReady { .. }
            ));
        }
        assert_eq!(ephemeral.active_token_count(), 2);

        // 3rd request hits max_relay_tokens = 2.
        write_signal_frame(
            &mut client,
            &SignalMsg::RelayAlloc {
                target_id: host_id.clone(),
                session_id: Some("cap-3".into()),
                takeover: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "relay_capacity_exceeded"
        ));
        assert_eq!(ephemeral.active_token_count(), 2);

        drop(host);
        drop(client);
        hub.shutdown_all().await;
        let _ = server_task.await;
    }

    // Sub-case C: Failed delivery to host_tx immediately deletes the allocated relay token!
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let hub = Arc::new(SignalHub::new(
            store,
            ephemeral.clone(),
            SignalConfig {
                channel_capacity: 1,
                ..SignalConfig::default()
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

        let (mut client, _) = register_peer_helper(tcp_addr, "ed25519:fd-client", vec![]).await;

        // Insert a synthetic host peer whose mpsc channel (cap 1) is permanently full
        // (receiver kept alive and never drained) to deterministically trigger TrySendError::Full.
        let (full_tx, _hold_rx) = mpsc::channel::<SignalMsg>(1);
        full_tx
            .try_send(SignalMsg::Heartbeat {
                lan_addrs: vec![],
                mac_addr: None,
                wol_enabled: None,
                nat_type: None,
                nat_port_delta: None,
                nat_port_range: None,
                nat_filtering: None,
                rtt_ms: None,
            })
            .unwrap();
        let full_host_id = "888777666".to_string();
        hub.peers.insert(
            full_host_id.clone(),
            ActivePeer {
                conn_id: 999_999,
                tx: full_tx,
                cancel: PeerCancel::new(),
                lan_addrs: vec![],
                remote_addr: "127.0.0.1:50000".parse().unwrap(),
                connected_at: Utc::now(),
                owner_user_id: None,
                device_pubkey: String::new(),
                allow_remote_assist: false,
                allow_remote_control: true,
                wol_capable: false,
                power_control_capable: false,
                hostname: String::new(),
                alias: String::new(),
                os: String::new(),
                app_version: String::new(),
                arch: String::new(),
                cpu_model: String::new(),
                mac_address: String::new(),
                total_memory_mb: 0,
                os_version: String::new(),
                gpu_model: String::new(),
                udp_probe_token: None,
                nat_type: None,
                nat_port_delta: None,
                nat_port_range: None,
                nat_filtering: None,
                smoothed_rtt_ms: None,
                rcp2_v2: false,
                tcp_punch: false,
                active_controllers: Vec::new(),
                active_controllers_updated_at: None,
            },
        );

        // ConnectRequest fails to deliver PunchCoord to full_host -> token must be deleted!
        write_signal_frame(
            &mut client,
            &SignalMsg::ConnectRequest {
                target_id: full_host_id.clone(),
                session_id: Some("full-punch".into()),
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
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "peer_busy"
        ));
        assert_eq!(
            ephemeral.active_token_count(),
            0,
            "failed PunchCoord delivery must delete allocated relay token"
        );

        // RelayAlloc fails to deliver RelayReady to full_host -> token must be deleted!
        write_signal_frame(
            &mut client,
            &SignalMsg::RelayAlloc {
                target_id: full_host_id.clone(),
                session_id: Some("full-relay".into()),
                takeover: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "peer_busy"
        ));
        assert_eq!(
            ephemeral.active_token_count(),
            0,
            "failed RelayReady delivery must delete allocated relay token"
        );

        // Closed host_tx -> returns PeerOffline and deletes allocated relay token!
        drop(_hold_rx);
        write_signal_frame(
            &mut client,
            &SignalMsg::RelayAlloc {
                target_id: full_host_id.clone(),
                session_id: Some("closed-relay".into()),
                takeover: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::PeerOffline { target_id, session_id }
                if target_id == full_host_id && session_id == "closed-relay"
        ));
        assert_eq!(
            ephemeral.active_token_count(),
            0,
            "closed-peer RelayReady delivery must delete allocated relay token"
        );

        hub.peers.remove(&full_host_id);
        drop(client);
        hub.shutdown_all().await;
        let _ = server_task.await;
    }
}

#[tokio::test]
async fn h7_max_connections_and_incremental_truncated_frame_read() {
    // 1. Incremental payload read rejects truncated 64 KiB frame cleanly without over-allocating.
    let mut wire = (MAX_SIGNAL_FRAME_LEN as u32).to_be_bytes().to_vec();
    wire.extend_from_slice(b"{\"type\":\"");
    let mut cursor = std::io::Cursor::new(wire);
    let err = read_signal_frame(&mut cursor).await.unwrap_err();
    assert!(matches!(err, SignalError::InvalidFrame(_)));

    // 2. Semaphore bounds concurrent TCP signaling connections.
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral,
        SignalConfig {
            max_connections: 2,
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (c1, _) = register_peer_helper(tcp_addr, "ed25519:h7-1", vec![]).await;
    let (c2, _) = register_peer_helper(tcp_addr, "ed25519:h7-2", vec![]).await;

    // 3rd connection cannot complete handshake while 2 permits are held.
    let mut c3 = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut c3,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:h7-3".into(),
            hostname: "h7-3".into(),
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
    assert!(
        tokio::time::timeout(Duration::from_millis(80), read_signal_frame(&mut c3))
            .await
            .is_err(),
        "3rd connection must wait while max_connections=2 permits are held"
    );

    // Dropping c1 frees a permit so c3 registers immediately.
    drop(c1);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut c3))
            .await
            .expect("3rd connection must succeed once a permit is released")
            .unwrap()
            .unwrap(),
        SignalMsg::Registered { .. }
    ));

    drop(c2);
    drop(c3);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn m4_concurrent_register_disable_and_kick_maintains_consistency() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store.clone(),
        ephemeral.clone(),
        SignalConfig::default(),
    ));

    let rec = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:m4-storm".into(),
            hostname: "storm".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // 1. Concurrent register & kick storm on the same device_id.
    let mut handles = Vec::new();
    for _ in 0..12 {
        let id = rec.device_id.clone();
        handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(tcp_addr).await.unwrap();
            let _ = write_signal_frame(
                &mut s,
                &SignalMsg::Register {
                    device_id: Some(id),
                    device_key: "ed25519:m4-storm".into(),
                    hostname: "storm".into(),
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
            .await;
            let _ = read_signal_frame(&mut s).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }));
        let hub_k = hub.clone();
        let id_k = rec.device_id.clone();
        handles.push(tokio::spawn(async move {
            let _ = hub_k.kick_device(&id_k, "storm_kick").await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Wait for all disconnect cleanups to finish, then check invariant.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if hub.in_flight_task_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("all storm connection tasks must finish cleanup");
    assert_eq!(
        hub.is_peer_connected(&rec.device_id),
        ephemeral.is_online(&rec.device_id).await.unwrap(),
        "peers map and ephemeral online state must remain consistent after storm"
    );

    // 2. Concurrent disable + kick vs reconnect must NEVER leave a disabled device online.
    let disable_task = tokio::spawn({
        let store = store.clone();
        let hub = hub.clone();
        let id = rec.device_id.clone();
        async move {
            store.set_disabled(&id, true).await.unwrap();
            hub.kick_device(&id, "disabled_by_admin").await;
        }
    });
    let mut reg_tasks = Vec::new();
    for _ in 0..8 {
        let id = rec.device_id.clone();
        reg_tasks.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(tcp_addr).await.unwrap();
            let _ = write_signal_frame(
                &mut s,
                &SignalMsg::Register {
                    device_id: Some(id),
                    device_key: "ed25519:m4-storm".into(),
                    hostname: "storm".into(),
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
            .await;
            let _ = read_signal_frame(&mut s).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }));
    }
    disable_task.await.unwrap();
    for t in reg_tasks {
        t.await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if hub.in_flight_task_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("all disabled-reconnect connection tasks must finish cleanup");
    assert!(!hub.is_peer_connected(&rec.device_id));
    assert!(!ephemeral.is_online(&rec.device_id).await.unwrap());

    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn l5_default_online_ttl_exceeds_idle_timeout_and_activity_refreshes_ttl() {
    let default_cfg = SignalConfig::default();
    assert_eq!(default_cfg.online_ttl, Duration::from_secs(150));
    assert!(
        default_cfg.online_ttl > default_cfg.read_idle_timeout,
        "default online_ttl ({:?}) must exceed read_idle_timeout ({:?})",
        default_cfg.online_ttl,
        default_cfg.read_idle_timeout
    );

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            online_ttl: Duration::from_millis(120),
            read_idle_timeout: Duration::from_secs(10),
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut client, client_id) =
        register_peer_helper(tcp_addr, "ed25519:l5-activity", vec![]).await;
    assert!(ephemeral.is_online(&client_id).await.unwrap());

    // Sleep past half of online_ttl, then perform authenticated non-heartbeat activity.
    tokio::time::sleep(Duration::from_millis(70)).await;
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: "999999999".into(),
            session_id: Some("l5-keepalive".into()),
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
    assert!(matches!(
        read_signal_frame(&mut client).await.unwrap().unwrap(),
        SignalMsg::PeerOffline { .. }
    ));

    // Total elapsed > 140ms > original 120ms TTL, yet device must remain online!
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(
        ephemeral.is_online(&client_id).await.unwrap(),
        "authenticated ConnectRequest activity must refresh online_ttl"
    );

    drop(client);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn memory_ephemeral_does_not_leak_issued_relay_tokens_and_os_len_matches_store() {
    assert_eq!(MAX_OS_LEN, crate::store::MAX_OS_LEN);
    assert_eq!(MAX_OS_LEN, 128);
    assert_eq!(MAX_APP_VERSION_LEN, crate::store::MAX_APP_VERSION_LEN);
    assert_eq!(MAX_ARCH_LEN, crate::store::MAX_ARCH_LEN);
    let long_os = "o".repeat(128);
    let long_ver = "1".repeat(33);
    let long_arch = "a".repeat(33);
    validate_register_fields(RegisterMetadataFields {
        hostname: "host",
        os: &long_os,
        app_version: "0.1.10",
        arch: "arm64",
        cpu_model: "",
        mac_address: "",
        total_memory_mb: 0,
        os_version: "",
        gpu_model: "",
        device_group: "grp",
        lan_addrs: &[],
    })
    .unwrap();
    assert!(validate_register_fields(RegisterMetadataFields {
        hostname: "host",
        os: "macos",
        app_version: &long_ver,
        arch: "arm64",
        cpu_model: "",
        mac_address: "",
        total_memory_mb: 0,
        os_version: "",
        gpu_model: "",
        device_group: "grp",
        lan_addrs: &[],
    })
    .is_err());
    assert!(validate_register_fields(RegisterMetadataFields {
        hostname: "host",
        os: "macos",
        app_version: "0.1.10",
        arch: &long_arch,
        cpu_model: "",
        mac_address: "",
        total_memory_mb: 0,
        os_version: "",
        gpu_model: "",
        device_group: "grp",
        lan_addrs: &[],
    })
    .is_err());

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));

    for i in 0..8 {
        hub.allocate_relay_token(
            &format!("tok-{i}"),
            RelayTokenRecord {
                session_id: format!("sess-{i}"),
                host_id: "100000001".to_string(),
                client_id: "100000002".to_string(),
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(
        hub.issued_relay_tokens.len(),
        0,
        "MemoryEphemeralStore reports exact counts so fallback issued_relay_tokens must not accumulate"
    );
}

#[tokio::test]
async fn signal_hub_cleanup_stale_state_at_reclaims_all_nine_structures_and_preserves_peers() {
    use crate::signal::state::{canonical_tcp_punch_key, PendingTcpPunchInsert};
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));

    // Register one live peer to verify cleanup never touches active `peers`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));
    let (live_client, live_id) =
        register_peer_helper(tcp_addr, "ed25519:cleanup-live-peer", vec![]).await;
    assert!(hub.is_peer_connected(&live_id));

    let base = Instant::now();

    // Populate all 9 non-active rate-limit and transient structures.
    for i in 0..80usize {
        let mut q = VecDeque::new();
        q.push_back(base);
        hub.connect_rate_limits
            .insert(format!("caller-{i}"), q.clone());
        hub.wol_rate_limits.insert(format!("target-{i}"), q.clone());
        hub.wol_caller_rate_limits
            .insert(format!("wol-caller-{i}"), q.clone());
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i % 250) as u8));
        hub.udp_rate_limits.insert(ip, q.clone());
        hub.tcp_probe_rate_limits.insert(ip, q);
        hub.issued_relay_tokens
            .insert(format!("tok-{i}"), base + Duration::from_secs(30));
        hub.record_recent_connect_session(
            format!("sess-{i}"),
            "100000001".to_string(),
            "100000002".to_string(),
            None,
        );
        hub.record_recent_peer_disconnect(&format!("{:09}", 700_000_000 + i));
    }

    // Seed non-monotonic PendingTcpPunchStore: front entry lives longer than trailing entries
    // so full FIFO compaction (not just front-pop) is exercised.
    {
        let mut pending = hub
            .pending_tcp_punches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pending
            .insert_with_capacity(
                PendingTcpPunchInsert {
                    key: canonical_tcp_punch_key("sess-long", Some("n"), "100000001", "100000002"),
                    initiator_id: "100000001".to_string(),
                    initiator_conn_id: 1,
                    public_tcp_addrs: vec![],
                    lan_tcp_addrs: vec![],
                    expires_at: base + Duration::from_secs(600),
                },
                1024,
                base,
            )
            .unwrap();
        for i in 0..80usize {
            pending
                .insert_with_capacity(
                    PendingTcpPunchInsert {
                        key: canonical_tcp_punch_key(
                            &format!("sess-short-{i}"),
                            Some("n"),
                            "100000001",
                            "100000002",
                        ),
                        initiator_id: "100000001".to_string(),
                        initiator_conn_id: (i + 2) as u64,
                        public_tcp_addrs: vec![],
                        lan_tcp_addrs: vec![],
                        expires_at: base + Duration::from_secs(15),
                    },
                    1024,
                    base,
                )
                .unwrap();
        }
    }

    // Advance past every window/TTL except the long-lived pending punch (600s).
    let after_all_short = base + Duration::from_secs(180);
    let reclaimed_mid = hub.cleanup_stale_state_at(after_all_short);
    assert_eq!(reclaimed_mid, 80 * 9);
    assert!(hub.connect_rate_limits.is_empty());
    assert!(hub.udp_rate_limits.is_empty());
    assert!(hub.tcp_probe_rate_limits.is_empty());
    assert!(hub.wol_rate_limits.is_empty());
    assert!(hub.wol_caller_rate_limits.is_empty());
    assert!(hub.issued_relay_tokens.is_empty());
    assert!(hub.recent_connect_sessions.is_empty());
    assert!(hub.recent_peer_disconnects.is_empty());
    assert_eq!(hub.connect_rate_limits.capacity(), 0);
    assert_eq!(hub.udp_rate_limits.capacity(), 0);
    assert_eq!(hub.tcp_probe_rate_limits.capacity(), 0);
    assert_eq!(hub.wol_rate_limits.capacity(), 0);
    assert_eq!(hub.wol_caller_rate_limits.capacity(), 0);
    assert_eq!(hub.issued_relay_tokens.capacity(), 0);
    assert_eq!(hub.recent_connect_sessions.capacity(), 0);
    assert_eq!(hub.recent_peer_disconnects.capacity(), 0);
    assert_eq!(
        hub.pending_tcp_punch_count(),
        1,
        "non-expired front punch must survive while trailing expired punches are purged"
    );
    assert!(
        hub.is_peer_connected(&live_id),
        "cleanup_stale_state_at must never touch live peers"
    );

    // Expire the remaining punch and confirm clean purge to 0.
    let reclaimed_last = hub.cleanup_stale_state_at(base + Duration::from_secs(700));
    assert_eq!(reclaimed_last, 1);
    assert_eq!(hub.pending_tcp_punch_count(), 0);

    drop(live_client);
    hub.shutdown_all().await;
    let _ = server_task.await;
}
