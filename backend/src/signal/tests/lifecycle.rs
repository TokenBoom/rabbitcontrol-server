use crate::ephemeral::EphemeralStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::ephemeral::MemoryEphemeralStore;
use crate::signal::*;
use crate::store::{DeviceStore, MemoryDeviceStore, RegisterInput};

use super::{accept_and_spawn_one, flood_peer_offline_to_stall, register_peer_helper};

#[tokio::test]
async fn native_tcp_signaling_full_flow_and_kick() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store.clone(),
        ephemeral.clone(),
        SignalConfig {
            public_udp_probe_addr: "127.0.0.1:21116".into(),
            public_relay_addr: "127.0.0.1:21117".into(),
            ..SignalConfig::default()
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // 1. Non-register first frame is rejected.
    {
        let mut bad = TcpStream::connect(tcp_addr).await.unwrap();
        write_signal_frame(
            &mut bad,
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
        let reply = read_signal_frame(&mut bad).await.unwrap().unwrap();
        assert!(matches!(
            reply,
            SignalMsg::Error { code, .. } if code == "expected_register"
        ));
    }

    // 2. Register Host and Client over native framed TCP.
    let mut host = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut host,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:host-key".into(),
            hostname: "host-mac".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "lab".into(),
            lan_addrs: vec!["192.168.1.10:50000".into()],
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
    let host_id = match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for host, got {other:?}"),
    };

    let mut client = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut client,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:client-key".into(),
            hostname: "client-mac".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "lab".into(),
            lan_addrs: vec!["192.168.1.20:50001".into()],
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
    let client_id = match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for client, got {other:?}"),
    };

    // Simulate UDP probes stored in ephemeral store.
    let host_udp: SocketAddr = "198.51.100.10:40001".parse().unwrap();
    let client_udp: SocketAddr = "203.0.113.20:40002".parse().unwrap();
    ephemeral
        .set_public_udp(&host_id, host_udp, Duration::from_secs(60))
        .await
        .unwrap();
    ephemeral
        .set_public_udp(&client_id, client_udp, Duration::from_secs(60))
        .await
        .unwrap();

    // 3. Heartbeat reflects observed UDP addr and online count.
    write_signal_frame(
        &mut client,
        &SignalMsg::Heartbeat {
            lan_addrs: vec!["192.168.1.20:50001".into()],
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
    match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::HeartbeatAck {
            public_udp_addr,
            online_peers,
            ..
        } => {
            assert_eq!(public_udp_addr.as_deref(), Some("203.0.113.20:40002"));
            assert_eq!(online_peers, 2);
        }
        other => panic!("expected HeartbeatAck, got {other:?}"),
    }

    // 4. connect_request pushes punch_coord to BOTH client and host + stores fallback token.
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-punch-1".into()),
            lan_addrs: vec!["192.168.1.20:50001".into()],
            nonce: Some("deadbeef".into()),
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

    let client_punch = read_signal_frame(&mut client).await.unwrap().unwrap();
    let host_punch = read_signal_frame(&mut host).await.unwrap().unwrap();

    let (c_tok, h_tok) = match (client_punch, host_punch) {
        (
            SignalMsg::PunchCoord {
                session_id: cs,
                role: cr,
                peer_id: cp,
                peer_public_udp_addr: c_udp,
                peer_lan_addrs: c_lan,
                relay_token: ct,
                ..
            },
            SignalMsg::PunchCoord {
                session_id: hs,
                role: hr,
                peer_id: hp,
                peer_public_udp_addr: h_udp,
                peer_lan_addrs: h_lan,
                relay_token: ht,
                ..
            },
        ) => {
            assert_eq!(cs, "sess-punch-1");
            assert_eq!(hs, "sess-punch-1");
            assert_eq!(cr, "client");
            assert_eq!(hr, "host");
            assert_eq!(cp, host_id);
            assert_eq!(hp, client_id);
            assert_eq!(c_udp.as_deref(), Some("198.51.100.10:40001"));
            assert_eq!(h_udp.as_deref(), Some("203.0.113.20:40002"));
            assert_eq!(c_lan, vec!["192.168.1.10:50000".to_string()]);
            assert_eq!(h_lan, vec!["192.168.1.20:50001".to_string()]);
            (ct, ht)
        }
        other => panic!("expected PunchCoord on both sides, got {other:?}"),
    };
    assert_eq!(c_tok, h_tok);
    let tok_rec = ephemeral
        .take_relay_token(&c_tok)
        .await
        .unwrap()
        .expect("relay token stored");
    assert_eq!(tok_rec.session_id, "sess-punch-1");
    assert_eq!(tok_rec.host_id, host_id);
    assert_eq!(tok_rec.client_id, client_id);

    // 5. relay_alloc pushes relay_ready to BOTH sides.
    write_signal_frame(
        &mut client,
        &SignalMsg::RelayAlloc {
            target_id: host_id.clone(),
            session_id: Some("sess-relay-2".into()),
            takeover: false,
        },
    )
    .await
    .unwrap();

    let client_ready = read_signal_frame(&mut client).await.unwrap().unwrap();
    let host_ready = read_signal_frame(&mut host).await.unwrap().unwrap();
    match (client_ready, host_ready) {
        (
            SignalMsg::RelayReady {
                session_id: cs,
                role: cr,
                relay_token: ct,
                ..
            },
            SignalMsg::RelayReady {
                session_id: hs,
                role: hr,
                relay_token: ht,
                ..
            },
        ) => {
            assert_eq!(cs, "sess-relay-2");
            assert_eq!(hs, "sess-relay-2");
            assert_eq!(cr, "client");
            assert_eq!(hr, "host");
            assert_eq!(ct, ht);
            assert!(ephemeral.take_relay_token(&ct).await.unwrap().is_some());
        }
        other => panic!("expected RelayReady on both sides, got {other:?}"),
    }

    // 6. Offline target returns peer_offline.
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: "999999999".into(),
            session_id: Some("sess-off".into()),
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
        SignalMsg::PeerOffline { target_id, session_id }
            if target_id == "999999999" && session_id == "sess-off"
    ));

    // 7. kick_device sends `kicked` and closes the TCP stream.
    assert!(hub.kick_device(&host_id, "admin_test").await);
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::Kicked { reason } if reason == "admin_test"
    ));
    assert_eq!(read_signal_frame(&mut host).await.unwrap(), None);
    assert!(!hub.is_peer_connected(&host_id));
    assert!(!ephemeral.is_online(&host_id).await.unwrap());

    // 8. Disabled device is rejected on register.
    store.set_disabled(&host_id, true).await.unwrap();
    let mut disabled_conn = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut disabled_conn,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:host-key".into(),
            hostname: "host-mac".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "lab".into(),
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
        read_signal_frame(&mut disabled_conn).await.unwrap().unwrap(),
        SignalMsg::Error { code, .. } if code == "device_disabled"
    ));

    server_task.abort();
}

#[tokio::test]
async fn duplicate_reconnect_kicks_old_and_mismatch_rejected() {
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

    let mut conn1 = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut conn1,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:dup-key".into(),
            hostname: "mac-1".into(),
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
    let device_id = match read_signal_frame(&mut conn1).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };

    // Claiming wrong device_id for same device_key is rejected without kicking conn1.
    let mut wrong = TcpStream::connect(tcp_addr).await.unwrap();
    let wrong_id = if device_id == "111111111" {
        "222222222"
    } else {
        "111111111"
    };
    write_signal_frame(
        &mut wrong,
        &SignalMsg::Register {
            device_id: Some(wrong_id.into()),
            device_key: "ed25519:dup-key".into(),
            hostname: "mac-1".into(),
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
    assert!(matches!(
        read_signal_frame(&mut wrong).await.unwrap().unwrap(),
        SignalMsg::Error { code, .. } if code == "device_id_mismatch"
    ));

    // Reconnecting legitimately replaces conn1 and kicks conn1.
    let mut conn2 = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut conn2,
        &SignalMsg::Register {
            device_id: Some(device_id.clone()),
            device_key: "ed25519:dup-key".into(),
            hostname: "mac-1".into(),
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
    assert!(matches!(
        read_signal_frame(&mut conn2).await.unwrap().unwrap(),
        SignalMsg::Registered { device_id: id, .. } if id == device_id
    ));

    assert!(matches!(
        read_signal_frame(&mut conn1).await.unwrap().unwrap(),
        SignalMsg::Kicked { reason } if reason == "replaced_by_new_connection"
    ));
    assert_eq!(read_signal_frame(&mut conn1).await.unwrap(), None);

    // New connection remains online after old connection finishes cleanup.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if hub.in_flight_task_count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("old and rejected connection tasks must finish cleanup leaving conn2 active");
    assert!(hub.is_peer_connected(&device_id));
    assert!(ephemeral.is_online(&device_id).await.unwrap());

    server_task.abort();
}

#[tokio::test]
async fn kick_and_replace_terminate_stalled_peer_and_protect_new_lan_addrs() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            channel_capacity: 2,
            write_timeout: Duration::from_millis(200),
            read_idle_timeout: Duration::from_secs(30),
            ..SignalConfig::default()
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    // Register a target peer so we can prove kicked/stalled peers cannot allocate relay tokens.
    let mut target_client = TcpStream::connect(tcp_addr).await.unwrap();
    let target_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut target_client,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:target-peer".into(),
            hostname: "target".into(),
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
    let target_id = match read_signal_frame(&mut target_client)
        .await
        .unwrap()
        .unwrap()
    {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for target, got {other:?}"),
    };

    // 1. Kick a stalled peer whose channel & kernel send buffer are full.
    let mut stalled = TcpStream::connect(tcp_addr).await.unwrap();
    let stalled_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut stalled,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:stalled-kick-key".into(),
            hostname: "stalled-box".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "".into(),
            lan_addrs: vec!["10.0.0.1:5000".into()],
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
    let stalled_id = match read_signal_frame(&mut stalled).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for stalled peer, got {other:?}"),
    };

    // Stop reading from `stalled` and saturate its outbound buffers + channel.
    flood_peer_offline_to_stall(&mut stalled).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(hub.kick_device(&stalled_id, "admin_stalled_kick").await);
    tokio::time::timeout(Duration::from_secs(2), stalled_task)
        .await
        .expect("kicked stalled connection must exit promptly")
        .unwrap();

    // Subsequent frames from the kicked socket cannot re-mark it online or allocate relay tokens.
    let _ = write_signal_frame(
        &mut stalled,
        &SignalMsg::Heartbeat {
            lan_addrs: vec!["10.99.99.99:9999".into()],
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        },
    )
    .await;
    let _ = write_signal_frame(
        &mut stalled,
        &SignalMsg::RelayAlloc {
            target_id: target_id.clone(),
            session_id: Some("sess-after-kick".into()),
            takeover: false,
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!hub.is_peer_connected(&stalled_id));
    assert!(!ephemeral.is_online(&stalled_id).await.unwrap());
    assert_eq!(ephemeral.active_token_count(), 0);

    // 2. Duplicate reconnect replaces a stalled old connection and protects new `lan_addrs`.
    let mut old_conn = TcpStream::connect(tcp_addr).await.unwrap();
    let old_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut old_conn,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:replace-stalled-key".into(),
            hostname: "dup-box".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "".into(),
            lan_addrs: vec!["10.1.0.1:1111".into()],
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
    let dup_id = match read_signal_frame(&mut old_conn).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for old_conn, got {other:?}"),
    };

    flood_peer_offline_to_stall(&mut old_conn).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut new_conn = TcpStream::connect(tcp_addr).await.unwrap();
    let new_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut new_conn,
        &SignalMsg::Register {
            device_id: Some(dup_id.clone()),
            device_key: "ed25519:replace-stalled-key".into(),
            hostname: "dup-box".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "".into(),
            lan_addrs: vec!["10.2.0.2:2222".into()],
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
        read_signal_frame(&mut new_conn).await.unwrap().unwrap(),
        SignalMsg::Registered { device_id, .. } if device_id == dup_id
    ));

    // Attempt a stale heartbeat from `old_conn` carrying old `lan_addrs`.
    let _ = write_signal_frame(
        &mut old_conn,
        &SignalMsg::Heartbeat {
            lan_addrs: vec!["10.99.99.99:9999".into()],
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        },
    )
    .await;

    tokio::time::timeout(Duration::from_secs(2), old_task)
        .await
        .expect("replaced stalled connection must exit promptly")
        .unwrap();

    assert!(hub.is_peer_connected(&dup_id));
    assert!(ephemeral.is_online(&dup_id).await.unwrap());
    assert_eq!(
        hub.peer_lan_addrs(&dup_id),
        Some(vec!["10.2.0.2:2222".to_string()])
    );

    drop(new_conn);
    drop(target_client);
    let _ = tokio::time::timeout(Duration::from_secs(2), new_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), target_task).await;
}

#[tokio::test]
async fn idle_timeout_exits_promptly_when_writer_is_stalled() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig {
            channel_capacity: 2,
            write_timeout: Duration::from_millis(200),
            read_idle_timeout: Duration::from_millis(150),
            ..SignalConfig::default()
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let mut client = TcpStream::connect(tcp_addr).await.unwrap();
    let conn_task = accept_and_spawn_one(hub.clone(), &listener).await;
    write_signal_frame(
        &mut client,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:idle-stalled-key".into(),
            hostname: "idle-box".into(),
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
    let device_id = match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };

    flood_peer_offline_to_stall(&mut client).await;

    // Do not read or write anymore; idle timeout must abort the stalled writer without hanging.
    tokio::time::timeout(Duration::from_secs(2), conn_task)
        .await
        .expect("idle timeout must not hang waiting on stalled writer")
        .unwrap();
    assert!(!hub.is_peer_connected(&device_id));
    assert!(!ephemeral.is_online(&device_id).await.unwrap());
}

#[tokio::test]
async fn claimed_device_id_mismatch_does_not_insert_or_mutate_store() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store.clone(),
        ephemeral,
        SignalConfig::default(),
    ));

    let rec_a = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:key-a".into(),
            hostname: "host-a".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "grp-a".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rec_b = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:key-b".into(),
            hostname: "host-b".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "grp-b".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(store.count_devices().await.unwrap(), 2);

    tokio::time::sleep(Duration::from_millis(20)).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // 1. Unknown device_key claiming existing device A's ID -> rejected, no insert, no mutation.
    {
        let mut s = TcpStream::connect(tcp_addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::Register {
                device_id: Some(rec_a.device_id.clone()),
                device_key: "ed25519:unknown-attacker-key".into(),
                hostname: "evil-host".into(),
                os: "evil-os".into(),
                app_version: String::new(),
                arch: String::new(),
                cpu_model: String::new(),
                mac_address: String::new(),
                total_memory_mb: 0,
                os_version: String::new(),
                gpu_model: String::new(),
                device_group: "evil-grp".into(),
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
            read_signal_frame(&mut s).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "device_id_mismatch"
        ));
    }

    // 2. Unknown device_key claiming non-existent ID -> rejected, no insert.
    {
        let mut s = TcpStream::connect(tcp_addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::Register {
                device_id: Some("999999999".into()),
                device_key: "ed25519:another-unknown-key".into(),
                hostname: "ghost".into(),
                os: "linux".into(),
                app_version: String::new(),
                arch: String::new(),
                cpu_model: String::new(),
                mac_address: String::new(),
                total_memory_mb: 0,
                os_version: String::new(),
                gpu_model: String::new(),
                device_group: "ghost".into(),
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
            read_signal_frame(&mut s).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "device_id_mismatch"
        ));
    }

    // 3. Existing key-a claiming device B's ID -> rejected, neither A nor B mutated.
    {
        let mut s = TcpStream::connect(tcp_addr).await.unwrap();
        write_signal_frame(
            &mut s,
            &SignalMsg::Register {
                device_id: Some(rec_b.device_id.clone()),
                device_key: "ed25519:key-a".into(),
                hostname: "mutated-a".into(),
                os: "mutated-os".into(),
                app_version: String::new(),
                arch: String::new(),
                cpu_model: String::new(),
                mac_address: String::new(),
                total_memory_mb: 0,
                os_version: String::new(),
                gpu_model: String::new(),
                device_group: "mutated-grp".into(),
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
            read_signal_frame(&mut s).await.unwrap().unwrap(),
            SignalMsg::Error { code, .. } if code == "device_id_mismatch"
        ));
    }

    assert_eq!(store.count_devices().await.unwrap(), 2);
    let after_a = store.get_by_id(&rec_a.device_id).await.unwrap().unwrap();
    let after_b = store.get_by_id(&rec_b.device_id).await.unwrap().unwrap();
    assert_eq!(after_a, rec_a);
    assert_eq!(after_b, rec_b);

    server_task.abort();
}

#[tokio::test]
async fn h10_shutdown_all_kicks_peers_stops_listeners_and_drains_tasks() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig::default(),
    ));

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

    let tcp_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(tcp_listener));
    let udp_task = tokio::spawn(hub.clone().serve_udp_probe_on_socket(udp_sock));

    // One authenticated peer + one idle unauthenticated pre-auth TCP peer (+ UDP worker = 3 tasks).
    let (mut peer, peer_id) = register_peer_helper(tcp_addr, "ed25519:h10-peer", vec![]).await;
    let _idle_pre_auth = TcpStream::connect(tcp_addr).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if hub.in_flight_task_count() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("pre-auth TCP peer must be accepted into in_flight_tasks");
    assert!(hub.in_flight_task_count() >= 3);

    tokio::time::timeout(Duration::from_secs(2), hub.shutdown_all())
        .await
        .expect("shutdown_all must complete promptly");

    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut peer))
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        SignalMsg::Kicked { reason } if reason == "server_shutdown"
    ));
    assert_eq!(read_signal_frame(&mut peer).await.unwrap(), None);

    tokio::time::timeout(Duration::from_secs(2), tcp_task)
        .await
        .expect("TCP signaling listener must exit on shutdown_all")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), udp_task)
        .await
        .expect("UDP probe listener must exit on shutdown_all")
        .unwrap()
        .unwrap();

    assert_eq!(hub.in_flight_task_count(), 0);
    assert_eq!(hub.online_count(), 0);
    assert!(!ephemeral.is_online(&peer_id).await.unwrap());
}
