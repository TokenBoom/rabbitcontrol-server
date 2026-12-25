use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::auth::AuthAuthority;
use crate::ephemeral::MemoryEphemeralStore;
use crate::signal::state::{ActivePeer, PeerCancel};
use crate::signal::*;
use crate::store::{DeviceStore, MemoryDeviceStore, MAX_CPU_MODEL_LEN};

use super::{create_test_authed_user, register_peer_helper};

#[tokio::test]
async fn anonymous_no_auth_mode_still_blocks_remote_control_disabled_and_partial_update_preserves_assist(
) {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    // Legacy constructor forces `require_auth = false`.
    let hub = Arc::new(SignalHub::new(
        store.clone(),
        ephemeral.clone(),
        SignalConfig::default(),
    ));
    assert!(!hub.config().require_auth);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // 1. Register anonymous desktop client and anonymous Android host (allow_remote_control defaults to false).
    let (mut desktop, _) = register_peer_helper(tcp_addr, "ed25519:anon-desktop", vec![]).await;

    let mut android = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut android,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:anon-android".into(),
            hostname: "Pixel-Anon".into(),
            os: "Android 15".into(),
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
            allow_remote_assist: Some(true),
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
    let android_id = match read_signal_frame(&mut android).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for android, got {other:?}"),
    };
    let android_rec = store.get_by_id(&android_id).await.unwrap().unwrap();
    assert!(android_rec.allow_remote_assist);
    assert!(!android_rec.allow_remote_control);

    // Even with require_auth == false and both peers anonymous, ConnectRequest & RelayAlloc MUST be rejected!
    write_signal_frame(
        &mut desktop,
        &SignalMsg::ConnectRequest {
            target_id: android_id.clone(),
            session_id: Some("anon-blocked-punch".into()),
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
        read_signal_frame(&mut desktop).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == "remote_control_disabled"
    ));
    assert_eq!(ephemeral.active_token_count(), 0);

    write_signal_frame(
        &mut desktop,
        &SignalMsg::RelayAlloc {
            target_id: android_id.clone(),
            session_id: Some("anon-blocked-relay".into()),
            takeover: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut desktop).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == "remote_control_disabled"
    ));
    assert_eq!(ephemeral.active_token_count(), 0);

    // Synthetic in-peers-only target (no DB row) with allow_remote_control = false MUST also be rejected!
    let (synth_tx, _synth_rx) = mpsc::channel::<SignalMsg>(4);
    let synth_id = "777666555".to_string();
    hub.peers.insert(
        synth_id.clone(),
        ActivePeer {
            conn_id: 777_777,
            tx: synth_tx,
            cancel: PeerCancel::new(),
            lan_addrs: vec![],
            remote_addr: "127.0.0.1:50000".parse().unwrap(),
            connected_at: Utc::now(),
            owner_user_id: None,
            device_pubkey: String::new(),
            allow_remote_assist: true,
            allow_remote_control: false,
            wol_capable: false,
            power_control_capable: false,
            hostname: "synth".into(),
            alias: String::new(),
            os: "android".into(),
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
    write_signal_frame(
        &mut desktop,
        &SignalMsg::ConnectRequest {
            target_id: synth_id.clone(),
            session_id: Some("synth-blocked".into()),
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
        read_signal_frame(&mut desktop).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == "remote_control_disabled"
    ));
    hub.peers.remove(&synth_id);

    // 2. Partial UpdateAssistState with ONLY allow_remote_control=Some(true) (allow_remote_assist omitted)
    //    must preserve existing allow_remote_assist=true without overwriting it!
    write_signal_frame(
        &mut android,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: Some(true),
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    // Synchronize via same-stream Heartbeat -> HeartbeatAck barrier (reader loop handles
    // frames strictly serially, so Ack guarantees UpdateAssistState has been persisted).
    write_signal_frame(
        &mut android,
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
        tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut android))
            .await
            .expect("HeartbeatAck barrier after UpdateAssistState(true)")
            .unwrap()
            .unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));
    let after_enable = store.get_by_id(&android_id).await.unwrap().unwrap();
    assert!(after_enable.allow_remote_control);
    assert!(
        after_enable.allow_remote_assist,
        "omitting allow_remote_assist must preserve existing true value"
    );

    // Now turn off allow_remote_control ONLY (allow_remote_assist omitted) -> assist stays true, rc becomes false!
    write_signal_frame(
        &mut android,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: Some(false),
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    write_signal_frame(
        &mut android,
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
        tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut android))
            .await
            .expect("HeartbeatAck barrier after UpdateAssistState(false)")
            .unwrap()
            .unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));
    let after_disable = store.get_by_id(&android_id).await.unwrap().unwrap();
    assert!(!after_disable.allow_remote_control);
    assert!(
        after_disable.allow_remote_assist,
        "partial UpdateAssistState with only allow_remote_control=Some(false) must not overwrite allow_remote_assist"
    );

    // Empty UpdateAssistState (both None) returns invalid_payload error.
    write_signal_frame(
        &mut android,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut android).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == "invalid_payload"
    ));

    drop(desktop);
    drop(android);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn punch_coord_delivers_alt_ip_secret_rtt_sync_and_nat_port_ranges() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral,
        SignalConfig {
            public_udp_probe_addr: "198.51.100.1:21116".into(),
            public_udp_probe_alt_addr: Some("198.51.100.1:21119".into()),
            public_udp_probe_alt_ip_addr: Some("198.51.100.2:21116".into()),
            ..SignalConfig::default()
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // Host registers with adm_seq and valid nat_port_range [30000, 31000]
    let mut host = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut host,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:p2-host".into(),
            hostname: "p2-host".into(),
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
            nat_type: Some("adm_seq".into()),
            nat_port_delta: Some(2),
            nat_port_range: Some([30_000, 31_000]),
            nat_filtering: None,
            rcp2_v2: true,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let host_id = match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_alt_ip_addr,
            ..
        } => {
            assert_eq!(udp_probe_alt_ip_addr.as_deref(), Some("198.51.100.2:21116"));
            device_id
        }
        other => panic!("expected Registered for host, got {other:?}"),
    };

    // Client registers with apdm_random and invalid nat_port_range [0, 1000] (ignored -> None)
    let mut client = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut client,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:p2-client".into(),
            hostname: "p2-client".into(),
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
            nat_type: Some("apdm_random".into()),
            nat_port_delta: None,
            nat_port_range: Some([0, 1000]),
            nat_filtering: None,
            rcp2_v2: true,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let client_id = match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::Registered {
            device_id,
            udp_probe_alt_ip_addr,
            ..
        } => {
            assert_eq!(udp_probe_alt_ip_addr.as_deref(), Some("198.51.100.2:21116"));
            device_id
        }
        other => panic!("expected Registered for client, got {other:?}"),
    };
    assert_eq!(hub.peer_smoothed_rtt_ms(&host_id), 0);
    assert_eq!(hub.peer_smoothed_rtt_ms(&client_id), 0);

    // Session 1 (before any RTT samples): both fallback to 0 -> start_after_ms == Some(0)
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-p2-1".into()),
            lan_addrs: vec![],
            nonce: Some("n1".into()),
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
    let c1 = read_signal_frame(&mut client).await.unwrap().unwrap();
    let h1 = read_signal_frame(&mut host).await.unwrap().unwrap();

    let secret1 = match (c1, h1) {
        (
            SignalMsg::PunchCoord {
                punch_secret: cs,
                start_after_ms: c_start,
                relay_fallback_after_ms: c_fb,
                peer_nat_type: c_peer_nat,
                self_nat_port_range: c_self_range,
                peer_nat_port_range: c_peer_range,
                ..
            },
            SignalMsg::PunchCoord {
                punch_secret: hs,
                start_after_ms: h_start,
                relay_fallback_after_ms: h_fb,
                peer_nat_type: h_peer_nat,
                self_nat_port_range: h_self_range,
                peer_nat_port_range: h_peer_range,
                ..
            },
        ) => {
            let cs = cs.expect("client punch_secret must be set");
            let hs = hs.expect("host punch_secret must be set");
            assert_eq!(cs, hs);
            assert_eq!(cs.len(), 32);
            assert!(cs
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            assert_eq!(c_start, Some(0));
            assert_eq!(h_start, Some(0));
            assert_eq!(c_fb, Some(400));
            assert_eq!(h_fb, Some(400));
            assert_eq!(c_peer_nat.as_deref(), Some("adm_seq"));
            assert_eq!(h_peer_nat.as_deref(), Some("apdm_random"));
            // Client's invalid [0, 1000] was ignored -> None
            assert_eq!(c_self_range, None);
            assert_eq!(c_peer_range, Some([30_000, 31_000]));
            assert_eq!(h_self_range, Some([30_000, 31_000]));
            assert_eq!(h_peer_range, None);
            cs
        }
        other => panic!("expected PunchCoord pair, got {other:?}"),
    };

    // Host reports RTT=160ms via Heartbeat; Client reports RTT=40ms + valid nat_port_range via Heartbeat
    write_signal_frame(
        &mut host,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("cone_verified".into()),
            nat_port_delta: Some(0),
            nat_port_range: Some([40_000, 41_000]),
            nat_filtering: None,
            rtt_ms: Some(160),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));

    write_signal_frame(
        &mut client,
        &SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: Some("cone_unverified".into()),
            nat_port_delta: None,
            nat_port_range: Some([12_000, 12_500]),
            nat_filtering: None,
            rtt_ms: Some(40),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut client).await.unwrap().unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));

    // Session 2: fast client (40ms) gets (160 - 40)/2 = 60ms, slow host (160ms) gets 0ms
    // and punch_secret differs from Session 1.
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-p2-2".into()),
            lan_addrs: vec![],
            nonce: Some("n2".into()),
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
    let c2 = read_signal_frame(&mut client).await.unwrap().unwrap();
    let h2 = read_signal_frame(&mut host).await.unwrap().unwrap();

    let secret2 = match (c2, h2) {
        (
            SignalMsg::PunchCoord {
                punch_secret: cs,
                start_after_ms: c_start,
                relay_fallback_after_ms: c_fb,
                peer_nat_type: c_peer_nat,
                self_nat_port_range: c_self_range,
                peer_nat_port_range: c_peer_range,
                ..
            },
            SignalMsg::PunchCoord {
                punch_secret: hs,
                start_after_ms: h_start,
                relay_fallback_after_ms: h_fb,
                peer_nat_type: h_peer_nat,
                self_nat_port_range: h_self_range,
                peer_nat_port_range: h_peer_range,
                ..
            },
        ) => {
            assert_eq!(cs, hs);
            assert_eq!(c_start, Some(60));
            assert_eq!(h_start, Some(0));
            assert_eq!(c_fb, Some(400));
            assert_eq!(h_fb, Some(400));
            assert_eq!(c_peer_nat.as_deref(), Some("cone_verified"));
            assert_eq!(h_peer_nat.as_deref(), Some("cone_unverified"));
            assert_eq!(c_self_range, Some([12_000, 12_500]));
            assert_eq!(c_peer_range, Some([40_000, 41_000]));
            assert_eq!(h_self_range, Some([40_000, 41_000]));
            assert_eq!(h_peer_range, Some([12_000, 12_500]));
            cs.unwrap()
        }
        other => panic!("expected PunchCoord pair, got {other:?}"),
    };
    assert_ne!(secret1, secret2);

    // Session 3: host RTT jumps high (e.g. 2000ms) -> client clamped to 500ms
    hub.record_peer_rtt_ms(&host_id, 2000);
    // After EWMA (3*160 + 2000 + 2)/4 = 620ms, (620 - 40)/2 = 290ms; push again to exceed 1040ms
    for _ in 0..8 {
        hub.record_peer_rtt_ms(&host_id, 2000);
    }
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-p2-3".into()),
            lan_addrs: vec![],
            nonce: Some("n3".into()),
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
    let c3 = read_signal_frame(&mut client).await.unwrap().unwrap();
    let h3 = read_signal_frame(&mut host).await.unwrap().unwrap();
    match (c3, h3) {
        (
            SignalMsg::PunchCoord {
                start_after_ms: c_start,
                relay_fallback_after_ms: c_fb,
                ..
            },
            SignalMsg::PunchCoord {
                start_after_ms: h_start,
                relay_fallback_after_ms: h_fb,
                ..
            },
        ) => {
            assert_eq!(c_start, Some(500));
            assert_eq!(h_start, Some(0));
            assert_eq!(c_fb, Some(400));
            assert_eq!(h_fb, Some(400));
        }
        other => panic!("expected PunchCoord pair, got {other:?}"),
    }

    drop(client);
    drop(host);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn punch_secret_requires_both_peers_rcp2_v2() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    for (idx, (client_v2, host_v2)) in [(true, true), (true, false), (false, true), (false, false)]
        .into_iter()
        .enumerate()
    {
        let mut host = TcpStream::connect(tcp_addr).await.unwrap();
        write_signal_frame(
            &mut host,
            &SignalMsg::Register {
                device_id: None,
                device_key: format!("ed25519:neg-host-{idx}"),
                hostname: format!("neg-host-{idx}"),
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
                rcp2_v2: host_v2,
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
                device_key: format!("ed25519:neg-client-{idx}"),
                hostname: format!("neg-client-{idx}"),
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
                rcp2_v2: client_v2,
                tcp_punch: false,
                power_control_capable: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut client).await.unwrap().unwrap(),
            SignalMsg::Registered { .. }
        ));

        write_signal_frame(
            &mut client,
            &SignalMsg::ConnectRequest {
                target_id: host_id,
                session_id: Some(format!("sess-neg-{idx}")),
                lan_addrs: vec![],
                nonce: Some(format!("nonce{idx}")),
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

        let c_msg = read_signal_frame(&mut client).await.unwrap().unwrap();
        let h_msg = read_signal_frame(&mut host).await.unwrap().unwrap();

        match (&c_msg, &h_msg) {
            (
                SignalMsg::PunchCoord {
                    punch_secret: cs, ..
                },
                SignalMsg::PunchCoord {
                    punch_secret: hs, ..
                },
            ) => {
                if client_v2 && host_v2 {
                    let cs = cs
                        .as_ref()
                        .expect("both rcp2_v2=true must yield punch_secret");
                    let hs = hs
                        .as_ref()
                        .expect("both rcp2_v2=true must yield punch_secret");
                    assert_eq!(cs, hs);
                    assert_eq!(cs.len(), 32);
                    assert!(cs
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
                } else {
                    assert_eq!(
                        *cs, None,
                        "mixed/legacy ({client_v2}, {host_v2}) must not issue punch_secret to client"
                    );
                    assert_eq!(
                        *hs, None,
                        "mixed/legacy ({client_v2}, {host_v2}) must not issue punch_secret to host"
                    );
                    let c_json = serde_json::to_string(&c_msg).unwrap();
                    let h_json = serde_json::to_string(&h_msg).unwrap();
                    assert!(!c_json.contains("punch_secret"));
                    assert!(!h_json.contains("punch_secret"));
                }
            }
            other => panic!("expected PunchCoord pair, got {other:?}"),
        }

        drop(client);
        drop(host);
    }

    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn hardware_metadata_register_update_assist_and_status_broadcast() {
    use crate::ephemeral::MemoryEphemeralStore;
    use crate::store::MemoryDeviceStore;

    // Legacy Register/DeviceStatusChanged frames without hardware fields deserialize cleanly,
    // and empty/zero hardware fields are omitted on DeviceStatusChanged serialization.
    let legacy_reg: SignalMsg = serde_json::from_str(
        r#"{"type":"register","device_key":"dk-hw-legacy","cpu_model":null,"total_memory_mb":null}"#,
    )
    .unwrap();
    assert!(matches!(
        legacy_reg,
        SignalMsg::Register {
            cpu_model,
            mac_address,
            total_memory_mb: 0,
            os_version,
            gpu_model,
            ..
        } if cpu_model.is_empty() && mac_address.is_empty() && os_version.is_empty() && gpu_model.is_empty()
    ));

    let empty_status_json = serde_json::to_string(&SignalMsg::DeviceStatusChanged {
        device_id: "123456789".into(),
        online: true,
        hostname: "host".into(),
        alias: String::new(),
        os: "macos".into(),
        app_version: String::new(),
        arch: String::new(),
        cpu_model: String::new(),
        mac_address: String::new(),
        total_memory_mb: 0,
        os_version: String::new(),
        gpu_model: String::new(),
        allow_remote_assist: false,
        allow_remote_control: true,
        wol_capable: false,
        power_control_capable: false,
    })
    .unwrap();
    assert!(!empty_status_json.contains("cpu_model"));
    assert!(!empty_status_json.contains("mac_address"));
    assert!(!empty_status_json.contains("total_memory_mb"));
    assert!(!empty_status_json.contains("os_version"));
    assert!(!empty_status_json.contains("gpu_model"));

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral,
        auth_authority.clone(),
        SignalConfig::default(),
    ));

    let (_uid, token) =
        create_test_authed_user(&store, &auth_authority, "hw-sig@example.com").await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // Peer 1 connects first to receive DeviceStatusChanged broadcasts for Peer 2.
    let mut peer1 = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut peer1,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:hw-peer1".into(),
            hostname: "viewer".into(),
            os: "macos".into(),
            app_version: "0.2.0".into(),
            arch: "arm64".into(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec![],
            access_token: Some(token.clone()),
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
        read_signal_frame(&mut peer1).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));

    // Peer 2 registers with full hardware metadata.
    let mut peer2 = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut peer2,
        &SignalMsg::Register {
            device_id: None,
            device_key: "ed25519:hw-peer2".into(),
            hostname: "studio-host".into(),
            os: "macos".into(),
            app_version: "0.2.0".into(),
            arch: "arm64".into(),
            cpu_model: "Apple M3 Max".into(),
            mac_address: "AA-BB-CC-DD-EE-02".into(),
            total_memory_mb: 65536,
            os_version: "macOS 15.1".into(),
            gpu_model: "Apple M3 Max".into(),
            device_group: String::new(),
            lan_addrs: vec![],
            access_token: Some(token),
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
    let peer2_id = match read_signal_frame(&mut peer2).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered for peer2, got {other:?}"),
    };

    // Peer 1 receives DeviceStatusChanged with hardware metadata.
    match read_signal_frame(&mut peer1).await.unwrap().unwrap() {
        SignalMsg::DeviceStatusChanged {
            device_id,
            online,
            cpu_model,
            mac_address,
            total_memory_mb,
            os_version,
            gpu_model,
            ..
        } => {
            assert_eq!(device_id, peer2_id);
            assert!(online);
            assert_eq!(cpu_model, "Apple M3 Max");
            assert_eq!(mac_address, "aa:bb:cc:dd:ee:02");
            assert_eq!(total_memory_mb, 65536);
            assert_eq!(os_version, "macOS 15.1");
            assert_eq!(gpu_model, "Apple M3 Max");
        }
        other => panic!("expected DeviceStatusChanged on peer1, got {other:?}"),
    }

    // Peer 2 sends incremental hardware update via UpdateAssistState.
    write_signal_frame(
        &mut peer2,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: Some(131072),
            os_version: Some("macOS 15.2".into()),
            gpu_model: None,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();

    match read_signal_frame(&mut peer1).await.unwrap().unwrap() {
        SignalMsg::DeviceStatusChanged {
            device_id,
            cpu_model,
            mac_address,
            total_memory_mb,
            os_version,
            gpu_model,
            ..
        } => {
            assert_eq!(device_id, peer2_id);
            assert_eq!(cpu_model, "Apple M3 Max");
            assert_eq!(mac_address, "aa:bb:cc:dd:ee:02");
            assert_eq!(total_memory_mb, 131072);
            assert_eq!(os_version, "macOS 15.2");
            assert_eq!(gpu_model, "Apple M3 Max");
        }
        other => panic!("expected updated DeviceStatusChanged on peer1, got {other:?}"),
    }

    // Invalid oversized cpu_model in UpdateAssistState returns invalid_input without kicking peer2.
    write_signal_frame(
        &mut peer2,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            cpu_model: Some("x".repeat(MAX_CPU_MODEL_LEN + 1)),
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut peer2).await.unwrap().unwrap(),
        SignalMsg::Error { code, .. } if code == "invalid_input"
    ));

    let stored = store.get_by_id(&peer2_id).await.unwrap().unwrap();
    assert_eq!(stored.cpu_model, "Apple M3 Max");
    assert_eq!(stored.mac_address, "aa:bb:cc:dd:ee:02");
    assert_eq!(stored.total_memory_mb, 131072);
    assert_eq!(stored.os_version, "macOS 15.2");
    assert_eq!(stored.gpu_model, "Apple M3 Max");

    drop(peer1);
    drop(peer2);
    hub.shutdown_all().await;
    let _ = server_task.await;
}
