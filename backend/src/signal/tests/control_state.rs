use crate::ephemeral::EphemeralStore;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::auth::AuthAuthority;
use crate::ephemeral::MemoryEphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::signal::state::PeerCancel;
use crate::signal::*;
use crate::store::MemoryDeviceStore;

use super::{
    create_test_authed_user, register_authed_peer_helper, register_peer_helper, GatedEphemeralStore,
};

#[tokio::test]
async fn control_state_report_validation_and_backward_compatible_serde() {
    let legacy_conn: SignalMsg =
        serde_json::from_str(r#"{"type":"connect_request","target_id":"987654321"}"#).unwrap();
    assert!(matches!(
        legacy_conn,
        SignalMsg::ConnectRequest {
            takeover: false,
            ..
        }
    ));

    let legacy_relay: SignalMsg =
        serde_json::from_str(r#"{"type":"relay_alloc","target_id":"987654321"}"#).unwrap();
    assert!(matches!(
        legacy_relay,
        SignalMsg::RelayAlloc {
            takeover: false,
            ..
        }
    ));

    let legacy_punch: SignalMsg = serde_json::from_str(
        r#"{"type":"punch_coord","session_id":"s1","role":"client","peer_id":"987654321","peer_lan_addrs":[],"nonce":"n1","relay_token":"t1","relay_addr":"127.0.0.1:21117"}"#,
    )
    .unwrap();
    assert!(matches!(
        legacy_punch,
        SignalMsg::PunchCoord {
            takeover: false,
            peer_hostname: None,
            peer_os: None,
            ..
        }
    ));
    let punch_json = serde_json::to_string(&legacy_punch).unwrap();
    assert!(!punch_json.contains("peer_hostname"));
    assert!(!punch_json.contains("peer_os"));

    let legacy_ready: SignalMsg = serde_json::from_str(
        r#"{"type":"relay_ready","session_id":"s1","role":"host","peer_id":"123456789","relay_token":"t1","relay_addr":"127.0.0.1:21117","expires_in_sec":60}"#,
    )
    .unwrap();
    assert!(matches!(
        legacy_ready,
        SignalMsg::RelayReady {
            takeover: false,
            peer_hostname: None,
            peer_os: None,
            ..
        }
    ));
    let ready_json = serde_json::to_string(&legacy_ready).unwrap();
    assert!(!ready_json.contains("peer_hostname"));
    assert!(!ready_json.contains("peer_os"));

    let summary_min: ActiveControllerSummary =
        serde_json::from_str(r#"{"session_id":"sess-min"}"#).unwrap();
    assert_eq!(summary_min.session_id, "sess-min");
    assert_eq!(summary_min.controller_device_id, "");
    assert!(!summary_min.is_owner);
    assert_eq!(summary_min.connected_at_ms, 0);

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(store, ephemeral, SignalConfig::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut host, host_id) = register_peer_helper(addr, "ed25519:ctrl-val-host", vec![]).await;

    // Empty session_id is rejected without mutating active_controllers.
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![ActiveControllerSummary {
                session_id: String::new(),
                controller_device_id: "111222333".into(),
                controller_device_name: "ctrl".into(),
                controller_os: "macos".into(),
                is_owner: true,
                mode: "remote_control".into(),
                connected_at_ms: 1_700_000_000_000,
            }],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::INVALID_PAYLOAD
    ));
    assert!(hub.peer_active_controllers(&host_id).is_empty());

    // Exceeding MAX_ACTIVE_CONTROLLERS is rejected.
    let too_many: Vec<ActiveControllerSummary> = (0..=MAX_ACTIVE_CONTROLLERS)
        .map(|i| ActiveControllerSummary {
            session_id: format!("sess-{i}"),
            controller_device_id: String::new(),
            controller_device_name: String::new(),
            controller_os: String::new(),
            is_owner: false,
            mode: String::new(),
            connected_at_ms: 0,
        })
        .collect();
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: too_many,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::INVALID_PAYLOAD
    ));
    assert!(hub.peer_active_controllers(&host_id).is_empty());

    drop(host);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn control_state_report_broadcasts_and_clears_on_disconnect_kick_and_replace() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-ctrl-state@example.com").await;
    let (_bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-ctrl-state@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral,
        auth_authority,
        SignalConfig::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut watcher, _watcher_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-watcher",
        "watcher-mac",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut host, host_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    let (mut stranger, _stranger_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-stranger",
        "stranger-pc",
        "windows",
        Some(&bob_token),
        None,
        None,
    )
    .await;

    // Drain initial DeviceStatusChanged(online=true) for host on watcher.
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &host_id
    ));

    let summary = ActiveControllerSummary {
        session_id: "sess-sync-1".into(),
        controller_device_id: "555666777".into(),
        controller_device_name: "Alice iPad".into(),
        controller_os: "ios".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_000,
    };
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary.clone()],
        },
    )
    .await
    .unwrap();

    match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
        SignalMsg::DeviceControlStateChanged {
            device_id,
            active_controllers,
        } => {
            assert_eq!(device_id, host_id);
            assert_eq!(active_controllers, vec![summary.clone()]);
        }
        other => panic!("expected DeviceControlStateChanged on watcher, got {other:?}"),
    }
    assert_eq!(hub.peer_active_controllers(&host_id), vec![summary.clone()]);

    // Cross-account stranger must NOT receive DeviceControlStateChanged.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), read_signal_frame(&mut stranger))
            .await
            .is_err(),
        "cross-account stranger must not receive DeviceControlStateChanged"
    );

    // 1. Disconnecting host clears active_controllers and broadcasts empty list!
    drop(host);
    let mut saw_cleared = false;
    for _ in 0..2 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                assert!(active_controllers.is_empty());
                saw_cleared = true;
            }
            SignalMsg::DeviceStatusChanged {
                device_id,
                online: false,
                ..
            } if device_id == host_id => {}
            other => panic!("unexpected frame on watcher after host disconnect: {other:?}"),
        }
    }
    assert!(
        saw_cleared,
        "watcher must receive cleared DeviceControlStateChanged on disconnect"
    );
    assert!(hub.peer_active_controllers(&host_id).is_empty());

    // 2. Reconnect host, report active controller, then kick_device -> clears & broadcasts [].
    let (mut host2, host_id2) = register_authed_peer_helper(
        addr,
        "dk-ctrl-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    assert_eq!(host_id2, host_id);
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &host_id
    ));
    write_signal_frame(
        &mut host2,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary.clone()],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { ref device_id, ref active_controllers }
            if device_id == &host_id && active_controllers.len() == 1
    ));
    assert!(hub.kick_device(&host_id, err_code::DEVICE_UNBOUND).await);
    let mut saw_kick_clear = false;
    for _ in 0..2 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                assert!(active_controllers.is_empty());
                saw_kick_clear = true;
            }
            SignalMsg::DeviceStatusChanged {
                device_id,
                online: false,
                ..
            } if device_id == host_id => {}
            other => panic!("unexpected frame after kick_device: {other:?}"),
        }
    }
    assert!(saw_kick_clear);

    // 3. Replacing an active host connection also clears active_controllers and broadcasts [].
    let (mut host3, _) = register_authed_peer_helper(
        addr,
        "dk-ctrl-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &host_id
    ));
    write_signal_frame(
        &mut host3,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { ref device_id, ref active_controllers }
            if device_id == &host_id && active_controllers.len() == 1
    ));
    let (host4, _) = register_authed_peer_helper(
        addr,
        "dk-ctrl-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    let mut saw_replace_clear = false;
    for _ in 0..2 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                assert!(active_controllers.is_empty());
                saw_replace_clear = true;
            }
            SignalMsg::DeviceStatusChanged {
                device_id,
                online: true,
                ..
            } if device_id == host_id => {}
            other => panic!("unexpected frame on watcher after replacement: {other:?}"),
        }
    }
    assert!(saw_replace_clear);
    assert!(hub.peer_active_controllers(&host_id).is_empty());

    drop(host2);
    drop(host3);
    drop(host4);
    drop(watcher);
    drop(stranger);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn kick_and_replace_during_inflight_control_state_report_is_serialized() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(GatedEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-ctrl-race@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral.clone(),
        auth_authority,
        SignalConfig::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut watcher, _watcher_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-race-watcher",
        "watcher-mac",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut host, host_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-race-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &host_id
    ));

    let summary = ActiveControllerSummary {
        session_id: "sess-race-1".into(),
        controller_device_id: "555666777".into(),
        controller_device_name: "Alice iPad".into(),
        controller_os: "ios".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_000,
    };

    // Sub-case A: kick_device arrives while ControlStateReport's `set_online` is suspended.
    // The stripe lock must serialize kick_device behind `set_online` AND the broadcast of
    // `[summary]` so ephemeral stays offline and watcher observes `[summary]` before `[]`.
    ephemeral.enable_gate(true);
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary.clone()],
        },
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(2), ephemeral.entered.notified())
        .await
        .expect("control_state_report must enter set_online");

    let kick_task = tokio::spawn({
        let hub = hub.clone();
        let id = host_id.clone();
        async move {
            hub.kick_device(&id, "kick_during_control_state_report")
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    ephemeral.release.notify_one();

    assert!(tokio::time::timeout(Duration::from_secs(2), kick_task)
        .await
        .expect("kick_device must complete after control_state_report releases stripe lock")
        .unwrap());
    assert!(!hub.is_peer_connected(&host_id));
    assert!(
        !ephemeral.is_online(&host_id).await.unwrap(),
        "device must not remain falsely online after kick during ControlStateReport"
    );

    let mut control_state_events = Vec::new();
    let mut saw_offline = false;
    for _ in 0..3 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                control_state_events.push(active_controllers);
            }
            SignalMsg::DeviceStatusChanged {
                device_id,
                online: false,
                ..
            } if device_id == host_id => {
                saw_offline = true;
            }
            other => panic!("unexpected frame on watcher during kick race: {other:?}"),
        }
    }
    assert!(saw_offline);
    assert_eq!(
        control_state_events,
        vec![vec![summary.clone()], Vec::new()],
        "watcher must observe non-empty control state strictly before cleared []"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_signal_frame(&mut watcher))
            .await
            .is_err(),
        "no stale trailing DeviceControlStateChanged should arrive after kick"
    );

    // Sub-case B: replacement Register arrives while ControlStateReport's `set_online` is suspended.
    let (mut host2, host_id2) = register_authed_peer_helper(
        addr,
        "dk-ctrl-race-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    assert_eq!(host_id2, host_id);
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &host_id
    ));

    ephemeral.enable_gate(true);
    write_signal_frame(
        &mut host2,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary.clone()],
        },
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(2), ephemeral.entered.notified())
        .await
        .expect("second control_state_report must enter set_online");

    let replace_task = tokio::spawn({
        let token = alice_token.clone();
        async move {
            register_authed_peer_helper(
                addr,
                "dk-ctrl-race-host",
                "host-mac",
                "macos",
                Some(&token),
                Some(true),
                Some(true),
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    ephemeral.release.notify_one();

    let (host3, host_id3) = tokio::time::timeout(Duration::from_secs(2), replace_task)
        .await
        .expect(
            "replacement register must complete after control_state_report releases stripe lock",
        )
        .unwrap();
    assert_eq!(host_id3, host_id);
    assert!(hub.peer_active_controllers(&host_id).is_empty());
    assert!(ephemeral.is_online(&host_id).await.unwrap());

    let mut replace_events = Vec::new();
    let mut saw_online_again = false;
    for _ in 0..3 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                replace_events.push(active_controllers);
            }
            SignalMsg::DeviceStatusChanged {
                device_id,
                online: true,
                ..
            } if device_id == host_id => {
                saw_online_again = true;
            }
            other => panic!("unexpected frame on watcher during replace race: {other:?}"),
        }
    }
    assert!(saw_online_again);
    assert_eq!(
        replace_events,
        vec![vec![summary.clone()], Vec::new()],
        "watcher must observe non-empty control state strictly before replacement cleared []"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_signal_frame(&mut watcher))
            .await
            .is_err(),
        "no stale trailing DeviceControlStateChanged should arrive after replacement"
    );

    // Sub-case C: a stale connection invoking handle_control_state_report after kick is a no-op.
    assert!(
        hub.kick_device(&host_id, "cleanup_before_stale_report")
            .await
    );
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: false, .. } if device_id == &host_id
    ));
    let (stale_tx, _stale_rx) = mpsc::channel(4);
    let stale_cancel = PeerCancel::new();
    hub.handle_control_state_report(&host_id, 999_999, &stale_cancel, &stale_tx, vec![summary])
        .await;
    assert!(!ephemeral.is_online(&host_id).await.unwrap());
    assert!(hub.peer_active_controllers(&host_id).is_empty());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_signal_frame(&mut watcher))
            .await
            .is_err(),
        "stale connection control_state_report must not broadcast"
    );

    drop(host);
    drop(host2);
    drop(host3);
    drop(watcher);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_control_state_report_after_kick_disconnect_and_replace_is_serialized() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(GatedEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-ctrl-rev-race@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral.clone(),
        auth_authority,
        SignalConfig::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut watcher, _watcher_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-rev-watcher",
        "watcher-mac",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut host1, host_id) = register_authed_peer_helper(
        addr,
        "dk-ctrl-rev-host",
        "host-mac",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &host_id
    ));

    let summary_old = ActiveControllerSummary {
        session_id: "sess-old".into(),
        controller_device_id: "111222333".into(),
        controller_device_name: "Old iPad".into(),
        controller_os: "ios".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_000,
    };
    let summary_new_1 = ActiveControllerSummary {
        session_id: "sess-new-1".into(),
        controller_device_id: "444555666".into(),
        controller_device_name: "New Mac 1".into(),
        controller_os: "macos".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_100,
    };
    let summary_new_2 = ActiveControllerSummary {
        session_id: "sess-new-2".into(),
        controller_device_id: "777888999".into(),
        controller_device_name: "New Mac 2".into(),
        controller_os: "macos".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_200,
    };
    let summary_new_3 = ActiveControllerSummary {
        session_id: "sess-new-3".into(),
        controller_device_id: "101112131".into(),
        controller_device_name: "New Mac 3".into(),
        controller_os: "macos".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_300,
    };

    // 1. Kick -> concurrent Register -> immediate ControlStateReport([summary_new_1])
    write_signal_frame(
        &mut host1,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary_old.clone()],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { ref device_id, ref active_controllers }
            if device_id == &host_id && active_controllers == &vec![summary_old.clone()]
    ));

    ephemeral.enable_remove_gate(true);
    let kick_task = tokio::spawn({
        let hub = hub.clone();
        let id = host_id.clone();
        async move { hub.kick_device(&id, "kick_before_reconnect").await }
    });
    tokio::time::timeout(Duration::from_secs(2), ephemeral.remove_entered.notified())
        .await
        .expect("kick_device must enter remove_online");

    let reconnect_task = tokio::spawn({
        let token = alice_token.clone();
        async move {
            register_authed_peer_helper(
                addr,
                "dk-ctrl-rev-host",
                "host-mac",
                "macos",
                Some(&token),
                Some(true),
                Some(true),
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    ephemeral.remove_release.notify_one();

    assert!(tokio::time::timeout(Duration::from_secs(2), kick_task)
        .await
        .unwrap()
        .unwrap());
    let (mut host2, host_id2) = tokio::time::timeout(Duration::from_secs(2), reconnect_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(host_id2, host_id);

    write_signal_frame(
        &mut host2,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary_new_1.clone()],
        },
    )
    .await
    .unwrap();

    let mut events_after_kick = Vec::new();
    for _ in 0..4 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                events_after_kick.push(active_controllers);
            }
            SignalMsg::DeviceStatusChanged { device_id, .. } if device_id == host_id => {}
            other => panic!("unexpected frame after kick reconnect: {other:?}"),
        }
    }
    assert_eq!(
        events_after_kick,
        vec![Vec::new(), vec![summary_new_1.clone()]],
        "kick [] broadcast must strictly precede new connection's ControlStateReport broadcast"
    );
    assert_eq!(
        hub.peer_active_controllers(&host_id),
        vec![summary_new_1.clone()]
    );

    // 2. Disconnect cleanup -> concurrent Register -> immediate ControlStateReport([summary_new_2])
    ephemeral.enable_remove_gate(true);
    drop(host1);
    drop(host2);
    tokio::time::timeout(Duration::from_secs(2), ephemeral.remove_entered.notified())
        .await
        .expect("disconnect cleanup must enter remove_online");

    let reconnect_task_2 = tokio::spawn({
        let token = alice_token.clone();
        async move {
            register_authed_peer_helper(
                addr,
                "dk-ctrl-rev-host",
                "host-mac",
                "macos",
                Some(&token),
                Some(true),
                Some(true),
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    ephemeral.remove_release.notify_one();

    let (mut host3, host_id3) = tokio::time::timeout(Duration::from_secs(2), reconnect_task_2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(host_id3, host_id);

    write_signal_frame(
        &mut host3,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary_new_2.clone()],
        },
    )
    .await
    .unwrap();

    let mut events_after_disconnect = Vec::new();
    for _ in 0..4 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                events_after_disconnect.push(active_controllers);
            }
            SignalMsg::DeviceStatusChanged { device_id, .. } if device_id == host_id => {}
            other => panic!("unexpected frame after disconnect reconnect: {other:?}"),
        }
    }
    assert_eq!(
        events_after_disconnect,
        vec![Vec::new(), vec![summary_new_2.clone()]],
        "disconnect [] broadcast must strictly precede new connection's ControlStateReport broadcast"
    );
    assert_eq!(
        hub.peer_active_controllers(&host_id),
        vec![summary_new_2.clone()]
    );

    // 3. handle_register replacement -> immediate ControlStateReport([summary_new_3])
    ephemeral.enable_gate(true);
    let replace_task = tokio::spawn({
        let token = alice_token.clone();
        async move {
            register_authed_peer_helper(
                addr,
                "dk-ctrl-rev-host",
                "host-mac",
                "macos",
                Some(&token),
                Some(true),
                Some(true),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), ephemeral.entered.notified())
        .await
        .expect("replacement register must enter set_online");
    ephemeral.release.notify_one();

    let (mut host4, host_id4) = tokio::time::timeout(Duration::from_secs(2), replace_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(host_id4, host_id);

    write_signal_frame(
        &mut host4,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![summary_new_3.clone()],
        },
    )
    .await
    .unwrap();

    let mut events_after_replace = Vec::new();
    for _ in 0..3 {
        match read_signal_frame(&mut watcher).await.unwrap().unwrap() {
            SignalMsg::DeviceControlStateChanged {
                device_id,
                active_controllers,
            } if device_id == host_id => {
                events_after_replace.push(active_controllers);
            }
            SignalMsg::DeviceStatusChanged { device_id, .. } if device_id == host_id => {}
            other => panic!("unexpected frame after replace report: {other:?}"),
        }
    }
    assert_eq!(
        events_after_replace,
        vec![Vec::new(), vec![summary_new_3.clone()]],
        "replacement [] broadcast must strictly precede new connection's ControlStateReport broadcast"
    );
    assert_eq!(hub.peer_active_controllers(&host_id), vec![summary_new_3]);

    drop(host3);
    drop(host4);
    drop(watcher);
    hub.shutdown_all().await;
    let _ = server_task.await;
}
