use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::auth::AuthAuthority;
use crate::ephemeral::MemoryEphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::relay::{encode_relay_handshake, RelayConfig, RelayServer, REPLY_ERR, ROLE_HOST};
use crate::signal::*;
use crate::store::MemoryDeviceStore;

use super::{create_test_authed_user, register_authed_peer_helper, register_peer_helper};

#[tokio::test]
async fn controller_kick_clears_immediately_while_reconnect_replace_and_transient_disconnect_preserve_session(
) {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-ctrl-cross@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral,
        auth_authority,
        SignalConfig {
            offline_controller_grace_ttl: Duration::from_millis(350),
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut watcher, _watcher_id) = register_authed_peer_helper(
        addr,
        "dk-s2-watcher",
        "watcher",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut host, host_id) = register_authed_peer_helper(
        addr,
        "dk-s2-host",
        "host",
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

    let (_ctrl1, ctrl_id) = register_authed_peer_helper(
        addr,
        "dk-s2-ctrl",
        "ctrl-laptop",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &ctrl_id
    ));

    let make_summary = |sid: &str| ActiveControllerSummary {
        session_id: sid.into(),
        controller_device_id: ctrl_id.clone(),
        controller_device_name: "ctrl-laptop".into(),
        controller_os: "macos".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_000,
    };

    // Host reports ctrl as active controller.
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![make_summary("sess-cross-1")],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { ref device_id, ref active_controllers }
            if device_id == &host_id && active_controllers.len() == 1
    ));

    // 1. Same-device signaling reconnect/replacement MUST NOT clear host's active_controllers!
    let (ctrl2, ctrl_id2) = register_authed_peer_helper(
        addr,
        "dk-s2-ctrl",
        "ctrl-laptop",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    assert_eq!(ctrl_id2, ctrl_id);
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &ctrl_id
    ));
    assert_eq!(hub.peer_active_controllers(&host_id).len(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(60), read_signal_frame(&mut watcher))
            .await
            .is_err(),
        "reconnect/replace must NOT broadcast a spurious DeviceControlStateChanged clear"
    );

    // 2. Normal signaling disconnect preserves host's active_controllers during grace TTL,
    //    then lazily prunes and broadcasts [] once offline_controller_grace_ttl elapses!
    drop(ctrl2);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut watcher))
            .await
            .expect("watcher should observe ctrl offline")
            .unwrap()
            .unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: false, .. } if device_id == &ctrl_id
    ));
    // Immediately after normal disconnect (within 350ms grace TTL): still preserved!
    assert_eq!(hub.peer_active_controllers(&host_id).len(), 1);

    // Once grace TTL elapses with no active relay: lazily pruned & broadcast!
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if hub.peer_active_controllers(&host_id).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("offline controller must be lazily pruned once grace TTL elapses");
    match tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut watcher))
        .await
        .expect("watcher should receive pruned DeviceControlStateChanged after grace TTL")
        .unwrap()
        .unwrap()
    {
        SignalMsg::DeviceControlStateChanged {
            device_id,
            active_controllers,
        } => {
            assert_eq!(device_id, host_id);
            assert!(active_controllers.is_empty());
        }
        other => panic!("unexpected frame after grace TTL prune: {other:?}"),
    }

    // 3. Controller reconnects, host reports again, then explicit kick_device clears IMMEDIATELY!
    let (_ctrl3, _) = register_authed_peer_helper(
        addr,
        "dk-s2-ctrl",
        "ctrl-laptop",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: true, .. } if device_id == &ctrl_id
    ));
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![make_summary("sess-cross-2")],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { ref device_id, ref active_controllers }
            if device_id == &host_id && active_controllers.len() == 1
    ));
    assert!(hub.kick_device(&ctrl_id, err_code::DEVICE_UNBOUND).await);
    let mut saw_kick_clear = false;
    for _ in 0..2 {
        match tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut watcher))
            .await
            .expect("watcher should receive immediate kick clear")
            .unwrap()
            .unwrap()
        {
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
            } if device_id == ctrl_id => {}
            other => panic!("unexpected frame after ctrl kick: {other:?}"),
        }
    }
    assert!(saw_kick_clear);
    assert!(hub.peer_active_controllers(&host_id).is_empty());

    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn online_controller_long_session_not_evicted_while_offline_ghost_pruned_after_grace_ttl() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-ttl-ctrl@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral,
        auth_authority,
        SignalConfig {
            offline_controller_grace_ttl: Duration::from_millis(350),
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut watcher, _) = register_authed_peer_helper(
        addr,
        "dk-ttl-watcher",
        "watcher",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut host, host_id) = register_authed_peer_helper(
        addr,
        "dk-ttl-host",
        "host",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    let (_online_ctrl, online_ctrl_id) = register_authed_peer_helper(
        addr,
        "dk-ttl-online-ctrl",
        "online-ctrl",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    // Drain 2 online notifications on watcher
    for _ in 0..2 {
        let _ = read_signal_frame(&mut watcher).await.unwrap().unwrap();
    }

    let online_entry = ActiveControllerSummary {
        session_id: "sess-long-live".into(),
        controller_device_id: online_ctrl_id.clone(),
        controller_device_name: "online-ctrl".into(),
        controller_os: "macos".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_000,
    };
    let ghost_entry = ActiveControllerSummary {
        session_id: "sess-ghost-offline".into(),
        controller_device_id: "999888777".into(), // Not online anywhere
        controller_device_name: "ghost".into(),
        controller_os: "linux".into(),
        is_owner: true,
        mode: "remote_control".into(),
        connected_at_ms: 1_763_800_000_000,
    };

    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![online_entry.clone(), ghost_entry.clone()],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut watcher).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { ref device_id, ref active_controllers }
            if device_id == &host_id && active_controllers.len() == 2
    ));

    // Within grace TTL: both entries remain visible.
    assert_eq!(hub.peer_active_controllers(&host_id).len(), 2);

    // Wait for offline_controller_grace_ttl (350ms) to elapse; online controller MUST NOT be
    // evicted while offline ghost MUST be lazily pruned and broadcast!
    let live = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let cur = hub.peer_active_controllers(&host_id);
            if cur.len() == 1 {
                break cur;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("offline ghost controller must be lazily pruned once grace TTL elapses");
    assert_eq!(live, vec![online_entry.clone()]);

    match tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut watcher))
        .await
        .expect("watcher must receive pruned DeviceControlStateChanged")
        .unwrap()
        .unwrap()
    {
        SignalMsg::DeviceControlStateChanged {
            device_id,
            active_controllers,
        } => {
            assert_eq!(device_id, host_id);
            assert_eq!(active_controllers, vec![online_entry]);
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn connect_request_p2p_only_skips_relay_token_and_fallback_timer() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let hub = Arc::new(SignalHub::new(
        store,
        ephemeral.clone(),
        SignalConfig::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut host, host_id) = register_peer_helper(addr, "dk-p2p-only-host", vec![]).await;
    let (mut client, _client_id) = register_peer_helper(addr, "dk-p2p-only-client", vec![]).await;

    assert_eq!(ephemeral.active_token_count(), 0);
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-p2p-only".into()),
            lan_addrs: vec![],
            nonce: Some("nonce-p2p".into()),
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: Some("p2p_only".into()),
        },
    )
    .await
    .unwrap();

    match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::PunchCoord {
            session_id,
            role,
            relay_token,
            relay_fallback_after_ms,
            ..
        } => {
            assert_eq!(session_id, "sess-p2p-only");
            assert_eq!(role, "host");
            assert!(relay_token.is_empty());
            assert_eq!(relay_fallback_after_ms, None);
        }
        other => panic!("expected host PunchCoord, got {other:?}"),
    }
    match read_signal_frame(&mut client).await.unwrap().unwrap() {
        SignalMsg::PunchCoord {
            session_id,
            role,
            relay_token,
            relay_fallback_after_ms,
            ..
        } => {
            assert_eq!(session_id, "sess-p2p-only");
            assert_eq!(role, "client");
            assert!(relay_token.is_empty());
            assert_eq!(relay_fallback_after_ms, None);
        }
        other => panic!("expected client PunchCoord, got {other:?}"),
    }

    // No relay token was allocated in EphemeralStore!
    assert_eq!(ephemeral.active_token_count(), 0);

    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn connect_cancel_kicks_pending_relay_and_forwards_to_host_and_blocks_cross_account() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-cancel@example.com").await;
    let (_bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-cancel@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority,
        SignalConfig::default(),
    ));
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig {
            pair_timeout: Duration::from_secs(10),
            ..RelayConfig::default()
        },
    ));
    hub.attach_relay_server(Arc::clone(&relay));

    let sig_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sig_addr = sig_listener.local_addr().unwrap();
    let sig_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(sig_listener));

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_task = tokio::spawn(relay.clone().serve_on_listener(relay_listener));

    let (mut host, host_id) = register_authed_peer_helper(
        sig_addr,
        "dk-cancel-host",
        "host",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    let (mut client, _client_id) = register_authed_peer_helper(
        sig_addr,
        "dk-cancel-client",
        "client",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut stranger, _stranger_id) = register_authed_peer_helper(
        sig_addr,
        "dk-cancel-stranger",
        "stranger",
        "windows",
        Some(&bob_token),
        None,
        None,
    )
    .await;
    // Drain client online event on host
    let _ = read_signal_frame(&mut host).await.unwrap().unwrap();

    // Initiate connection (auto mode allocates relay token)
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("sess-cancel-1".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: false,
            connection_mode: Some("auto".into()),
        },
    )
    .await
    .unwrap();

    let relay_token = match read_signal_frame(&mut host).await.unwrap().unwrap() {
        SignalMsg::PunchCoord { relay_token, .. } => relay_token,
        other => panic!("expected host PunchCoord, got {other:?}"),
    };
    assert!(!relay_token.is_empty());
    let _ = read_signal_frame(&mut client).await.unwrap().unwrap();

    // Host dials relay and enters `pending` waiting state.
    let mut relay_host_conn = TcpStream::connect(relay_addr).await.unwrap();
    relay_host_conn
        .write_all(&encode_relay_handshake(ROLE_HOST, &relay_token).unwrap())
        .await
        .unwrap();

    // Wait until relay registers the pending slot.
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().pending_handshakes == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("relay pending_handshakes should reach 1");

    // Cross-account stranger attempting ConnectCancel MUST be rejected with FORBIDDEN
    // and MUST NOT cancel the pending relay session or forward to host!
    write_signal_frame(
        &mut stranger,
        &SignalMsg::ConnectCancel {
            session_id: "sess-cancel-1".into(),
            target_id: Some(host_id.clone()),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut stranger).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::FORBIDDEN
    ));
    assert_eq!(relay.stats().pending_handshakes, 1);

    // Legitimate client sends ConnectCancel -> relay pending peer gets REPLY_ERR immediately
    // AND host receives SignalMsg::ConnectCancel!
    write_signal_frame(
        &mut client,
        &SignalMsg::ConnectCancel {
            session_id: "sess-cancel-1".into(),
            target_id: Some(host_id.clone()),
        },
    )
    .await
    .unwrap();

    let mut reply = [0u8; 1];
    tokio::time::timeout(
        Duration::from_secs(2),
        relay_host_conn.read_exact(&mut reply),
    )
    .await
    .expect("pending relay peer must be kicked immediately on ConnectCancel")
    .unwrap();
    assert_eq!(reply[0], REPLY_ERR);

    match tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut host))
        .await
        .expect("host must receive forwarded ConnectCancel")
        .unwrap()
        .unwrap()
    {
        SignalMsg::ConnectCancel {
            session_id,
            target_id,
        } => {
            assert_eq!(session_id, "sess-cancel-1");
            assert_eq!(target_id.as_deref(), Some(host_id.as_str()));
        }
        other => panic!("expected ConnectCancel on host, got {other:?}"),
    }

    hub.shutdown_all().await;
    relay.shutdown_all().await;
    let _ = sig_task.await;
    let _ = relay_task.await;
}
