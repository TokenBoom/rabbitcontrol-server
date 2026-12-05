use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use crate::auth::AuthAuthority;
use crate::ephemeral::MemoryEphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::signal::*;
use crate::store::MemoryDeviceStore;

use super::{create_test_authed_user, register_authed_peer_helper};

#[tokio::test]
async fn force_disconnect_request_auth_and_forwarding() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-fd@example.com").await;
    let (_bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-fd@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral,
        auth_authority,
        SignalConfig {
            require_auth: false,
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut anon, _) =
        register_authed_peer_helper(addr, "dk-fd-anon", "anon", "macos", None, None, None).await;
    let (mut alice_host, alice_host_id) = register_authed_peer_helper(
        addr,
        "dk-fd-alice-host",
        "alice-host",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    let (mut alice_req, alice_req_id) = register_authed_peer_helper(
        addr,
        "dk-fd-alice-req",
        "alice-req",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut bob_stranger, _) = register_authed_peer_helper(
        addr,
        "dk-fd-bob",
        "bob-pc",
        "windows",
        Some(&bob_token),
        None,
        None,
    )
    .await;
    // Drain DeviceStatusChanged on alice_host.
    let _ = read_signal_frame(&mut alice_host).await.unwrap().unwrap();

    // 1. Unauthenticated caller -> unauthorized.
    write_signal_frame(
        &mut anon,
        &SignalMsg::ForceDisconnectRequest {
            target_id: alice_host_id.clone(),
            controller_device_id: None,
            session_id: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut anon).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::UNAUTHORIZED
    ));

    // 2. Cross-account caller -> forbidden (never kicks across accounts!).
    write_signal_frame(
        &mut bob_stranger,
        &SignalMsg::ForceDisconnectRequest {
            target_id: alice_host_id.clone(),
            controller_device_id: Some("111222333".into()),
            session_id: Some("sess-x".into()),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut bob_stranger).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::FORBIDDEN
    ));
    assert!(
        tokio::time::timeout(
            Duration::from_millis(80),
            read_signal_frame(&mut alice_host)
        )
        .await
        .is_err(),
        "cross-account ForceDisconnectRequest must not reach target host"
    );

    // 3. Unknown target -> peer_not_found.
    write_signal_frame(
        &mut alice_req,
        &SignalMsg::ForceDisconnectRequest {
            target_id: "999999999".into(),
            controller_device_id: None,
            session_id: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_req).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::PEER_NOT_FOUND
    ));

    // 4. Same-account caller -> forwards ForceDisconnect to target host!
    write_signal_frame(
        &mut alice_req,
        &SignalMsg::ForceDisconnectRequest {
            target_id: alice_host_id.clone(),
            controller_device_id: Some("222333444".into()),
            session_id: Some("sess-kick-1".into()),
        },
    )
    .await
    .unwrap();
    match read_signal_frame(&mut alice_host).await.unwrap().unwrap() {
        SignalMsg::ForceDisconnect {
            requester_device_id,
            controller_device_id,
            session_id,
        } => {
            assert_eq!(requester_device_id, alice_req_id);
            assert_eq!(controller_device_id.as_deref(), Some("222333444"));
            assert_eq!(session_id.as_deref(), Some("sess-kick-1"));
        }
        other => panic!("expected ForceDisconnect on alice_host, got {other:?}"),
    }

    // 5. Offline same-account target -> peer_offline.
    drop(alice_host);
    assert!(matches!(
        read_signal_frame(&mut alice_req).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { ref device_id, online: false, .. } if device_id == &alice_host_id
    ));
    write_signal_frame(
        &mut alice_req,
        &SignalMsg::ForceDisconnectRequest {
            target_id: alice_host_id,
            controller_device_id: None,
            session_id: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_req).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::PEER_OFFLINE
    ));

    drop(anon);
    drop(alice_req);
    drop(bob_stranger);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn connect_request_and_relay_alloc_target_in_session_and_takeover_boundaries() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-takeover@example.com").await;
    let (_bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-takeover@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store,
        ephemeral.clone(),
        auth_authority,
        SignalConfig::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let (mut host, host_id) = register_authed_peer_helper(
        addr,
        "dk-tk-host",
        "host-studio",
        "macos",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    let (mut owner1, owner1_id) = register_authed_peer_helper(
        addr,
        "dk-tk-owner1",
        "owner1-mac",
        "macos",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut owner2, _owner2_id) = register_authed_peer_helper(
        addr,
        "dk-tk-owner2",
        "owner2-win",
        "windows",
        Some(&alice_token),
        None,
        None,
    )
    .await;
    let (mut guest, _guest_id) = register_authed_peer_helper(
        addr,
        "dk-tk-guest",
        "guest-linux",
        "linux",
        Some(&bob_token),
        None,
        None,
    )
    .await;

    // Drain initial DeviceStatusChanged frames on host.
    for _ in 0..2 {
        let _ = read_signal_frame(&mut host).await.unwrap().unwrap();
    }
    // Drain DeviceStatusChanged frames on owner1 & owner2.
    let _ = read_signal_frame(&mut owner1).await.unwrap().unwrap();

    // Host reports owner1 is actively controlling it.
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![ActiveControllerSummary {
                session_id: "active-sess-1".into(),
                controller_device_id: owner1_id.clone(),
                controller_device_name: "owner1-mac".into(),
                controller_os: "macos".into(),
                is_owner: true,
                mode: "remote_control".into(),
                connected_at_ms: 1_763_800_000_000,
            }],
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut owner1).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { .. }
    ));
    assert!(matches!(
        read_signal_frame(&mut owner2).await.unwrap().unwrap(),
        SignalMsg::DeviceControlStateChanged { .. }
    ));

    // A & B: owner2 with takeover=false -> TARGET_IN_SESSION on ConnectRequest & RelayAlloc!
    write_signal_frame(
        &mut owner2,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("tk-denied-1".into()),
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
        read_signal_frame(&mut owner2).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::TARGET_IN_SESSION
    ));
    write_signal_frame(
        &mut owner2,
        &SignalMsg::RelayAlloc {
            target_id: host_id.clone(),
            session_id: Some("tk-denied-relay-1".into()),
            takeover: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut owner2).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::TARGET_IN_SESSION
    ));
    assert_eq!(ephemeral.active_token_count(), 0);

    // C & D: owner1 (same controller_device_id!) with takeover=false -> ALLOWED (reconnect/route switch)!
    write_signal_frame(
        &mut owner1,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("same-ctrl-reconnect".into()),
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
        read_signal_frame(&mut owner1).await.unwrap().unwrap(),
        SignalMsg::PunchCoord {
            takeover: false,
            ..
        }
    ));
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::PunchCoord {
            takeover: false,
            peer_hostname: Some(ref h),
            peer_os: Some(ref o),
            ..
        } if h == "owner1-mac" && o == "macos"
    ));
    write_signal_frame(
        &mut owner1,
        &SignalMsg::RelayAlloc {
            target_id: host_id.clone(),
            session_id: Some("same-ctrl-relay".into()),
            takeover: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut owner1).await.unwrap().unwrap(),
        SignalMsg::RelayReady {
            takeover: false,
            ..
        }
    ));
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::RelayReady {
            takeover: false,
            ..
        }
    ));

    // E, F & G: cross-account guest MUST be rejected with TARGET_IN_SESSION even with takeover=true!
    let tokens_before_guest = ephemeral.active_token_count();
    for takeover in [false, true] {
        write_signal_frame(
            &mut guest,
            &SignalMsg::ConnectRequest {
                target_id: host_id.clone(),
                session_id: Some(format!("guest-blk-{takeover}")),
                lan_addrs: vec![],
                nonce: None,
                nat_type: None,
                nat_port_delta: None,
                nat_port_range: None,
                nat_filtering: None,
                takeover,
                connection_mode: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut guest).await.unwrap().unwrap(),
            SignalMsg::Error { ref code, .. } if code == err_code::TARGET_IN_SESSION
        ));
    }
    write_signal_frame(
        &mut guest,
        &SignalMsg::RelayAlloc {
            target_id: host_id.clone(),
            session_id: Some("guest-relay-takeover-blk".into()),
            takeover: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut guest).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::TARGET_IN_SESSION
    ));
    assert_eq!(ephemeral.active_token_count(), tokens_before_guest);

    // H & I: same-account owner2 with takeover=true -> ALLOWED and passes takeover=true + peer_hostname/peer_os!
    write_signal_frame(
        &mut owner2,
        &SignalMsg::ConnectRequest {
            target_id: host_id.clone(),
            session_id: Some("owner-tk-punch".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: true,
            connection_mode: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut owner2).await.unwrap().unwrap(),
        SignalMsg::PunchCoord {
            takeover: true,
            is_owner_connection: true,
            peer_hostname: Some(ref h),
            peer_os: Some(ref o),
            ..
        } if h == "host-studio" && o == "macos"
    ));
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::PunchCoord {
            takeover: true,
            is_owner_connection: true,
            peer_hostname: Some(ref h),
            peer_os: Some(ref o),
            ..
        } if h == "owner2-win" && o == "windows"
    ));

    write_signal_frame(
        &mut owner2,
        &SignalMsg::RelayAlloc {
            target_id: host_id.clone(),
            session_id: Some("owner-tk-relay".into()),
            takeover: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut owner2).await.unwrap().unwrap(),
        SignalMsg::RelayReady {
            takeover: true,
            is_owner_connection: true,
            ..
        }
    ));
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::RelayReady {
            takeover: true,
            is_owner_connection: true,
            peer_hostname: Some(ref h),
            peer_os: Some(ref o),
            ..
        } if h == "owner2-win" && o == "windows"
    ));

    // J: When host has no active_controllers, guest passing takeover=true is allowed as a normal session
    // with takeover sanitized to false!
    write_signal_frame(
        &mut host,
        &SignalMsg::ControlStateReport {
            active_controllers: vec![],
        },
    )
    .await
    .unwrap();
    let _ = read_signal_frame(&mut owner1).await.unwrap().unwrap();
    let _ = read_signal_frame(&mut owner2).await.unwrap().unwrap();

    write_signal_frame(
        &mut guest,
        &SignalMsg::ConnectRequest {
            target_id: host_id,
            session_id: Some("guest-idle-sanitized".into()),
            lan_addrs: vec![],
            nonce: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            takeover: true,
            connection_mode: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut guest).await.unwrap().unwrap(),
        SignalMsg::PunchCoord {
            takeover: false,
            is_owner_connection: false,
            ..
        }
    ));
    assert!(matches!(
        read_signal_frame(&mut host).await.unwrap().unwrap(),
        SignalMsg::PunchCoord {
            takeover: false,
            is_owner_connection: false,
            peer_hostname: Some(ref h),
            peer_os: Some(ref o),
            ..
        } if h == "guest-linux" && o == "linux"
    ));

    drop(host);
    drop(owner1);
    drop(owner2);
    drop(guest);
    hub.shutdown_all().await;
    let _ = server_task.await;
}
