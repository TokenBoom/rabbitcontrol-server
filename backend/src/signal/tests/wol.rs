use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::auth::AuthAuthority;
use crate::ephemeral::MemoryEphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::signal::state::{ActivePeer, PeerCancel};
use crate::signal::wol::{score_wol_relay_candidate, share_private_ipv4_slash24};
use crate::signal::*;
use crate::store::{DeviceStore, MemoryDeviceStore, RegisterInput};

use super::create_test_authed_user;

#[test]
fn wol_magic_packet_102b_format_and_broadcast_targets() {
    let pkt = build_wol_magic_packet("AA-BB-CC-DD-EE-FF").expect("valid unicast MAC");
    assert_eq!(pkt.len(), 102);
    assert_eq!(&pkt[0..6], &[0xFF; 6]);
    let expected_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    for i in 0..16 {
        let start = 6 + i * 6;
        assert_eq!(&pkt[start..start + 6], &expected_mac);
    }

    assert!(build_wol_magic_packet("00:00:00:00:00:00").is_none());
    assert!(build_wol_magic_packet("ff:ff:ff:ff:ff:ff").is_none());
    assert!(build_wol_magic_packet("01:00:5e:00:00:01").is_none());
    assert!(build_wol_magic_packet("not-a-mac").is_none());

    let targets = wol_broadcast_targets(&[
        "192.168.1.20:50000".into(),
        "192.168.1.44:50001".into(),
        "10.20.30.40".into(),
        "8.8.8.8:50000".into(),
        "127.0.0.1:50000".into(),
    ]);
    assert_eq!(
        targets,
        vec![
            "192.168.1.255:9".parse().unwrap(),
            "10.20.30.255:9".parse().unwrap(),
            "255.255.255.255:9".parse().unwrap(),
        ]
    );

    assert!(share_private_ipv4_slash24(
        &["192.168.50.10:50000".into()],
        &["192.168.50.99:40000".into()]
    ));
    assert!(!share_private_ipv4_slash24(
        &["192.168.50.10:50000".into()],
        &["192.168.51.10:50000".into()]
    ));
    assert!(!share_private_ipv4_slash24(
        &["8.8.8.1:50000".into()],
        &["8.8.8.2:50000".into()]
    ));

    // Legacy client frames without WoL fields deserialize cleanly.
    let legacy_reg: SignalMsg = serde_json::from_str(
        r#"{"type":"register","device_key":"dk-legacy","hostname":"old-host","os":"macos"}"#,
    )
    .unwrap();
    assert!(matches!(
        legacy_reg,
        SignalMsg::Register {
            mac_addr: None,
            wol_enabled: None,
            ..
        }
    ));
    let legacy_hb: SignalMsg =
        serde_json::from_str(r#"{"type":"heartbeat","lan_addrs":["192.168.1.2:50000"]}"#).unwrap();
    assert!(matches!(
        legacy_hb,
        SignalMsg::Heartbeat {
            mac_addr: None,
            wol_enabled: None,
            ..
        }
    ));

    // DeviceStatusChanged includes wol_capable and never exposes mac_addr.
    let status_json = serde_json::to_string(&SignalMsg::DeviceStatusChanged {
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
        wol_capable: true,
        power_control_capable: false,
    })
    .unwrap();
    assert!(status_json.contains("\"wol_capable\":true"));
    assert!(!status_json.contains("mac_addr"));
}

#[tokio::test]
async fn wol_signaling_auth_cross_account_disabled_online_and_rate_limit() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());

    let (_alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-wol@example.com").await;
    let (_bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-wol@example.com").await;

    // First verify unauthenticated peer (require_auth=false) is strictly rejected with unauthorized.
    let anon_cfg = SignalConfig {
        require_auth: false,
        ..SignalConfig::default()
    };
    let anon_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        anon_cfg,
    ));
    let anon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anon_addr = anon_listener.local_addr().unwrap();
    let anon_task = tokio::spawn(
        anon_hub
            .clone()
            .serve_tcp_signaling_on_listener(anon_listener),
    );

    let mut anon_stream = TcpStream::connect(anon_addr).await.unwrap();
    write_signal_frame(
        &mut anon_stream,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-anon-wol".into(),
            hostname: "anon".into(),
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
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut anon_stream).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));
    write_signal_frame(
        &mut anon_stream,
        &SignalMsg::WolRequest {
            request_id: Some("unauth-1".into()),
            target_device_id: "123456789".into(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut anon_stream).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if rid == "unauth-1" && method == WOL_METHOD_NONE && c == err_code::UNAUTHORIZED
    ));
    drop(anon_stream);
    anon_hub.shutdown_all().await;
    let _ = anon_task.await;

    // Authenticated hub for cross-account, wol_disabled, already_online, and 5s rate limit.
    assert_eq!(
        SignalConfig::default().wol_rate_limit_window,
        Duration::from_secs(5)
    );
    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let mut alice_caller = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-alice-caller".into(),
            hostname: "alice-laptop".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.1.10:50000".into()],
            access_token: Some(alice_token.clone()),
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
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));

    let mut alice_target = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut alice_target,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-alice-target".into(),
            hostname: "alice-studio".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.1.20:50000".into()],
            access_token: Some(alice_token.clone()),
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: Some("AA-BB-CC-DD-EE-FF".into()),
            wol_enabled: Some(false),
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
    let target_id = match read_signal_frame(&mut alice_target).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };
    // Consume DeviceStatusChanged pushed to alice_caller (wol_capable=false)
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged {
            ref device_id,
            wol_capable: false,
            ..
        } if device_id == &target_id
    ));

    let mut bob_caller = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut bob_caller,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-bob-caller".into(),
            hostname: "bob-laptop".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.1.30:50000".into()],
            access_token: Some(bob_token),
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
        read_signal_frame(&mut bob_caller).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));

    // 1. Cross-account attempt by Bob is rejected with forbidden (and does NOT consume Alice's rate limit).
    write_signal_frame(
        &mut bob_caller,
        &SignalMsg::WolRequest {
            request_id: Some("cross-1".into()),
            target_device_id: target_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut bob_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if rid == "cross-1" && method == WOL_METHOD_NONE && c == err_code::FORBIDDEN
    ));

    // 2. Non-existent target returns device_not_found; invalid ID returns invalid_input.
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("missing-1".into()),
            target_device_id: "999999999".into(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if method == WOL_METHOD_NONE && c == err_code::DEVICE_NOT_FOUND
    ));

    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("bad-id".into()),
            target_device_id: "abc".into(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if method == WOL_METHOD_NONE && c == err_code::INVALID_INPUT
    ));

    // 3. Target has wol_enabled = false -> returns wol_disabled.
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("dis-1".into()),
            target_device_id: target_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if method == WOL_METHOD_NONE && c == err_code::WOL_DISABLED
    ));

    // 4. Enable WoL via UpdateAssistState -> broadcast wol_capable=true to alice_caller.
    write_signal_frame(
        &mut alice_target,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: Some(true),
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
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged {
            ref device_id,
            wol_capable: true,
            ..
        } if device_id == &target_id
    ));

    // 5. Immediate request within 5s window -> rate_limited!
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("rl-1".into()),
            target_device_id: target_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if method == WOL_METHOD_NONE && c == err_code::RATE_LIMITED
    ));

    // Clear rate-limit bucket for target to deterministically verify already_online on same target.
    hub.wol_rate_limits.remove(&target_id);

    // 6. Target is online with wol_enabled = true -> returns already_online!
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("online-1".into()),
            target_device_id: target_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: true,
            ref method,
            code: None,
            ..
        } if rid == "online-1" && method == WOL_METHOD_ALREADY_ONLINE
    ));

    drop(alice_caller);
    drop(alice_target);
    drop(bob_caller);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn wol_signaling_lan_peer_relay_and_no_relay_peer() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());

    let (alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-relay@example.com").await;
    let (_bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-relay@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(), // allow_server_wol = false
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    // Create two offline target devices owned by Alice with distinct WAN IPs & private /24 LANs.
    let target_no_peer = store
        .register_or_get(RegisterInput {
            device_key: "dk-wol-offline-1".into(),
            hostname: "home-box-1".into(),
            os: "macos".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&target_no_peer.device_id, alice_id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &target_no_peer.device_id,
            Some(alice_id),
            Some("02:11:22:33:44:55"),
            Some(true),
            Some(&["192.168.50.20:50000".into()]),
            Some("203.0.113.50"),
        )
        .await
        .unwrap();

    let target_with_peer = store
        .register_or_get(RegisterInput {
            device_key: "dk-wol-offline-2".into(),
            hostname: "home-box-2".into(),
            os: "macos".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&target_with_peer.device_id, alice_id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &target_with_peer.device_id,
            Some(alice_id),
            Some("AA-BB-CC-DD-EE-FF"),
            Some(true),
            Some(&["192.168.60.20:50000".into()]),
            Some("203.0.113.60"),
        )
        .await
        .unwrap();

    // Connect Alice's caller (remote WAN/different subnet).
    let mut alice_caller = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-alice-mobile".into(),
            hostname: "alice-phone".into(),
            os: "ios".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["10.99.0.5:50000".into()],
            access_token: Some(alice_token.clone()),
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
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));

    // Connect Bob's peer on 192.168.50.0/24 (different account -> MUST NOT be chosen!).
    let mut bob_peer = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut bob_peer,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-bob-lan".into(),
            hostname: "bob-mini".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.50.99:50000".into()],
            access_token: Some(bob_token),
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
        read_signal_frame(&mut bob_peer).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));

    // Connect Alice's helper peer on 192.168.60.0/24 (matches target_with_peer, NOT target_no_peer).
    let mut alice_helper = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut alice_helper,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-alice-helper".into(),
            hostname: "alice-mini".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.60.88:50000".into()],
            access_token: Some(alice_token),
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
        read_signal_frame(&mut alice_helper).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));
    // Drain DeviceStatusChanged sent to alice_caller when alice_helper joined.
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::DeviceStatusChanged { .. }
    ));

    // Case 1: target_no_peer has no eligible same-account LAN peer -> wol_no_relay_peer!
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("nopeer-1".into()),
            target_device_id: target_no_peer.device_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if rid == "nopeer-1" && method == WOL_METHOD_NONE && c == err_code::WOL_NO_RELAY_PEER
    ));

    // Case 2: target_with_peer matches alice_helper on 192.168.60.0/24 -> WolRelay + WolAck(lan_peer)!
    write_signal_frame(
        &mut alice_caller,
        &SignalMsg::WolRequest {
            request_id: Some("relay-42".into()),
            target_device_id: target_with_peer.device_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut alice_caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ref target_device_id,
            ok: true,
            ref method,
            code: None,
            ..
        } if rid == "relay-42"
            && target_device_id == &target_with_peer.device_id
            && method == WOL_METHOD_LAN_PEER
    ));
    assert!(matches!(
        read_signal_frame(&mut alice_helper).await.unwrap().unwrap(),
        SignalMsg::WolRelay {
            ref request_id,
            ref target_device_id,
            ref mac_addr,
            ref target_lan_addrs,
        } if request_id == "relay-42"
            && target_device_id == &target_with_peer.device_id
            && mac_addr == "aa:bb:cc:dd:ee:ff"
            && target_lan_addrs == &vec!["192.168.60.20:50000".to_string()]
    ));

    drop(alice_caller);
    drop(alice_helper);
    drop(bob_peer);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[test]
fn wol_relay_scoring_rejects_cross_site_public_ip_overlap_and_prioritizes_same_public_ip() {
    let home_pub = "203.0.113.10";
    let home_lan = vec!["192.168.1.20:50000".to_string()];

    // 1. Different routable public IP (office) with identical 192.168.1.0/24 MUST be rejected (score = 0)!
    assert_eq!(
        score_wol_relay_candidate(
            home_pub,
            &home_lan,
            "198.51.100.77".parse().unwrap(),
            &["192.168.1.35:50000".into()],
        ),
        0,
        "cross-site peer with different public IP must never match on RFC1918 /24 overlap"
    );

    // 2. Same public IP AND same /24 -> highest priority (3).
    let score_both = score_wol_relay_candidate(
        home_pub,
        &home_lan,
        "203.0.113.10".parse().unwrap(),
        &["192.168.1.50:50000".into()],
    );
    // 3. Same public IP without /24 match -> priority 2 (strictly beats pure /24 fallback).
    let score_pub_only = score_wol_relay_candidate(
        home_pub,
        &home_lan,
        "203.0.113.10".parse().unwrap(),
        &["10.0.0.5:50000".into()],
    );
    // 4. Pure /24 fallback when either side is private/loopback or last_public_ip is empty -> priority 1.
    let score_lan_fallback_loopback = score_wol_relay_candidate(
        home_pub,
        &home_lan,
        "127.0.0.1".parse().unwrap(),
        &["192.168.1.99:50000".into()],
    );
    let score_lan_fallback_empty_pub = score_wol_relay_candidate(
        "",
        &home_lan,
        "198.51.100.77".parse().unwrap(),
        &["192.168.1.99:50000".into()],
    );
    let score_lan_fallback_private_server = score_wol_relay_candidate(
        "192.168.1.20",
        &home_lan,
        "192.168.1.50".parse().unwrap(),
        &["192.168.1.50:50000".into()],
    );

    assert_eq!(score_both, 3);
    assert_eq!(score_pub_only, 2);
    assert_eq!(score_lan_fallback_loopback, 1);
    assert_eq!(score_lan_fallback_empty_pub, 1);
    assert_eq!(score_lan_fallback_private_server, 1);
    assert!(score_both > score_pub_only);
    assert!(score_pub_only > score_lan_fallback_loopback);
}

#[tokio::test]
async fn wol_regressions_anon_heartbeat_protection_caller_rate_limit_and_empty_mac_update() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());

    let (alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-reg@example.com").await;

    // 1. Bound device with WoL state must NEVER be polluted by unauthenticated Heartbeat (require_auth=false).
    let bound_dev = store
        .register_or_get(RegisterInput {
            device_key: "dk-bound-victim".into(),
            hostname: "victim".into(),
            os: "macos".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&bound_dev.device_id, alice_id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &bound_dev.device_id,
            Some(alice_id),
            Some("aa:bb:cc:dd:ee:ff"),
            Some(true),
            Some(&["192.168.88.10:50000".into()]),
            Some("203.0.113.88"),
        )
        .await
        .unwrap();

    let anon_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig {
            require_auth: false,
            ..SignalConfig::default()
        },
    ));
    let anon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anon_addr = anon_listener.local_addr().unwrap();
    let anon_task = tokio::spawn(
        anon_hub
            .clone()
            .serve_tcp_signaling_on_listener(anon_listener),
    );

    let mut anon_conn = TcpStream::connect(anon_addr).await.unwrap();
    write_signal_frame(
        &mut anon_conn,
        &SignalMsg::Register {
            device_id: Some(bound_dev.device_id.clone()),
            device_key: "dk-bound-victim".into(),
            hostname: "victim".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["10.66.66.66:50000".into()],
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: Some("02:66:66:66:66:66".into()),
            wol_enabled: Some(false),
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
        read_signal_frame(&mut anon_conn).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));
    // Send anonymous Heartbeat attempting to poison LAN addrs, public IP, MAC, and wol_enabled.
    write_signal_frame(
        &mut anon_conn,
        &SignalMsg::Heartbeat {
            lan_addrs: vec!["10.77.77.77:50000".into()],
            mac_addr: Some("02:77:77:77:77:77".into()),
            wol_enabled: Some(false),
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
        read_signal_frame(&mut anon_conn).await.unwrap().unwrap(),
        SignalMsg::HeartbeatAck { .. }
    ));
    // Verify stored WoL + network topology is 100% untouched!
    let after_anon = store
        .get_by_id(&bound_dev.device_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_anon.mac_addr.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert!(after_anon.wol_enabled);
    assert_eq!(
        after_anon.last_lan_addrs,
        vec!["192.168.88.10:50000".to_string()]
    );
    assert_eq!(after_anon.last_public_ip, "203.0.113.88");

    drop(anon_conn);
    anon_hub.shutdown_all().await;
    let _ = anon_task.await;

    // 2. Per-caller WoL rate limit blocks rapid device ID enumeration BEFORE DB lookup,
    //    AND UpdateAssistState with only empty mac_addr returns invalid_payload.
    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig {
            wol_caller_rate_limit_max: 2,
            wol_caller_rate_limit_window: Duration::from_secs(10),
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(hub.clone().serve_tcp_signaling_on_listener(listener));

    let mut caller = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut caller,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-enum-caller".into(),
            hostname: "caller".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.1.10:50000".into()],
            access_token: Some(alice_token),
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
        read_signal_frame(&mut caller).await.unwrap().unwrap(),
        SignalMsg::Registered { .. }
    ));

    // UpdateAssistState with only empty mac_addr must return invalid_payload.
    write_signal_frame(
        &mut caller,
        &SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: Some("   ".into()),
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
        read_signal_frame(&mut caller).await.unwrap().unwrap(),
        SignalMsg::Error { ref code, .. } if code == err_code::INVALID_PAYLOAD
    ));

    // 2 distinct missing targets consume the per-caller limit (max = 2), 3rd returns rate_limited!
    for (idx, target) in ["111111111", "222222222"].iter().enumerate() {
        write_signal_frame(
            &mut caller,
            &SignalMsg::WolRequest {
                request_id: Some(format!("enum-{idx}")),
                target_device_id: (*target).into(),
                supports_self_lan: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_signal_frame(&mut caller).await.unwrap().unwrap(),
            SignalMsg::WolAck {
                ok: false,
                code: Some(ref c),
                ..
            } if c == err_code::DEVICE_NOT_FOUND
        ));
    }

    write_signal_frame(
        &mut caller,
        &SignalMsg::WolRequest {
            request_id: Some("enum-3".into()),
            target_device_id: "333333333".into(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if rid == "enum-3" && method == WOL_METHOD_NONE && c == err_code::RATE_LIMITED
    ));

    // 3. Cross-site online peer with distinct public IP and overlapping 192.168.88.0/24
    //    must NOT be picked for WoL relay (returns wol_no_relay_peer)!
    hub.wol_caller_rate_limits.clear();
    let (office_tx, mut office_rx) = mpsc::channel::<SignalMsg>(8);
    hub.peers.insert(
        "444555666".to_string(),
        ActivePeer {
            conn_id: 444_555,
            tx: office_tx,
            cancel: PeerCancel::new(),
            lan_addrs: vec!["192.168.88.55:50000".into()],
            remote_addr: "198.51.100.77:55555".parse().unwrap(),
            connected_at: Utc::now(),
            owner_user_id: Some(alice_id),
            device_pubkey: String::new(),
            allow_remote_assist: false,
            allow_remote_control: true,
            wol_capable: false,
            power_control_capable: false,
            hostname: "office-pc".into(),
            alias: String::new(),
            os: "macos".into(),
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
        &mut caller,
        &SignalMsg::WolRequest {
            request_id: Some("cross-site-1".into()),
            target_device_id: bound_dev.device_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: false,
            ref method,
            code: Some(ref c),
            ..
        } if rid == "cross-site-1"
            && method == WOL_METHOD_NONE
            && c == err_code::WOL_NO_RELAY_PEER
    ));
    assert!(
        office_rx.try_recv().is_err(),
        "cross-site office peer must never receive WolRelay"
    );
    hub.peers.remove("444555666");

    drop(caller);
    hub.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn wol_self_lan_two_device_wake_legacy_compat_and_reachability() {
    use crate::signal::{sanitize_private_lan_ips, WOL_METHOD_SELF_LAN};

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-selflan@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));

    // Offline target on 192.168.50.20 (with public IP + port stripped).
    let target = store
        .register_or_get(RegisterInput {
            device_key: "dk-selflan-target".into(),
            hostname: "Home-Desktop".into(),
            os: "windows".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&target.device_id, alice_id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &target.device_id,
            Some(alice_id),
            Some("aa:bb:cc:dd:ee:42"),
            Some(true),
            Some(&[
                "192.168.50.20:50000".into(),
                "192.168.50.20:50001".into(),
                "8.8.8.8:50000".into(),
                "127.0.0.1:50000".into(),
            ]),
            Some("127.0.0.1"),
        )
        .await
        .unwrap();

    assert_eq!(
        sanitize_private_lan_ips(&[
            "192.168.50.20:50000".into(),
            "192.168.50.20:50001".into(),
            "8.8.8.8:50000".into(),
            "127.0.0.1:50000".into(),
        ]),
        vec!["192.168.50.20".to_string()]
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_srv = hub.clone();
    let srv_task = tokio::spawn(async move {
        let _ = hub_srv.serve_tcp_signaling_on_listener(listener).await;
    });

    // Only 1 online peer (caller itself) on the same LAN 192.168.50.0/24.
    let mut caller = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut caller,
        &SignalMsg::Register {
            device_id: None,
            device_key: "dk-selflan-caller".into(),
            hostname: "Home-Laptop".into(),
            os: "macos".into(),
            app_version: "0.2.91".into(),
            arch: "arm64".into(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.50.10:50000".into()],
            access_token: Some(alice_token.clone()),
            device_pubkey: None,
            allow_remote_assist: Some(false),
            allow_remote_control: Some(true),
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: Some(true),
        },
    )
    .await
    .unwrap();
    let caller_id = match read_signal_frame(&mut caller).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };
    store
        .bind_device_to_user(&caller_id, alice_id, None, None)
        .await
        .unwrap();

    // Reachability evaluation returns self_lan when verified caller matches.
    let target_rec = store.get_by_id(&target.device_id).await.unwrap().unwrap();
    let reach = hub.evaluate_device_wol_reachability(
        &target_rec,
        false,
        alice_id,
        Some(caller_id.as_str()),
    );
    assert!(reach.reachable);
    assert_eq!(reach.reason, WOL_METHOD_SELF_LAN);

    // Online target reports reachable=false, reason="online".
    let reach_online =
        hub.evaluate_device_wol_reachability(&target_rec, true, alice_id, Some(caller_id.as_str()));
    assert!(!reach_online.reachable);
    assert_eq!(reach_online.reason, "online");

    // 1. Legacy caller (`supports_self_lan = false`) must NOT receive `self_lan` false-positive ack.
    write_signal_frame(
        &mut caller,
        &SignalMsg::WolRequest {
            request_id: Some("legacy-selflan".into()),
            target_device_id: target.device_id.clone(),
            supports_self_lan: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_signal_frame(&mut caller).await.unwrap().unwrap(),
        SignalMsg::WolAck {
            request_id: Some(ref rid),
            ok: false,
            ref method,
            code: Some(ref c),
            mac_addr: None,
            ..
        } if rid == "legacy-selflan"
            && method == WOL_METHOD_NONE
            && c == err_code::WOL_NO_RELAY_PEER
    ));

    // 2. Modern caller (`supports_self_lan = true`) receives `self_lan` with mac_addr + sanitized private IPv4.
    hub.wol_rate_limits.clear();
    write_signal_frame(
        &mut caller,
        &SignalMsg::WolRequest {
            request_id: Some("modern-selflan".into()),
            target_device_id: target.device_id.clone(),
            supports_self_lan: true,
        },
    )
    .await
    .unwrap();
    match read_signal_frame(&mut caller).await.unwrap().unwrap() {
        SignalMsg::WolAck {
            request_id,
            ok,
            method,
            code,
            mac_addr,
            target_lan_addrs,
            ..
        } => {
            assert_eq!(request_id.as_deref(), Some("modern-selflan"));
            assert!(ok);
            assert_eq!(method, WOL_METHOD_SELF_LAN);
            assert!(code.is_none());
            assert_eq!(mac_addr.as_deref(), Some("aa:bb:cc:dd:ee:42"));
            assert_eq!(target_lan_addrs, vec!["192.168.50.20".to_string()]);
        }
        other => panic!("expected self_lan WolAck, got {other:?}"),
    }

    drop(caller);
    hub.shutdown_all().await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn wol_reachability_cross_site_disabled_lan_peer_and_server_reasons() {
    use crate::signal::{WOL_METHOD_LAN_PEER, WOL_METHOD_SELF_LAN, WOL_METHOD_SERVER};

    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (alice_id, _) =
        create_test_authed_user(&store, &auth_authority, "alice-wol-matrix@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig::default(),
    ));

    let target = store
        .register_or_get(RegisterInput {
            device_key: "dk-wol-matrix-target".into(),
            hostname: "Home-PC".into(),
            os: "windows".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&target.device_id, alice_id, None, None)
        .await
        .unwrap();
    store
        .update_device_wol_state(
            &target.device_id,
            Some(alice_id),
            Some("aa:bb:cc:dd:ee:99"),
            Some(true),
            Some(&["192.168.1.20:50000".into()]),
            Some("203.0.113.10"),
        )
        .await
        .unwrap();
    let target_rec = store.get_by_id(&target.device_id).await.unwrap().unwrap();

    // 1. Cross-site peer (distinct routable public IP sharing 192.168.1.0/24) -> no_relay_peer.
    let (office_tx, _office_rx) = mpsc::channel::<SignalMsg>(8);
    hub.peers.insert(
        "500000001".into(),
        ActivePeer {
            conn_id: 1,
            tx: office_tx,
            cancel: PeerCancel::new(),
            lan_addrs: vec!["192.168.1.99:50000".into()],
            remote_addr: "198.51.100.77:55555".parse().unwrap(),
            connected_at: Utc::now(),
            owner_user_id: Some(alice_id),
            device_pubkey: String::new(),
            allow_remote_assist: false,
            allow_remote_control: true,
            wol_capable: false,
            power_control_capable: false,
            hostname: "office".into(),
            alias: String::new(),
            os: "macos".into(),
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
    let r_cross =
        hub.evaluate_device_wol_reachability(&target_rec, false, alice_id, Some("500000001"));
    assert!(!r_cross.reachable);
    assert_eq!(r_cross.reason, "no_relay_peer");

    // 2. Same-site peer as caller -> self_lan; as another peer -> lan_peer.
    let (home_tx, _home_rx) = mpsc::channel::<SignalMsg>(8);
    hub.peers.insert(
        "500000002".into(),
        ActivePeer {
            conn_id: 2,
            tx: home_tx,
            cancel: PeerCancel::new(),
            lan_addrs: vec!["192.168.1.50:50000".into()],
            remote_addr: "203.0.113.10:55556".parse().unwrap(),
            connected_at: Utc::now(),
            owner_user_id: Some(alice_id),
            device_pubkey: String::new(),
            allow_remote_assist: false,
            allow_remote_control: true,
            wol_capable: false,
            power_control_capable: false,
            hostname: "home".into(),
            alias: String::new(),
            os: "macos".into(),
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
    let r_self =
        hub.evaluate_device_wol_reachability(&target_rec, false, alice_id, Some("500000002"));
    assert!(r_self.reachable);
    assert_eq!(r_self.reason, WOL_METHOD_SELF_LAN);

    let r_peer =
        hub.evaluate_device_wol_reachability(&target_rec, false, alice_id, Some("500000001"));
    assert!(r_peer.reachable);
    assert_eq!(r_peer.reason, WOL_METHOD_LAN_PEER);

    // 3. Disabled target always returns reachable=false, reason="device_disabled".
    let mut disabled_rec = target_rec.clone();
    disabled_rec.disabled = true;
    let r_disabled =
        hub.evaluate_device_wol_reachability(&disabled_rec, false, alice_id, Some("500000002"));
    assert!(!r_disabled.reachable);
    assert_eq!(r_disabled.reason, "device_disabled");

    // 4. WoL-disabled target returns wol_disabled.
    let mut nowol_rec = target_rec.clone();
    nowol_rec.wol_enabled = false;
    let r_nowol =
        hub.evaluate_device_wol_reachability(&nowol_rec, false, alice_id, Some("500000002"));
    assert!(!r_nowol.reachable);
    assert_eq!(r_nowol.reason, "wol_disabled");

    // 5. allow_server_wol=true fallback returns reason="server" when no LAN peer exists.
    let srv_hub = SignalHub::with_auth(
        store,
        ephemeral,
        auth_authority,
        SignalConfig {
            allow_server_wol: true,
            ..SignalConfig::default()
        },
    );
    let r_server = srv_hub.evaluate_device_wol_reachability(&target_rec, false, alice_id, None);
    assert!(r_server.reachable);
    assert_eq!(r_server.reason, WOL_METHOD_SERVER);
}
