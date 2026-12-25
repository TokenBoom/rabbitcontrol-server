use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};

use crate::auth::AuthAuthority;
use crate::ephemeral::MemoryEphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::signal::{read_signal_frame, write_signal_frame, SignalConfig, SignalHub, SignalMsg};
use crate::store::{AuditStore, DeviceStore, MemoryDeviceStore, RegisterInput};

use super::create_test_authed_user;

async fn register_power_peer(
    addr: std::net::SocketAddr,
    device_key: &str,
    hostname: &str,
    access_token: Option<&str>,
    allow_remote_control: Option<bool>,
    power_control_capable: Option<bool>,
) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut stream,
        &SignalMsg::Register {
            device_id: None,
            device_key: device_key.into(),
            hostname: hostname.into(),
            os: "macos".into(),
            app_version: "0.2.91".into(),
            arch: "arm64".into(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec!["192.168.10.20:50000".into()],
            access_token: access_token.map(str::to_string),
            device_pubkey: None,
            allow_remote_assist: Some(false),
            allow_remote_control,
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable,
        },
    )
    .await
    .unwrap();
    let device_id = match read_signal_frame(&mut stream).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };
    (stream, device_id)
}

async fn read_next_non_status(stream: &mut TcpStream) -> SignalMsg {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(2), read_signal_frame(stream))
            .await
            .expect("timed out waiting for signal frame")
            .unwrap()
            .unwrap();
        if !matches!(msg, SignalMsg::DeviceStatusChanged { .. }) {
            return msg;
        }
    }
}

#[tokio::test]
async fn power_action_security_gates_rate_limit_and_audit() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());

    let (alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-pwr@example.com").await;
    let (bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-pwr@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig {
            power_caller_rate_limit_max: 20,
            power_target_rate_limit_window: Duration::from_secs(15),
            power_ack_timeout: Duration::from_millis(250),
            ..SignalConfig::default()
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_srv = hub.clone();
    let srv_task = tokio::spawn(async move {
        let _ = hub_srv.serve_tcp_signaling_on_listener(listener).await;
    });

    // Bind Alice controller, Alice capable host, Alice legacy host (power_control_capable=false),
    // Alice remote-control-disabled host, and Bob's host.
    let (mut alice_ctrl, alice_ctrl_id) = register_power_peer(
        addr,
        "dk-alice-ctrl",
        "Alice-MBP",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&alice_ctrl_id, alice_id, None, None)
        .await
        .unwrap();

    let (mut alice_host, alice_host_id) = register_power_peer(
        addr,
        "dk-alice-host",
        "Alice-Desktop",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&alice_host_id, alice_id, None, None)
        .await
        .unwrap();

    let (_alice_legacy, alice_legacy_id) = register_power_peer(
        addr,
        "dk-alice-legacy",
        "Alice-Legacy",
        Some(&alice_token),
        Some(true),
        None,
    )
    .await;
    store
        .bind_device_to_user(&alice_legacy_id, alice_id, None, None)
        .await
        .unwrap();

    let (_alice_no_rc, alice_no_rc_id) = register_power_peer(
        addr,
        "dk-alice-no-rc",
        "Alice-Phone",
        Some(&alice_token),
        Some(false),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&alice_no_rc_id, alice_id, None, None)
        .await
        .unwrap();

    let (_bob_host, bob_host_id) = register_power_peer(
        addr,
        "dk-bob-host",
        "Bob-Desktop",
        Some(&bob_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&bob_host_id, bob_id, None, None)
        .await
        .unwrap();

    // 1. Self-target rejected with power_self_target.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-self".into(),
            target_device_id: alice_ctrl_id.clone(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-self" && c == err_code::POWER_SELF_TARGET
    ));

    // 2. Cross-account rejected with forbidden.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-cross".into(),
            target_device_id: bob_host_id.clone(),
            action: "shutdown".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-cross" && c == err_code::FORBIDDEN
    ));

    // 3. Target with allow_remote_control == false rejected with remote_control_disabled.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-norc".into(),
            target_device_id: alice_no_rc_id.clone(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-norc" && c == err_code::REMOTE_CONTROL_DISABLED
    ));

    // 4. Legacy/incapable peer rejected immediately with power_unsupported (before consuming target rate limit).
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-legacy-1".into(),
            target_device_id: alice_legacy_id.clone(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-legacy-1" && c == err_code::POWER_UNSUPPORTED
    ));
    assert!(
        !hub.power_target_rate_limits.contains_key(&alice_legacy_id),
        "power_unsupported gate must not consume target rate limit"
    );

    // 5. Invalid action / delay_secs > 300 rejected with invalid_input.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-bad-act".into(),
            target_device_id: alice_host_id.clone(),
            action: "sleep".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-bad-act" && c == err_code::INVALID_INPUT
    ));

    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-bad-delay".into(),
            target_device_id: alice_host_id.clone(),
            action: "reboot".into(),
            delay_secs: 301,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-bad-delay" && c == err_code::INVALID_INPUT
    ));

    // 6. Full scheduled + cancel + status roundtrip + audit log.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-ok-1".into(),
            target_device_id: alice_host_id.clone(),
            action: "reboot".into(),
            delay_secs: 15,
            force: false,
        },
    )
    .await
    .unwrap();

    match read_next_non_status(&mut alice_host).await {
        SignalMsg::PowerAction {
            request_id,
            requester_device_id,
            requester_hostname,
            action,
            delay_secs,
            force,
        } => {
            assert_eq!(request_id, "pwr-ok-1");
            assert_eq!(requester_device_id, alice_ctrl_id);
            assert_eq!(requester_hostname, "Alice-MBP");
            assert_eq!(action, "reboot");
            assert_eq!(delay_secs, 15);
            assert!(!force);
        }
        other => panic!("expected PowerAction, got {other:?}"),
    }

    // Target replies scheduled -> forwarded to controller and kept in pending map.
    write_signal_frame(
        &mut alice_host,
        &SignalMsg::PowerActionAck {
            request_id: "pwr-ok-1".into(),
            target_device_id: alice_host_id.clone(),
            ok: true,
            status: "scheduled".into(),
            effective_delay_secs: 15,
            code: None,
            message: "将在 15 秒后重启".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: true,
            ref status,
            effective_delay_secs: 15,
            ..
        } if request_id == "pwr-ok-1" && status == "scheduled"
    ));

    // Controller cancels during countdown -> forwarded to target.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionCancel {
            request_id: "pwr-ok-1".into(),
            target_device_id: alice_host_id.clone(),
            requester_device_id: None,
        },
    )
    .await
    .unwrap();
    match read_next_non_status(&mut alice_host).await {
        SignalMsg::PowerActionCancel {
            request_id,
            target_device_id,
            requester_device_id,
        } => {
            assert_eq!(request_id, "pwr-ok-1");
            assert_eq!(target_device_id, alice_host_id);
            assert_eq!(requester_device_id.as_deref(), Some(alice_ctrl_id.as_str()));
        }
        other => panic!("expected PowerActionCancel, got {other:?}"),
    }

    // Target reports cancelled_by_controller -> forwarded and removed from pending table.
    write_signal_frame(
        &mut alice_host,
        &SignalMsg::PowerActionStatus {
            request_id: "pwr-ok-1".into(),
            target_device_id: alice_host_id.clone(),
            status: "cancelled_by_controller".into(),
            code: Some(err_code::POWER_CANCELLED.into()),
            message: "cancelled".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionStatus {
            ref request_id,
            ref status,
            ..
        } if request_id == "pwr-ok-1" && status == "cancelled_by_controller"
    ));
    assert!(!hub
        .pending_power_actions
        .contains_key(&(alice_host_id.clone(), "pwr-ok-1".to_string())));

    // 7. Immediate second request to same target hits per-target rate limit.
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-rl-2".into(),
            target_device_id: alice_host_id.clone(),
            action: "shutdown".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-rl-2" && c == err_code::RATE_LIMITED
    ));

    // Verify audit logs were written for both request and cancel.
    let logs = store.list_audit_logs(50, 0).await.unwrap();
    assert!(logs.iter().any(|l| l.action == "device.power_action"));
    assert!(logs
        .iter()
        .any(|l| l.action == "device.power_action_cancel"));

    // 8. Standalone UpdateAssistState(power_control_capable) + sync_device_policy_and_broadcast preservation.
    write_signal_frame(
        &mut alice_host,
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
            power_control_capable: Some(false),
        },
    )
    .await
    .unwrap();
    let changed = tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut alice_ctrl))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        changed,
        SignalMsg::DeviceStatusChanged {
            ref device_id,
            power_control_capable: false,
            ..
        } if device_id == &alice_host_id
    ));
    assert!(!hub.peer_power_control_capable(&alice_host_id));

    // Toggle back to true, then verify sync_device_policy_and_broadcast preserves power_control_capable=true.
    write_signal_frame(
        &mut alice_host,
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
            power_control_capable: Some(true),
        },
    )
    .await
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), read_signal_frame(&mut alice_ctrl))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(hub.peer_power_control_capable(&alice_host_id));

    let dev_rec = store.get_by_id(&alice_host_id).await.unwrap().unwrap();
    hub.sync_device_policy_and_broadcast(&dev_rec).await;
    assert!(hub.peer_power_control_capable(&alice_host_id));

    // 9. Timeout when target never sends ack.
    hub.power_target_rate_limits.clear();
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-timeout".into(),
            target_device_id: alice_host_id.clone(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    let _ = read_next_non_status(&mut alice_host).await; // drop without replying
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-timeout" && c == err_code::NETWORK_TIMEOUT
    ));

    // 10. Target disconnect during AwaitingAck emits peer_offline, whereas after Executing it does NOT.
    hub.power_target_rate_limits.clear();
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-exec-disc".into(),
            target_device_id: alice_host_id.clone(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    let _ = read_next_non_status(&mut alice_host).await;
    write_signal_frame(
        &mut alice_host,
        &SignalMsg::PowerActionAck {
            request_id: "pwr-exec-disc".into(),
            target_device_id: alice_host_id.clone(),
            ok: true,
            status: "executing".into(),
            effective_delay_secs: 3,
            code: None,
            message: "executing".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: true,
            ref status,
            ..
        } if request_id == "pwr-exec-disc" && status == "executing"
    ));
    assert!(!hub
        .pending_power_actions
        .contains_key(&(alice_host_id.clone(), "pwr-exec-disc".to_string())));
    drop(alice_host);
    // Wait briefly for disconnect cleanup; ensure no spurious PowerActionAck/Status arrives.
    let next_after_exec = tokio::time::timeout(
        Duration::from_millis(250),
        read_next_non_status(&mut alice_ctrl),
    )
    .await;
    assert!(
        next_after_exec.is_err(),
        "expected no spurious power error after executing disconnect"
    );

    // 11. Stale cleanup prunes power rate limits.
    let future = Instant::now() + Duration::from_secs(600);
    hub.cleanup_stale_state_at(future);
    assert!(hub.power_caller_rate_limits.is_empty());
    assert!(hub.power_target_rate_limits.is_empty());

    // 12. Offline target rejected with peer_offline.
    let offline_dev = store
        .register_or_get(RegisterInput {
            device_key: "dk-offline-pwr".into(),
            hostname: "Offline-Box".into(),
            os: "windows".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&offline_dev.device_id, alice_id, None, None)
        .await
        .unwrap();
    write_signal_frame(
        &mut alice_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "pwr-off".into(),
            target_device_id: offline_dev.device_id,
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut alice_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "pwr-off" && c == err_code::PEER_OFFLINE
    ));

    hub.shutdown_all().await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn power_action_edge_cases_disconnect_spoof_cancel_dedup_and_limits() {
    use crate::signal::state::{PeerCancel, PendingPowerAction, PendingPowerPhase};

    // 1. Anonymous caller on require_auth=false hub is still rejected with UNAUTHORIZED.
    {
        let anon_store = Arc::new(MemoryDeviceStore::new());
        let anon_eph = Arc::new(MemoryEphemeralStore::new());
        let anon_hub = Arc::new(SignalHub::new(
            anon_store,
            anon_eph,
            SignalConfig::default(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_srv = anon_hub.clone();
        let task = tokio::spawn(async move {
            let _ = hub_srv.serve_tcp_signaling_on_listener(listener).await;
        });

        let (mut anon_peer, _) =
            register_power_peer(addr, "dk-anon-caller", "Anon", None, Some(true), Some(true)).await;
        write_signal_frame(
            &mut anon_peer,
            &SignalMsg::PowerActionRequest {
                request_id: "pwr-anon".into(),
                target_device_id: "123456789".into(),
                action: "reboot".into(),
                delay_secs: 0,
                force: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_next_non_status(&mut anon_peer).await,
            SignalMsg::PowerActionAck {
                ref request_id,
                ok: false,
                code: Some(ref c),
                ..
            } if request_id == "pwr-anon" && c == err_code::UNAUTHORIZED
        ));
        drop(anon_peer);
        anon_hub.shutdown_all().await;
        let _ = task.await;
    }

    // 2. Full authenticated edge cases: AwaitingAck disconnect, Scheduled kick_device,
    //    contradictory ack, early status ignored, duplicate request_id non-clobber,
    //    cancel dedup, spoofing, caller rate limit, capacity bound, and stale expiry pruning.
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let auth_authority = Arc::new(AuthAuthority::load_or_create(store.as_ref()).await.unwrap());
    let (alice_id, alice_token) =
        create_test_authed_user(&store, &auth_authority, "alice-edge@example.com").await;
    let (bob_id, bob_token) =
        create_test_authed_user(&store, &auth_authority, "bob-edge@example.com").await;

    let hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig {
            power_caller_rate_limit_max: 50,
            power_target_rate_limit_window: Duration::from_secs(15),
            power_ack_timeout: Duration::from_secs(5),
            max_pending_power_actions: 2,
            ..SignalConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_srv = hub.clone();
    let srv_task = tokio::spawn(async move {
        let _ = hub_srv.serve_tcp_signaling_on_listener(listener).await;
    });

    let (mut ctrl, ctrl_id) = register_power_peer(
        addr,
        "dk-edge-ctrl",
        "Ctrl",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&ctrl_id, alice_id, None, None)
        .await
        .unwrap();

    let (mut host1, host1_id) = register_power_peer(
        addr,
        "dk-edge-host1",
        "Host1",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&host1_id, alice_id, None, None)
        .await
        .unwrap();

    let (mut bob_ctrl, bob_id_dev) = register_power_peer(
        addr,
        "dk-edge-bob",
        "BobCtrl",
        Some(&bob_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&bob_id_dev, bob_id, None, None)
        .await
        .unwrap();

    // 2a. Send request -> duplicate request_id must be rejected WITHOUT clobbering live entry;
    //     contradictory ack & early status during AwaitingAck must be rejected/ignored.
    write_signal_frame(
        &mut ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "edge-1".into(),
            target_device_id: host1_id.clone(),
            action: "reboot".into(),
            delay_secs: 15,
            force: false,
        },
    )
    .await
    .unwrap();
    let _ = read_next_non_status(&mut host1).await;

    // Duplicate request_id rejected cleanly.
    write_signal_frame(
        &mut ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "edge-1".into(),
            target_device_id: host1_id.clone(),
            action: "shutdown".into(),
            delay_secs: 0,
            force: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "edge-1" && c == err_code::INVALID_INPUT
    ));
    assert!(hub
        .pending_power_actions
        .contains_key(&(host1_id.clone(), "edge-1".to_string())));

    // Contradictory ack (ok=false, status="scheduled") returns INVALID_PAYLOAD to host and keeps entry alive.
    write_signal_frame(
        &mut host1,
        &SignalMsg::PowerActionAck {
            request_id: "edge-1".into(),
            target_device_id: host1_id.clone(),
            ok: false,
            status: "scheduled".into(),
            effective_delay_secs: 15,
            code: None,
            message: "bad".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut host1).await,
        SignalMsg::Error {
            ref code,
            session_id: Some(ref sid),
            ..
        } if code == err_code::INVALID_PAYLOAD && sid == "edge-1"
    ));

    // Early status during AwaitingAck is ignored (entry stays in AwaitingAck).
    write_signal_frame(
        &mut host1,
        &SignalMsg::PowerActionStatus {
            request_id: "edge-1".into(),
            target_device_id: host1_id.clone(),
            status: "executing".into(),
            code: None,
            message: "premature".into(),
        },
    )
    .await
    .unwrap();
    // Bob spoofing cancel for Alice's request_id is rejected.
    write_signal_frame(
        &mut bob_ctrl,
        &SignalMsg::PowerActionCancel {
            request_id: "edge-1".into(),
            target_device_id: host1_id.clone(),
            requester_device_id: None,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut bob_ctrl).await,
        SignalMsg::Error {
            ref code,
            session_id: Some(ref sid),
            ..
        } if code == err_code::INVALID_INPUT && sid == "edge-1"
    ));

    // 2b. Target disconnect during AwaitingAck emits PowerActionAck(ok=false, code=peer_offline).
    drop(host1);
    assert!(matches!(
        read_next_non_status(&mut ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "edge-1" && c == err_code::PEER_OFFLINE
    ));

    // 2c. Re-connect host2 -> Scheduled -> duplicate cancel dedup -> kick_device emits PowerActionStatus(failed, peer_offline).
    let (mut host2, host2_id) = register_power_peer(
        addr,
        "dk-edge-host2",
        "Host2",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&host2_id, alice_id, None, None)
        .await
        .unwrap();

    write_signal_frame(
        &mut ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "edge-2".into(),
            target_device_id: host2_id.clone(),
            action: "shutdown".into(),
            delay_secs: 20,
            force: false,
        },
    )
    .await
    .unwrap();
    let _ = read_next_non_status(&mut host2).await;
    write_signal_frame(
        &mut host2,
        &SignalMsg::PowerActionAck {
            request_id: "edge-2".into(),
            target_device_id: host2_id.clone(),
            ok: true,
            status: "scheduled".into(),
            effective_delay_secs: 20,
            code: None,
            message: "scheduled".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: true,
            ref status,
            ..
        } if request_id == "edge-2" && status == "scheduled"
    ));

    // Send two cancel frames back-to-back: only the first is forwarded and audited.
    let cancel_logs_before = store
        .list_audit_logs(100, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|l| l.action == "device.power_action_cancel")
        .count();
    for _ in 0..2 {
        write_signal_frame(
            &mut ctrl,
            &SignalMsg::PowerActionCancel {
                request_id: "edge-2".into(),
                target_device_id: host2_id.clone(),
                requester_device_id: None,
            },
        )
        .await
        .unwrap();
    }
    assert!(matches!(
        read_next_non_status(&mut host2).await,
        SignalMsg::PowerActionCancel { ref request_id, .. } if request_id == "edge-2"
    ));
    let dup_cancel =
        tokio::time::timeout(Duration::from_millis(120), read_next_non_status(&mut host2)).await;
    assert!(dup_cancel.is_err(), "duplicate cancel must be deduplicated");
    let cancel_logs_after = store
        .list_audit_logs(100, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|l| l.action == "device.power_action_cancel")
        .count();
    assert_eq!(cancel_logs_after, cancel_logs_before + 1);

    // Kicking target while Scheduled delivers PowerActionStatus(failed, peer_offline).
    assert!(
        hub.kick_device(&host2_id, err_code::DISABLED_BY_ADMIN)
            .await
    );
    assert!(matches!(
        read_next_non_status(&mut ctrl).await,
        SignalMsg::PowerActionStatus {
            ref request_id,
            ref status,
            code: Some(ref c),
            ..
        } if request_id == "edge-2" && status == "failed" && c == err_code::PEER_OFFLINE
    ));

    // 2d. max_pending_power_actions capacity bound + cleanup_stale_state_at expiry pruning.
    let (host3, host3_id) = register_power_peer(
        addr,
        "dk-edge-host3",
        "Host3",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&host3_id, alice_id, None, None)
        .await
        .unwrap();
    let far_future = Instant::now() + Duration::from_secs(60);
    for idx in 0..2 {
        hub.pending_power_actions.insert(
            (format!("90000000{idx}"), format!("fill-{idx}")),
            PendingPowerAction {
                requester_device_id: ctrl_id.clone(),
                requester_conn_id: 1,
                target_device_id: format!("90000000{idx}"),
                target_conn_id: 2,
                owner_user_id: alice_id,
                phase: PendingPowerPhase::Scheduled,
                cancel_requested: false,
                expires_at: far_future,
            },
        );
    }
    let _ = PeerCancel::new();
    write_signal_frame(
        &mut ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "edge-cap".into(),
            target_device_id: host3_id.clone(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "edge-cap" && c == err_code::SERVICE_UNAVAILABLE
    ));
    assert!(
        !hub.power_target_rate_limits.contains_key(&host3_id),
        "capacity rejection must not consume target rate limit"
    );

    hub.cleanup_stale_state_at(far_future + Duration::from_secs(1));
    assert!(hub.pending_power_actions.is_empty());

    // 2e. Caller rate limit enforcement.
    let rl_hub = Arc::new(SignalHub::with_auth(
        store.clone(),
        ephemeral.clone(),
        auth_authority.clone(),
        SignalConfig {
            power_caller_rate_limit_max: 2,
            power_caller_rate_limit_window: Duration::from_secs(30),
            ..SignalConfig::default()
        },
    ));
    let rl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rl_addr = rl_listener.local_addr().unwrap();
    let rl_srv = rl_hub.clone();
    let rl_task = tokio::spawn(async move {
        let _ = rl_srv.serve_tcp_signaling_on_listener(rl_listener).await;
    });
    let (mut rl_ctrl, rl_ctrl_id) = register_power_peer(
        rl_addr,
        "dk-rl-ctrl",
        "RLCtrl",
        Some(&alice_token),
        Some(true),
        Some(true),
    )
    .await;
    store
        .bind_device_to_user(&rl_ctrl_id, alice_id, None, None)
        .await
        .unwrap();
    for idx in 0..2 {
        write_signal_frame(
            &mut rl_ctrl,
            &SignalMsg::PowerActionRequest {
                request_id: format!("rl-{idx}"),
                target_device_id: "999888777".into(),
                action: "reboot".into(),
                delay_secs: 0,
                force: false,
            },
        )
        .await
        .unwrap();
        let _ = read_next_non_status(&mut rl_ctrl).await;
    }
    write_signal_frame(
        &mut rl_ctrl,
        &SignalMsg::PowerActionRequest {
            request_id: "rl-3".into(),
            target_device_id: "999888777".into(),
            action: "reboot".into(),
            delay_secs: 0,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_next_non_status(&mut rl_ctrl).await,
        SignalMsg::PowerActionAck {
            ref request_id,
            ok: false,
            code: Some(ref c),
            ..
        } if request_id == "rl-3" && c == err_code::RATE_LIMITED
    ));

    drop(host3);
    drop(ctrl);
    drop(bob_ctrl);
    drop(rl_ctrl);
    rl_hub.shutdown_all().await;
    let _ = rl_task.await;
    hub.shutdown_all().await;
    let _ = srv_task.await;
}
