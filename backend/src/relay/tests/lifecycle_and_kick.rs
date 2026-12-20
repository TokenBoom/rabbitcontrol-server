use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore, RelayTokenRecord};
use crate::relay::types::RelayStream;
use crate::relay::{
    encode_relay_handshake, CancellationFlag, RelayConfig, RelayServer, REPLY_ERR, REPLY_OK,
    ROLE_CLIENT, ROLE_HOST,
};
use crate::store::MemoryDeviceStore;

use super::loopback_pair;

#[tokio::test]
async fn concurrent_sessions_with_duplicate_session_id_are_tracked_and_kickable() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    ephemeral
        .put_relay_token(
            "tok-dup-sess-1",
            RelayTokenRecord {
                session_id: "shared-session-id".into(),
                host_id: "111111111".into(),
                client_id: "222222222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    ephemeral
        .put_relay_token(
            "tok-dup-sess-2",
            RelayTokenRecord {
                session_id: "shared-session-id".into(),
                host_id: "333333333".into(),
                client_id: "444444444".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    // Pair session 1.
    let mut h1 = TcpStream::connect(addr).await.unwrap();
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    h1.write_all(&encode_relay_handshake(ROLE_HOST, "tok-dup-sess-1").unwrap())
        .await
        .unwrap();
    c1.write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-dup-sess-1").unwrap())
        .await
        .unwrap();
    let mut ack = [0u8; 1];
    h1.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    c1.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    // Pair session 2 with the SAME `session_id`.
    let mut h2 = TcpStream::connect(addr).await.unwrap();
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    h2.write_all(&encode_relay_handshake(ROLE_HOST, "tok-dup-sess-2").unwrap())
        .await
        .unwrap();
    c2.write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-dup-sess-2").unwrap())
        .await
        .unwrap();
    h2.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    c2.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    // Verify both sessions forward data independently.
    h1.write_all(b"ping-1").await.unwrap();
    h2.write_all(b"ping-2").await.unwrap();
    let mut buf1 = [0u8; 6];
    let mut buf2 = [0u8; 6];
    c1.read_exact(&mut buf1).await.unwrap();
    c2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf1, b"ping-1");
    assert_eq!(&buf2, b"ping-2");

    // Both concurrent sessions must be visible in active_sessions, stats, and in_session_device_ids.
    let active = relay.active_sessions();
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(|s| s.session_id == "shared-session-id"));

    let stats = relay.stats();
    assert_eq!(stats.active_sessions, 2);
    assert_eq!(stats.total_sessions, 2);
    assert_eq!(stats.total_bytes_up, 12);

    let in_session = relay.in_session_device_ids();
    assert!(in_session.contains("111111111"));
    assert!(in_session.contains("222222222"));
    assert!(in_session.contains("333333333"));
    assert!(in_session.contains("444444444"));

    // `kick_session("shared-session-id")` must cancel BOTH sessions!
    assert!(relay.kick_session("shared-session-id"));

    let mut tail = [0u8; 8];
    for stream in [&mut h1, &mut c1, &mut h2, &mut c2] {
        let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tail))
            .await
            .expect("every peer in duplicate session_id must terminate on kick_session");
        assert!(matches!(res, Ok(0) | Err(_)));
    }

    for _ in 0..50 {
        if relay.stats().active_sessions == 0 && store.relay_logs().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.stats().active_sessions, 0);
    assert_eq!(store.relay_logs().len(), 2);
    assert!(!relay.kick_session("shared-session-id"));

    server_task.abort();
}

#[tokio::test]
async fn kick_device_sessions_only_cancels_matching_device_with_shared_session_id() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    ephemeral
        .put_relay_token(
            "tok-dev-1",
            RelayTokenRecord {
                session_id: "same-id".into(),
                host_id: "111111111".into(),
                client_id: "222222222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    ephemeral
        .put_relay_token(
            "tok-dev-2",
            RelayTokenRecord {
                session_id: "same-id".into(),
                host_id: "333333333".into(),
                client_id: "444444444".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    let mut h1 = TcpStream::connect(addr).await.unwrap();
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    h1.write_all(&encode_relay_handshake(ROLE_HOST, "tok-dev-1").unwrap())
        .await
        .unwrap();
    c1.write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-dev-1").unwrap())
        .await
        .unwrap();
    let mut ack = [0u8; 1];
    h1.read_exact(&mut ack).await.unwrap();
    c1.read_exact(&mut ack).await.unwrap();

    let mut h2 = TcpStream::connect(addr).await.unwrap();
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    h2.write_all(&encode_relay_handshake(ROLE_HOST, "tok-dev-2").unwrap())
        .await
        .unwrap();
    c2.write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-dev-2").unwrap())
        .await
        .unwrap();
    h2.read_exact(&mut ack).await.unwrap();
    c2.read_exact(&mut ack).await.unwrap();

    // Kick device 111111111 -> only session 1 terminates; session 2 keeps forwarding.
    assert_eq!(relay.kick_device_sessions("111111111"), 1);

    let mut tail = [0u8; 8];
    for stream in [&mut h1, &mut c1] {
        let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tail))
            .await
            .expect("session 1 must terminate when its device is kicked");
        assert!(matches!(res, Ok(0) | Err(_)));
    }

    h2.write_all(b"still-alive").await.unwrap();
    let mut got = [0u8; 11];
    c2.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"still-alive");

    for _ in 0..50 {
        if relay.stats().active_sessions == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.stats().active_sessions, 1);

    assert_eq!(relay.kick_device_sessions("333333333"), 1);
    server_task.abort();
}

#[tokio::test]
async fn h1_shutdown_all_cancels_and_drains_active_and_pending_sessions() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig {
            pair_timeout: Duration::from_secs(30),
            ..RelayConfig::default()
        },
    ));

    ephemeral
        .put_relay_token(
            "tok-sd-active",
            RelayTokenRecord {
                session_id: "sess-sd-active".into(),
                host_id: "111111111".into(),
                client_id: "222222222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    ephemeral
        .put_relay_token(
            "tok-sd-pending",
            RelayTokenRecord {
                session_id: "sess-sd-pending".into(),
                host_id: "333333333".into(),
                client_id: "444444444".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_sd_tx, sd_rx) = watch::channel(false);
    let server_task = tokio::spawn(
        relay
            .clone()
            .serve_on_listener_with_shutdown(listener, sd_rx),
    );

    // Establish 1 active paired session.
    let mut host = TcpStream::connect(addr).await.unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-sd-active").unwrap())
        .await
        .unwrap();
    client
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-sd-active").unwrap())
        .await
        .unwrap();
    let mut ack = [0u8; 1];
    host.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    // Plus 1 waiting pending peer.
    let mut waiter = TcpStream::connect(addr).await.unwrap();
    waiter
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-sd-pending").unwrap())
        .await
        .unwrap();

    for _ in 0..100 {
        let s = relay.stats();
        if s.active_sessions == 1 && s.pending_handshakes == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.stats().active_sessions, 1);
    assert_eq!(relay.stats().pending_handshakes, 1);

    // Graceful shutdown must cancel active + pending sessions and drain all tasks cleanly.
    tokio::time::timeout(Duration::from_secs(2), relay.shutdown_all())
        .await
        .expect("shutdown_all must complete promptly");

    let serve_res = tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("serve_on_listener_with_shutdown must exit on shutdown_all")
        .unwrap();
    assert!(serve_res.is_ok());

    assert_eq!(relay.stats().active_sessions, 0);
    assert_eq!(relay.stats().pending_handshakes, 0);
    assert_eq!(relay.in_flight_tasks.load(Ordering::Acquire), 0);
    assert_eq!(store.relay_logs().len(), 1);

    let mut buf = [0u8; 8];
    for stream in [&mut host, &mut client] {
        let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("active peers must observe closure on shutdown_all");
        assert!(matches!(res, Ok(0) | Err(_)));
    }
    let mut waiter_reply = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_secs(2), waiter.read(&mut waiter_reply))
        .await
        .expect("waiting peer must observe shutdown promptly");
    assert!(matches!(res, Ok(0) | Ok(1) | Err(_)));
    if let Ok(1) = res {
        assert_eq!(waiter_reply[0], REPLY_ERR);
    }
}

#[tokio::test]
async fn h1_max_connections_bounds_concurrent_connections() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig {
            handshake_timeout: Duration::from_secs(5),
            pair_timeout: Duration::from_secs(30),
            max_pending: 16,
            max_connections: 2,
            ..RelayConfig::default()
        },
    ));

    ephemeral
        .put_relay_token(
            "tok-conn-1",
            RelayTokenRecord {
                session_id: "sess-conn-1".into(),
                host_id: "111111111".into(),
                client_id: "222222222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    // 2 connections saturate max_connections=2 (one paired session holds both permits).
    let mut host = TcpStream::connect(addr).await.unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-conn-1").unwrap())
        .await
        .unwrap();
    client
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-conn-1").unwrap())
        .await
        .unwrap();
    let mut ack = [0u8; 1];
    host.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    // 3rd connection with invalid handshake will NOT be accepted/replied until a permit frees.
    let mut third = TcpStream::connect(addr).await.unwrap();
    third.write_all(b"BAD!00").await.unwrap();
    let mut reply = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(120), third.read_exact(&mut reply))
            .await
            .is_err(),
        "3rd connection must wait while max_connections=2 permits are held"
    );

    // Closing the active session releases both permits -> 3rd connection is now processed.
    drop(host);
    drop(client);
    tokio::time::timeout(Duration::from_secs(2), third.read_exact(&mut reply))
        .await
        .expect("3rd connection must be processed after permits free")
        .unwrap();
    assert_eq!(reply[0], REPLY_ERR);

    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn h3_abort_active_session_cleans_up_active_sessions() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(store, ephemeral, RelayConfig::default()));

    let (mut host_client, host_server) = loopback_pair().await;
    let (mut client_client, client_server) = loopback_pair().await;

    let record = RelayTokenRecord {
        session_id: "sess-h3-abort".into(),
        host_id: "111111111".into(),
        client_id: "222222222".into(),
    };
    let task = tokio::spawn(relay.clone().run_paired_session(
        record,
        ROLE_HOST,
        RelayStream::Plain(host_server),
        RelayStream::Plain(client_server),
        Vec::new(),
        None,
        None,
        CancellationFlag::new(),
        0,
    ));

    let mut ack = [0u8; 1];
    host_client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    client_client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    for _ in 0..100 {
        if relay.stats().active_sessions == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(relay.stats().active_sessions, 1);

    // Abruptly cancel the task mid-session; ActiveSessionGuard Drop must clean up.
    task.abort();
    let _ = task.await;

    assert_eq!(relay.stats().active_sessions, 0);
    assert!(relay.active_sessions().is_empty());
}

#[tokio::test]
async fn l2_stats_byte_totals_strictly_monotonic_across_teardown() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    // Continuously sample relay.stats() across multiple transfers and teardowns, asserting
    // strict monotonicity with zero dip at any point.
    let stop_sampler = Arc::new(AtomicBool::new(false));
    let sampler_stop = Arc::clone(&stop_sampler);
    let sampler_relay = Arc::clone(&relay);
    let sampler = tokio::spawn(async move {
        let mut prev_up = 0u64;
        let mut prev_down = 0u64;
        let mut prev_total = 0u64;
        while !sampler_stop.load(Ordering::Relaxed) {
            let s = sampler_relay.stats();
            assert!(
                s.total_bytes_up >= prev_up,
                "total_bytes_up dipped from {prev_up} to {}",
                s.total_bytes_up
            );
            assert!(
                s.total_bytes_down >= prev_down,
                "total_bytes_down dipped from {prev_down} to {}",
                s.total_bytes_down
            );
            assert!(
                s.total_relay_bytes >= prev_total,
                "total_relay_bytes dipped from {prev_total} to {}",
                s.total_relay_bytes
            );
            assert_eq!(s.total_relay_bytes, s.total_bytes_up + s.total_bytes_down);
            prev_up = s.total_bytes_up;
            prev_down = s.total_bytes_down;
            prev_total = s.total_relay_bytes;
            tokio::task::yield_now().await;
        }
    });

    let up_payload = vec![0xABu8; 64 * 1024];
    let down_payload = vec![0xCDu8; 32 * 1024];
    let sessions = 5usize;

    for i in 0..sessions {
        let tok = format!("tok-l2-{i}");
        ephemeral
            .put_relay_token(
                &tok,
                RelayTokenRecord {
                    session_id: format!("sess-l2-{i}"),
                    host_id: "111111111".into(),
                    client_id: "222222222".into(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap();

        let mut host = TcpStream::connect(addr).await.unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        host.write_all(&encode_relay_handshake(ROLE_HOST, &tok).unwrap())
            .await
            .unwrap();
        client
            .write_all(&encode_relay_handshake(ROLE_CLIENT, &tok).unwrap())
            .await
            .unwrap();
        let mut ack = [0u8; 1];
        host.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], REPLY_OK);
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], REPLY_OK);

        let (mut h_r, mut h_w) = host.into_split();
        let (mut c_r, mut c_w) = client.into_split();

        let up_data = up_payload.clone();
        let down_data = down_payload.clone();
        let send_up = tokio::spawn(async move {
            h_w.write_all(&up_data).await.unwrap();
            h_w.shutdown().await.unwrap();
        });
        let send_down = tokio::spawn(async move {
            c_w.write_all(&down_data).await.unwrap();
            c_w.shutdown().await.unwrap();
        });

        let mut got_up = Vec::new();
        let mut got_down = Vec::new();
        let (ru, rd) = tokio::join!(c_r.read_to_end(&mut got_up), h_r.read_to_end(&mut got_down));
        ru.unwrap();
        rd.unwrap();
        send_up.await.unwrap();
        send_down.await.unwrap();

        assert_eq!(got_up.len(), up_payload.len());
        assert_eq!(got_down.len(), down_payload.len());
    }

    // Wait for all sessions to finish cleanup.
    for _ in 0..100 {
        if relay.stats().active_sessions == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    stop_sampler.store(true, Ordering::Relaxed);
    sampler.await.unwrap();

    let final_stats = relay.stats();
    let expected_up = (sessions * up_payload.len()) as u64;
    let expected_down = (sessions * down_payload.len()) as u64;
    assert_eq!(final_stats.active_sessions, 0);
    assert_eq!(final_stats.total_sessions, sessions as u64);
    assert_eq!(final_stats.total_bytes_up, expected_up);
    assert_eq!(final_stats.total_bytes_down, expected_down);
    assert_eq!(final_stats.total_relay_bytes, expected_up + expected_down);

    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn kick_device_sessions_cancels_pending_waiting_peer() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    ephemeral
        .put_relay_token(
            "tok-pending-kick",
            RelayTokenRecord {
                session_id: "sess-pending-kick".into(),
                host_id: "111122223".into(),
                client_id: "444455556".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let relay = Arc::new(RelayServer::new(store, ephemeral, RelayConfig::default()));

    let (mut cli, srv) = loopback_pair().await;
    let addr = srv.peer_addr().unwrap();
    let task = tokio::spawn(relay.clone().handle_connection(srv, addr));

    cli.write_all(&encode_relay_handshake(ROLE_HOST, "tok-pending-kick").unwrap())
        .await
        .unwrap();

    for _ in 0..50 {
        if !relay.pending.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.pending.len(), 1);

    let kicked = relay.kick_device_sessions("111122223");
    assert_eq!(kicked, 1);

    let mut reply = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), cli.read_exact(&mut reply))
        .await
        .expect("kicked waiting peer must receive REPLY_ERR promptly")
        .unwrap();
    assert_eq!(reply[0], REPLY_ERR);
    let _ = task.await;
    assert!(relay.pending.is_empty());
    relay.shutdown_all().await;
}

#[tokio::test]
async fn halfclose_grace_terminates_silent_opposite_peer() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig {
            halfclose_grace: Duration::from_millis(150),
            ..RelayConfig::default()
        },
    ));

    ephemeral
        .put_relay_token(
            "tok-hc-grace",
            RelayTokenRecord {
                session_id: "sess-hc-grace".into(),
                host_id: "111000111".into(),
                client_id: "222000222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    let mut host = TcpStream::connect(addr).await.unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-hc-grace").unwrap())
        .await
        .unwrap();
    client
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-hc-grace").unwrap())
        .await
        .unwrap();

    let mut ack = [0u8; 1];
    host.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    let payload = b"halfclose-payload-delivered-before-grace-expiry";
    host.write_all(payload).await.unwrap();
    host.shutdown().await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut received))
        .await
        .expect("client must receive full payload and FIN")
        .unwrap();
    assert_eq!(received, payload);

    // Client stays open and silent (never sends FIN); halfclose_grace=150ms must terminate session < 1s.
    let mut host_tail = [0u8; 16];
    let host_closed = tokio::time::timeout(Duration::from_secs(1), host.read(&mut host_tail))
        .await
        .expect("host must observe closure within halfclose_grace (< 1s)");
    assert!(matches!(host_closed, Ok(0) | Err(_)));

    let drained = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if relay.stats().active_sessions == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        drained.is_ok(),
        "active_sessions must drop to 0 within < 1s after halfclose_grace expiry"
    );
    assert_eq!(relay.stats().active_sessions, 0);

    drop(client);
    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn kick_session_terminates_pending_waiting_peer_and_active_session() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig {
            pair_timeout: Duration::from_secs(15),
            ..RelayConfig::default()
        },
    ));

    ephemeral
        .put_relay_token(
            "tok-kick-pending",
            RelayTokenRecord {
                session_id: "sess-kick-pending".into(),
                host_id: "111111111".into(),
                client_id: "222222222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    let mut host = TcpStream::connect(addr).await.unwrap();
    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-kick-pending").unwrap())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().pending_handshakes == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("waiting peer should enter pending queue");

    assert!(relay.kick_session("sess-kick-pending"));

    let mut reply = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), host.read_exact(&mut reply))
        .await
        .expect("pending peer must receive REPLY_ERR immediately on kick_session")
        .unwrap();
    assert_eq!(reply[0], REPLY_ERR);

    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().pending_handshakes != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pending_handshakes must drop to 0 after kick_session");

    assert!(!relay.kick_session("sess-kick-pending"));

    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[test]
fn session_kick_seq_enforces_hard_cap_and_evicted_floor_dekker_watermark() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = RelayServer::new(store, ephemeral, RelayConfig::default());

    let seq_before_first = relay.kick_seq.load(std::sync::atomic::Ordering::Acquire);
    assert!(!relay.kick_session("sess-evict-0"));
    for i in 1..16_500usize {
        let _ = relay.kick_session(&format!("sess-evict-{i}"));
    }

    assert!(
        relay.session_kick_seq.len() <= 16_384,
        "session_kick_seq must remain bounded by MAX_KICK_SEQ_ENTRIES, got {}",
        relay.session_kick_seq.len()
    );
    assert!(
        !relay.session_kick_seq.contains_key("sess-evict-0"),
        "oldest session key must be deterministically evicted by monotonic seq"
    );
    let evicted_floor = relay
        .evicted_session_kick_floor
        .load(std::sync::atomic::Ordering::Acquire);
    let latest_seq = relay.kick_seq.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        evicted_floor > seq_before_first && evicted_floor < latest_seq,
        "evicted_session_kick_floor ({evicted_floor}) must advance past {seq_before_first} without jumping to latest ({latest_seq})"
    );
    // Even though `sess-evict-0` was evicted by hard cap, `was_kicked_since` MUST still return
    // true for any peer whose connect_kick_seq predates the evicted watermark.
    assert!(relay.was_kicked_since("sess-evict-0", "111111111", "222222222", seq_before_first));
    // Unrelated peers arriving after `evicted_floor` must NOT suffer false-positive kicks.
    assert!(!relay.was_kicked_since("sess-unrelated", "333333333", "444444444", evicted_floor));
}

#[test]
fn device_kick_seq_enforces_hard_cap_and_evicted_floor_dekker_watermark() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = RelayServer::new(store, ephemeral, RelayConfig::default());

    let seq_before_first = relay.kick_seq.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(relay.kick_device_sessions("100000000"), 0);
    for i in 1..16_500usize {
        let _ = relay.kick_device_sessions(&format!("{:09}", 100_000_000 + i));
    }

    assert!(
        relay.device_kick_seq.len() <= 16_384,
        "device_kick_seq must remain bounded by MAX_KICK_SEQ_ENTRIES, got {}",
        relay.device_kick_seq.len()
    );
    assert!(
        !relay.device_kick_seq.contains_key("100000000"),
        "oldest device key must be deterministically evicted by monotonic seq"
    );
    let evicted_floor = relay
        .evicted_device_kick_floor
        .load(std::sync::atomic::Ordering::Acquire);
    let latest_seq = relay.kick_seq.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        evicted_floor > seq_before_first && evicted_floor < latest_seq,
        "evicted_device_kick_floor ({evicted_floor}) must advance past {seq_before_first} without jumping to latest ({latest_seq})"
    );
    // Even though `100000000` was evicted by hard cap, `was_kicked_since` MUST still return true
    // for any peer whose connect_kick_seq predates the evicted device watermark.
    assert!(relay.was_kicked_since("sess-other", "100000000", "222222222", seq_before_first));
    // Unrelated peers arriving after `evicted_floor` must NOT suffer false-positive kicks.
    assert!(!relay.was_kicked_since("sess-other", "333333333", "444444444", evicted_floor));
}

#[test]
fn concurrent_device_kick_burst_across_hard_cap_never_misses_dekker_check() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(store, ephemeral, RelayConfig::default()));

    // Pre-seed near the hard cap and record an early kicked device.
    let seq_before_victim = relay.kick_seq.load(std::sync::atomic::Ordering::Acquire);
    let _ = relay.kick_device_sessions("500000000");
    for i in 1..16_300usize {
        let _ = relay.kick_device_sessions(&format!("{:09}", 500_000_000 + i));
    }

    let threads = 4usize;
    let per_thread = 150usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads + 1));
    let mut handles = Vec::with_capacity(threads + 1);

    for t in 0..threads {
        let r = Arc::clone(&relay);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for j in 0..per_thread {
                let id = 600_000_000 + t * per_thread + j;
                let _ = r.kick_device_sessions(&format!("{id:09}"));
            }
        }));
    }

    // Concurrent reader continuously checking `was_kicked_since` across eviction boundaries.
    {
        let r = Arc::clone(&relay);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..2_000 {
                assert!(
                    r.was_kicked_since("sess-check", "500000000", "222222222", seq_before_victim),
                    "victim kicked before hard-cap eviction must never observe a TOCTOU miss"
                );
            }
        }));
    }

    for h in handles {
        h.join().expect("concurrent kick thread must not panic");
    }

    assert!(!relay
        .device_kick_pruning
        .load(std::sync::atomic::Ordering::Acquire));
    assert!(
        relay.device_kick_seq.len() <= 16_384 + threads,
        "single-flight eviction must keep map tightly bounded, got {}",
        relay.device_kick_seq.len()
    );
    assert!(relay.was_kicked_since("sess-check", "500000000", "222222222", seq_before_victim));
}

#[test]
fn cleanup_stale_state_at_prunes_expired_kick_seqs_without_advancing_evicted_floor() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = RelayServer::new(store, ephemeral, RelayConfig::default());

    for i in 0..128usize {
        let _ = relay.kick_session(&format!("sess-ttl-{i}"));
        let _ = relay.kick_device_sessions(&format!("{:09}", 200_000_000 + i));
    }
    assert_eq!(relay.session_kick_seq.len(), 128);
    assert_eq!(relay.device_kick_seq.len(), 128);

    // Before TTL expires, nothing is reclaimed.
    let before_ttl = std::time::Instant::now() + Duration::from_secs(1);
    assert_eq!(relay.cleanup_stale_state_at(before_ttl), 0);
    assert_eq!(relay.session_kick_seq.len(), 128);
    assert_eq!(relay.device_kick_seq.len(), 128);

    // Past TTL, all entries are removed and maps shrink to zero without advancing evicted floors.
    let after_ttl = std::time::Instant::now() + relay.kick_seq_ttl() + Duration::from_secs(1);
    assert_eq!(relay.cleanup_stale_state_at(after_ttl), 256);
    assert!(relay.session_kick_seq.is_empty());
    assert!(relay.device_kick_seq.is_empty());
    assert_eq!(relay.session_kick_seq.capacity(), 0);
    assert_eq!(relay.device_kick_seq.capacity(), 0);
    assert_eq!(
        relay
            .evicted_session_kick_floor
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    assert_eq!(
        relay
            .evicted_device_kick_floor
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
}

#[test]
fn kick_seq_ttl_covers_full_handshake_and_pair_lifecycle_for_custom_timeouts() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());

    let default_relay = RelayServer::new(
        Arc::clone(&store) as Arc<dyn crate::store::DeviceStore>,
        Arc::clone(&ephemeral) as Arc<dyn crate::ephemeral::EphemeralStore>,
        RelayConfig::default(),
    );
    assert!(
        default_relay.kick_seq_ttl() >= Duration::from_secs(120),
        "default kick_seq_ttl must be at least 120s, got {:?}",
        default_relay.kick_seq_ttl()
    );

    let long_cfg = RelayConfig {
        handshake_timeout: Duration::from_secs(100),
        pair_timeout: Duration::from_secs(100),
        ..RelayConfig::default()
    };
    let long_relay = RelayServer::new(store, ephemeral, long_cfg);
    // 3 * handshake_timeout (300s) + pair_timeout (100s) + 60s headroom = 460s.
    assert_eq!(long_relay.kick_seq_ttl(), Duration::from_secs(460));
}
