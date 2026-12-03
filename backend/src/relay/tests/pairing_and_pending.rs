use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore, RelayTokenRecord};
use crate::relay::types::RelayStream;
use crate::relay::{
    encode_relay_handshake, CancellationFlag, RelayConfig, RelayError, RelayServer, MAX_TOKEN_LEN,
    REPLY_ERR, REPLY_OK, ROLE_CLIENT, ROLE_HOST,
};
use crate::store::MemoryDeviceStore;

use super::{loopback_pair, SlowEphemeralStore};

#[test]
fn handshake_encoding_validation() {
    let frame = encode_relay_handshake(ROLE_HOST, "abc123").expect("valid");
    assert_eq!(&frame[0..4], b"RCR1");
    assert_eq!(frame[4], ROLE_HOST);
    assert_eq!(frame[5], 6);
    assert_eq!(&frame[6..], b"abc123");

    assert!(matches!(
        encode_relay_handshake(0, "abc"),
        Err(RelayError::InvalidRole(0))
    ));
    assert!(matches!(
        encode_relay_handshake(ROLE_CLIENT, ""),
        Err(RelayError::InvalidTokenLength(0))
    ));
    assert!(matches!(
        encode_relay_handshake(ROLE_CLIENT, &"a".repeat(MAX_TOKEN_LEN + 1)),
        Err(RelayError::InvalidTokenLength(_))
    ));
}

#[tokio::test]
async fn relay_pairs_transfers_and_records_log() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    ephemeral
        .put_relay_token(
            "tok-unit-1",
            RelayTokenRecord {
                session_id: "sess-unit-1".into(),
                host_id: "111222333".into(),
                client_id: "444555666".into(),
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

    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-unit-1").unwrap())
        .await
        .unwrap();
    client
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-unit-1").unwrap())
        .await
        .unwrap();

    let mut h_reply = [0u8; 1];
    let mut c_reply = [0u8; 1];
    host.read_exact(&mut h_reply).await.unwrap();
    client.read_exact(&mut c_reply).await.unwrap();
    assert_eq!(h_reply[0], REPLY_OK);
    assert_eq!(c_reply[0], REPLY_OK);

    // Bidirectional small payload + half-close.
    host.write_all(b"hello-from-host").await.unwrap();
    host.shutdown().await.unwrap();
    client.write_all(b"hello-from-client").await.unwrap();
    client.shutdown().await.unwrap();

    let mut got_at_client = Vec::new();
    let mut got_at_host = Vec::new();
    client.read_to_end(&mut got_at_client).await.unwrap();
    host.read_to_end(&mut got_at_host).await.unwrap();

    assert_eq!(got_at_client, b"hello-from-host");
    assert_eq!(got_at_host, b"hello-from-client");

    // Wait briefly for relay session cleanup and DB log persistence.
    for _ in 0..50 {
        if !store.relay_logs().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let logs = store.relay_logs();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].session_id, "sess-unit-1");
    assert_eq!(logs[0].bytes_up, b"hello-from-host".len() as u64);
    assert_eq!(logs[0].bytes_down, b"hello-from-client".len() as u64);

    let stats = relay.stats();
    assert_eq!(stats.active_sessions, 0);
    assert_eq!(stats.total_sessions, 1);
    assert_eq!(
        stats.total_relay_bytes,
        (b"hello-from-host".len() + b"hello-from-client".len()) as u64
    );

    server_task.abort();
}

#[tokio::test]
async fn h2_peer1_disconnect_frees_pending_slot_immediately() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig {
            pair_timeout: Duration::from_secs(30),
            ..RelayConfig::default()
        },
    ));

    ephemeral
        .put_relay_token(
            "tok-h2-drop",
            RelayTokenRecord {
                session_id: "sess-h2-drop".into(),
                host_id: "100000001".into(),
                client_id: "200000002".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    let mut peer1 = TcpStream::connect(addr).await.unwrap();
    peer1
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-h2-drop").unwrap())
        .await
        .unwrap();

    for _ in 0..100 {
        if relay.stats().pending_handshakes == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.stats().pending_handshakes, 1);

    // Disconnect Peer 1 cleanly; slot must be freed promptly (well before 30s pair_timeout).
    drop(peer1);

    let freed = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if relay.stats().pending_handshakes == 0 && relay.pending.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        freed.is_ok(),
        "pending slot must be freed immediately on Peer 1 disconnect"
    );
    assert_eq!(relay.pending_count.load(Ordering::Acquire), 0);

    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn h2_peer1_pipelined_payload_preserved_while_waiting() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    ephemeral
        .put_relay_token(
            "tok-h2-pipe",
            RelayTokenRecord {
                session_id: "sess-h2-pipe".into(),
                host_id: "101000001".into(),
                client_id: "202000002".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    // Peer 1 pipelines application payload immediately after the handshake before Peer 2 arrives.
    let mut peer1 = TcpStream::connect(addr).await.unwrap();
    let mut first_write = encode_relay_handshake(ROLE_HOST, "tok-h2-pipe").unwrap();
    first_write.extend_from_slice(b"pipelined-payload-bytes");
    peer1.write_all(&first_write).await.unwrap();

    for _ in 0..100 {
        if relay.stats().pending_handshakes == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Give peek loop a moment to observe the pipelined data without disconnecting or spinning.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(relay.stats().pending_handshakes, 1);

    let mut peer2 = TcpStream::connect(addr).await.unwrap();
    peer2
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-h2-pipe").unwrap())
        .await
        .unwrap();

    let mut ack = [0u8; 1];
    peer1.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    peer2.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    let mut received = vec![0u8; b"pipelined-payload-bytes".len()];
    tokio::time::timeout(Duration::from_secs(2), peer2.read_exact(&mut received))
        .await
        .expect("pipelined bytes must arrive intact at Peer 2")
        .unwrap();
    assert_eq!(received, b"pipelined-payload-bytes");

    drop(peer1);
    drop(peer2);
    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn h2_broken_waiting_peer_sends_err_to_surviving_peer() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(store, ephemeral, RelayConfig::default()));

    let (waiting_client_end, waiting_server_end) = loopback_pair().await;
    let (mut arriving_client_end, arriving_server_end) = loopback_pair().await;

    // Break the waiting peer and wait until the kernel actually delivers EOF to waiting_server_end.
    drop(waiting_client_end);
    let mut peek_buf = [0u8; 1];
    assert_eq!(waiting_server_end.peek(&mut peek_buf).await.unwrap(), 0);

    let record = RelayTokenRecord {
        session_id: "sess-broken-waiter".into(),
        host_id: "111111111".into(),
        client_id: "222222222".into(),
    };
    relay
        .clone()
        .run_paired_session(
            record,
            ROLE_HOST,
            RelayStream::Plain(waiting_server_end),
            RelayStream::Plain(arriving_server_end),
            Vec::new(),
            None,
            None,
            CancellationFlag::new(),
            0,
        )
        .await;

    let mut reply = [0u8; 1];
    tokio::time::timeout(
        Duration::from_secs(2),
        arriving_client_end.read_exact(&mut reply),
    )
    .await
    .expect("surviving peer must receive REPLY_ERR")
    .unwrap();
    assert_eq!(reply[0], REPLY_ERR);
    assert_eq!(relay.stats().total_sessions, 0);
    assert_eq!(relay.stats().active_sessions, 0);
}

#[tokio::test]
async fn m1_cancel_during_resolve_and_wait_cleans_up_pending() {
    // Part A: Abort during PendingSlot::Resolving removes key, decrements pending_count,
    // and wakes any WaitResolve sibling with REPLY_ERR.
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let slow = Arc::new(SlowEphemeralStore {
        inner: MemoryEphemeralStore::new(),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    slow.put_relay_token(
        "tok-m1-resolve",
        RelayTokenRecord {
            session_id: "sess-m1-resolve".into(),
            host_id: "111111111".into(),
            client_id: "222222222".into(),
        },
        Duration::from_secs(30),
    )
    .await
    .unwrap();

    let store = Arc::new(MemoryDeviceStore::new());
    let relay = Arc::new(RelayServer::new(
        store.clone(),
        slow.clone(),
        RelayConfig {
            handshake_timeout: Duration::from_secs(5),
            pair_timeout: Duration::from_secs(30),
            ..RelayConfig::default()
        },
    ));

    let (mut p1_cli, p1_srv) = loopback_pair().await;
    let p1_addr = p1_srv.peer_addr().unwrap();
    let entered_fut = entered.notified();
    tokio::pin!(entered_fut);
    entered_fut.as_mut().enable();

    let p1_task = tokio::spawn(relay.clone().handle_connection(p1_srv, p1_addr));
    p1_cli
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-m1-resolve").unwrap())
        .await
        .unwrap();
    entered_fut.await;
    assert_eq!(relay.stats().pending_handshakes, 1);

    // Second peer arrives while first is in Resolving -> enters WaitResolve.
    let (mut p2_cli, p2_srv) = loopback_pair().await;
    let p2_addr = p2_srv.peer_addr().unwrap();
    let p2_task = tokio::spawn(relay.clone().handle_connection(p2_srv, p2_addr));
    p2_cli
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-m1-resolve").unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Abort Peer 1 mid-take_relay_token.
    p1_task.abort();
    let _ = p1_task.await;

    assert_eq!(relay.stats().pending_handshakes, 0);
    assert!(relay.pending.is_empty());

    let mut p2_reply = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), p2_cli.read_exact(&mut p2_reply))
        .await
        .expect("WaitResolve peer must promptly receive REPLY_ERR when resolver drops")
        .unwrap();
    assert_eq!(p2_reply[0], REPLY_ERR);
    let _ = p2_task.await;

    // Part B: Hung take_relay_token times out at handshake_timeout and cleans up pending.
    let relay_timeout = Arc::new(RelayServer::new(
        store.clone(),
        slow,
        RelayConfig {
            handshake_timeout: Duration::from_millis(80),
            pair_timeout: Duration::from_secs(30),
            ..RelayConfig::default()
        },
    ));
    let (mut pt_cli, pt_srv) = loopback_pair().await;
    let pt_addr = pt_srv.peer_addr().unwrap();
    let pt_task = tokio::spawn(relay_timeout.clone().handle_connection(pt_srv, pt_addr));
    pt_cli
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-m1-timeout").unwrap())
        .await
        .unwrap();

    let mut pt_reply = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), pt_cli.read_exact(&mut pt_reply))
        .await
        .expect("timed-out token lookup must return REPLY_ERR")
        .unwrap();
    assert_eq!(pt_reply[0], REPLY_ERR);
    let _ = pt_task.await;
    assert_eq!(relay_timeout.stats().pending_handshakes, 0);
    assert!(relay_timeout.pending.is_empty());

    // Part C: Abort during PendingSlot::Waiting removes wait_id slot and sets pending_count == 0.
    let fast_ephemeral = Arc::new(MemoryEphemeralStore::new());
    fast_ephemeral
        .put_relay_token(
            "tok-m1-wait",
            RelayTokenRecord {
                session_id: "sess-m1-wait".into(),
                host_id: "111111111".into(),
                client_id: "222222222".into(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let relay_wait = Arc::new(RelayServer::new(
        store,
        fast_ephemeral,
        RelayConfig {
            pair_timeout: Duration::from_secs(30),
            ..RelayConfig::default()
        },
    ));
    let (mut pw_cli, pw_srv) = loopback_pair().await;
    let pw_addr = pw_srv.peer_addr().unwrap();
    let pw_task = tokio::spawn(relay_wait.clone().handle_connection(pw_srv, pw_addr));
    pw_cli
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-m1-wait").unwrap())
        .await
        .unwrap();
    for _ in 0..100 {
        if relay_wait.stats().pending_handshakes == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(relay_wait.stats().pending_handshakes, 1);

    pw_task.abort();
    let _ = pw_task.await;
    assert_eq!(relay_wait.stats().pending_handshakes, 0);
    assert!(relay_wait.pending.is_empty());
}

#[tokio::test]
async fn m3_pending_capacity_enforced_with_atomic_count() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig {
            pair_timeout: Duration::from_secs(30),
            max_pending: 2,
            ..RelayConfig::default()
        },
    ));

    for (tok, sess) in [
        ("tok-cap-1", "s1"),
        ("tok-cap-2", "s2"),
        ("tok-cap-3", "s3"),
    ] {
        ephemeral
            .put_relay_token(
                tok,
                RelayTokenRecord {
                    session_id: sess.into(),
                    host_id: "111111111".into(),
                    client_id: "222222222".into(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    let mut h1 = TcpStream::connect(addr).await.unwrap();
    let mut h2 = TcpStream::connect(addr).await.unwrap();
    h1.write_all(&encode_relay_handshake(ROLE_HOST, "tok-cap-1").unwrap())
        .await
        .unwrap();
    h2.write_all(&encode_relay_handshake(ROLE_HOST, "tok-cap-2").unwrap())
        .await
        .unwrap();

    for _ in 0..100 {
        if relay.stats().pending_handshakes == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(relay.stats().pending_handshakes, 2);

    // 3rd distinct token must be rejected because pending_count == max_pending (2).
    let mut h3 = TcpStream::connect(addr).await.unwrap();
    h3.write_all(&encode_relay_handshake(ROLE_HOST, "tok-cap-3").unwrap())
        .await
        .unwrap();
    let mut reply = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), h3.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[0], REPLY_ERR);
    assert_eq!(relay.stats().pending_handshakes, 2);

    // Matching an existing pending key must STILL succeed at max_pending capacity.
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-cap-1").unwrap())
        .await
        .unwrap();
    h1.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], REPLY_OK);
    c1.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], REPLY_OK);

    assert_eq!(relay.stats().pending_handshakes, 1);

    drop(h1);
    drop(c1);
    drop(h2);
    relay.shutdown_all().await;
    let _ = server_task.await;
    assert_eq!(relay.stats().pending_handshakes, 0);
}
