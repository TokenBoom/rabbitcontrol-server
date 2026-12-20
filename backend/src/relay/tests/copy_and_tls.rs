use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore, RelayTokenRecord};
use crate::relay::copy::{
    copy_bidirectional_pooled, copy_bidirectional_pooled_with_pool, CopyBufPool, COPY_BUF_POOL,
    COPY_BUF_SIZE, COPY_POOL_SHARDS, COPY_POOL_SHARD_CAP, USERSPACE_YIELD_BYTES,
};
use crate::relay::types::RelayStream;
use crate::relay::{
    copy_bidirectional_userspace, encode_relay_handshake, CancellationFlag, RelayConfig,
    RelayServer, DEFAULT_HALFCLOSE_GRACE, REPLY_OK, ROLE_CLIENT, ROLE_HOST,
};
use crate::store::{
    CreateUserInput, DeviceCertRecord, DeviceStore, MemoryDeviceStore, PkiStore, RegisterInput,
    UserStore, STATUS_ACTIVE,
};

use super::{loopback_pair, make_pattern_bytes, write_vectored_all};

#[tokio::test]
async fn m2_hard_reset_tears_down_reverse_direction_promptly() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    ephemeral
        .put_relay_token(
            "tok-m2-rst",
            RelayTokenRecord {
                session_id: "sess-m2-rst".into(),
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
    let mut client = TcpStream::connect(addr).await.unwrap();
    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-m2-rst").unwrap())
        .await
        .unwrap();
    client
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-m2-rst").unwrap())
        .await
        .unwrap();
    let mut ack = [0u8; 1];
    host.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    // Exchange one message to ensure both directions are actively pumping.
    host.write_all(b"ping").await.unwrap();
    let mut ping = [0u8; 4];
    client.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");

    // Force an immediate TCP RST (ECONNRESET) from host while client stays completely silent.
    SockRef::from(&host)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(host);

    // Silent client must observe closure promptly because hard error cancels reverse pump.
    let mut buf = [0u8; 16];
    let res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("reverse direction must tear down promptly on TCP RST");
    assert!(matches!(res, Ok(0) | Err(_)));

    let drained = tokio::time::timeout(Duration::from_secs(2), async {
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
        "active_sessions must return to 0 promptly after TCP RST"
    );

    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn m2_clean_half_close_preserves_reverse_direction() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    ephemeral
        .put_relay_token(
            "tok-m2-halfclose",
            RelayTokenRecord {
                session_id: "sess-m2-halfclose".into(),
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
    let mut client = TcpStream::connect(addr).await.unwrap();
    host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-m2-halfclose").unwrap())
        .await
        .unwrap();
    client
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-m2-halfclose").unwrap())
        .await
        .unwrap();
    let mut ack = [0u8; 1];
    host.read_exact(&mut ack).await.unwrap();
    client.read_exact(&mut ack).await.unwrap();

    // Host writes request and half-closes (FIN) BEFORE client responds.
    host.write_all(b"half-close-req").await.unwrap();
    host.shutdown().await.unwrap();

    // Client reads until clean EOF from host.
    let mut req = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut req))
        .await
        .expect("client must read host payload + EOF")
        .unwrap();
    assert_eq!(req, b"half-close-req");

    // Reverse direction must still be open so client can reply after host's FIN.
    client.write_all(b"reply-after-fin").await.unwrap();
    client.shutdown().await.unwrap();

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), host.read_to_end(&mut resp))
        .await
        .expect("host must receive reverse reply after half-close")
        .unwrap();
    assert_eq!(resp, b"reply-after-fin");

    relay.shutdown_all().await;
    let _ = server_task.await;
}

fn pool_live(pool: &CopyBufPool) -> usize {
    pool.live.load(Ordering::SeqCst)
}

fn pool_pooled_count(pool: &CopyBufPool) -> usize {
    pool.shards
        .iter()
        .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).len())
        .sum()
}

#[tokio::test]
async fn copy_buf_pool_returns_buffers_when_idle_and_closed() {
    let local_pool: &'static CopyBufPool = Box::leak(Box::new(CopyBufPool::new()));
    assert_eq!(pool_live(local_pool), 0);

    // Exceed global pool capacity (8 * 32 = 256) and ensure cap & live tracking hold.
    let mut checked_out = Vec::new();
    for _ in 0..(COPY_POOL_SHARDS * COPY_POOL_SHARD_CAP + 16) {
        checked_out.push(local_pool.get());
    }
    assert_eq!(
        pool_live(local_pool),
        COPY_POOL_SHARDS * COPY_POOL_SHARD_CAP + 16
    );
    drop(checked_out);
    assert_eq!(pool_live(local_pool), 0);
    assert!(pool_pooled_count(local_pool) <= COPY_POOL_SHARDS * COPY_POOL_SHARD_CAP);

    // Active session parked on Pending must hold 0 live buffers, and 0 after close.
    let (mut a_cli, mut a_srv) = loopback_pair().await;
    let (mut b_cli, mut b_srv) = loopback_pair().await;
    let up = Arc::new(AtomicU64::new(0));
    let down = Arc::new(AtomicU64::new(0));
    let cancel = CancellationFlag::new();
    let cancel_task = cancel.clone();
    let up_task = Arc::clone(&up);
    let down_task = Arc::clone(&down);

    let pump = tokio::spawn(async move {
        copy_bidirectional_pooled_with_pool(
            &mut a_srv,
            &mut b_srv,
            up_task,
            down_task,
            None,
            None,
            cancel_task,
            DEFAULT_HALFCLOSE_GRACE,
            local_pool,
        )
        .await
    });

    a_cli.write_all(b"ping-pool-idle").await.unwrap();
    let mut buf = [0u8; 14];
    b_cli.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping-pool-idle");

    // Let the pump drain back to Poll::Pending on both directions.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        pool_live(local_pool),
        0,
        "idle active relay session waiting on Pending must hold 0 PooledBufs"
    );

    cancel.cancel();
    pump.await.unwrap().unwrap();
    assert_eq!(
        pool_live(local_pool),
        0,
        "closed relay session must hold 0 PooledBufs"
    );

    // Also check global COPY_BUF_POOL settles to 0 when idle.
    let global_zero = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if pool_live(&COPY_BUF_POOL) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(global_zero.is_ok(), "global COPY_BUF_POOL live must be 0");
}

#[tokio::test]
async fn relay_stream_write_vectored_forwarding_plain_and_tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Plain RelayStream
    {
        let (mut cli, srv) = loopback_pair().await;
        let expected_vectored = srv.is_write_vectored();
        let mut relay_plain = RelayStream::Plain(srv);
        assert_eq!(relay_plain.is_write_vectored(), expected_vectored);

        write_vectored_all(&mut relay_plain, vec![b"plain-", b"vectored-", b"payload"])
            .await
            .unwrap();
        relay_plain.shutdown().await.unwrap();

        let mut got = Vec::new();
        cli.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"plain-vectored-payload");
    }

    // 2. TLS RelayStream
    {
        let pki = crate::pki::PkiAuthority::generate_ephemeral().unwrap();
        let server_cert = pki
            .issue_default_server_tls_cert(Some("127.0.0.1"), &[])
            .unwrap();
        let server_tls_cfg = pki.build_server_tls_config(&server_cert, false).unwrap();
        let acceptor = TlsAcceptor::from(server_tls_cfg);

        let roots = pki.root_cert_store().unwrap();
        let client_tls_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_tls_cfg);

        let (cli_tcp, srv_tcp) = loopback_pair().await;
        let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let (cli_res, srv_res) = tokio::join!(
            connector.connect(server_name, cli_tcp),
            acceptor.accept(srv_tcp)
        );
        let mut cli_tls = cli_res.unwrap();
        let srv_tls = srv_res.unwrap();

        let expected_vectored = srv_tls.is_write_vectored();
        let mut relay_tls = RelayStream::Tls(Box::new(srv_tls));
        assert_eq!(relay_tls.is_write_vectored(), expected_vectored);

        write_vectored_all(&mut relay_tls, vec![b"tls-", b"vectored-", b"payload"])
            .await
            .unwrap();
        relay_tls.shutdown().await.unwrap();

        let mut got = Vec::new();
        cli_tls.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"tls-vectored-payload");
    }
}

#[tokio::test]
async fn full_duplex_simultaneous_transfer_plain_and_mtls() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let up_payload = make_pattern_bytes(512 * 1024, 0x17);
    let down_payload = make_pattern_bytes(384 * 1024, 0xA3);

    // 1. Plain full-duplex simultaneous transfer (> 256 KiB each direction)
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let relay = Arc::new(RelayServer::new(
            store.clone(),
            ephemeral.clone(),
            RelayConfig::default(),
        ));

        ephemeral
            .put_relay_token(
                "tok-fd-plain",
                RelayTokenRecord {
                    session_id: "sess-fd-plain".into(),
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
        let mut client = TcpStream::connect(addr).await.unwrap();
        host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-fd-plain").unwrap())
            .await
            .unwrap();
        client
            .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-fd-plain").unwrap())
            .await
            .unwrap();

        let mut ack = [0u8; 1];
        host.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], REPLY_OK);
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], REPLY_OK);

        let (mut h_r, mut h_w) = tokio::io::split(host);
        let (mut c_r, mut c_w) = tokio::io::split(client);

        let mut got_up = Vec::with_capacity(up_payload.len());
        let mut got_down = Vec::with_capacity(down_payload.len());

        let (hw, hr, cw, cr) = tokio::join!(
            async {
                h_w.write_all(&up_payload).await?;
                h_w.shutdown().await
            },
            h_r.read_to_end(&mut got_down),
            async {
                c_w.write_all(&down_payload).await?;
                c_w.shutdown().await
            },
            c_r.read_to_end(&mut got_up),
        );
        hw.unwrap();
        hr.unwrap();
        cw.unwrap();
        cr.unwrap();

        assert_eq!(got_up, up_payload);
        assert_eq!(got_down, down_payload);

        for _ in 0..100 {
            if relay.stats().active_sessions == 0 && !store.relay_logs().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = relay.stats();
        assert_eq!(stats.active_sessions, 0);
        assert_eq!(stats.total_bytes_up, up_payload.len() as u64);
        assert_eq!(stats.total_bytes_down, down_payload.len() as u64);

        let logs = store.relay_logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].bytes_up, up_payload.len() as u64);
        assert_eq!(logs[0].bytes_down, down_payload.len() as u64);

        relay.shutdown_all().await;
        let _ = server_task.await;
    }

    // 2. mTLS full-duplex simultaneous transfer (> 256 KiB each direction)
    {
        let store = Arc::new(MemoryDeviceStore::new());
        let ephemeral = Arc::new(MemoryEphemeralStore::new());
        let pki = crate::pki::PkiAuthority::generate_ephemeral().unwrap();
        let server_cert = pki
            .issue_default_server_tls_cert(Some("127.0.0.1"), &[])
            .unwrap();
        let relay_mtls = pki.build_server_tls_config(&server_cert, true).unwrap();

        let user = store
            .create_user(CreateUserInput {
                email: "relay-mtls@rc.local".into(),
                display_name: "Relay mTLS Test".into(),
                password_hash: "not-used-in-mtls-test".into(),
                role: "user".into(),
                status: STATUS_ACTIVE.into(),
                must_change_password: false,
            })
            .await
            .unwrap();
        let user_id = user.id;

        let host_dev = store
            .register_or_get(RegisterInput {
                device_key: "host-mtls-key".into(),
                hostname: "host-mtls".into(),
                os: "macos".into(),
                app_version: String::new(),
                arch: String::new(),
                device_group: "test".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .bind_device_to_user(&host_dev.device_id, user_id, None, None)
            .await
            .unwrap();

        let client_dev = store
            .register_or_get(RegisterInput {
                device_key: "client-mtls-key".into(),
                hostname: "client-mtls".into(),
                os: "macos".into(),
                app_version: String::new(),
                arch: String::new(),
                device_group: "test".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .bind_device_to_user(&client_dev.device_id, user_id, None, None)
            .await
            .unwrap();
        let issue_client_cfg = |device_id: &str| {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "rc-device");
            let csr = params.serialize_request(&kp).unwrap();
            let issued = pki
                .issue_device_cert(csr.pem().unwrap().as_bytes(), user_id, device_id)
                .unwrap();

            let mut ca_reader = std::io::BufReader::new(issued.ca_cert_pem.as_bytes());
            let ca_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
                rustls_pemfile::certs(&mut ca_reader)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for c in ca_certs {
                roots.add(c).unwrap();
            }

            let mut leaf_reader = std::io::BufReader::new(issued.cert_pem.as_bytes());
            let leaf_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
                rustls_pemfile::certs(&mut leaf_reader)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
            );
            let client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(leaf_chain, key)
                .unwrap(),
            );
            let cert_record = DeviceCertRecord {
                serial_hex: issued.serial_hex,
                user_id,
                device_id: device_id.to_string(),
                fingerprint_sha256: issued.fingerprint_sha256,
                cert_pem: issued.cert_pem,
                issued_at: issued.issued_at,
                expires_at: issued.expires_at,
                revoked_at: None,
                revoke_reason: None,
            };
            (client_cfg, cert_record)
        };

        let (host_tls_cfg, host_rec) = issue_client_cfg(&host_dev.device_id);
        let (client_tls_cfg, client_rec) = issue_client_cfg(&client_dev.device_id);
        store.insert_device_cert(host_rec).await.unwrap();
        store.insert_device_cert(client_rec).await.unwrap();

        ephemeral
            .put_relay_token(
                "tok-fd-mtls",
                RelayTokenRecord {
                    session_id: "sess-fd-mtls".into(),
                    host_id: host_dev.device_id.clone(),
                    client_id: client_dev.device_id.clone(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap();

        let relay = Arc::new(RelayServer::new(
            store.clone(),
            ephemeral.clone(),
            RelayConfig::default(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(relay.clone().serve_tls_on_listener(
            listener,
            relay_mtls,
            store.clone(),
        ));

        let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let host_tcp = TcpStream::connect(addr).await.unwrap();
        let client_tcp = TcpStream::connect(addr).await.unwrap();
        let mut host = tokio_rustls::TlsConnector::from(host_tls_cfg)
            .connect(server_name.clone(), host_tcp)
            .await
            .unwrap();
        let mut client = tokio_rustls::TlsConnector::from(client_tls_cfg)
            .connect(server_name, client_tcp)
            .await
            .unwrap();

        host.write_all(&encode_relay_handshake(ROLE_HOST, "tok-fd-mtls").unwrap())
            .await
            .unwrap();
        host.flush().await.unwrap();
        client
            .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-fd-mtls").unwrap())
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut ack = [0u8; 1];
        host.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], REPLY_OK);
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], REPLY_OK);

        let (mut h_r, mut h_w) = tokio::io::split(host);
        let (mut c_r, mut c_w) = tokio::io::split(client);

        let mut got_up = Vec::with_capacity(up_payload.len());
        let mut got_down = Vec::with_capacity(down_payload.len());

        let (hw, hr, cw, cr) = tokio::join!(
            async {
                h_w.write_all(&up_payload).await?;
                h_w.flush().await?;
                h_w.shutdown().await
            },
            h_r.read_to_end(&mut got_down),
            async {
                c_w.write_all(&down_payload).await?;
                c_w.flush().await?;
                c_w.shutdown().await
            },
            c_r.read_to_end(&mut got_up),
        );
        hw.unwrap();
        hr.unwrap();
        cw.unwrap();
        cr.unwrap();

        assert_eq!(got_up, up_payload);
        assert_eq!(got_down, down_payload);

        for _ in 0..100 {
            if relay.stats().active_sessions == 0 && !store.relay_logs().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = relay.stats();
        assert_eq!(stats.active_sessions, 0);
        assert_eq!(stats.total_bytes_up, up_payload.len() as u64);
        assert_eq!(stats.total_bytes_down, down_payload.len() as u64);

        let logs = store.relay_logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].bytes_up, up_payload.len() as u64);
        assert_eq!(logs[0].bytes_down, down_payload.len() as u64);

        relay.shutdown_all().await;
        let _ = server_task.await;
    }
}

#[tokio::test]
async fn userspace_yield_budget_and_bidirectional_fairness_under_burst() {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    const {
        assert!(USERSPACE_YIELD_BYTES <= 256 * 1024);
        assert!(USERSPACE_YIELD_BYTES == 128 * 1024);
    }

    #[derive(Default)]
    struct MockEndpointState {
        read_chunks: VecDeque<Vec<u8>>,
        eof: bool,
        written: Vec<u8>,
        flushes: usize,
        peer_written_at_first_write: Option<usize>,
        peer_flushes_at_first_write: Option<usize>,
    }

    struct MockStream {
        self_state: Arc<Mutex<MockEndpointState>>,
        peer_state: Arc<Mutex<MockEndpointState>>,
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut st = self.self_state.lock().unwrap();
            if let Some(chunk) = st.read_chunks.front_mut() {
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take == chunk.len() {
                    st.read_chunks.pop_front();
                } else {
                    chunk.drain(..take);
                }
                Poll::Ready(Ok(()))
            } else if st.eof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let peer_snapshot = {
                let peer = self.peer_state.lock().unwrap();
                (peer.written.len(), peer.flushes)
            };
            let mut st = self.self_state.lock().unwrap();
            if st.peer_written_at_first_write.is_none() {
                st.peer_written_at_first_write = Some(peer_snapshot.0);
                st.peer_flushes_at_first_write = Some(peer_snapshot.1);
            }
            st.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut st = self.self_state.lock().unwrap();
            st.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let host_state = Arc::new(Mutex::new(MockEndpointState::default()));
    let client_state = Arc::new(Mutex::new(MockEndpointState::default()));

    let burst_chunk_count = 16usize; // 16 * 64 KiB = 1 MiB Host -> Client video burst
    let burst_total = burst_chunk_count * COPY_BUF_SIZE;
    {
        let mut h = host_state.lock().unwrap();
        for i in 0..burst_chunk_count {
            h.read_chunks
                .push_back(vec![0x40u8.wrapping_add(i as u8); COPY_BUF_SIZE]);
        }
        h.eof = true;
    }
    let ctrl_msg = b"idr-request-ctrl";
    {
        let mut c = client_state.lock().unwrap();
        c.read_chunks.push_back(ctrl_msg.to_vec());
        c.eof = true;
    }

    let mut host_stream = MockStream {
        self_state: Arc::clone(&host_state),
        peer_state: Arc::clone(&client_state),
    };
    let mut client_stream = MockStream {
        self_state: Arc::clone(&client_state),
        peer_state: Arc::clone(&host_state),
    };

    let bytes_up = Arc::new(AtomicU64::new(0));
    let bytes_down = Arc::new(AtomicU64::new(0));
    let cancel = CancellationFlag::new();

    tokio::time::timeout(
        Duration::from_secs(2),
        copy_bidirectional_pooled(
            &mut host_stream,
            &mut client_stream,
            Arc::clone(&bytes_up),
            Arc::clone(&bytes_down),
            None,
            None,
            cancel,
            DEFAULT_HALFCLOSE_GRACE,
        ),
    )
    .await
    .expect("bidirectional relay must complete promptly")
    .expect("relay copy ok");

    assert_eq!(bytes_up.load(Ordering::Relaxed), burst_total as u64);
    assert_eq!(bytes_down.load(Ordering::Relaxed), ctrl_msg.len() as u64);

    {
        let h = host_state.lock().unwrap();
        let c = client_state.lock().unwrap();
        assert_eq!(h.written, ctrl_msg);
        assert_eq!(c.written.len(), burst_total);
        // Host -> Client must yield and flush at USERSPACE_YIELD_BYTES (128 KiB) before draining
        // the full 1 MiB burst, allowing Client -> Host control traffic to run on the next poll.
        assert_eq!(h.peer_written_at_first_write, Some(USERSPACE_YIELD_BYTES));
        assert_eq!(h.peer_flushes_at_first_write, Some(1));
        assert!(h.flushes >= 1);
        assert!(c.flushes >= 1);
    }

    // Also verify real TCP loopback bidirectional copy under simultaneous bursty traffic.
    let (a_cli, mut a_srv) = loopback_pair().await;
    let (b_cli, mut b_srv) = loopback_pair().await;
    let tcp_up = Arc::new(AtomicU64::new(0));
    let tcp_down = Arc::new(AtomicU64::new(0));
    let tcp_cancel = CancellationFlag::new();
    let pump = tokio::spawn({
        let tcp_up = Arc::clone(&tcp_up);
        let tcp_down = Arc::clone(&tcp_down);
        let tcp_cancel = tcp_cancel.clone();
        async move {
            copy_bidirectional_userspace(&mut a_srv, &mut b_srv, tcp_up, tcp_down, tcp_cancel).await
        }
    });

    let video_burst = make_pattern_bytes(512 * 1024, 0x5A);
    let input_burst = make_pattern_bytes(256 * 1024, 0xC3);
    let (mut a_r, mut a_w) = tokio::io::split(a_cli);
    let (mut b_r, mut b_w) = tokio::io::split(b_cli);
    let mut got_video = Vec::with_capacity(video_burst.len());
    let mut got_input = Vec::with_capacity(input_burst.len());

    let (aw, ar, bw, br) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                a_w.write_all(&video_burst).await?;
                a_w.shutdown().await
            },
            a_r.read_to_end(&mut got_input),
            async {
                b_w.write_all(&input_burst).await?;
                b_w.shutdown().await
            },
            b_r.read_to_end(&mut got_video),
        )
    })
    .await
    .expect("TCP bidirectional burst must finish promptly");
    aw.unwrap();
    ar.unwrap();
    bw.unwrap();
    br.unwrap();

    assert_eq!(got_video, video_burst);
    assert_eq!(got_input, input_burst);
    tcp_cancel.cancel();
    pump.await.unwrap().unwrap();
}

#[tokio::test]
async fn mtls_waiting_peer_close_notify_releases_pending_immediately_and_preserves_pipelined_bytes()
{
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let pki = crate::pki::PkiAuthority::generate_ephemeral().unwrap();
    let server_cert = pki
        .issue_default_server_tls_cert(Some("127.0.0.1"), &[])
        .unwrap();
    let relay_mtls = pki.build_server_tls_config(&server_cert, true).unwrap();

    let user = store
        .create_user(CreateUserInput {
            email: "mtls-wait-test@example.com".into(),
            display_name: "mTLS Wait Test".into(),
            password_hash: "unused".into(),
            role: "user".into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let host_dev = store
        .register_or_get(RegisterInput {
            device_key: "dk-mtls-wait-host".into(),
            hostname: "host".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let client_dev = store
        .register_or_get(RegisterInput {
            device_key: "dk-mtls-wait-client".into(),
            hostname: "client".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&host_dev.device_id, user.id, None, None)
        .await
        .unwrap();
    store
        .bind_device_to_user(&client_dev.device_id, user.id, None, None)
        .await
        .unwrap();

    let issue_client_cfg = |device_id: &str| {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, device_id);
        let csr = params.serialize_request(&kp).unwrap();
        let issued = pki
            .issue_device_cert(csr.pem().unwrap().as_bytes(), user.id, device_id)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        let mut ca_reader = std::io::Cursor::new(pki.ca_cert_pem().as_bytes());
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut leaf_reader = std::io::Cursor::new(issued.cert_pem.as_bytes());
        let leaf_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut leaf_reader)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
        );
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(leaf_chain, key)
            .unwrap(),
        );
        let cert_record = DeviceCertRecord {
            serial_hex: issued.serial_hex,
            user_id: user.id,
            device_id: device_id.to_string(),
            fingerprint_sha256: issued.fingerprint_sha256,
            cert_pem: issued.cert_pem,
            issued_at: issued.issued_at,
            expires_at: issued.expires_at,
            revoked_at: None,
            revoke_reason: None,
        };
        (client_cfg, cert_record)
    };

    let (host_tls_cfg, host_rec) = issue_client_cfg(&host_dev.device_id);
    let (client_tls_cfg, client_rec) = issue_client_cfg(&client_dev.device_id);
    store.insert_device_cert(host_rec).await.unwrap();
    store.insert_device_cert(client_rec).await.unwrap();

    let relay = Arc::new(RelayServer::new(
        store.clone(),
        ephemeral.clone(),
        RelayConfig {
            pair_timeout: Duration::from_secs(10),
            ..RelayConfig::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_tls_on_listener(
        listener,
        relay_mtls,
        store.clone(),
    ));
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();

    // Part 1: Waiting mTLS peer sends TLS `close_notify` (shutdown) -> pending slot MUST drop
    // to 0 in milliseconds (well below pair_timeout = 10s)!
    ephemeral
        .put_relay_token(
            "tok-mtls-close-notify",
            RelayTokenRecord {
                session_id: "sess-mtls-close-notify".into(),
                host_id: host_dev.device_id.clone(),
                client_id: client_dev.device_id.clone(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let host_tcp1 = TcpStream::connect(addr).await.unwrap();
    let mut host1 = tokio_rustls::TlsConnector::from(host_tls_cfg.clone())
        .connect(server_name.clone(), host_tcp1)
        .await
        .unwrap();
    host1
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-mtls-close-notify").unwrap())
        .await
        .unwrap();
    host1.flush().await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().pending_handshakes == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("mTLS host should enter pending queue");

    // Send TLS close_notify without dropping the TCP socket (half-close at TLS layer).
    let t0 = std::time::Instant::now();
    host1.shutdown().await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().pending_handshakes != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("mTLS pending slot must release promptly on TLS close_notify without waiting 10s pair_timeout");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "close_notify release took {:?} (expected < 2s)",
        t0.elapsed()
    );
    drop(host1);

    // Part 2: Waiting mTLS peer pipelines application bytes before REPLY_OK, then Peer 2 pairs.
    // All prefetched bytes MUST arrive intact before subsequent bidirectional traffic!
    ephemeral
        .put_relay_token(
            "tok-mtls-pipelined",
            RelayTokenRecord {
                session_id: "sess-mtls-pipelined".into(),
                host_id: host_dev.device_id.clone(),
                client_id: client_dev.device_id.clone(),
            },
            Duration::from_secs(30),
        )
        .await
        .unwrap();

    let host_tcp2 = TcpStream::connect(addr).await.unwrap();
    let mut host2 = tokio_rustls::TlsConnector::from(host_tls_cfg)
        .connect(server_name.clone(), host_tcp2)
        .await
        .unwrap();
    host2
        .write_all(&encode_relay_handshake(ROLE_HOST, "tok-mtls-pipelined").unwrap())
        .await
        .unwrap();
    // Pipeline application payload immediately before Peer 2 connects!
    let pipelined = b"EARLY_HELLO_FROM_HOST_BEFORE_REPLY_OK";
    host2.write_all(pipelined).await.unwrap();
    host2.flush().await.unwrap();

    // Give the waiting task a moment to prefetch the pipelined TLS record.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(relay.stats().pending_handshakes, 1);

    let client_tcp2 = TcpStream::connect(addr).await.unwrap();
    let mut client2 = tokio_rustls::TlsConnector::from(client_tls_cfg)
        .connect(server_name, client_tcp2)
        .await
        .unwrap();
    client2
        .write_all(&encode_relay_handshake(ROLE_CLIENT, "tok-mtls-pipelined").unwrap())
        .await
        .unwrap();
    client2.flush().await.unwrap();

    let mut ack = [0u8; 1];
    host2.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);
    client2.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], REPLY_OK);

    // Client MUST receive the exact pipelined bytes without losing a single byte!
    let mut got_pipelined = vec![0u8; pipelined.len()];
    tokio::time::timeout(
        Duration::from_secs(2),
        client2.read_exact(&mut got_pipelined),
    )
    .await
    .expect("client must receive prefetched pipelined bytes")
    .unwrap();
    assert_eq!(&got_pipelined, pipelined);

    // Subsequent bidirectional forwarding continues normally.
    client2.write_all(b"CLIENT_ACK").await.unwrap();
    client2.flush().await.unwrap();
    let mut got_ack = [0u8; 10];
    host2.read_exact(&mut got_ack).await.unwrap();
    assert_eq!(&got_ack, b"CLIENT_ACK");

    drop(host2);
    drop(client2);
    relay.shutdown_all().await;
    let _ = server_task.await;
}

#[test]
fn copy_buf_pool_shrink_idle_reclaims_only_after_quiet_interval() {
    let pool = CopyBufPool::new();
    assert_eq!(pool_pooled_count(&pool), 0);
    assert_eq!(pool.shrink_idle(), 0);

    // Populate multiple shards and return all buffers to the idle pool.
    let mut held = Vec::new();
    for _ in 0..(COPY_POOL_SHARDS * 2) {
        held.push(pool.get());
    }
    let live_buf = held.pop().expect("held buffer");
    drop(held);
    let cached = pool_pooled_count(&pool);
    assert_eq!(cached, COPY_POOL_SHARDS * 2 - 1);

    // First sweep observes recent `get()` activity, resets the active flag, and keeps warm buffers.
    assert_eq!(pool.shrink_idle(), 0);
    assert_eq!(pool_pooled_count(&pool), cached);

    // Second sweep after a quiet interval reclaims idle buffers without disturbing the live borrow.
    assert_eq!(pool.shrink_idle(), cached);
    assert_eq!(pool_pooled_count(&pool), 0);
    assert_eq!(pool.live.load(Ordering::SeqCst), 1);

    // Dropping the live borrow returns it to the pool without marking `active`; the next quiet
    // sweep reclaims it cleanly.
    drop(live_buf);
    assert_eq!(pool_pooled_count(&pool), 1);
    assert_eq!(pool.shrink_idle(), 1);
    assert_eq!(pool_pooled_count(&pool), 0);

    // Subsequent sweep on an empty pool is a no-op and new borrows continue working cleanly.
    assert_eq!(pool.shrink_idle_with_activity(), (0, false));
    let fresh = pool.get();
    drop(fresh);
    assert_eq!(pool_pooled_count(&pool), 1);
    assert_eq!(pool.shrink_idle_with_activity(), (0, true));
    assert_eq!(pool.shrink_idle_with_activity(), (1, false));
    assert_eq!(pool_pooled_count(&pool), 0);
}

#[tokio::test]
async fn relay_batch_accept_handles_concurrent_burst_and_releases_permits() {
    let store = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let relay = Arc::new(RelayServer::new(
        store,
        ephemeral.clone(),
        RelayConfig::default(),
    ));

    // Queue 40 simultaneous connections (> ACCEPT_BURST_CAP = 32) that each complete a
    // fast rejected handshake, proving multi-wave batch accept accepts all of them without
    // stalling and drains all semaphore permits/tasks back to 0.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(relay.clone().serve_on_listener(listener));

    let burst = crate::net::ACCEPT_BURST_CAP + 8;
    let mut joins = Vec::with_capacity(burst);
    for i in 0..burst {
        joins.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let tok = format!("nonexistent-burst-tok-{i}");
            s.write_all(&encode_relay_handshake(ROLE_HOST, &tok).unwrap())
                .await
                .unwrap();
            let mut reply = [0u8; 1];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0], crate::relay::REPLY_ERR);
        }));
    }

    for j in joins {
        tokio::time::timeout(Duration::from_secs(5), j)
            .await
            .expect("burst connection must not stall")
            .unwrap();
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while relay.in_flight_tasks.load(Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all burst relay tasks must drain");

    relay.shutdown_all().await;
    let _ = server_task.await;
    assert_eq!(
        relay.conn_semaphore.available_permits(),
        RelayConfig::default().max_connections
    );
}
