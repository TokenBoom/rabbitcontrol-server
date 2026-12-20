use super::*;
use crate::store::{CreateUserInput, MemoryDeviceStore, UserStore};

#[tokio::test]
async fn root_ca_persists_and_reloads_cleanly() {
    let store = MemoryDeviceStore::new();
    let pki1 = PkiAuthority::load_or_create(&store).await.unwrap();
    let pki2 = PkiAuthority::load_or_create(&store).await.unwrap();

    assert_eq!(pki1.ca_fingerprint_sha256(), pki2.ca_fingerprint_sha256());
    assert_eq!(pki1.ca_cert_pem(), pki2.ca_cert_pem());
    assert_eq!(pki1.ca_fingerprint_sha256().len(), 64);

    // Verify CA cert is valid CA with 10-year validity.
    let (_, ca_x509) = X509Certificate::from_der(pki1.ca_cert_der()).unwrap();
    assert!(ca_x509.is_ca());
    let span_secs =
        ca_x509.validity().not_after.timestamp() - ca_x509.validity().not_before.timestamp();
    assert!(span_secs >= ROOT_CA_VALIDITY_DAYS * 86_400);
}

#[test]
fn server_tls_cert_contains_required_sans_and_verifies_against_ca() {
    let pki = PkiAuthority::generate_ephemeral().unwrap();
    let extra = vec![
        "10.0.0.5".to_string(),
        "relay.rabbitcontrol.test".to_string(),
    ];
    let srv = pki
        .issue_default_server_tls_cert(Some("172.16.1.2"), &extra)
        .unwrap();

    let (_, srv_x509) = X509Certificate::from_der(&srv.cert_der).unwrap();
    let (_, ca_x509) = X509Certificate::from_der(pki.ca_cert_der()).unwrap();
    srv_x509
        .verify_signature(Some(ca_x509.public_key()))
        .expect("server cert must verify under Root CA");

    let san = srv_x509.subject_alternative_name().unwrap().unwrap();
    let has_dns = |target: &str| {
        san.value
            .general_names
            .iter()
            .any(|g| matches!(g, GeneralName::DNSName(d) if *d == target))
    };
    let has_ip = |target: &[u8]| {
        san.value
            .general_names
            .iter()
            .any(|g| matches!(g, GeneralName::IPAddress(b) if *b == target))
    };
    assert!(has_dns("localhost"));
    assert!(has_dns("relay.rabbitcontrol.test"));
    assert!(has_ip(&[127, 0, 0, 1]));
    assert!(has_ip(&std::net::Ipv6Addr::LOCALHOST.octets()));
    assert!(has_ip(&[172, 16, 1, 2]));
    assert!(has_ip(&[10, 0, 0, 5]));
}

#[tokio::test]
async fn csr_validation_device_cert_issuance_and_identity_parsing() {
    let store = MemoryDeviceStore::new();
    let user = store
        .create_user(CreateUserInput {
            email: "dev@example.com".into(),
            display_name: "Dev".into(),
            password_hash: "hash".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();

    let pki1 = PkiAuthority::load_or_create(&store).await.unwrap();
    // Reload from store to confirm persisted CA produces valid signatures too.
    let pki2 = PkiAuthority::load_or_create(&store).await.unwrap();

    // Client generates an ECDSA P-256 keypair + CSR.
    let client_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut csr_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    csr_params
        .distinguished_name
        .push(DnType::CommonName, "client-requested-ignored");
    let csr = csr_params.serialize_request(&client_kp).unwrap();
    let csr_pem = csr.pem().unwrap();

    let issued = pki2
        .issue_and_persist_device_cert(&store, csr_pem.as_bytes(), user.id, "123 456 789")
        .await
        .unwrap();

    assert_eq!(issued.device_id, "123456789");
    assert_eq!(issued.user_id, user.id);
    assert_eq!(issued.serial_hex.len(), 32);
    assert_eq!(issued.fingerprint_sha256.len(), 64);

    // Verify cert against Root CA.
    let (_, leaf_x509) = X509Certificate::from_der(&issued.cert_der).unwrap();
    let (_, ca_x509) = X509Certificate::from_der(pki1.ca_cert_der()).unwrap();
    leaf_x509
        .verify_signature(Some(ca_x509.public_key()))
        .expect("device cert must verify under Root CA");

    // Check CN, DNS SAN, EKU.
    let cn = leaf_x509
        .subject()
        .iter_common_name()
        .next()
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(cn, "rc-device-123456789");
    let eku = leaf_x509.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth);
    assert!(eku.server_auth);

    let san = leaf_x509.subject_alternative_name().unwrap().unwrap().value;
    assert!(san.general_names.iter().any(|n| matches!(
        n,
        GeneralName::DNSName(dns) if *dns == "device-123456789.rc.internal"
    )));

    // Parse peer identity via pure function.
    let identity = parse_peer_cert_identity(&issued.cert_der).unwrap();
    assert_eq!(identity.user_id, user.id);
    assert_eq!(identity.device_id, "123456789");
    assert_eq!(identity.serial_hex, issued.serial_hex);
    assert_eq!(identity.sha256_fingerprint, issued.fingerprint_sha256);

    // Persisted record matches.
    let stored_cert = store
        .get_device_cert(&issued.serial_hex)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_cert.device_id, "123456789");

    // Test mTLS rustls handshake between client & server using issued certs.
    let srv_cert = pki2.issue_default_server_tls_cert(None, &[]).unwrap();
    let server_cfg = pki2.build_server_tls_config(&srv_cert, true).unwrap();

    let client_roots = Arc::new(pki2.root_cert_store().unwrap());
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(issued.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_kp.serialize_der())),
        )
        .unwrap(),
    );

    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut client_conn = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
    let mut server_conn = rustls::ServerConnection::new(server_cfg).unwrap();

    // Drive in-memory TLS handshake to completion.
    while client_conn.is_handshaking() || server_conn.is_handshaking() {
        let mut buf = Vec::new();
        client_conn.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            server_conn.read_tls(&mut &buf[..]).unwrap();
            server_conn.process_new_packets().unwrap();
        }
        buf.clear();
        server_conn.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            client_conn.read_tls(&mut &buf[..]).unwrap();
            client_conn.process_new_packets().unwrap();
        }
    }

    let peer_certs = server_conn.peer_certificates().expect("mTLS peer cert");
    let parsed = parse_peer_cert_identity(peer_certs[0].as_ref()).unwrap();
    assert_eq!(parsed.user_id, user.id);
    assert_eq!(parsed.device_id, "123456789");
}

#[test]
fn tampered_csr_is_rejected() {
    let pki = PkiAuthority::generate_ephemeral().unwrap();
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let csr = csr_params.serialize_request(&kp).unwrap();
    let mut der = csr.der().to_vec();
    // Flip last byte of signature.
    let last = der.len() - 1;
    der[last] ^= 0xff;

    let err = pki
        .issue_device_cert(&der, Uuid::new_v4(), "123456789")
        .unwrap_err();
    assert!(matches!(err, PkiError::InvalidCsr(_)));
}

#[test]
fn server_tls_config_disables_early_data_and_supports_mtls_session_resumption() {
    let pki = PkiAuthority::generate_ephemeral().unwrap();
    let server_cert = pki.issue_default_server_tls_cert(None, &[]).unwrap();

    let https_cfg = pki.build_server_tls_config(&server_cert, false).unwrap();
    assert_eq!(https_cfg.max_early_data_size, 0);
    assert!(https_cfg.ticketer.enabled());

    let mtls_cfg = pki.build_server_tls_config(&server_cert, true).unwrap();
    assert_eq!(mtls_cfg.max_early_data_size, 0);
    assert!(mtls_cfg.ticketer.enabled());

    let user_id = Uuid::new_v4();
    let dev_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(&dev_key)
        .unwrap();
    let dev_cert = pki
        .issue_device_cert(csr.der(), user_id, "987654321")
        .unwrap();

    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(pki.root_cert_store().unwrap())
        .with_client_auth_cert(
            vec![CertificateDer::from(dev_cert.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(dev_key.serialize_der())),
        )
        .unwrap(),
    );

    let run_handshake = || {
        let mut client_conn =
            rustls::ClientConnection::new(Arc::clone(&client_cfg), "localhost".try_into().unwrap())
                .unwrap();
        let mut server_conn = rustls::ServerConnection::new(Arc::clone(&mtls_cfg)).unwrap();

        let mut buf = Vec::new();
        // Drive both handshake completion and post-handshake NewSessionTicket delivery.
        for _ in 0..8 {
            buf.clear();
            client_conn.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                server_conn.read_tls(&mut &buf[..]).unwrap();
                server_conn.process_new_packets().unwrap();
            }
            buf.clear();
            server_conn.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                client_conn.read_tls(&mut &buf[..]).unwrap();
                client_conn.process_new_packets().unwrap();
            }
        }
        assert!(!client_conn.is_handshaking());
        assert!(!server_conn.is_handshaking());
        (client_conn, server_conn)
    };

    let (first_client, first_server) = run_handshake();
    assert_eq!(
        first_client.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let first_peer = parse_peer_cert_identity(
        first_server
            .peer_certificates()
            .expect("first mTLS handshake peer cert")[0]
            .as_ref(),
    )
    .unwrap();
    assert_eq!(first_peer.user_id, user_id);
    assert_eq!(first_peer.device_id, "987654321");

    // Second connection reuses the stateless server ticket (1-RTT PSK resumption) AND still
    // exposes the authenticated peer certificate for revocation/identity checks.
    let (second_client, second_server) = run_handshake();
    assert_eq!(
        second_client.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    assert_eq!(
        second_server.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    let resumed_peer = parse_peer_cert_identity(
        second_server
            .peer_certificates()
            .expect("resumed mTLS handshake must preserve peer cert")[0]
            .as_ref(),
    )
    .unwrap();
    assert_eq!(resumed_peer.user_id, user_id);
    assert_eq!(resumed_peer.device_id, "987654321");
}
