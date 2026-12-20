use super::*;
use std::collections::HashMap;

fn empty_args() -> Args {
    Args {
        http: None,
        web_addr: None,
        signal: None,
        udp_probe_alt: None,
        udp_probe_alt_ip: None,
        relay: None,
        database_url: None,
        redis_url: None,
        public_host: None,
        tls_san: Vec::new(),
        plain_http: None,
        web_dir: None,
        init_admin_email: None,
        admin_token: None,
        cors_origin: Vec::new(),
        listen_backlog: None,
        allow_server_wol: None,
    }
}

fn lookup_from<'a>(map: &'a HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
    move |k| map.get(k).map(|v| (*v).to_string())
}

#[test]
fn resolve_config_handles_empty_env_defaults_and_fallbacks() {
    let mut args = empty_args();
    args.http = Some("  ".into());
    args.web_addr = Some("  ".into());
    args.signal = Some(String::new());
    args.relay = Some("".into());
    args.database_url = Some("   ".into());
    args.redis_url = Some("".into());
    args.public_host = Some("  ".into());
    args.tls_san = vec!["".into(), " relay.example.com ".into(), "  ".into()];
    args.plain_http = Some("  ".into());
    args.web_dir = Some("  ".into());
    args.init_admin_email = Some("".into());
    args.admin_token = Some(" ".into());
    args.cors_origin = vec![" ".into(), "https://admin.example.com".into()];
    args.listen_backlog = Some("".into());

    let env = HashMap::from([
        (
            "RC_DATABASE_URL",
            "postgres://user:pass@postgres:5432/rabbitcontrol",
        ),
        ("RC_REDIS_URL", "redis://redis:6379"),
    ]);

    let cfg = resolve_config(args, lookup_from(&env)).unwrap();
    assert_eq!(cfg.http, DEFAULT_HTTP_ADDR.parse().unwrap());
    assert!(cfg.http_is_default);
    assert_eq!(cfg.web_addr, None);
    assert_eq!(cfg.signal, DEFAULT_SIGNAL_ADDR.parse().unwrap());
    assert!(cfg.signal_is_default);
    assert_eq!(cfg.udp_probe_alt, Some("[::]:21119".parse().unwrap()));
    assert!(cfg.udp_probe_alt_is_default);
    assert_eq!(cfg.relay, DEFAULT_RELAY_ADDR.parse().unwrap());
    assert!(cfg.relay_is_default);
    assert_eq!(
        cfg.database_url,
        "postgres://user:pass@postgres:5432/rabbitcontrol"
    );
    assert_eq!(cfg.redis_url.as_deref(), Some("redis://redis:6379"));
    assert_eq!(cfg.public_host, None);
    assert_eq!(cfg.tls_san, vec!["relay.example.com".to_string()]);
    assert!(!cfg.plain_http);
    assert_eq!(cfg.web_dir, None);
    assert_eq!(cfg.init_admin_email, None);
    assert_eq!(cfg.admin_token, None);
    assert_eq!(
        cfg.cors_origin,
        vec!["https://admin.example.com".to_string()]
    );
    assert_eq!(cfg.listen_backlog, DEFAULT_TCP_LISTEN_BACKLOG);
}

#[test]
fn resolve_config_marks_explicit_addresses_as_non_default() {
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.http = Some("0.0.0.0:21118".into());
    args.signal = Some("0.0.0.0:21116".into());
    args.relay = Some("0.0.0.0:21117".into());
    args.udp_probe_alt = Some("0.0.0.0:21120".into());

    let env = HashMap::new();
    let cfg = resolve_config(args, lookup_from(&env)).unwrap();
    assert!(!cfg.http_is_default);
    assert!(!cfg.signal_is_default);
    assert!(!cfg.relay_is_default);
    assert!(!cfg.udp_probe_alt_is_default);
    assert_eq!(cfg.udp_probe_alt, Some("0.0.0.0:21120".parse().unwrap()));
}

#[test]
fn resolve_config_accepts_bool_variants_and_cli_override() {
    for raw in ["true", "TRUE", "1", "yes", "On"] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.plain_http = Some(raw.into());
        let env = HashMap::new();
        let cfg = resolve_config(args, lookup_from(&env)).unwrap();
        assert!(cfg.plain_http, "expected '{raw}' to parse true");
    }
    for raw in ["false", "FALSE", "0", "no", "Off"] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.plain_http = Some(raw.into());
        let env = HashMap::new();
        let cfg = resolve_config(args, lookup_from(&env)).unwrap();
        assert!(!cfg.plain_http, "expected '{raw}' to parse false");
    }

    // Clap flag without value sets plain_http=true without swallowing subsequent flags.
    let parsed = Args::try_parse_from([
        "rc-server",
        "--database-url",
        "postgres://cli:p@db/rc",
        "--plain-http",
        "--http",
        "127.0.0.1:29999",
        "--listen-backlog",
        "8192",
    ])
    .unwrap();
    let env = HashMap::from([("RC_DATABASE_URL", "postgres://env/ignored")]);
    let cfg = resolve_config(parsed, lookup_from(&env)).unwrap();
    assert_eq!(cfg.database_url, "postgres://cli:p@db/rc");
    assert!(cfg.plain_http);
    assert_eq!(cfg.http, "127.0.0.1:29999".parse().unwrap());
    assert!(!cfg.http_is_default);
    assert_eq!(cfg.listen_backlog, 8192);
}

#[test]
fn resolve_config_rejects_invalid_or_missing_values() {
    let env = HashMap::new();

    // Missing database URL
    let err = resolve_config(empty_args(), lookup_from(&env)).unwrap_err();
    assert!(err.contains("missing required database URL"), "{err}");

    // Invalid socket address
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.http = Some("not-an-addr".into());
    assert!(resolve_config(args, lookup_from(&env)).is_err());

    // Invalid boolean
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.plain_http = Some("maybe".into());
    assert!(resolve_config(args, lookup_from(&env)).is_err());

    // Zero listen backlog
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.listen_backlog = Some("0".into());
    assert!(resolve_config(args, lookup_from(&env)).is_err());

    // Invalid web_addr
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.web_addr = Some("not-an-addr".into());
    assert!(resolve_config(args, lookup_from(&env)).is_err());

    // web_addr conflicting with dual-stack [::] defaults across both IPv4 and IPv6
    for conflict in [
        "0.0.0.0:21118",
        "127.0.0.1:21118",
        "[::]:21118",
        "[::1]:21118",
        "0.0.0.0:21116",
        "127.0.0.1:21116",
        "[::1]:21116",
        "0.0.0.0:21117",
        "[::1]:21117",
    ] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.web_addr = Some(conflict.into());
        let err = resolve_config(args, lookup_from(&env)).unwrap_err();
        assert!(err.contains("--web-addr / RC_WEB_ADDR"), "{err}");
    }

    // Explicit dual-stack [::]:21118 conflicts with both [::1]:21118 and 127.0.0.1:21118
    for web in ["[::1]:21118", "127.0.0.1:21118", "0.0.0.0:21118"] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.http = Some("[::]:21118".into());
        args.web_addr = Some(web.into());
        let err = resolve_config(args, lookup_from(&env)).unwrap_err();
        assert!(err.contains("--web-addr / RC_WEB_ADDR"), "{err}");
    }

    // IPv4-mapped IPv6 address canonicalizes and conflicts with IPv4 on the same port.
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.http = Some("127.0.0.1:21118".into());
    args.web_addr = Some("[::ffff:127.0.0.1]:21118".into());
    let err = resolve_config(args, lookup_from(&env)).unwrap_err();
    assert!(err.contains("--web-addr / RC_WEB_ADDR"), "{err}");
}

#[test]
fn format_advertised_addr_handles_dual_stack_and_ipv6_literals() {
    assert_eq!(
        format_advertised_addr(None, "[::]:21116".parse().unwrap()),
        "localhost:21116"
    );
    assert_eq!(
        format_advertised_addr(None, "0.0.0.0:21116".parse().unwrap()),
        "127.0.0.1:21116"
    );
    assert_eq!(
        format_advertised_addr(Some("2001:db8::1"), "[::]:21116".parse().unwrap()),
        "[2001:db8::1]:21116"
    );
    assert_eq!(
        format_advertised_addr(Some("relay.example.com"), "[::]:21116".parse().unwrap()),
        "relay.example.com:21116"
    );
}

#[test]
fn resolve_config_parses_valid_web_addr() {
    let env = HashMap::new();
    let parsed = Args::try_parse_from([
        "rc-server",
        "--database-url",
        "postgres://cli:p@db/rc",
        "--web-addr",
        "127.0.0.1:21119",
    ])
    .unwrap();
    let cfg = resolve_config(parsed, lookup_from(&env)).unwrap();
    assert_eq!(cfg.web_addr, Some("127.0.0.1:21119".parse().unwrap()));
}

#[test]
fn resolve_log_filter_prefers_rust_log_then_rc_log_then_default() {
    let empty = HashMap::new();
    assert_eq!(resolve_log_filter(lookup_from(&empty)), DEFAULT_LOG_FILTER);

    let only_rc = HashMap::from([("RUST_LOG", "  "), ("RC_LOG", "debug")]);
    assert_eq!(resolve_log_filter(lookup_from(&only_rc)), "debug");

    let both = HashMap::from([("RUST_LOG", "warn"), ("RC_LOG", "debug")]);
    assert_eq!(resolve_log_filter(lookup_from(&both)), "warn");
}

#[test]
fn resolve_config_parses_allow_server_wol_default_false() {
    let env = HashMap::new();
    let parsed =
        Args::try_parse_from(["rc-server", "--database-url", "postgres://cli:p@db/rc"]).unwrap();
    let cfg = resolve_config(parsed, lookup_from(&env)).unwrap();
    assert!(!cfg.allow_server_wol);

    let parsed_true = Args::try_parse_from([
        "rc-server",
        "--database-url",
        "postgres://cli:p@db/rc",
        "--allow-server-wol=true",
    ])
    .unwrap();
    let cfg_true = resolve_config(parsed_true, lookup_from(&env)).unwrap();
    assert!(cfg_true.allow_server_wol);

    let env_fallback = HashMap::from([("RC_ALLOW_SERVER_WOL", "true")]);
    let parsed_env =
        Args::try_parse_from(["rc-server", "--database-url", "postgres://cli:p@db/rc"]).unwrap();
    let cfg_env = resolve_config(parsed_env, lookup_from(&env_fallback)).unwrap();
    assert!(cfg_env.allow_server_wol);
}

#[test]
fn resolve_config_handles_udp_probe_alt_defaults_disable_and_udp_conflicts() {
    let env = HashMap::new();

    // 1. Signal port 0 -> alt port 0 on same IP.
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.signal = Some("127.0.0.1:0".into());
    let cfg = resolve_config(args, lookup_from(&env)).unwrap();
    assert_eq!(cfg.udp_probe_alt, Some("127.0.0.1:0".parse().unwrap()));
    assert!(cfg.udp_probe_alt_is_default);

    // 2. Signal port near u16::MAX -> overflow safely disables alt port.
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.signal = Some("127.0.0.1:65534".into());
    let cfg = resolve_config(args, lookup_from(&env)).unwrap();
    assert_eq!(cfg.udp_probe_alt, None);

    // 3. Explicit "disabled" / "none" (case-insensitive) disables alt port.
    for val in ["disabled", "DISABLED", "none", "None"] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.udp_probe_alt = Some(val.into());
        let cfg = resolve_config(args, lookup_from(&env)).unwrap();
        assert_eq!(
            cfg.udp_probe_alt, None,
            "expected '{val}' to disable alt port"
        );
        assert!(!cfg.udp_probe_alt_is_default);
    }

    // 4. TCP --web-addr on :21119 does NOT conflict with default UDP :21119!
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.web_addr = Some("0.0.0.0:21119".into());
    let cfg = resolve_config(args, lookup_from(&env)).unwrap();
    assert_eq!(cfg.web_addr, Some("0.0.0.0:21119".parse().unwrap()));
    assert_eq!(cfg.udp_probe_alt, Some("[::]:21119".parse().unwrap()));

    // 5. Explicit --udp-probe-alt conflicting with primary UDP --signal IS rejected (cross-family too).
    for conflict in ["127.0.0.1:21116", "0.0.0.0:21116", "[::1]:21116"] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.udp_probe_alt = Some(conflict.into());
        let err = resolve_config(args, lookup_from(&env)).unwrap_err();
        assert!(err.contains("--udp-probe-alt"), "{err}");
    }

    // 6. Invalid --udp-probe-alt address is rejected.
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.udp_probe_alt = Some("not-an-addr".into());
    assert!(resolve_config(args, lookup_from(&env)).is_err());
}

#[test]
fn resolve_config_handles_udp_probe_alt_ip_validation_and_formatting() {
    let env = HashMap::new();

    // Default is None (no third-party public STUN).
    let parsed_default =
        Args::try_parse_from(["rc-server", "--database-url", "postgres://cli:p@db/rc"]).unwrap();
    let cfg_default = resolve_config(parsed_default, lookup_from(&env)).unwrap();
    assert_eq!(cfg_default.udp_probe_alt_ip, None);
    assert_eq!(
        format_udp_probe_alt_ip(cfg_default.udp_probe_alt_ip, 21116),
        None
    );

    // Explicit IP:port and IPv6:port are accepted.
    let parsed_sock = Args::try_parse_from([
        "rc-server",
        "--database-url",
        "postgres://cli:p@db/rc",
        "--udp-probe-alt-ip",
        "198.51.100.2:21116",
    ])
    .unwrap();
    let cfg_sock = resolve_config(parsed_sock, lookup_from(&env)).unwrap();
    assert_eq!(
        format_udp_probe_alt_ip(cfg_sock.udp_probe_alt_ip, 21116).as_deref(),
        Some("198.51.100.2:21116")
    );

    // Bare IP inherits the primary UDP probe port.
    let mut args = empty_args();
    args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
    args.udp_probe_alt_ip = Some("198.51.100.2".into());
    let cfg_ip = resolve_config(args, lookup_from(&env)).unwrap();
    assert_eq!(
        format_udp_probe_alt_ip(cfg_ip.udp_probe_alt_ip, 21116).as_deref(),
        Some("198.51.100.2:21116")
    );

    // "disabled" / "none" clears it.
    for val in ["disabled", "none", "  "] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.udp_probe_alt_ip = Some(val.into());
        let cfg = resolve_config(args, lookup_from(&env)).unwrap();
        assert_eq!(cfg.udp_probe_alt_ip, None);
    }

    // Reject third-party STUN hostnames, unspecified IPs, zero ports, and malformed values.
    for bad in [
        "stun.cloudflare.com:3478",
        "stun.qq.com:3478",
        "0.0.0.0:21116",
        "0.0.0.0",
        "198.51.100.2:0",
        "not-an-addr",
    ] {
        let mut args = empty_args();
        args.database_url = Some("postgres://u:p@127.0.0.1/rc".into());
        args.udp_probe_alt_ip = Some(bad.into());
        assert!(
            resolve_config(args, lookup_from(&env)).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn signaling_tls13_server_config_disables_early_data_and_resumes() {
    let pki = PkiAuthority::generate_ephemeral().unwrap();
    let server_cert = pki.issue_default_server_tls_cert(None, &[]).unwrap();
    let server_cfg =
        build_tls13_server_config(&server_cert.cert_der, &server_cert.key_pkcs8_der).unwrap();
    assert_eq!(server_cfg.max_early_data_size, 0);
    assert!(server_cfg.ticketer.enabled());

    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(pki.root_cert_store().unwrap())
        .with_no_client_auth(),
    );

    let run = || {
        let mut c =
            rustls::ClientConnection::new(Arc::clone(&client_cfg), "localhost".try_into().unwrap())
                .unwrap();
        let mut s = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        let mut buf = Vec::new();
        for _ in 0..8 {
            buf.clear();
            c.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                s.read_tls(&mut &buf[..]).unwrap();
                s.process_new_packets().unwrap();
            }
            buf.clear();
            s.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                c.read_tls(&mut &buf[..]).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        (c, s)
    };

    let (c1, _) = run();
    assert_eq!(c1.handshake_kind(), Some(rustls::HandshakeKind::Full));
    let (c2, s2) = run();
    assert_eq!(c2.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
    assert_eq!(s2.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
}
