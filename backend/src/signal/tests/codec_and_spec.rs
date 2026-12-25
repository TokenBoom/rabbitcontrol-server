use std::net::SocketAddr;

use crate::generated::error_codes::wire as err_code;
use crate::signal::*;

#[test]
fn udp_rcsp_rcsa_codec_roundtrip_v4_and_v6() {
    let req = UdpProbeRequest {
        device_id: "123456789".into(),
        nonce: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    let encoded = req.encode().expect("encode RCSP");
    assert_eq!(encoded.len(), 22);
    assert_eq!(&encoded[0..4], b"RCSP");
    assert_eq!(encoded[4], 1);
    assert_eq!(&encoded[5..14], b"123456789");
    assert_eq!(&encoded[14..22], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(UdpProbeRequest::decode(&encoded).unwrap(), req);

    // IPv4 RCSA (20 bytes)
    let resp_v4 = UdpProbeResponse {
        observed_addr: "203.0.113.42:54321".parse().unwrap(),
        nonce: req.nonce,
    };
    let enc_v4 = resp_v4.encode();
    assert_eq!(enc_v4.len(), 20);
    assert_eq!(&enc_v4[0..4], b"RCSA");
    assert_eq!(enc_v4[4], 1);
    assert_eq!(enc_v4[5], 4);
    assert_eq!(&enc_v4[6..10], &[203, 0, 113, 42]);
    assert_eq!(&enc_v4[10..12], &54321u16.to_be_bytes());
    assert_eq!(&enc_v4[12..20], &req.nonce);
    assert_eq!(UdpProbeResponse::decode(&enc_v4).unwrap(), resp_v4);

    // IPv6 RCSA (32 bytes)
    let resp_v6 = UdpProbeResponse {
        observed_addr: "[2001:db8::1]:60000".parse().unwrap(),
        nonce: [9, 8, 7, 6, 5, 4, 3, 2],
    };
    let enc_v6 = resp_v6.encode();
    assert_eq!(enc_v6.len(), 32);
    assert_eq!(enc_v6[5], 16);
    assert_eq!(UdpProbeResponse::decode(&enc_v6).unwrap(), resp_v6);

    // Reject bad magic / version / non-digit ID / length
    let mut bad = encoded;
    bad[0] = b'X';
    assert!(UdpProbeRequest::decode(&bad).is_err());
    assert!(UdpProbeRequest::decode(&encoded[..21]).is_err());
    let mut bad_id = encoded;
    bad_id[6] = b'z';
    assert!(UdpProbeRequest::decode(&bad_id).is_err());
}

#[test]
fn tcp_framing_encode_decode_and_bounds() {
    let msg = SignalMsg::Heartbeat {
        lan_addrs: vec!["192.168.1.10:50000".into()],
        mac_addr: None,
        wol_enabled: None,
        nat_type: None,
        nat_port_delta: None,
        nat_port_range: None,
        nat_filtering: None,
        rtt_ms: None,
    };
    let frame = encode_signal_frame(&msg).expect("encode frame");
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    assert_eq!(len, frame.len() - 4);
    assert_eq!(decode_signal_frame(&frame).unwrap(), msg);

    // Zero-length rejected
    assert!(decode_signal_frame(&[0, 0, 0, 0]).is_err());
    // Oversized (>65536) rejected
    let mut oversized = (MAX_SIGNAL_FRAME_LEN as u32 + 1).to_be_bytes().to_vec();
    oversized.push(b'{');
    assert!(matches!(
        decode_signal_frame(&oversized),
        Err(SignalError::FrameTooLarge(_))
    ));
}

#[test]
fn legacy_wire_frames_without_allow_remote_control_deserialize_cleanly() {
    let reg_json = br#"{"type":"register","device_key":"ed25519:legacy-k","hostname":"old-box","os":"macos","allow_remote_assist":false}"#;
    let reg: SignalMsg = serde_json::from_slice(reg_json).unwrap();
    assert!(matches!(
        reg,
        SignalMsg::Register {
            allow_remote_assist: Some(false),
            allow_remote_control: None,
            ..
        }
    ));

    let upd_json = br#"{"type":"update_assist_state","allow_remote_assist":true}"#;
    let upd: SignalMsg = serde_json::from_slice(upd_json).unwrap();
    assert_eq!(
        upd,
        SignalMsg::UpdateAssistState {
            allow_remote_assist: Some(true),
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        }
    );

    let upd_rc_only_json = br#"{"type":"update_assist_state","allow_remote_control":false}"#;
    let upd_rc_only: SignalMsg = serde_json::from_slice(upd_rc_only_json).unwrap();
    assert_eq!(
        upd_rc_only,
        SignalMsg::UpdateAssistState {
            allow_remote_assist: None,
            allow_remote_control: Some(false),
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        }
    );

    let upd_full_json =
        br#"{"type":"update_assist_state","allow_remote_assist":false,"allow_remote_control":true}"#;
    let upd_full: SignalMsg = serde_json::from_slice(upd_full_json).unwrap();
    assert_eq!(
        upd_full,
        SignalMsg::UpdateAssistState {
            allow_remote_assist: Some(false),
            allow_remote_control: Some(true),
            mac_addr: None,
            wol_enabled: None,
            cpu_model: None,
            mac_address: None,
            total_memory_mb: None,
            os_version: None,
            gpu_model: None,
            power_control_capable: None,
        }
    );

    let status_json = br#"{"type":"device_status_changed","device_id":"123456789","online":true,"hostname":"h","alias":"","os":"macos","allow_remote_assist":false}"#;
    let status: SignalMsg = serde_json::from_slice(status_json).unwrap();
    assert!(matches!(
        status,
        SignalMsg::DeviceStatusChanged {
            allow_remote_assist: false,
            allow_remote_control: true,
            ..
        }
    ));
}

#[test]
fn all_signal_emitted_wire_codes_exist_in_spec() {
    use crate::generated::error_codes;

    // Every SignalMsg::Error.code and SignalMsg::Kicked.reason emitted by signal.rs,
    // paired with its legacy snake_case string to enforce 100% wire compatibility.
    let emitted: &[(&str, &str)] = &[
        (err_code::ACCOUNT_DISABLED, "account_disabled"),
        (err_code::ALREADY_REGISTERED, "already_registered"),
        (err_code::ASSIST_DISABLED, "assist_disabled"),
        (err_code::DEVICE_DISABLED, "device_disabled"),
        (err_code::DEVICE_ID_MISMATCH, "device_id_mismatch"),
        (err_code::DEVICE_NOT_FOUND, "device_not_found"),
        (err_code::DEVICE_UNBOUND, "device_unbound"),
        (err_code::EXPECTED_REGISTER, "expected_register"),
        (err_code::FORBIDDEN, "forbidden"),
        (err_code::FRAME_TOO_LARGE, "frame_too_large"),
        (err_code::HANDSHAKE_TIMEOUT, "handshake_timeout"),
        (err_code::INTERNAL_ERROR, "internal_error"),
        (err_code::INVALID_FRAME, "invalid_frame"),
        (err_code::INVALID_INPUT, "invalid_input"),
        (err_code::INVALID_PAYLOAD, "invalid_payload"),
        (err_code::NETWORK_TIMEOUT, "network_timeout"),
        (
            err_code::PASSWORD_CHANGE_REQUIRED,
            "password_change_required",
        ),
        (err_code::PEER_BUSY, "peer_busy"),
        (err_code::PEER_DISABLED, "peer_disabled"),
        (err_code::PEER_NOT_FOUND, "peer_not_found"),
        (err_code::PEER_OFFLINE, "peer_offline"),
        (err_code::POWER_BUSY, "power_busy"),
        (err_code::POWER_CANCELLED, "power_cancelled"),
        (err_code::POWER_DISABLED, "power_disabled"),
        (err_code::POWER_FAILED, "power_failed"),
        (err_code::POWER_PERMISSION_DENIED, "power_permission_denied"),
        (err_code::POWER_SELF_TARGET, "power_self_target"),
        (err_code::POWER_UNSUPPORTED, "power_unsupported"),
        (err_code::RATE_LIMITED, "rate_limited"),
        (err_code::REGISTER_FAILED, "register_failed"),
        (err_code::RELAY_CAPACITY_EXCEEDED, "relay_capacity_exceeded"),
        (err_code::RELAY_TOKEN_ERROR, "relay_token_error"),
        (err_code::REMOTE_CONTROL_DISABLED, "remote_control_disabled"),
        (
            err_code::REPLACED_BY_NEW_CONNECTION,
            "replaced_by_new_connection",
        ),
        (err_code::SELF_CONNECT, "self_connect"),
        (err_code::SERVER_MISCONFIGURED, "server_misconfigured"),
        (err_code::SERVER_SHUTDOWN, "server_shutdown"),
        (err_code::SERVICE_UNAVAILABLE, "service_unavailable"),
        (err_code::TARGET_IN_SESSION, "target_in_session"),
        (err_code::TOKEN_EXPIRED, "token_expired"),
        (err_code::TOKEN_REVOKED, "token_revoked"),
        (err_code::UNAUTHORIZED, "unauthorized"),
        (err_code::UNEXPECTED_MESSAGE, "unexpected_message"),
        (err_code::UPDATE_FAILED, "update_failed"),
        (err_code::WOL_DISABLED, "wol_disabled"),
        (err_code::WOL_NO_RELAY_PEER, "wol_no_relay_peer"),
        (err_code::WOL_SEND_FAILED, "wol_send_failed"),
    ];

    for &(constant, expected_wire) in emitted {
        assert_eq!(
            constant, expected_wire,
            "wire code drift for {expected_wire}"
        );
        assert!(
            error_codes::WIRE_ALIAS_MAP
                .iter()
                .any(|&(alias, _)| alias == constant),
            "signaling wire code {constant} missing from WIRE_ALIAS_MAP"
        );
        assert!(
            error_codes::canonical_for_wire(constant).is_some(),
            "signaling wire code {constant} failed canonical_for_wire lookup"
        );
    }

    // Verify JSON serialization format of Error and Kicked frames stays backward compatible.
    let err_json = serde_json::to_value(SignalMsg::Error {
        code: err_code::REMOTE_CONTROL_DISABLED.into(),
        message: "对方未开启允许远程控制".into(),
        session_id: None,
    })
    .unwrap();
    assert_eq!(err_json["type"], "error");
    assert_eq!(err_json["code"], "remote_control_disabled");
    assert_eq!(err_json["message"], "对方未开启允许远程控制");
    assert!(err_json.get("session_id").is_none());

    let scoped_err_json = serde_json::to_value(SignalMsg::Error {
        code: err_code::PEER_OFFLINE.into(),
        message: "target peer is offline".into(),
        session_id: Some("sess-42".into()),
    })
    .unwrap();
    assert_eq!(scoped_err_json["session_id"], "sess-42");

    let kicked_json = serde_json::to_value(SignalMsg::Kicked {
        reason: err_code::REPLACED_BY_NEW_CONNECTION.into(),
    })
    .unwrap();
    assert_eq!(kicked_json["type"], "kicked");
    assert_eq!(kicked_json["reason"], "replaced_by_new_connection");
}

#[test]
fn rcsp_v1_and_v2_codec_and_constant_time_eq() {
    let req_v1 = UdpProbeRequest {
        device_id: "123456789".into(),
        nonce: *b"nonce001",
    };
    let enc_v1 = req_v1.encode().unwrap();
    assert_eq!(enc_v1.len(), UDP_PROBE_LEN);
    assert_eq!(enc_v1[4], UDP_PROTO_VERSION);
    assert_eq!(
        DecodedUdpProbe::decode(&enc_v1).unwrap(),
        DecodedUdpProbe::V1(req_v1.clone())
    );

    let token = [0xABu8; UDP_PROBE_TOKEN_LEN];
    let req_v2 = UdpProbeRequestV2 {
        device_id: "987654321".into(),
        nonce: *b"nonce002",
        token,
    };
    let enc_v2 = req_v2.encode().unwrap();
    assert_eq!(enc_v2.len(), UDP_PROBE_V2_LEN);
    assert_eq!(enc_v2[4], UDP_PROTO_VERSION_V2);
    assert_eq!(&enc_v2[22..38], &token);
    assert_eq!(UdpProbeRequestV2::decode(&enc_v2).unwrap(), req_v2);
    assert_eq!(
        DecodedUdpProbe::decode(&enc_v2).unwrap(),
        DecodedUdpProbe::V2(req_v2.clone())
    );

    // Wrong lengths or unknown versions must fail.
    assert!(UdpProbeRequest::decode(&enc_v2).is_err());
    assert!(UdpProbeRequestV2::decode(&enc_v1).is_err());
    let mut bad_ver = enc_v2;
    bad_ver[4] = 0x03;
    assert!(DecodedUdpProbe::decode(&bad_ver).is_err());
    assert!(DecodedUdpProbe::decode(&enc_v2[..37]).is_err());

    // Constant-time byte comparison.
    assert!(constant_time_eq_bytes(&token, &[0xABu8; 16]));
    let mut diff_token = token;
    diff_token[15] ^= 0x01;
    assert!(!constant_time_eq_bytes(&token, &diff_token));
    assert!(!constant_time_eq_bytes(&token, &[0xABu8; 15]));
}

#[test]
fn legacy_json_without_p1_udp_fields_remains_compatible() {
    let legacy_register = br#"{"type":"register","device_key":"ed25519:old"}"#;
    let reg: SignalMsg = serde_json::from_slice(legacy_register).unwrap();
    assert!(matches!(
        reg,
        SignalMsg::Register {
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            ..
        }
    ));

    let legacy_registered = br#"{"type":"registered","device_id":"123456789","formatted_id":"123 456 789","server_time":"2026-11-22T10:00:00Z","udp_probe_addr":"172.16.1.2:21116","relay_addr":"172.16.1.2:21117"}"#;
    let reg_ack: SignalMsg = serde_json::from_slice(legacy_registered).unwrap();
    assert!(matches!(
        reg_ack,
        SignalMsg::Registered {
            udp_probe_alt_addr: None,
            udp_probe_token: None,
            ..
        }
    ));

    let legacy_hb = br#"{"type":"heartbeat"}"#;
    let hb: SignalMsg = serde_json::from_slice(legacy_hb).unwrap();
    assert!(matches!(
        hb,
        SignalMsg::Heartbeat {
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
            ..
        }
    ));

    let legacy_conn = br#"{"type":"connect_request","target_id":"987654321"}"#;
    let conn: SignalMsg = serde_json::from_slice(legacy_conn).unwrap();
    assert!(matches!(
        conn,
        SignalMsg::ConnectRequest {
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            ..
        }
    ));

    let legacy_punch = br#"{"type":"punch_coord","session_id":"s1","role":"client","peer_id":"987654321","peer_lan_addrs":[],"nonce":"n1","relay_token":"t1","relay_addr":"172.16.1.2:21117"}"#;
    let punch: SignalMsg = serde_json::from_slice(legacy_punch).unwrap();
    assert!(matches!(
        punch,
        SignalMsg::PunchCoord {
            ref peer_public_udp_addrs,
            self_public_udp_addr: None,
            ref self_public_udp_addrs,
            peer_nat_type: None,
            peer_nat_port_delta: None,
            ..
        } if peer_public_udp_addrs.is_empty() && self_public_udp_addrs.is_empty()
    ));

    let serialized = serde_json::to_string(&punch).unwrap();
    assert!(!serialized.contains("peer_public_udp_addrs"));
    assert!(!serialized.contains("self_public_udp_addr"));
    assert!(!serialized.contains("self_public_udp_addrs"));
    assert!(!serialized.contains("peer_nat_type"));
    assert!(!serialized.contains("peer_nat_port_delta"));
}

#[test]
fn select_legacy_public_udp_pair_prefers_same_family_ipv4_and_fallbacks() {
    let a_v4: SocketAddr = "203.0.113.10:40001".parse().unwrap();
    let a_v6: SocketAddr = "[2001:db8::10]:40002".parse().unwrap();
    let b_v4: SocketAddr = "198.51.100.20:50001".parse().unwrap();
    let b_v6: SocketAddr = "[2001:db8::20]:50002".parse().unwrap();

    // Both have IPv4 in *_all even when fallback is IPv6 (e.g. IPv6 probed last).
    assert_eq!(
        select_legacy_public_udp_pair(&[a_v6, a_v4], Some(a_v6), &[b_v4], Some(b_v4)),
        (Some(a_v4.to_string()), Some(b_v4.to_string()))
    );

    // One side dual-stack, other side IPv6-only: pair both legacy fields on shared IPv6.
    assert_eq!(
        select_legacy_public_udp_pair(&[a_v6, a_v4], Some(a_v6), &[b_v6], Some(b_v6)),
        (Some(a_v6.to_string()), Some(b_v6.to_string()))
    );

    // Disjoint families (IPv4-only vs IPv6-only): each side keeps its own available family.
    assert_eq!(
        select_legacy_public_udp_pair(&[a_v4], Some(a_v4), &[b_v6], Some(b_v6)),
        (Some(a_v4.to_string()), Some(b_v6.to_string()))
    );

    // Empty *_all falls back to *_fallback; missing fallback falls back to *_all.first().
    assert_eq!(
        select_legacy_public_udp_pair(&[], Some(a_v4), &[b_v6], None),
        (Some(a_v4.to_string()), Some(b_v6.to_string()))
    );

    // Neither side has any endpoints.
    assert_eq!(
        select_legacy_public_udp_pair(&[], None, &[], None),
        (None, None)
    );
}

#[test]
fn extended_nat_type_and_nat_port_range_validation() {
    for valid in [
        "unknown",
        "public",
        "cone",
        "cone_verified",
        "cone_unverified",
        "symmetric_seq",
        "symmetric_random",
        "adm_seq",
        "adm_random",
        "apdm_seq",
        "apdm_random",
        "udp_blocked",
    ] {
        let upper = valid.to_ascii_uppercase();
        assert_eq!(normalize_nat_type(Some(valid)).as_deref(), Some(valid));
        assert_eq!(
            normalize_nat_type(Some(&format!("  {upper}  "))).as_deref(),
            Some(valid)
        );
    }
    assert_eq!(normalize_nat_type(Some("bogus_type")), None);
    assert_eq!(normalize_nat_type(None), None);

    // Valid port ranges: 1..=min<=max<=65535
    assert_eq!(normalize_nat_port_range(Some([1, 65535])), Some([1, 65535]));
    assert_eq!(
        normalize_nat_port_range(Some([20000, 20000])),
        Some([20000, 20000])
    );
    // Invalid port ranges: zero port or inverted range
    assert_eq!(normalize_nat_port_range(Some([0, 1000])), None);
    assert_eq!(normalize_nat_port_range(Some([0, 0])), None);
    assert_eq!(normalize_nat_port_range(Some([5000, 4000])), None);
    assert_eq!(normalize_nat_port_range(None), None);

    // Malformed array lengths in JSON must be rejected at deserialization
    let bad_len_1 = br#"{"type":"register","device_key":"k","nat_port_range":[1000]}"#;
    assert!(serde_json::from_slice::<SignalMsg>(bad_len_1).is_err());
    let bad_len_3 = br#"{"type":"heartbeat","nat_port_range":[1000,2000,3000]}"#;
    assert!(serde_json::from_slice::<SignalMsg>(bad_len_3).is_err());
}

#[test]
fn rtt_smoothing_and_punch_start_after_clamping() {
    // No previous sample -> takes sample clamped to PEER_RTT_MAX_MS
    assert_eq!(update_smoothed_rtt_ms(None, 40), 40);
    assert_eq!(update_smoothed_rtt_ms(None, 25_000), PEER_RTT_MAX_MS);
    // EWMA: (3 * 40 + 80 + 2) / 4 = 50
    assert_eq!(update_smoothed_rtt_ms(Some(40), 80), 50);

    // Equal / zero RTT -> 0 on both sides
    assert_eq!(compute_punch_start_after_ms(0, 0), 0);
    assert_eq!(compute_punch_start_after_ms(50, 50), 0);

    // Fast side waits (rtt_slow - rtt_fast) / 2, slow side waits 0
    assert_eq!(compute_punch_start_after_ms(20, 120), 50);
    assert_eq!(compute_punch_start_after_ms(120, 20), 0);

    // Difference > 1000ms clamps delay to 500ms
    assert_eq!(compute_punch_start_after_ms(10, 1_500), 500);
    assert_eq!(compute_punch_start_after_ms(0, u32::MAX), 500);
    assert_eq!(compute_punch_start_after_ms(1_500, 10), 0);
}

#[test]
fn legacy_json_without_p2_nat_or_punch_sync_fields_remains_compatible() {
    let legacy_register = br#"{"type":"register","device_key":"ed25519:old"}"#;
    assert!(matches!(
        serde_json::from_slice::<SignalMsg>(legacy_register).unwrap(),
        SignalMsg::Register {
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            ..
        }
    ));

    let legacy_registered = br#"{"type":"registered","device_id":"123456789","formatted_id":"123 456 789","server_time":"2026-11-22T10:00:00Z","udp_probe_addr":"172.16.1.2:21116","relay_addr":"172.16.1.2:21117"}"#;
    let reg_ack: SignalMsg = serde_json::from_slice(legacy_registered).unwrap();
    assert!(matches!(
        reg_ack,
        SignalMsg::Registered {
            udp_probe_alt_addr: None,
            udp_probe_alt_ip_addr: None,
            udp_probe_token: None,
            ..
        }
    ));
    let reg_ack_json = serde_json::to_string(&reg_ack).unwrap();
    assert!(!reg_ack_json.contains("udp_probe_alt_ip_addr"));

    let legacy_hb = br#"{"type":"heartbeat"}"#;
    assert!(matches!(
        serde_json::from_slice::<SignalMsg>(legacy_hb).unwrap(),
        SignalMsg::Heartbeat {
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
            ..
        }
    ));

    let legacy_conn = br#"{"type":"connect_request","target_id":"987654321"}"#;
    assert!(matches!(
        serde_json::from_slice::<SignalMsg>(legacy_conn).unwrap(),
        SignalMsg::ConnectRequest {
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            ..
        }
    ));

    let legacy_punch = br#"{"type":"punch_coord","session_id":"s1","role":"client","peer_id":"987654321","peer_lan_addrs":[],"nonce":"n1","relay_token":"t1","relay_addr":"172.16.1.2:21117"}"#;
    let punch: SignalMsg = serde_json::from_slice(legacy_punch).unwrap();
    assert!(matches!(
        punch,
        SignalMsg::PunchCoord {
            self_nat_port_range: None,
            peer_nat_port_range: None,
            punch_secret: None,
            start_after_ms: None,
            relay_fallback_after_ms: None,
            ..
        }
    ));
    let serialized = serde_json::to_string(&punch).unwrap();
    assert!(!serialized.contains("self_nat_port_range"));
    assert!(!serialized.contains("peer_nat_port_range"));
    assert!(!serialized.contains("punch_secret"));
    assert!(!serialized.contains("start_after_ms"));
    assert!(!serialized.contains("relay_fallback_after_ms"));
}
