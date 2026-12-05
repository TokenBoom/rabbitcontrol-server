use std::net::IpAddr;

use crate::signal::wol::score_wol_relay_candidate;

#[test]
fn wol_relay_scoring_supports_ipv6_slash64_dual_stack_and_rejects_cross_site_v6() {
    let home_v6_a = "240e:3b0:abcd:1::10";
    let home_v6_b: IpAddr = "240e:3b0:abcd:1::20".parse().unwrap();
    let office_v6: IpAddr = "240e:3b0:9999:2::20".parse().unwrap();

    // 1. Same IPv6 /64 GUA (distinct /128) + shared IPv4 /24 -> score 3.
    assert_eq!(
        score_wol_relay_candidate(
            home_v6_a,
            &[
                "192.168.1.20:50000".into(),
                "[240e:3b0:abcd:1::10]:50000".into()
            ],
            home_v6_b,
            &[
                "192.168.1.50:50000".into(),
                "[240e:3b0:abcd:1::20]:50000".into()
            ],
        ),
        3
    );

    // 2. Same IPv6 /64 GUA on IPv6-only LAN (no IPv4 LAN) -> score 2.
    assert_eq!(
        score_wol_relay_candidate(
            home_v6_a,
            &["[240e:3b0:abcd:1::10]:50000".into()],
            home_v6_b,
            &["[240e:3b0:abcd:1::20]:50000".into()],
        ),
        2
    );

    // 3. Different IPv6 /64 GUA with identical 192.168.1.0/24 MUST be rejected (score 0).
    assert_eq!(
        score_wol_relay_candidate(
            home_v6_a,
            &["192.168.1.20:50000".into()],
            office_v6,
            &["192.168.1.50:50000".into()],
        ),
        0
    );

    // 4. Cross-family signaling (target via IPv4, peer via IPv6) sharing GUA /64 in LAN addrs -> score 3 (with v4 /24) or 2 (without).
    assert_eq!(
        score_wol_relay_candidate(
            "203.0.113.10",
            &[
                "192.168.1.20:50000".into(),
                "[240e:3b0:abcd:1::10]:50000".into()
            ],
            home_v6_b,
            &["192.168.1.50:50000".into()],
        ),
        3
    );
    assert_eq!(
        score_wol_relay_candidate(
            "203.0.113.10",
            &["[240e:3b0:abcd:1::10]:50000".into()],
            home_v6_b,
            &["[240e:3b0:abcd:1::20]:50000".into()],
        ),
        2
    );

    // 5. Cross-family signaling with NO shared GUA /64 falls back to IPv4 /24 (score 1).
    assert_eq!(
        score_wol_relay_candidate(
            "203.0.113.10",
            &["192.168.1.20:50000".into()],
            office_v6,
            &["192.168.1.50:50000".into()],
        ),
        1
    );

    // 6. NAT64 64:ff9b::/96 addresses for distinct IPv4 hosts MUST NOT match on /64 (score 0).
    assert_eq!(
        score_wol_relay_candidate(
            "64:ff9b::198.51.100.10",
            &["192.168.1.20:50000".into()],
            "64:ff9b::203.0.113.20".parse().unwrap(),
            &["192.168.1.50:50000".into()],
        ),
        0
    );
}

#[test]
fn wol_relay_scoring_rejects_ula_special_ipv6_and_identical_non_public_ips() {
    // 1. Common ULA fd00::/64 must NEVER score as same_site across sites (cross-family or empty pub).
    assert_eq!(
        score_wol_relay_candidate(
            "203.0.113.10",
            &["[fd00::10]:50000".into()],
            "240e:3b0:9999:2::20".parse().unwrap(),
            &["[fd00::20]:50000".into()],
        ),
        0
    );
    assert_eq!(
        score_wol_relay_candidate(
            "",
            &["[fd00::10]:50000".into()],
            "127.0.0.1".parse().unwrap(),
            &["[fd00::20]:50000".into()],
        ),
        0
    );

    // 2. Link-local fe80::, deprecated site-local fec0::, Teredo 2001:0::/32, 6to4 2002::/16,
    //    RFC 8215 64:ff9b:1::/48, and deprecated ::/96 must NOT match as same_site.
    for (target_ip, peer_ip, t_lan, p_lan) in [
        ("", "127.0.0.1", "[fe80::1]:50000", "[fe80::2]:50000"),
        ("", "127.0.0.1", "[fec0::1]:50000", "[fec0::2]:50000"),
        (
            "2001:0:4136:e378:8000:1::1",
            "2001:0:4136:e378:8000:2::2",
            "[2001:0:4136:e378::1]:50000",
            "[2001:0:4136:e378::2]:50000",
        ),
        (
            "2002:cb00:710a::1",
            "2002:cb00:710a::2",
            "[2002:cb00:710a::1]:50000",
            "[2002:cb00:710a::2]:50000",
        ),
        (
            "64:ff9b:1::198.51.100.10",
            "64:ff9b:1::203.0.113.20",
            "[64:ff9b:1::1]:50000",
            "[64:ff9b:1::2]:50000",
        ),
        (
            "::198.51.100.10",
            "::203.0.113.20",
            "[::198.51.100.10]:50000",
            "[::203.0.113.20]:50000",
        ),
    ] {
        assert_eq!(
            score_wol_relay_candidate(
                target_ip,
                &[t_lan.into()],
                peer_ip.parse().unwrap(),
                &[p_lan.into()],
            ),
            0,
            "special/non-GUA IPv6 ({target_ip} vs {peer_ip}) must not score as same_site"
        );
    }

    // 3. Identical non-public IPs (loopback/Docker/CGNAT/ULA) must NOT score 2 on disjoint LANs,
    //    and fall back only to score 1 when sharing RFC 1918 /24.
    for ip in ["127.0.0.1", "172.17.0.1", "100.64.0.1", "::1", "fd00::1"] {
        assert_eq!(
            score_wol_relay_candidate(
                ip,
                &["192.168.10.20:50000".into()],
                ip.parse().unwrap(),
                &["10.20.30.40:50000".into()],
            ),
            0,
            "identical non-public IP {ip} with disjoint LAN must score 0"
        );
        assert_eq!(
            score_wol_relay_candidate(
                ip,
                &["192.168.10.20:50000".into()],
                ip.parse().unwrap(),
                &["192.168.10.40:50000".into()],
            ),
            1,
            "identical non-public IP {ip} with shared /24 must score 1 (not 2/3)"
        );
    }
}
