use super::*;
use crate::store::MemoryDeviceStore;

#[tokio::test(start_paused = true)]
async fn memory_ephemeral_online_udp_and_token_ttl_expiry() {
    let store = MemoryEphemeralStore::new();
    assert_eq!(store.backend_name(), "memory");
    store.health_check().await.unwrap();

    // Online set + read + expiry.
    store
        .set_online("111222333", Duration::from_millis(60))
        .await
        .unwrap();
    store
        .set_online("444555666", Duration::from_secs(5))
        .await
        .unwrap();
    assert!(store.is_online("111222333").await.unwrap());
    assert_eq!(
        store.online_ids().await.unwrap(),
        vec!["111222333".to_string(), "444555666".to_string()]
    );

    // Public UDP set + read + expiry.
    let addr: SocketAddr = "203.0.113.9:51234".parse().unwrap();
    store
        .set_public_udp("111222333", addr, Duration::from_millis(60))
        .await
        .unwrap();
    assert_eq!(store.get_public_udp("111222333").await.unwrap(), Some(addr));

    // Relay token: one-time take semantics.
    let tok_rec = RelayTokenRecord {
        session_id: "sess-1".into(),
        host_id: "111222333".into(),
        client_id: "444555666".into(),
    };
    store
        .put_relay_token("tok-once", tok_rec.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        store.take_relay_token("tok-once").await.unwrap(),
        Some(tok_rec.clone())
    );
    // Second take must return None!
    assert_eq!(store.take_relay_token("tok-once").await.unwrap(), None);

    // Relay token TTL expiry.
    store
        .put_relay_token("tok-exp", tok_rec, Duration::from_millis(60))
        .await
        .unwrap();

    tokio::time::advance(Duration::from_millis(90)).await;

    assert!(!store.is_online("111222333").await.unwrap());
    assert!(store.is_online("444555666").await.unwrap());
    assert_eq!(
        store.online_ids().await.unwrap(),
        vec!["444555666".to_string()]
    );
    assert_eq!(store.get_public_udp("111222333").await.unwrap(), None);
    assert_eq!(store.take_relay_token("tok-exp").await.unwrap(), None);

    store.remove_online("444555666").await.unwrap();
    assert!(!store.is_online("444555666").await.unwrap());
    store.cleanup_expired();
    assert_eq!(store.active_token_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn h6_memory_relay_token_cap_enforced_and_expired_reclaimed() {
    let store = MemoryEphemeralStore::with_max_relay_tokens(2);
    let rec = RelayTokenRecord {
        session_id: "s1".into(),
        host_id: "111111111".into(),
        client_id: "222222222".into(),
    };

    store
        .put_relay_token("tok-1", rec.clone(), Duration::from_millis(40))
        .await
        .unwrap();
    store
        .put_relay_token("tok-2", rec.clone(), Duration::from_secs(5))
        .await
        .unwrap();

    // Third distinct active token must be rejected when cap is reached.
    let err = store
        .put_relay_token("tok-3", rec.clone(), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(matches!(err, EphemeralError::RelayTokenCapacityExceeded(2)));
    assert_eq!(store.active_relay_token_count().await.unwrap(), Some(2));

    // Wait for tok-1 to expire; put_relay_token must reclaim expired slots.
    tokio::time::advance(Duration::from_millis(60)).await;
    store
        .put_relay_token("tok-3", rec.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(store.active_token_count(), 2);

    // Taking a token frees a slot immediately.
    assert!(store.take_relay_token("tok-2").await.unwrap().is_some());
    store
        .put_relay_token("tok-4", rec, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(store.active_token_count(), 2);
}

#[tokio::test]
async fn l3_millisecond_ttl_zero_deletes_and_overflow_safe() {
    let store = MemoryEphemeralStore::new();
    let addr: SocketAddr = "203.0.113.10:50000".parse().unwrap();
    let rec = RelayTokenRecord {
        session_id: "sess-l3".into(),
        host_id: "111222333".into(),
        client_id: "444555666".into(),
    };

    // Zero TTL deletes existing entries immediately and does not store new ones.
    store
        .set_online("111222333", Duration::from_secs(5))
        .await
        .unwrap();
    assert!(store.is_online("111222333").await.unwrap());
    store.set_online("111222333", Duration::ZERO).await.unwrap();
    assert!(!store.is_online("111222333").await.unwrap());

    store
        .set_public_udp("111222333", addr, Duration::from_secs(5))
        .await
        .unwrap();
    store
        .set_public_udp("111222333", addr, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(store.get_public_udp("111222333").await.unwrap(), None);

    store
        .put_relay_token("tok-zero", rec.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    store
        .put_relay_token("tok-zero", rec.clone(), Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(store.take_relay_token("tok-zero").await.unwrap(), None);

    // Overflowing Duration::MAX must return Err(InvalidTtl) instead of panicking.
    assert!(matches!(
        store.set_online("111222333", Duration::MAX).await,
        Err(EphemeralError::InvalidTtl(_))
    ));
    assert!(matches!(
        store.set_public_udp("111222333", addr, Duration::MAX).await,
        Err(EphemeralError::InvalidTtl(_))
    ));
    assert!(matches!(
        store.put_relay_token("tok-max", rec, Duration::MAX).await,
        Err(EphemeralError::InvalidTtl(_))
    ));

    // Verify Redis millisecond TTL conversion helper (L3).
    assert_eq!(
        RedisEphemeralStore::ttl_millis(Duration::ZERO).unwrap(),
        None
    );
    assert_eq!(
        RedisEphemeralStore::ttl_millis(Duration::from_nanos(500)).unwrap(),
        Some(1)
    );
    assert_eq!(
        RedisEphemeralStore::ttl_millis(Duration::from_millis(250)).unwrap(),
        Some(250)
    );
    assert!(matches!(
        RedisEphemeralStore::ttl_millis(Duration::MAX),
        Err(EphemeralError::InvalidTtl(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn l4_cleanup_task_clamps_zero_interval_and_exits_on_drop_or_shutdown() {
    // 1. Duration::ZERO must not panic (clamped to 1ms), and dropping Arc stops the task.
    let store = Arc::new(MemoryEphemeralStore::new());
    store
        .set_online("111222333", Duration::from_millis(10))
        .await
        .unwrap();
    let handle = store.spawn_cleanup_task(Duration::ZERO);
    // Keep sleep (not advance) under start_paused so auto-advance drives the 1ms interval ticks.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !store.online.contains_key("111222333"),
        "background cleanup task must actively purge expired online entry"
    );
    assert!(!store.is_online("111222333").await.unwrap());

    drop(store);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("cleanup task must exit after Arc<MemoryEphemeralStore> is dropped")
        .unwrap();

    // 2. Shutdown signal stops spawn_cleanup_task_with_shutdown even while Arc is still alive.
    let store2 = Arc::new(MemoryEphemeralStore::new());
    let (tx, rx) = watch::channel(false);
    let handle2 = store2.spawn_cleanup_task_with_shutdown(Duration::from_secs(60), rx);
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), handle2)
        .await
        .expect("cleanup task must exit promptly on shutdown signal")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn settings_cache_and_cert_revocation_cache_work() {
    let persistent = Arc::new(MemoryDeviceStore::new());
    let ephemeral = Arc::new(MemoryEphemeralStore::new());
    let cache = SettingsCache::with_ttl(
        persistent.clone(),
        ephemeral.clone(),
        Duration::from_millis(40),
    );

    // Cache miss reads from persistent store (seeded true) and backfills ephemeral cache.
    assert_eq!(ephemeral.get_allow_registration().await.unwrap(), None);
    assert!(cache.get_allow_registration().await.unwrap());
    assert_eq!(
        ephemeral.get_allow_registration().await.unwrap(),
        Some(true)
    );

    // Admin updates via cache -> updates both PG/memory store and ephemeral cache immediately.
    cache.set_allow_registration(false, None).await.unwrap();
    assert!(!persistent.get_allow_registration().await.unwrap());
    assert_eq!(
        ephemeral.get_allow_registration().await.unwrap(),
        Some(false)
    );
    assert!(!cache.get_allow_registration().await.unwrap());

    //Wait for TTL expiry -> ephemeral returns None, next read falls back to persistent store and backfills.
    tokio::time::advance(Duration::from_millis(60)).await;
    assert_eq!(ephemeral.get_allow_registration().await.unwrap(), None);
    assert!(!cache.get_allow_registration().await.unwrap());
    assert_eq!(
        ephemeral.get_allow_registration().await.unwrap(),
        Some(false)
    );

    // Cert revocation TTL cache.
    ephemeral
        .revoke_cert_serial("ABCD1234", Duration::from_millis(40))
        .await
        .unwrap();
    assert!(ephemeral.is_cert_revoked("abcd1234").await.unwrap());
    assert!(!ephemeral.is_cert_revoked("deadbeef").await.unwrap());

    tokio::time::advance(Duration::from_millis(60)).await;
    assert!(!ephemeral.is_cert_revoked("ABCD1234").await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn memory_dual_stack_public_udp_v4_v6_and_expiry() {
    let store = MemoryEphemeralStore::new();
    let v4: SocketAddr = "203.0.113.10:51234".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::10]:51235".parse().unwrap();

    // Store v6 then v4 with different TTLs so v4 expires first.
    store
        .set_public_udp("111222333", v6, Duration::from_secs(5))
        .await
        .unwrap();
    store
        .set_public_udp("111222333", v4, Duration::from_millis(45))
        .await
        .unwrap();

    // Legacy get_public_udp returns most recently updated endpoint; get_public_udp_all returns [v6, v4].
    assert_eq!(store.get_public_udp("111222333").await.unwrap(), Some(v4));
    assert_eq!(
        store.get_public_udp_all("111222333").await.unwrap(),
        vec![v6, v4]
    );

    // Wait for v4 to expire while v6 remains valid; cleanup_expired purges expired v4 only.
    tokio::time::advance(Duration::from_millis(70)).await;
    store.cleanup_expired();
    // Legacy get_public_udp falls back to surviving v6 instead of returning None.
    assert_eq!(store.get_public_udp("111222333").await.unwrap(), Some(v6));
    assert_eq!(
        store.get_public_udp_all("111222333").await.unwrap(),
        vec![v6]
    );

    // Zero TTL on v6 removes it from both get_public_udp and get_public_udp_all.
    store
        .set_public_udp("111222333", v6, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(store.get_public_udp("111222333").await.unwrap(), None);
    assert!(store
        .get_public_udp_all("111222333")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn memory_set_public_udp_canonicalizes_mapped_v4_and_zero_ttl_preserves_other_family() {
    let store = MemoryEphemeralStore::new();
    let mapped_v4: SocketAddr = "[::ffff:203.0.113.10]:51234".parse().unwrap();
    let canon_v4: SocketAddr = "203.0.113.10:51234".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::10]:51235".parse().unwrap();

    // Storing IPv4-mapped IPv6 must file under IPv4, not IPv6.
    store
        .set_public_udp("222333444", mapped_v4, Duration::from_secs(5))
        .await
        .unwrap();
    store
        .set_public_udp("222333444", v6, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        store.get_public_udp_all("222333444").await.unwrap(),
        vec![v6, canon_v4]
    );

    // Zero-TTL delete on v4 must NOT wipe surviving v6 in legacy slot.
    store
        .set_public_udp("222333444", mapped_v4, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(store.get_public_udp("222333444").await.unwrap(), Some(v6));
    assert_eq!(
        store.get_public_udp_all("222333444").await.unwrap(),
        vec![v6]
    );
}

#[tokio::test]
async fn memory_multi_egress_extra_v4_cap_dedup_drift_and_cleanup() {
    let store = MemoryEphemeralStore::new();
    let id = "333444555";
    let v6: SocketAddr = "[2001:db8::99]:50006".parse().unwrap();
    let p1: SocketAddr = "198.51.100.1:40001".parse().unwrap();
    let p1_alt_port: SocketAddr = "198.51.100.1:49999".parse().unwrap();
    let e1: SocketAddr = "198.51.100.2:40002".parse().unwrap();
    let e1_updated: SocketAddr = "198.51.100.2:41002".parse().unwrap();
    let e2_mapped: SocketAddr = "[::ffff:198.51.100.3]:40003".parse().unwrap();
    let e2: SocketAddr = "198.51.100.3:40003".parse().unwrap();
    let e3: SocketAddr = "198.51.100.4:40004".parse().unwrap();
    let e4: SocketAddr = "198.51.100.5:40005".parse().unwrap();

    store
        .set_public_udp(id, v6, Duration::from_secs(120))
        .await
        .unwrap();
    store
        .set_public_udp(id, p1, Duration::from_secs(120))
        .await
        .unwrap();

    // Non-IPv4 and same-IP-as-primary must be ignored by add_extra_public_udp.
    store
        .add_extra_public_udp(id, v6, Duration::from_secs(60))
        .await
        .unwrap();
    store
        .add_extra_public_udp(id, p1_alt_port, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(store.get_public_udp_all(id).await.unwrap(), vec![v6, p1]);

    // Insert 3 extra IPv4 egresses (including mapped IPv4 canonicalization & same-IP refresh).
    store
        .add_extra_public_udp(id, e1, Duration::from_secs(10))
        .await
        .unwrap();
    store
        .add_extra_public_udp(id, e1_updated, Duration::from_secs(20))
        .await
        .unwrap();
    store
        .add_extra_public_udp(id, e2_mapped, Duration::from_secs(5))
        .await
        .unwrap();
    store
        .add_extra_public_udp(id, e3, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(store.get_public_udp(id).await.unwrap(), Some(p1));
    assert_eq!(
        store.get_public_udp_all(id).await.unwrap(),
        vec![v6, p1, e1_updated, e2, e3]
    );

    // 4th distinct extra IPv4 must evict earliest-expiring item (e2 with 5s TTL).
    store
        .add_extra_public_udp(id, e4, Duration::from_secs(40))
        .await
        .unwrap();
    assert_eq!(
        store.get_public_udp_all(id).await.unwrap(),
        vec![v6, p1, e1_updated, e3, e4]
    );

    // Zero-TTL on a single extra IP removes only that IP.
    store
        .add_extra_public_udp(id, e3, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(
        store.get_public_udp_all(id).await.unwrap(),
        vec![v6, p1, e1_updated, e4]
    );

    // Primary IPv4 drift to e1's IP promotes e1 as primary and demotes old primary p1 into extra_v4
    // with TTL capped at DRIFT_OLD_PRIMARY_TTL_CAP (60s), without duplicating e1.
    let e1_primary: SocketAddr = "198.51.100.2:42002".parse().unwrap();
    let before_drift = Instant::now();
    store
        .set_public_udp(id, e1_primary, Duration::from_secs(120))
        .await
        .unwrap();
    assert_eq!(store.get_public_udp(id).await.unwrap(), Some(e1_primary));
    assert_eq!(
        store.get_public_udp_all(id).await.unwrap(),
        vec![v6, e1_primary, e4, p1]
    );
    {
        let slot = store.public_udp.get(id).unwrap();
        let (_, p1_exp) = slot
            .extra_v4
            .iter()
            .copied()
            .find(|(a, _)| *a == p1)
            .expect("demoted old primary must be in extra_v4");
        assert!(
            p1_exp <= before_drift + DRIFT_OLD_PRIMARY_TTL_CAP + Duration::from_secs(1),
            "demoted primary TTL must be capped at 60s"
        );
    }

    // Zero-TTL delete on primary IPv4 must synchronously clear extra_v4 while keeping v6.
    store
        .set_public_udp(id, e1_primary, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(store.get_public_udp(id).await.unwrap(), Some(v6));
    assert_eq!(store.get_public_udp_all(id).await.unwrap(), vec![v6]);
}

#[tokio::test(start_paused = true)]
async fn memory_extra_v4_only_slot_expiry_and_clear_lifecycle() {
    let store = MemoryEphemeralStore::new();
    let id = "444555666";
    let e_short: SocketAddr = "203.0.113.11:51001".parse().unwrap();
    let e_long: SocketAddr = "203.0.113.12:51002".parse().unwrap();

    store
        .add_extra_public_udp(id, e_short, Duration::from_millis(45))
        .await
        .unwrap();
    store
        .add_extra_public_udp(id, e_long, Duration::from_secs(30))
        .await
        .unwrap();

    // get_public_udp only returns primary v4/v6 (None here) and must NOT wipe live extra_v4.
    assert_eq!(store.get_public_udp(id).await.unwrap(), None);
    assert_eq!(
        store.get_public_udp_all(id).await.unwrap(),
        vec![e_short, e_long]
    );

    // Wait for e_short to expire; cleanup_expired removes e_short but retains e_long.
    tokio::time::advance(Duration::from_millis(70)).await;
    store.cleanup_expired();
    assert_eq!(store.get_public_udp_all(id).await.unwrap(), vec![e_long]);

    // clear_extra_public_udp removes remaining extra_v4 and drops the empty slot.
    store.clear_extra_public_udp(id).await.unwrap();
    assert!(store.get_public_udp_all(id).await.unwrap().is_empty());
    assert!(!store.public_udp.contains_key(id));
}

#[test]
fn redis_extra_v4_mget_parsing_dedups_filters_expired_and_tolerates_corruption() {
    let now_ms = 1_733_400_000_000u64;
    let v6 = "[2001:db8::42]:50006";
    let v4 = "198.51.100.10:50004";

    // 1. Valid payload: filters expired, deduplicates primary IP & repeated extra IP, caps at 3.
    let extra_json = serde_json::json!([
        ["198.51.100.10:59999", now_ms + 60_000],
        ["198.51.100.20:51001", now_ms - 1],
        ["198.51.100.21:51002", now_ms + 30_000],
        ["198.51.100.21:51099", now_ms + 40_000],
        ["[::ffff:198.51.100.22]:51003", (now_ms + 50_000) as f64],
        ["198.51.100.23:51004", now_ms + 60_000],
        ["198.51.100.24:51005", now_ms + 70_000]
    ])
    .to_string();

    let merged = redis_udp::merge_redis_public_udp_mget(
        "111222333",
        vec![
            Some(v6.to_string()),
            Some(v4.to_string()),
            Some(v4.to_string()),
            Some(extra_json),
        ],
        now_ms,
    )
    .unwrap();
    assert_eq!(
        merged,
        vec![
            v6.parse::<SocketAddr>().unwrap(),
            v4.parse::<SocketAddr>().unwrap(),
            "198.51.100.21:51002".parse().unwrap(),
            "198.51.100.22:51003".parse().unwrap(),
            "198.51.100.23:51004".parse().unwrap(),
        ]
    );

    // 2. Corrupted JSON in key4_extra must NEVER fail primary v6/v4 read.
    let corrupted = redis_udp::merge_redis_public_udp_mget(
        "111222333",
        vec![
            Some(v6.to_string()),
            Some(v4.to_string()),
            None,
            Some("{corrupted-json".to_string()),
        ],
        now_ms,
    )
    .unwrap();
    assert_eq!(
        corrupted,
        vec![
            v6.parse::<SocketAddr>().unwrap(),
            v4.parse::<SocketAddr>().unwrap(),
        ]
    );

    // 3. Individual malformed/non-IPv4/unparseable entries are skipped without failing valid siblings.
    let partial_bad = serde_json::json!([
        "not-a-pair",
        ["not-a-socket-addr", now_ms + 30_000],
        ["[2001:db8::77]:50000", now_ms + 30_000],
        [12345, now_ms + 30_000],
        ["203.0.113.88:52000", "bad-exp"],
        ["203.0.113.89:52001", now_ms + 30_000]
    ])
    .to_string();
    let recovered = redis_udp::merge_redis_public_udp_mget(
        "111222333",
        vec![None, Some(v4.to_string()), None, Some(partial_bad)],
        now_ms,
    )
    .unwrap();
    assert_eq!(
        recovered,
        vec![
            v4.parse::<SocketAddr>().unwrap(),
            "203.0.113.89:52001".parse().unwrap(),
        ]
    );

    // 4. Explicit scientific-notation JSON timestamp literal (Lua cjson edge case) parses cleanly.
    let sci_literal = r#"[["203.0.113.77:53000", 1.73340005e+12]]"#;
    let sci_merged = redis_udp::merge_redis_public_udp_mget(
        "111222333",
        vec![
            None,
            Some(v4.to_string()),
            None,
            Some(sci_literal.to_string()),
        ],
        now_ms,
    )
    .unwrap();
    assert_eq!(
        sci_merged,
        vec![
            v4.parse::<SocketAddr>().unwrap(),
            "203.0.113.77:53000".parse().unwrap(),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn memory_ephemeral_cleanup_expired_shrinks_sparse_tables_after_expiry() {
    let store = MemoryEphemeralStore::new();
    let ttl = Duration::from_secs(30);

    for i in 0..256usize {
        let did = format!("{:09}", 800_000_000 + i);
        store.set_online(&did, ttl).await.unwrap();
        let addr = SocketAddr::from(([203, 0, 113, (i % 250) as u8], 40_000 + (i as u16)));
        store.set_public_udp(&did, addr, ttl).await.unwrap();
        store
            .put_relay_token(
                &format!("tok-{i}"),
                RelayTokenRecord {
                    session_id: format!("sess-{i}"),
                    host_id: did.clone(),
                    client_id: "999999999".to_string(),
                },
                ttl,
            )
            .await
            .unwrap();
        store
            .revoke_cert_serial(&format!("serial-{i:08x}"), ttl)
            .await
            .unwrap();
    }

    assert!(store.online.capacity() >= 256);
    assert!(store.public_udp.capacity() >= 256);
    assert!(store.relay_tokens.capacity() >= 256);
    assert!(store.revoked_certs.capacity() >= 256);

    tokio::time::advance(Duration::from_secs(31)).await;
    store.cleanup_expired();

    assert!(store.online.is_empty());
    assert!(store.public_udp.is_empty());
    assert!(store.relay_tokens.is_empty());
    assert!(store.revoked_certs.is_empty());
    assert_eq!(store.online.capacity(), 0);
    assert_eq!(store.public_udp.capacity(), 0);
    assert_eq!(store.relay_tokens.capacity(), 0);
    assert_eq!(store.revoked_certs.capacity(), 0);
}
