use super::*;
use crate::store::MemoryDeviceStore;

#[tokio::test]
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

    tokio::time::sleep(Duration::from_millis(90)).await;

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

#[tokio::test]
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
    tokio::time::sleep(Duration::from_millis(60)).await;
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

#[tokio::test]
async fn l4_cleanup_task_clamps_zero_interval_and_exits_on_drop_or_shutdown() {
    // 1. Duration::ZERO must not panic (clamped to 1ms), and dropping Arc stops the task.
    let store = Arc::new(MemoryEphemeralStore::new());
    store
        .set_online("111222333", Duration::from_millis(10))
        .await
        .unwrap();
    let handle = store.spawn_cleanup_task(Duration::ZERO);
    tokio::time::sleep(Duration::from_millis(25)).await;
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

#[tokio::test]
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
    tokio::time::sleep(Duration::from_millis(60)).await;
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

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!ephemeral.is_cert_revoked("ABCD1234").await.unwrap());
}

#[tokio::test]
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
    tokio::time::sleep(Duration::from_millis(70)).await;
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
