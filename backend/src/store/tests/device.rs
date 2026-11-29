use chrono::Utc;

use crate::store::{
    escape_like_pattern, format_device_id, generate_device_id, is_valid_device_id,
    normalize_device_id, DeviceStore, MemoryDeviceStore, RegisterInput, StoreError,
    DEFAULT_LIST_LIMIT, MAX_APP_VERSION_LEN, MAX_ARCH_LEN, MAX_DEVICE_GROUP_LEN,
    MAX_DEVICE_KEY_LEN, MAX_HOSTNAME_LEN, MAX_OS_LEN,
};

#[test]
fn device_id_helpers_work() {
    for _ in 0..200 {
        let id = generate_device_id();
        assert!(is_valid_device_id(&id), "invalid generated id: {id}");
        let num: u32 = id.parse().expect("numeric");
        assert!((100_000_000..=999_999_999).contains(&num));
        let formatted = format_device_id(&id);
        assert_eq!(formatted.len(), 11);
        assert_eq!(normalize_device_id(&formatted), id);
    }
    assert!(!is_valid_device_id("012345678"));
    assert!(!is_valid_device_id("12345678"));
    assert!(!is_valid_device_id("12345678a"));
}

#[test]
fn escape_like_pattern_escapes_wildcards_and_backslash() {
    assert_eq!(escape_like_pattern("plain-host"), "plain-host");
    assert_eq!(escape_like_pattern("100%"), r"100\%");
    assert_eq!(escape_like_pattern("dev_01"), r"dev\_01");
    assert_eq!(escape_like_pattern(r"a\b%c_d"), r"a\\b\%c\_d");
    assert_eq!(escape_like_pattern("%%__\\\\"), r"\%\%\_\_\\\\");
}

#[tokio::test]
async fn register_is_idempotent_and_rejects_disabled() {
    let store = MemoryDeviceStore::new();

    let first = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:key-alpha".into(),
            hostname: "mac-a".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "dev".into(),
            ..Default::default()
        })
        .await
        .expect("first register");
    assert!(is_valid_device_id(&first.device_id));
    assert_eq!(first.hostname, "mac-a");

    // Re-registering with the same device_key returns the same 9-digit device_id and refreshes metadata.
    let second = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:key-alpha".into(),
            hostname: "mac-a-renamed".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "prod".into(),
            ..Default::default()
        })
        .await
        .expect("second register");
    assert_eq!(second.device_id, first.device_id);
    assert_eq!(second.hostname, "mac-a-renamed");
    assert_eq!(second.device_group, "prod");
    assert_eq!(store.count_devices().await.unwrap(), 1);

    // Another device_key gets a distinct 9-digit device_id.
    let other = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:key-beta".into(),
            hostname: "linux-box".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        })
        .await
        .expect("other register");
    assert_ne!(other.device_id, first.device_id);
    assert_eq!(store.count_devices().await.unwrap(), 2);

    // Verify key & formatted ID lookup.
    assert!(store
        .verify_key(&format_device_id(&first.device_id), "ed25519:key-alpha")
        .await
        .unwrap());
    assert!(!store
        .verify_key(&first.device_id, "ed25519:wrong")
        .await
        .unwrap());

    // Disable device and ensure re-registration fails with DeviceDisabled.
    assert!(store.set_disabled(&first.device_id, true).await.unwrap());
    let err = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:key-alpha".into(),
            hostname: "mac-a".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "prod".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::DeviceDisabled(_)));

    // Search & relay log & delete.
    let filtered = store
        .list_devices(Some("linux"), DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].device_id, other.device_id);

    let now = Utc::now();
    store
        .record_relay_end(
            "sess-1",
            &first.device_id,
            &other.device_id,
            1024,
            2048,
            now,
            now,
        )
        .await
        .unwrap();
    assert_eq!(store.relay_logs().len(), 1);

    assert!(store.delete_device(&other.device_id).await.unwrap());
    assert_eq!(store.count_devices().await.unwrap(), 1);
    store.health_check().await.unwrap();
}

#[tokio::test]
async fn register_rejects_empty_device_key() {
    let store = MemoryDeviceStore::new();
    let err = store
        .register_or_get(RegisterInput {
            device_key: "   ".into(),
            hostname: "x".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::InvalidInput(_)));
}

#[tokio::test]
async fn h8_and_m10_list_devices_excludes_device_key_and_dash_only_query() {
    let store = MemoryDeviceStore::new();
    let rec = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:super-secret-token-xyz".into(),
            hostname: "alpha-node".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "fleet".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _rec2 = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:another-secret-999".into(),
            hostname: "beta_100%_node".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "lab".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // H8: device_key must NOT be searchable.
    assert!(store
        .list_devices(Some("super-secret-token"), DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .list_devices(Some("ed25519"), DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap()
        .is_empty());

    // Wildcard characters must match literally (only beta_100%_node contains `%`).
    let pct = store
        .list_devices(Some("%"), DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap();
    assert_eq!(pct.len(), 1);
    assert_eq!(pct[0].hostname, "beta_100%_node");

    // M10: `?q=-` normalizes to empty string and must NOT match devices without `-` in hostname/os/group.
    let dash = store
        .list_devices(Some("-"), DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap();
    assert_eq!(dash.len(), 1);
    assert_eq!(dash[0].device_id, rec.device_id);

    // Multi-dash query matches neither device.
    assert!(store
        .list_devices(Some("---"), DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn h11_register_enforces_field_lengths_and_rejects_control_chars() {
    let store = MemoryDeviceStore::new();

    // Exact max lengths are accepted.
    let ok = store
        .register_or_get(RegisterInput {
            device_key: "k".repeat(MAX_DEVICE_KEY_LEN),
            hostname: "h".repeat(MAX_HOSTNAME_LEN),
            os: "o".repeat(MAX_OS_LEN),
            app_version: String::new(),
            arch: String::new(),
            device_group: "g".repeat(MAX_DEVICE_GROUP_LEN),
            ..Default::default()
        })
        .await;
    assert!(ok.is_ok(), "boundary lengths should succeed: {ok:?}");

    // Oversized hostname / os / device_group rejected.
    for bad in [
        RegisterInput {
            device_key: "key-1".into(),
            hostname: "h".repeat(MAX_HOSTNAME_LEN + 1),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        },
        RegisterInput {
            device_key: "key-2".into(),
            hostname: "host".into(),
            os: "o".repeat(MAX_OS_LEN + 1),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        },
        RegisterInput {
            device_key: "key-3".into(),
            hostname: "host".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "g".repeat(MAX_DEVICE_GROUP_LEN + 1),
            ..Default::default()
        },
        // NUL byte & control chars rejected across all fields.
        RegisterInput {
            device_key: "key\0nul".into(),
            hostname: "host".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        },
        RegisterInput {
            device_key: "key-4".into(),
            hostname: "bad\0host".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        },
        RegisterInput {
            device_key: "key-5".into(),
            hostname: "host".into(),
            os: "linux\x07bell".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        },
        RegisterInput {
            device_key: "key-6".into(),
            hostname: "host".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "group\nline".into(),
            ..Default::default()
        },
    ] {
        let err = store.register_or_get(bad).await.unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));
    }
}

#[tokio::test]
async fn m12_record_relay_end_validates_device_ids() {
    let store = MemoryDeviceStore::new();
    let now = Utc::now();

    let err1 = store
        .record_relay_end("s1", "invalid", "123456789", 10, 20, now, now)
        .await
        .unwrap_err();
    assert!(matches!(err1, StoreError::InvalidInput(_)));

    let err2 = store
        .record_relay_end("s2", "123456789", "012345678", 10, 20, now, now)
        .await
        .unwrap_err();
    assert!(matches!(err2, StoreError::InvalidInput(_)));

    store
        .record_relay_end("s3", "123 456 789", "987-654-321", 10, 20, now, now)
        .await
        .unwrap();
    assert_eq!(store.relay_logs().len(), 1);
    assert_eq!(store.relay_logs()[0].host_id, "123456789");
    assert_eq!(store.relay_logs()[0].client_id, "987654321");
}

#[tokio::test]
async fn l7_list_devices_pagination() {
    let store = MemoryDeviceStore::new();
    for i in 0..5 {
        store
            .register_or_get(RegisterInput {
                device_key: format!("key-page-{i}"),
                hostname: format!("node-{i}"),
                os: "linux".into(),
                app_version: String::new(),
                arch: String::new(),
                device_group: "cluster".into(),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    let all = store
        .list_devices(None, DEFAULT_LIST_LIMIT, 0)
        .await
        .unwrap();
    assert_eq!(all.len(), 5);

    let page1 = store.list_devices(None, 2, 0).await.unwrap();
    let page2 = store.list_devices(None, 2, 2).await.unwrap();
    let page3 = store.list_devices(None, 2, 4).await.unwrap();
    let page4 = store.list_devices(None, 2, 10).await.unwrap();

    assert_eq!(page1.len(), 2);
    assert_eq!(page2.len(), 2);
    assert_eq!(page3.len(), 1);
    assert!(page4.is_empty());

    let combined: Vec<String> = page1
        .into_iter()
        .chain(page2)
        .chain(page3)
        .map(|r| r.device_id)
        .collect();
    let expected: Vec<String> = all.into_iter().map(|r| r.device_id).collect();
    assert_eq!(combined, expected);

    // limit=0 clamps to 1.
    let clamped_min = store.list_devices(None, 0, 0).await.unwrap();
    assert_eq!(clamped_min.len(), 1);
}

#[tokio::test]
async fn register_or_get_tracks_app_version_and_arch_preserving_non_empty() {
    let store = MemoryDeviceStore::new();
    let d1 = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:ver-test".into(),
            hostname: "mbp".into(),
            os: "macos".into(),
            app_version: "0.1.9".into(),
            arch: "arm64".into(),
            device_group: "default".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(d1.app_version, "0.1.9");
    assert_eq!(d1.arch, "arm64");

    // Re-registering with empty app_version/arch (e.g. older client) preserves stored metadata.
    let d2 = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:ver-test".into(),
            hostname: "mbp".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: String::new(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(d2.device_id, d1.device_id);
    assert_eq!(d2.app_version, "0.1.9");
    assert_eq!(d2.arch, "arm64");

    // Re-registering after upgrade updates app_version immediately.
    let d3 = store
        .register_or_get(RegisterInput {
            device_key: "ed25519:ver-test".into(),
            hostname: "mbp".into(),
            os: "macos".into(),
            app_version: "0.1.10".into(),
            arch: "arm64".into(),
            device_group: String::new(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(d3.app_version, "0.1.10");

    // Oversized app_version or arch rejected.
    assert!(store
        .register_or_get(RegisterInput {
            device_key: "ed25519:ver-test".into(),
            app_version: "v".repeat(MAX_APP_VERSION_LEN + 1),
            ..Default::default()
        })
        .await
        .is_err());
    assert!(store
        .register_or_get(RegisterInput {
            device_key: "ed25519:ver-test".into(),
            arch: "x".repeat(MAX_ARCH_LEN + 1),
            ..Default::default()
        })
        .await
        .is_err());
}
