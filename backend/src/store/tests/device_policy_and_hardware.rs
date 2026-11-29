use crate::store::{
    default_allow_remote_control_for_os, normalize_mac_addr, CreateUserInput, DeviceHardwareUpdate,
    DeviceStore, MemoryDeviceStore, RegisterInput, StoreError, UserStore, MAX_CPU_MODEL_LEN,
    ROLE_USER, STATUS_ACTIVE,
};

#[tokio::test]
async fn allow_remote_control_defaults_by_os_and_resets_on_unbind_or_rebind() {
    assert!(!default_allow_remote_control_for_os("android"));
    assert!(!default_allow_remote_control_for_os("Android 15"));
    assert!(!default_allow_remote_control_for_os("iOS 18.1"));
    assert!(default_allow_remote_control_for_os("macos"));
    assert!(default_allow_remote_control_for_os("windows"));
    assert!(default_allow_remote_control_for_os("linux"));
    assert!(default_allow_remote_control_for_os(""));

    let store = MemoryDeviceStore::new();
    let u1 = store
        .create_user(CreateUserInput {
            email: "u1-rc@example.com".into(),
            display_name: "U1".into(),
            password_hash: "hash".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let u2 = store
        .create_user(CreateUserInput {
            email: "u2-rc@example.com".into(),
            display_name: "U2".into(),
            password_hash: "hash".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();

    let android = store
        .register_or_get(RegisterInput {
            device_key: "dk-android-default".into(),
            hostname: "Pixel-9".into(),
            os: "Android 15".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!android.allow_remote_control);
    assert!(!android.allow_remote_assist);

    let desktop = store
        .register_or_get(RegisterInput {
            device_key: "dk-macos-default".into(),
            hostname: "MacBook-Pro".into(),
            os: "macos".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(desktop.allow_remote_control);
    assert!(!desktop.allow_remote_assist);

    // Bind android to u1 and enable allow_remote_control + allow_remote_assist.
    store
        .bind_device_to_user(&android.device_id, u1.id, Some("Phone"), None)
        .await
        .unwrap();
    assert!(store
        .set_device_allow_remote_control(&android.device_id, Some(u1.id), true)
        .await
        .unwrap());
    assert!(store
        .set_device_allow_remote_assist(&android.device_id, Some(u1.id), true)
        .await
        .unwrap());
    // Non-owner cannot flip allow_remote_control.
    assert!(!store
        .set_device_allow_remote_control(&android.device_id, Some(u2.id), false)
        .await
        .unwrap());
    let fetched = store.get_by_id(&android.device_id).await.unwrap().unwrap();
    assert!(fetched.allow_remote_control);
    assert!(fetched.allow_remote_assist);

    // Re-binding to same owner preserves allow_remote_control.
    let same_owner = store
        .bind_device_to_user(&android.device_id, u1.id, None, None)
        .await
        .unwrap()
        .unwrap();
    assert!(same_owner.allow_remote_control);

    // Transferring ownership to u2 resets android allow_remote_control -> false & assist -> false.
    let transferred = store
        .bind_device_to_user(&android.device_id, u2.id, None, None)
        .await
        .unwrap()
        .unwrap();
    assert!(!transferred.allow_remote_control);
    assert!(!transferred.allow_remote_assist);

    // Enable again then unbind -> resets to false for android.
    assert!(store
        .set_device_allow_remote_control(&android.device_id, Some(u2.id), true)
        .await
        .unwrap());
    assert!(store
        .unbind_device(&android.device_id, u2.id)
        .await
        .unwrap());
    let after_unbind = store.get_by_id(&android.device_id).await.unwrap().unwrap();
    assert!(!after_unbind.allow_remote_control);
    assert!(!after_unbind.allow_remote_assist);

    // Desktop device disabled by u1 then unbound -> resets back to OS default true.
    store
        .bind_device_to_user(&desktop.device_id, u1.id, None, None)
        .await
        .unwrap();
    assert!(store
        .set_device_allow_remote_control(&desktop.device_id, Some(u1.id), false)
        .await
        .unwrap());
    assert!(store
        .unbind_device(&desktop.device_id, u1.id)
        .await
        .unwrap());
    let desktop_after_unbind = store.get_by_id(&desktop.device_id).await.unwrap().unwrap();
    assert!(desktop_after_unbind.allow_remote_control);

    // Empty-OS stub device later reporting os="android" converges to allow_remote_control=false.
    let stub = store
        .register_or_get(RegisterInput {
            device_key: "dk-late-android".into(),
            hostname: "phone".into(),
            os: String::new(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(stub.allow_remote_control);
    let updated_stub = store
        .register_or_get(RegisterInput {
            device_key: "dk-late-android".into(),
            hostname: "phone".into(),
            os: "android".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!updated_stub.allow_remote_control);
}

#[test]
fn normalize_mac_addr_validates_and_normalizes_strictly() {
    // Valid unicast MACs with `:` or `-` separators
    assert_eq!(
        normalize_mac_addr("AA:BB:CC:DD:EE:FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac_addr("AA-BB-CC-DD-EE-FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac_addr("  02:11:22:33:44:55  ").as_deref(),
        Some("02:11:22:33:44:55")
    );
    assert_eq!(
        normalize_mac_addr("fe-dc-ba-98-76-54").as_deref(),
        Some("fe:dc:ba:98:76:54")
    );

    // Strictly reject all-zero, broadcast, multicast (b0 & 0x01 != 0), and malformed inputs
    for bad in [
        "00:00:00:00:00:00",
        "00-00-00-00-00-00",
        "ff:ff:ff:ff:ff:ff",
        "FF-FF-FF-FF-FF-FF",
        "01:00:5e:00:00:01",
        "33:33:00:00:00:01",
        "03:aa:bb:cc:dd:ee",
        "aa:bb-cc:dd:ee:ff",
        "aabbccddeeff",
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "gg:bb:cc:dd:ee:ff",
        "",
        "   ",
        "aa:bb:cc:dd:ee:ff\n",
        "aa:bb:cc:dd:ee:ff\0",
    ] {
        assert_eq!(
            normalize_mac_addr(bad),
            None,
            "expected MAC '{bad}' to be rejected"
        );
    }
}

#[tokio::test]
async fn wol_fields_preserve_existing_on_legacy_reregister_and_reset_on_unbind() {
    let store = MemoryDeviceStore::new();

    // Register with WoL metadata + network info.
    let rec = store
        .register_or_get(RegisterInput {
            device_key: "dk-wol-1".into(),
            hostname: "studio".into(),
            os: "macos".into(),
            mac_addr: Some("AA-BB-CC-DD-EE-FF".into()),
            wol_enabled: Some(true),
            last_lan_addrs: Some(vec!["192.168.1.20:50000".into()]),
            last_public_ip: Some("::ffff:203.0.113.10".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.mac_addr.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert!(rec.wol_enabled);
    assert!(rec.wol_capable());
    assert_eq!(rec.last_lan_addrs, vec!["192.168.1.20:50000".to_string()]);
    assert_eq!(rec.last_public_ip, "203.0.113.10");

    // Ensure DeviceRecord JSON serialization never leaks raw mac_addr.
    let rec_json = serde_json::to_string(&rec).unwrap();
    assert!(!rec_json.contains("\"mac_addr\":"));
    assert!(!rec_json.contains("aa:bb:cc:dd:ee:ff"));

    // Legacy client re-registering without MAC/wol/network fields preserves stored records.
    let legacy_json = r#"{"device_key":"dk-wol-1","hostname":"studio-v2","os":"macos"}"#;
    let legacy_input: RegisterInput = serde_json::from_str(legacy_json).unwrap();
    let after_legacy = store.register_or_get(legacy_input).await.unwrap();
    assert_eq!(after_legacy.device_id, rec.device_id);
    assert_eq!(after_legacy.hostname, "studio-v2");
    assert_eq!(after_legacy.mac_addr.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert!(after_legacy.wol_enabled);
    assert!(after_legacy.wol_capable());
    assert_eq!(
        after_legacy.last_lan_addrs,
        vec!["192.168.1.20:50000".to_string()]
    );
    assert_eq!(after_legacy.last_public_ip, "203.0.113.10");

    // Invalid MAC in RegisterInput is rejected.
    let bad_res = store
        .register_or_get(RegisterInput {
            device_key: "dk-wol-bad".into(),
            mac_addr: Some("01:00:5e:00:00:01".into()),
            ..Default::default()
        })
        .await;
    assert!(matches!(bad_res, Err(StoreError::InvalidInput(_))));

    // Bind to user1 -> pre-bind WoL metadata is wiped so new owner never inherits stale MAC/topology.
    let u1 = store
        .create_user(CreateUserInput {
            email: "wol-owner@example.com".into(),
            display_name: "Owner".into(),
            password_hash: "hash".into(),
            role: ROLE_USER.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let u2 = store
        .create_user(CreateUserInput {
            email: "wol-owner2@example.com".into(),
            display_name: "Owner 2".into(),
            password_hash: "hash".into(),
            role: ROLE_USER.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();

    let bound_u1 = store
        .bind_device_to_user(&rec.device_id, u1.id, None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound_u1.mac_addr, None);
    assert!(!bound_u1.wol_enabled);
    assert!(bound_u1.last_lan_addrs.is_empty());
    assert!(bound_u1.last_public_ip.is_empty());

    // Anonymous update_device_wol_state (owner_user_id=None) MUST NOT mutate a bound device!
    assert!(!store
        .update_device_wol_state(
            &rec.device_id,
            None,
            Some("02:11:22:33:44:55"),
            Some(true),
            Some(&["10.0.0.1:50000".into()]),
            Some("198.51.100.1"),
        )
        .await
        .unwrap());

    // Owner sets MAC + WoL + topology.
    assert!(store
        .update_device_wol_state(
            &rec.device_id,
            Some(u1.id),
            Some("AA:BB:CC:DD:EE:FF"),
            Some(true),
            Some(&["192.168.1.20:50000".into()]),
            Some("203.0.113.10"),
        )
        .await
        .unwrap());
    let with_wol = store.get_by_id(&rec.device_id).await.unwrap().unwrap();
    assert!(with_wol.wol_capable());
    assert_eq!(with_wol.mac_addr.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(
        with_wol.last_lan_addrs,
        vec!["192.168.1.20:50000".to_string()]
    );
    assert_eq!(with_wol.last_public_ip, "203.0.113.10");

    // Owner transfer (u1 -> u2) MUST wipe mac_addr, wol_enabled, last_lan_addrs, last_public_ip!
    let transferred = store
        .bind_device_to_user(&rec.device_id, u2.id, None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(transferred.mac_addr, None);
    assert!(!transferred.wol_enabled);
    assert!(!transferred.wol_capable());
    assert!(transferred.last_lan_addrs.is_empty());
    assert!(transferred.last_public_ip.is_empty());

    // Owner u2 configures WoL, then unbind -> MUST wipe all 4 fields!
    assert!(store
        .update_device_wol_state(
            &rec.device_id,
            Some(u2.id),
            Some("02:aa:bb:cc:dd:ee"),
            Some(true),
            Some(&["192.168.2.30:50000".into()]),
            Some("203.0.113.20"),
        )
        .await
        .unwrap());
    assert!(store.unbind_device(&rec.device_id, u2.id).await.unwrap());
    let unbound = store.get_by_id(&rec.device_id).await.unwrap().unwrap();
    assert_eq!(unbound.mac_addr, None);
    assert!(!unbound.wol_enabled);
    assert!(!unbound.wol_capable());
    assert!(unbound.last_lan_addrs.is_empty());
    assert!(unbound.last_public_ip.is_empty());

    // Rebind to u2, configure WoL, then admin_unbind -> MUST wipe all 4 fields!
    store
        .bind_device_to_user(&rec.device_id, u2.id, None, None)
        .await
        .unwrap();
    assert!(store
        .update_device_wol_state(
            &rec.device_id,
            Some(u2.id),
            Some("02:aa:bb:cc:dd:ee"),
            Some(true),
            Some(&["192.168.2.30:50000".into()]),
            Some("203.0.113.20"),
        )
        .await
        .unwrap());
    assert!(store.admin_unbind_device(&rec.device_id).await.unwrap());
    let after_admin_unbind = store.get_by_id(&rec.device_id).await.unwrap().unwrap();
    assert_eq!(after_admin_unbind.mac_addr, None);
    assert!(!after_admin_unbind.wol_enabled);
    assert!(after_admin_unbind.last_lan_addrs.is_empty());
    assert!(after_admin_unbind.last_public_ip.is_empty());

    // Rebind to u2, configure WoL, then delete_user(u2) -> MUST wipe all 4 fields!
    store
        .bind_device_to_user(&rec.device_id, u2.id, None, None)
        .await
        .unwrap();
    assert!(store
        .update_device_wol_state(
            &rec.device_id,
            Some(u2.id),
            Some("02:aa:bb:cc:dd:ee"),
            Some(true),
            Some(&["192.168.2.30:50000".into()]),
            Some("203.0.113.20"),
        )
        .await
        .unwrap());
    assert!(store.delete_user(u2.id).await.unwrap());
    let after_del = store.get_by_id(&rec.device_id).await.unwrap().unwrap();
    assert_eq!(after_del.mac_addr, None);
    assert!(!after_del.wol_enabled);
    assert!(after_del.last_lan_addrs.is_empty());
    assert!(after_del.last_public_ip.is_empty());
}

#[tokio::test]
async fn hardware_info_persists_normalizes_and_preserves_legacy_clients() {
    let store = MemoryDeviceStore::new();

    // 1. Register with full hardware metadata (including hyphenated MAC and null-tolerant JSON).
    let rec = store
        .register_or_get(RegisterInput {
            device_key: "dk-hw-1".into(),
            hostname: "mac-studio".into(),
            os: "macos".into(),
            cpu_model: "Apple M3 Ultra".into(),
            mac_address: "AA-BB-CC-DD-EE-01".into(),
            total_memory_mb: 65536,
            os_version: "macOS 15.2".into(),
            gpu_model: "Apple M3 Ultra (60-core)".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.cpu_model, "Apple M3 Ultra");
    assert_eq!(rec.mac_address, "aa:bb:cc:dd:ee:01");
    assert_eq!(rec.total_memory_mb, 65536);
    assert_eq!(rec.os_version, "macOS 15.2");
    assert_eq!(rec.gpu_model, "Apple M3 Ultra (60-core)");
    assert_eq!(rec.effective_mac_address(), "aa:bb:cc:dd:ee:01");

    // 2. Legacy/null JSON without hardware fields must preserve previously stored metadata.
    let legacy_json = r#"{
        "device_key": "dk-hw-1",
        "hostname": "mac-studio-2",
        "cpu_model": null,
        "mac_address": null,
        "total_memory_mb": null,
        "os_version": "",
        "gpu_model": null
    }"#;
    let legacy_input: RegisterInput = serde_json::from_str(legacy_json).unwrap();
    let after_legacy = store.register_or_get(legacy_input).await.unwrap();
    assert_eq!(after_legacy.hostname, "mac-studio-2");
    assert_eq!(after_legacy.cpu_model, "Apple M3 Ultra");
    assert_eq!(after_legacy.mac_address, "aa:bb:cc:dd:ee:01");
    assert_eq!(after_legacy.total_memory_mb, 65536);
    assert_eq!(after_legacy.os_version, "macOS 15.2");
    assert_eq!(after_legacy.gpu_model, "Apple M3 Ultra (60-core)");

    // 3. Incremental update via update_device_hardware_info updates only provided non-empty fields.
    assert!(store
        .update_device_hardware_info(
            &rec.device_id,
            None,
            DeviceHardwareUpdate {
                os_version: Some("macOS 15.3"),
                total_memory_mb: Some(131072),
                ..Default::default()
            },
        )
        .await
        .unwrap());
    let updated = store.get_by_id(&rec.device_id).await.unwrap().unwrap();
    assert_eq!(updated.cpu_model, "Apple M3 Ultra");
    assert_eq!(updated.os_version, "macOS 15.3");
    assert_eq!(updated.total_memory_mb, 131072);

    // 4. Reject oversized or control-char hardware fields and out-of-range total_memory_mb.
    let bad_cpu = store
        .register_or_get(RegisterInput {
            device_key: "dk-hw-bad-cpu".into(),
            cpu_model: "c".repeat(MAX_CPU_MODEL_LEN + 1),
            ..Default::default()
        })
        .await;
    assert!(matches!(bad_cpu, Err(StoreError::InvalidInput(_))));

    let bad_mem = store
        .register_or_get(RegisterInput {
            device_key: "dk-hw-bad-mem".into(),
            total_memory_mb: u64::MAX,
            ..Default::default()
        })
        .await;
    assert!(matches!(bad_mem, Err(StoreError::InvalidInput(_))));

    let bad_ctrl = store
        .register_or_get(RegisterInput {
            device_key: "dk-hw-bad-ctrl".into(),
            gpu_model: "GPU\0Name".into(),
            ..Default::default()
        })
        .await;
    assert!(matches!(bad_ctrl, Err(StoreError::InvalidInput(_))));
}
