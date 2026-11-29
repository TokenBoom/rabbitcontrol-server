use std::time::Duration;

use chrono::Utc;

use crate::store::{
    AuditStore, CreateSessionInput, CreateUserInput, DeviceCertRecord, DeviceStore,
    MemoryDeviceStore, PkiStore, RegisterInput, SettingsStore, StoreError, UpdateUserInput,
    UserStore,
};

#[tokio::test]
async fn user_crud_and_last_active_admin_protection() {
    let store = MemoryDeviceStore::new();

    let admin = store
        .create_user(CreateUserInput {
            email: "  Admin@Example.COM ".into(),
            display_name: "Primary Admin".into(),
            password_hash: "$argon2id$dummy".into(),
            role: "admin".into(),
            status: "active".into(),
            must_change_password: true,
        })
        .await
        .unwrap();
    assert_eq!(admin.email, "admin@example.com");
    assert_eq!(admin.token_version, 1);
    assert_eq!(store.count_active_admins().await.unwrap(), 1);

    // Duplicate normalized email rejected.
    let dup = store
        .create_user(CreateUserInput {
            email: "admin@example.com".into(),
            display_name: "Dup".into(),
            password_hash: "$argon2id$dummy".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(dup, StoreError::Conflict(_)));

    // Cannot delete or demote/disable the last active admin.
    assert!(matches!(
        store.delete_user(admin.id).await,
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store
            .update_user(
                admin.id,
                UpdateUserInput {
                    role: Some("user".into()),
                    ..Default::default()
                }
            )
            .await,
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store
            .update_user(
                admin.id,
                UpdateUserInput {
                    status: Some("disabled".into()),
                    ..Default::default()
                }
            )
            .await,
        Err(StoreError::Forbidden(_))
    ));

    // Add second admin and a regular user.
    let admin2 = store
        .create_user(CreateUserInput {
            email: "admin2@example.com".into(),
            display_name: "Backup Admin".into(),
            password_hash: "$argon2id$dummy2".into(),
            role: "admin".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let user = store
        .create_user(CreateUserInput {
            email: "alice@example.com".into(),
            display_name: "Alice".into(),
            password_hash: "$argon2id$dummy3".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();

    // Bind a device to alice and verify device_count in list_users.
    let dev = store
        .register_or_get(RegisterInput {
            device_key: "key-alice-1".into(),
            hostname: "alice-mac".into(),
            os: "macos".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let bound = store
        .bind_device_to_user(&dev.device_id, user.id, Some("Work Mac"), Some("pk1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound.owner_user_id, Some(user.id));
    assert_eq!(bound.alias, "Work Mac");
    assert_eq!(bound.device_pubkey, "pk1");

    let listed = store.list_users(Some("alice"), 10, 0).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].device_count, 1);

    // New user claiming the device automatically unbinds the previous owner and clears old alias.
    let rebound = store
        .bind_device_to_user(&dev.device_id, admin2.id, None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rebound.owner_user_id, Some(admin2.id));
    assert_eq!(rebound.alias, "");
    assert!(store.list_user_devices(user.id).await.unwrap().is_empty());
    assert_eq!(store.list_user_devices(admin2.id).await.unwrap().len(), 1);

    // Now deleting admin works because admin2 is still active.
    assert!(store.delete_user(admin.id).await.unwrap());
    assert_eq!(store.count_active_admins().await.unwrap(), 1);

    // Deleting admin2 fails (last active admin), while deleting regular user succeeds.
    assert!(matches!(
        store.delete_user(admin2.id).await,
        Err(StoreError::Forbidden(_))
    ));
    assert!(store.delete_user(user.id).await.unwrap());
}

#[tokio::test]
async fn refresh_token_rotation_grace_window_and_replay_family_revocation() {
    let store = MemoryDeviceStore::new();
    let user = store
        .create_user(CreateUserInput {
            email: "bob@example.com".into(),
            display_name: "Bob".into(),
            password_hash: "hash".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();

    let h1 = "1".repeat(64);
    let h2 = "2".repeat(64);
    let h3 = "3".repeat(64);
    let h4 = "4".repeat(64);
    let h_other = "a".repeat(64);
    let h_other2 = "b".repeat(64);

    let exp = Utc::now() + chrono::Duration::days(7);
    let s1 = store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: None,
            family_id: None,
            token_hash: h1.clone(),
            expires_at: exp,
            client_info: "macOS".into(),
        })
        .await
        .unwrap();
    // Second session sharing the same family_id to verify whole-family revocation on replay.
    let s2 = store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: None,
            family_id: Some(s1.family_id),
            token_hash: h_other.clone(),
            expires_at: exp,
            client_info: "sibling".into(),
        })
        .await
        .unwrap();

    // 1. Normal rotation h1 -> h2 with 5s grace period.
    let rotated = store
        .rotate_refresh_token(&h1, &h2, exp, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(rotated.token_hash, h2);
    assert_eq!(rotated.prev_token_hash.as_deref(), Some(h1.as_str()));

    // 2. Retrying h1 within grace window succeeds ONCE and rotates to h3 without failing.
    let retried = store
        .rotate_refresh_token(&h1, &h3, exp, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(retried.token_hash, h3);

    // 2b. Reusing h1 a second time inside the grace window must trigger TokenReplayDetected
    // without corrupting a separate session; test multi-generation replay on a dedicated session.
    let h_g1 = "a1".repeat(32);
    let h_g2 = "a2".repeat(32);
    let h_g3 = "a3".repeat(32);
    let h_g4 = "a4".repeat(32);
    let s_gen = store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: None,
            family_id: None,
            token_hash: h_g1.clone(),
            expires_at: exp,
            client_info: "multi-gen".into(),
        })
        .await
        .unwrap();
    store
        .rotate_refresh_token(&h_g1, &h_g2, exp, Duration::from_secs(15))
        .await
        .unwrap();
    store
        .rotate_refresh_token(&h_g2, &h_g3, exp, Duration::from_secs(15))
        .await
        .unwrap();
    // Multi-gen replay of h_g1 must revoke s_gen's family.
    let gen_replay = store
        .rotate_refresh_token(&h_g1, &h_g4, exp, Duration::from_secs(15))
        .await
        .unwrap_err();
    assert!(matches!(
        gen_replay,
        StoreError::TokenReplayDetected { family_id, user_id }
            if family_id == s_gen.family_id && user_id == user.id
    ));

    // 2c. Duplicate grace reuse within grace window must also revoke family.
    let h_d1 = "b1".repeat(32);
    let h_d2 = "b2".repeat(32);
    let h_d3 = "b3".repeat(32);
    let h_d4 = "b4".repeat(32);
    let s_dup = store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: None,
            family_id: None,
            token_hash: h_d1.clone(),
            expires_at: exp,
            client_info: "dup-grace".into(),
        })
        .await
        .unwrap();
    store
        .rotate_refresh_token(&h_d1, &h_d2, exp, Duration::from_secs(15))
        .await
        .unwrap();
    store
        .rotate_refresh_token(&h_d1, &h_d3, exp, Duration::from_secs(15))
        .await
        .unwrap();
    let dup_replay = store
        .rotate_refresh_token(&h_d1, &h_d4, exp, Duration::from_secs(15))
        .await
        .unwrap_err();
    assert!(matches!(
        dup_replay,
        StoreError::TokenReplayDetected { family_id, user_id }
            if family_id == s_dup.family_id && user_id == user.id
    ));

    // 3. Rotate h3 -> h4 with 10ms grace period, wait past grace, then replay h3 -> revokes whole family!
    store
        .rotate_refresh_token(&h3, &h4, exp, Duration::from_millis(10))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let replay_err = store
        .rotate_refresh_token(&h3, &h_other2, exp, Duration::from_secs(15))
        .await
        .unwrap_err();
    assert!(matches!(
        replay_err,
        StoreError::TokenReplayDetected { family_id, user_id }
            if family_id == s1.family_id && user_id == user.id
    ));

    // Both s1 and sibling s2 in the same family must now be revoked.
    assert!(store
        .get_user_session(s1.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());
    assert!(store
        .get_user_session(s2.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());
    assert!(matches!(
        store
            .rotate_refresh_token(&h_other, &h_other2, exp, Duration::from_secs(15))
            .await,
        Err(StoreError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn device_self_control_settings_pki_and_audit_store() {
    let store = MemoryDeviceStore::new();
    let user = store
        .create_user(CreateUserInput {
            email: "carol@example.com".into(),
            display_name: "Carol".into(),
            password_hash: "hash".into(),
            role: "user".into(),
            status: "active".into(),
            must_change_password: false,
        })
        .await
        .unwrap();

    // Default allow_registration = true.
    assert!(store.get_allow_registration().await.unwrap());
    store
        .set_allow_registration(false, Some(user.id))
        .await
        .unwrap();
    assert!(!store.get_allow_registration().await.unwrap());

    let dev = store
        .register_or_get(RegisterInput {
            device_key: "key-carol".into(),
            hostname: "carol-pc".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            device_group: "".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .bind_device_to_user(&dev.device_id, user.id, Some("Home"), None)
        .await
        .unwrap();
    assert_eq!(
        store.get_device_owner(&dev.device_id).await.unwrap(),
        Some(user.id)
    );
    assert!(store
        .set_device_allow_remote_assist(&dev.device_id, Some(user.id), true)
        .await
        .unwrap());
    assert!(
        store
            .get_by_id(&dev.device_id)
            .await
            .unwrap()
            .unwrap()
            .allow_remote_assist
    );
    assert!(store
        .update_device_alias(&dev.device_id, user.id, "Studio")
        .await
        .unwrap());
    assert!(store
        .set_device_pubkey(&dev.device_id, "ed25519:abcd")
        .await
        .unwrap());
    let fetched = store.get_by_id(&dev.device_id).await.unwrap().unwrap();
    assert_eq!(fetched.alias, "Studio");
    assert_eq!(fetched.device_pubkey, "ed25519:abcd");
    let email_hits = store
        .list_devices(Some("carol@example.com"), 20, 0)
        .await
        .unwrap();
    assert_eq!(email_hits.len(), 1);
    assert_eq!(email_hits[0].device_id, dev.device_id);
    assert_eq!(
        store
            .count_devices_filtered(Some("carol@example.com"))
            .await
            .unwrap(),
        1
    );

    assert!(store.unbind_device(&dev.device_id, user.id).await.unwrap());
    assert_eq!(store.get_device_owner(&dev.device_id).await.unwrap(), None);
    assert!(
        !store
            .get_by_id(&dev.device_id)
            .await
            .unwrap()
            .unwrap()
            .allow_remote_assist
    );

    // Device cert insert & revocation.
    let now = Utc::now();
    store
        .insert_device_cert(DeviceCertRecord {
            serial_hex: "01ab".into(),
            user_id: user.id,
            device_id: dev.device_id.clone(),
            fingerprint_sha256: "f".repeat(64),
            cert_pem: "PEM".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::days(7),
            revoked_at: None,
            revoke_reason: None,
        })
        .await
        .unwrap();
    let revoked = store
        .revoke_device_certs(&dev.device_id, Some("unbound"))
        .await
        .unwrap();
    assert_eq!(revoked.len(), 1);
    assert_eq!(store.list_active_revoked_certs().await.unwrap().len(), 1);

    // Audit log.
    store
        .append_audit_log(
            Some(user.id),
            Some(&dev.device_id),
            "device.unbind",
            serde_json::json!({ "reason": "test" }),
        )
        .await
        .unwrap();
    let logs = store.list_audit_logs(10, 0).await.unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action, "device.unbind");
}
