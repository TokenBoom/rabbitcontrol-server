use super::*;
use crate::store::MemoryDeviceStore;

#[test]
fn argon2id_password_hashing_and_salts() {
    let h1 = hash_password("CorrectHorseBatteryStaple!99").unwrap();
    let h2 = hash_password("CorrectHorseBatteryStaple!99").unwrap();
    assert!(h1.starts_with("$argon2id$"));
    assert_ne!(h1, h2, "each user hash must use a fresh random salt");

    assert!(verify_password("CorrectHorseBatteryStaple!99", &h1).unwrap());
    assert!(!verify_password("WrongPassword", &h1).unwrap());
}

#[tokio::test]
async fn ensure_initial_admin_creates_once_and_is_idempotent() {
    let store = MemoryDeviceStore::new();

    let creds = ensure_initial_admin(&store, None)
        .await
        .unwrap()
        .expect("first boot must create initial admin");
    assert_eq!(creds.email, DEFAULT_INITIAL_ADMIN_EMAIL);
    assert_eq!(creds.password.len(), INITIAL_ADMIN_PASSWORD_LEN);

    let user = store.get_user_by_id(creds.user_id).await.unwrap().unwrap();
    assert_eq!(user.role, ROLE_ADMIN);
    assert_eq!(user.status, STATUS_ACTIVE);
    assert!(user.must_change_password);
    assert!(verify_password(&creds.password, &user.password_hash).unwrap());

    // Second call must be a no-op returning None.
    assert!(ensure_initial_admin(&store, None).await.unwrap().is_none());
}

#[tokio::test]
async fn ed25519_authority_persists_in_store_and_signs_verifies_jwt() {
    let store = MemoryDeviceStore::new();
    let auth1 = AuthAuthority::load_or_create(&store).await.unwrap();
    let auth2 = AuthAuthority::load_or_create(&store).await.unwrap();
    assert_eq!(auth1.public_key_bytes(), auth2.public_key_bytes());

    let uid = Uuid::new_v4();
    let sid = Uuid::new_v4();
    let claims = AccessTokenClaims {
        sub: uid,
        email: "alice@example.com".into(),
        role: "user".into(),
        ver: 3,
        did: Some("123456789".into()),
        sid,
        pwd_change_only: false,
        iat: 1_700_000_000,
        exp: 1_700_000_900,
    };
    let jwt = auth1.issue_access_token(&claims).unwrap();

    let decoded = auth2.verify_access_token_at(&jwt, 1_700_000_100).unwrap();
    assert_eq!(decoded, claims);

    // Expired token rejected.
    assert!(matches!(
        auth2.verify_access_token_at(&jwt, 1_700_000_900),
        Err(AuthError::TokenExpired)
    ));

    // Tampered payload rejected.
    let mut parts: Vec<&str> = jwt.split('.').collect();
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&AccessTokenClaims {
            role: "admin".into(),
            ..claims
        })
        .unwrap(),
    );
    parts[1] = &tampered_payload;
    let tampered = parts.join(".");
    assert!(matches!(
        auth2.verify_access_token_at(&tampered, 1_700_000_100),
        Err(AuthError::InvalidSignature)
    ));
}

#[test]
fn owner_grant_ticket_signing_verification_and_tamper_detection() {
    let auth = AuthAuthority::generate_ephemeral().unwrap();
    let uid = Uuid::new_v4();
    let caller_pk = "ab".repeat(32);

    let ticket = auth
        .issue_owner_grant_with_expiry(
            uid,
            "111 222 333",
            &caller_pk,
            "444-555-666",
            "sess-xyz",
            2_000_000_060,
        )
        .unwrap();
    assert_eq!(ticket.ticket_id.len(), 32);
    assert_eq!(ticket.caller_device_id, "111222333");
    assert_eq!(ticket.target_device_id, "444555666");
    assert_eq!(ticket.signature_hex.len(), 128);

    // Canonical message starts with exact domain prefix.
    let msg = owner_grant_signing_message(&ticket).unwrap();
    assert!(msg.starts_with(OWNER_GRANT_DOMAIN));

    // Valid verification via authority and via standalone public key.
    auth.verify_owner_grant(&ticket, 2_000_000_000).unwrap();
    verify_owner_grant_with_pubkey(&ticket, auth.public_key_bytes(), 2_000_000_000).unwrap();

    // Expired ticket rejected.
    assert!(matches!(
        auth.verify_owner_grant(&ticket, 2_000_000_060),
        Err(AuthError::TokenExpired)
    ));

    // Tampered target_device_id rejected.
    let mut tampered = ticket.clone();
    tampered.target_device_id = "999888777".into();
    assert!(matches!(
        auth.verify_owner_grant(&tampered, 2_000_000_000),
        Err(AuthError::InvalidSignature)
    ));
}
