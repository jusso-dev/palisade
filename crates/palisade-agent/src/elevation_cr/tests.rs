use std::sync::Arc;

use palisade_core::elevation_cr::{
    AuthorisationPeriod, ChildrenPolicy, DEFAULT_CLOCK_SKEW_SECS, ElevationAction, ElevationCrMode,
    ElevationCrPolicy, ElevationProfileId, HelpdeskDefinedPeriod, ModeLRequestPayload,
    ModeSContext, ModeSExpectedPeriod, ModeSPeriodSpec, ModeSResponse, PROACTIVE_DEFAULT_DAYS,
    PROACTIVE_MAX_DAYS, SealedModeLRequest, SignedAuthorisationClaims, SignedAuthorisationEnvelope,
    issued_window_for_unix_secs,
};
use palisade_core::platform::{MonotonicTime, UtcTime};

use crate::policy_cache::MemoryProtector;

use super::*;

fn utc(secs: i64) -> UtcTime {
    UtcTime(secs * 1_000_000)
}

fn mono(secs: u64) -> MonotonicTime {
    MonotonicTime(secs * 1_000_000)
}

fn new_store(policy: ElevationCrPolicy) -> ElevationCrStore<InMemorySealedBackend> {
    let protector: Arc<dyn crate::policy_cache::Protector> =
        Arc::new(MemoryProtector::new().unwrap());
    ElevationCrStore::open(
        "device-alpha-01",
        policy,
        protector,
        InMemorySealedBackend::default(),
    )
    .unwrap()
}

#[test]
fn mode_s_offline_once_elevates_once_and_blocks_replay() {
    let master = MasterCrKey::from_bytes([0x42; 32]);
    let dev_key = master.derive_device_key("device-alpha-01").unwrap();
    let other_dev_key = master.derive_device_key("device-beta-02").unwrap();
    assert_ne!(dev_key.as_bytes(), other_dev_key.as_bytes());

    let keyring = DeviceCrKeyRing::new(dev_key.clone());
    let mut store = new_store(ElevationCrPolicy::default());
    let hash_a = [0x11; 32];
    let sid = "S-1-5-21-1000-1001";
    let t0 = 1_750_000_000i64;

    let pending = store
        .get_or_create_challenge(
            sid,
            &hash_a,
            &ElevationProfileId::ReducedAdmin,
            mono(100),
            utc(t0),
        )
        .unwrap();
    let challenge = pending.mode_s_challenge().unwrap();

    // Cancelling keeps the exact same challenge within challenge_ttl (30m).
    assert!(store.cancel_prompt(sid, &hash_a).unwrap());
    let pending_retry = store
        .get_or_create_challenge(
            sid,
            &hash_a,
            &ElevationProfileId::ReducedAdmin,
            mono(100 + 600),
            utc(t0 + 600),
        )
        .unwrap();
    assert_eq!(pending_retry.mode_s_digits, pending.mode_s_digits);

    // Helpdesk generates 8-digit response for `once`.
    let ctx = ModeSContext {
        device_id: "device-alpha-01".to_owned(),
        user_sid: sid.to_owned(),
        target_digest: hash_a,
        profile_id: ElevationProfileId::ReducedAdmin,
    };
    let window = issued_window_for_unix_secs(t0 + 600);
    let resp =
        compute_mode_s_response(&dev_key, challenge, &ctx, ModeSPeriodSpec::Once, window).unwrap();

    let grant = store
        .redeem_mode_s(
            &keyring,
            challenge,
            resp,
            sid,
            &hash_a,
            r"C:\Tools\setup.exe",
            &ElevationProfileId::ReducedAdmin,
            ModeSExpectedPeriod::Fixed(ModeSPeriodSpec::Once),
            Some("sess-1"),
            mono(100 + 605),
            utc(t0 + 605),
        )
        .unwrap();
    assert_eq!(grant.period, AuthorisationPeriod::Once);
    assert!(!grant.persisted_multi_use);
    assert_eq!(store.pending_uploads().len(), 1);

    // Second launch prompts again: no persisted multi-use authorisation exists.
    assert!(
        store
            .check_persisted_authorisation(
                sid,
                r"C:\Tools\setup.exe",
                &hash_a,
                Some("sess-1"),
                mono(100 + 610),
                utc(t0 + 610),
            )
            .unwrap()
            .is_none()
    );

    // Replaying the same Mode S code is rejected as a replay.
    assert_eq!(
        store.redeem_mode_s(
            &keyring,
            challenge,
            resp,
            sid,
            &hash_a,
            r"C:\Tools\setup.exe",
            &ElevationProfileId::ReducedAdmin,
            ModeSExpectedPeriod::Fixed(ModeSPeriodSpec::Once),
            Some("sess-1"),
            mono(100 + 615),
            utc(t0 + 615),
        ),
        Err(ElevationCrStoreError::ReplayDetected)
    );
}

#[test]
fn mode_s_supports_two_key_rotation_overlap_skew_and_helpdesk_defined() {
    let old_master = MasterCrKey::from_bytes([0x10; 32]);
    let new_master = MasterCrKey::from_bytes([0x20; 32]);
    let old_dev = old_master.derive_device_key("device-alpha-01").unwrap();
    let new_dev = new_master.derive_device_key("device-alpha-01").unwrap();

    let mut keyring = DeviceCrKeyRing::new(old_dev.clone());
    keyring.rotate(new_dev.clone());

    let ctx = ModeSContext {
        device_id: "device-alpha-01".to_owned(),
        user_sid: "S-1-5-21-1000-1002".to_owned(),
        target_digest: [0x22; 32],
        profile_id: ElevationProfileId::ReducedAdmin,
    };
    let ch = generate_mode_s_challenge_with_nonce(&ctx, 12_345).unwrap();
    let t_server = 1_750_000_000i64;
    let window = issued_window_for_unix_secs(t_server);

    // Signed under previous key, with +9m agent clock skew, helpdesk chose Hours4.
    let resp_old = compute_mode_s_response(
        &old_dev,
        ch,
        &ctx,
        ModeSPeriodSpec::HelpdeskDefined {
            selected: HelpdeskDefinedPeriod::Hours4,
        },
        window,
    )
    .unwrap();

    let v_old = verify_mode_s_response(
        &keyring,
        ch,
        resp_old,
        &ctx,
        ModeSExpectedPeriod::HelpdeskDefined,
        t_server + 9 * 60,
        DEFAULT_CLOCK_SKEW_SECS,
    )
    .unwrap();
    assert_eq!(v_old.key_slot, MatchedKeySlot::Previous);
    assert_eq!(
        v_old.period,
        ModeSPeriodSpec::HelpdeskDefined {
            selected: HelpdeskDefinedPeriod::Hours4,
        }
    );

    // After retiring previous key, old response no longer verifies; new key still does.
    keyring.retire_previous();
    assert_eq!(
        verify_mode_s_response(
            &keyring,
            ch,
            resp_old,
            &ctx,
            ModeSExpectedPeriod::HelpdeskDefined,
            t_server + 9 * 60,
            DEFAULT_CLOCK_SKEW_SECS,
        ),
        Err(CrCryptoError::InvalidModeSResponse)
    );
    let resp_new =
        compute_mode_s_response(&new_dev, ch, &ctx, ModeSPeriodSpec::Session, window).unwrap();
    let v_new = verify_mode_s_response(
        &keyring,
        ch,
        resp_new,
        &ctx,
        ModeSExpectedPeriod::Fixed(ModeSPeriodSpec::Session),
        t_server - 9 * 60,
        DEFAULT_CLOCK_SKEW_SECS,
    )
    .unwrap();
    assert_eq!(v_new.key_slot, MatchedKeySlot::Active);
}

#[test]
fn three_wrong_codes_trigger_lockout_and_reject_even_correct_code() {
    let master = MasterCrKey::from_bytes([0x55; 32]);
    let dev_key = master.derive_device_key("device-alpha-01").unwrap();
    let keyring = DeviceCrKeyRing::new(dev_key.clone());
    let mut store = new_store(ElevationCrPolicy::default());

    let hash_a = [0x33; 32];
    let sid = "S-1-5-21-1000-1003";
    let t0 = 1_750_000_000i64;
    let ctx = ModeSContext {
        device_id: "device-alpha-01".to_owned(),
        user_sid: sid.to_owned(),
        target_digest: hash_a,
        profile_id: ElevationProfileId::ReducedAdmin,
    };
    let ch = generate_mode_s_challenge_with_nonce(&ctx, 54_321).unwrap();
    let good = compute_mode_s_response(
        &dev_key,
        ch,
        &ctx,
        ModeSPeriodSpec::Once,
        issued_window_for_unix_secs(t0),
    )
    .unwrap();
    let wrong = ModeSResponse::parse(&format!("{:08}", (good.value() + 1) % 100_000_000)).unwrap();

    for attempt in 0..3u64 {
        let res = store.redeem_mode_s(
            &keyring,
            ch,
            wrong,
            sid,
            &hash_a,
            r"C:\App\tool.exe",
            &ElevationProfileId::ReducedAdmin,
            ModeSExpectedPeriod::Fixed(ModeSPeriodSpec::Once),
            None,
            mono(10 + attempt),
            utc(t0 + i64::try_from(attempt).unwrap()),
        );
        assert!(matches!(res, Err(ElevationCrStoreError::Crypto(_))));
    }

    let events = store.drain_events();
    assert!(events.iter().any(|e| matches!(
        e,
        ElevationCrEvent::LockoutTriggered {
            failed_attempts: 3,
            ..
        }
    )));

    // Even the CORRECT code is rejected while locked out!
    let locked = store.redeem_mode_s(
        &keyring,
        ch,
        good,
        sid,
        &hash_a,
        r"C:\App\tool.exe",
        &ElevationProfileId::ReducedAdmin,
        ModeSExpectedPeriod::Fixed(ModeSPeriodSpec::Once),
        None,
        mono(100),
        utc(t0 + 90),
    );
    assert!(matches!(
        locked,
        Err(ElevationCrStoreError::LockedOut { .. })
    ));

    // After 60 minutes lockout lifts and a valid code succeeds.
    let later = t0 + 3_605;
    let good_later = compute_mode_s_response(
        &dev_key,
        ch,
        &ctx,
        ModeSPeriodSpec::Once,
        issued_window_for_unix_secs(later),
    )
    .unwrap();
    assert!(
        store
            .redeem_mode_s(
                &keyring,
                ch,
                good_later,
                sid,
                &hash_a,
                r"C:\App\tool.exe",
                &ElevationProfileId::ReducedAdmin,
                ModeSExpectedPeriod::Fixed(ModeSPeriodSpec::Once),
                None,
                mono(10 + 3_610),
                utc(later),
            )
            .is_ok()
    );
}

#[test]
fn mode_l_encryption_hides_identifiers_and_enforces_hash_and_pinned_key() {
    let enc_kp = TenantEncryptionKeyPair::from_secret_bytes([0x7a; 32]);
    let sign_kp = TenantSigningKeyPair::generate().unwrap();
    let rogue_kp = TenantSigningKeyPair::generate().unwrap();
    let pinned = PinnedSigningKeySet::new(vec![sign_kp.pinned_public_key()]);

    let hash_a = [0xaa; 32];
    let hash_b = [0xbb; 32];
    let sid = "S-1-5-21-1000-5001";
    let nonce = [0x44; 16];
    let t0 = 1_750_000_000i64;

    let req = ModeLRequestPayload {
        device_id: "device-alpha-01".to_owned(),
        user_sid: sid.to_owned(),
        target_sha256: hash_a,
        signer: Some("Contoso Tools".to_owned()),
        product: Some("DiagTool".to_owned()),
        version: Some("3.1.0".to_owned()),
        requested_action: ElevationAction::Elevate,
        requested_profile: ElevationProfileId::ReducedAdmin,
        nonce,
        timestamp_unix_secs: t0,
    };
    let sealed = seal_mode_l_request(&req, &enc_kp.public_key()).unwrap();
    let blob = sealed.to_base32_blob();

    // Identifiers must NOT leak in plaintext inside the request blob.
    assert!(!blob.contains("device-alpha-01"));
    assert!(!blob.contains("S-1-5-21"));
    assert!(!blob.contains("DiagTool"));

    let parsed = SealedModeLRequest::from_base32_blob(&blob).unwrap();
    let opened = enc_kp.open_request(&parsed).unwrap();
    assert_eq!(opened, req);

    // Server signs authorisation bound to hash_a.
    let claims = SignedAuthorisationClaims {
        mode: ElevationCrMode::ModeL,
        jti: [0x91; 16],
        device_id: opened.device_id,
        user_sid: Some(opened.user_sid),
        target_sha256: Some(hash_a),
        action: ElevationAction::Elevate,
        profile_id: ElevationProfileId::ReducedAdmin,
        period: AuthorisationPeriod::Until {
            expires_at_unix_secs: t0 + 3_600,
        },
        children: ChildrenPolicy::Inherit,
        request_nonce: Some(nonce),
        issued_at_unix_secs: t0,
        not_after_unix_secs: t0 + 3_600,
        issuer_id: "admin.jane@example.org".to_owned(),
    };
    let signed_env = sign_kp.sign_claims(&claims).unwrap();
    let auth_blob = signed_env.to_base32_blob().unwrap();
    let decoded_env = SignedAuthorisationEnvelope::from_base32_blob(&auth_blob).unwrap();

    let mut store = new_store(ElevationCrPolicy::default());

    // Hash A authorisation MUST NOT work for Hash B.
    let wrong_hash = store.redeem_signed_authorisation(
        &decoded_env,
        &pinned,
        sid,
        &hash_b,
        r"C:\Tools\diag.exe",
        Some(&nonce),
        Some("sess-1"),
        mono(100),
        utc(t0 + 10),
    );
    assert!(matches!(
        wrong_hash,
        Err(ElevationCrStoreError::Crypto(
            CrCryptoError::ContextMismatch(_)
        ))
    ));

    // Authorisation signed by non-pinned key MUST be rejected.
    let rogue_env = rogue_kp.sign_claims(&claims).unwrap();
    let rogue_res = store.redeem_signed_authorisation(
        &rogue_env,
        &pinned,
        sid,
        &hash_a,
        r"C:\Tools\diag.exe",
        Some(&nonce),
        Some("sess-1"),
        mono(105),
        utc(t0 + 15),
    );
    assert!(matches!(
        rogue_res,
        Err(ElevationCrStoreError::Crypto(CrCryptoError::KeyNotPinned))
    ));

    // Valid redemption for Hash A succeeds and persists in sealed store.
    let grant = store
        .redeem_signed_authorisation(
            &decoded_env,
            &pinned,
            sid,
            &hash_a,
            r"C:\Tools\diag.exe",
            Some(&nonce),
            Some("sess-1"),
            mono(110),
            utc(t0 + 20),
        )
        .unwrap();
    assert!(grant.persisted_multi_use);
    assert_eq!(grant.children, ChildrenPolicy::Inherit);
    assert_eq!(grant.issuer_id.as_deref(), Some("admin.jane@example.org"));

    // Sealed store blob does NOT expose plaintext identifiers on disk.
    let raw_sealed = store.backend().raw_sealed_bytes().unwrap();
    assert!(
        !raw_sealed
            .windows("admin.jane@example.org".len())
            .any(|w| w == b"admin.jane@example.org")
    );

    // Persisted multi-use grant works while file hash is unchanged.
    assert!(
        store
            .check_persisted_authorisation(
                sid,
                r"C:\Tools\diag.exe",
                &hash_a,
                Some("sess-1"),
                mono(200),
                utc(t0 + 110),
            )
            .unwrap()
            .is_some()
    );

    // If the file hash changes (hash_a -> hash_b), the persisted grant is VOID.
    assert!(
        store
            .check_persisted_authorisation(
                sid,
                r"C:\Tools\diag.exe",
                &hash_b,
                Some("sess-1"),
                mono(250),
                utc(t0 + 160),
            )
            .unwrap()
            .is_none()
    );
    let events = store.drain_events();
    assert!(events.iter().any(|e| matches!(
        e,
        ElevationCrEvent::PersistedAuthorisationVoidedHashChanged { .. }
    )));
    assert!(store.persisted_authorisations().is_empty());
}

#[test]
fn clock_rollback_never_extends_until_authorisation() {
    let sign_kp = TenantSigningKeyPair::generate().unwrap();
    let pinned = PinnedSigningKeySet::new(vec![sign_kp.pinned_public_key()]);
    let mut store = new_store(ElevationCrPolicy::default());

    let hash_a = [0xcc; 32];
    let sid = "S-1-5-21-1000-6001";
    let t0 = 1_750_000_000i64;

    // Anchor last known server time at t0.
    store.record_server_time(utc(t0), mono(1_000)).unwrap();

    // Proactive Mode P authorisation valid until t0 + 3600 (1 hour).
    let claims = SignedAuthorisationClaims {
        mode: ElevationCrMode::ModeP,
        jti: [0x5a; 16],
        device_id: "device-alpha-01".to_owned(),
        user_sid: Some(sid.to_owned()),
        target_sha256: Some(hash_a),
        action: ElevationAction::Elevate,
        profile_id: ElevationProfileId::ReducedAdmin,
        period: AuthorisationPeriod::Until {
            expires_at_unix_secs: t0 + 3_600,
        },
        children: ChildrenPolicy::None,
        request_nonce: None,
        issued_at_unix_secs: t0,
        not_after_unix_secs: t0 + i64::from(PROACTIVE_DEFAULT_DAYS) * 86_400,
        issuer_id: "secops@example.org".to_owned(),
    };
    let env = sign_kp.sign_claims(&claims).unwrap();

    store
        .redeem_signed_authorisation(
            &env,
            &pinned,
            sid,
            &hash_a,
            r"C:\Tools\offline.exe",
            None,
            Some("sess-9"),
            mono(1_010),
            utc(t0 + 10),
        )
        .unwrap();

    // Advance monotonic clock past the 1-hour expiry (mono + 3_700s),
    // while the attacker rolls the OS wall clock BACKWARD to t0 + 100s!
    let res = store
        .check_persisted_authorisation(
            sid,
            r"C:\Tools\offline.exe",
            &hash_a,
            Some("sess-9"),
            mono(1_000 + 3_700),
            utc(t0 + 100),
        )
        .unwrap();
    assert!(res.is_none(), "wall-clock rollback MUST NOT extend `until`");

    let events = store.drain_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ElevationCrEvent::ClockRollbackDetected { .. }))
    );

    // Even a brand new expired authorisation cannot be redeemed after rollback.
    let mut claims2 = claims;
    claims2.jti = [0x5b; 16];
    let env2 = sign_kp.sign_claims(&claims2).unwrap();
    let res2 = store.redeem_signed_authorisation(
        &env2,
        &pinned,
        sid,
        &hash_a,
        r"C:\Tools\offline.exe",
        None,
        Some("sess-9"),
        mono(1_000 + 3_705),
        utc(t0 + 105),
    );
    assert!(matches!(
        res2,
        Err(ElevationCrStoreError::Crypto(
            CrCryptoError::OutsideValidityWindow(_)
        ))
    ));
}

#[test]
fn mode_t_short_lived_and_pinned_key_rotation_overlap() {
    let key_old = TenantSigningKeyPair::generate().unwrap();
    let key_new = TenantSigningKeyPair::generate().unwrap();
    let t0 = 1_750_000_000i64;

    let mut pinned = PinnedSigningKeySet::new(vec![
        key_old
            .pinned_public_key()
            .with_validity(Some(t0 - 86_400), Some(t0 + 3_600)),
    ]);
    pinned.add(
        key_new
            .pinned_public_key()
            .with_validity(Some(t0), Some(t0 + i64::from(PROACTIVE_MAX_DAYS) * 86_400)),
    );

    let hash_a = [0xdd; 32];
    let sid = "S-1-5-21-1000-7001";
    let claims = SignedAuthorisationClaims {
        mode: ElevationCrMode::ModeT,
        jti: [0x21; 16],
        device_id: "device-alpha-01".to_owned(),
        user_sid: Some(sid.to_owned()),
        target_sha256: Some(hash_a),
        action: ElevationAction::Elevate,
        profile_id: ElevationProfileId::ReducedAdmin,
        period: AuthorisationPeriod::Once,
        children: ChildrenPolicy::None,
        request_nonce: Some([0x77; 16]),
        issued_at_unix_secs: t0,
        not_after_unix_secs: t0 + 180, // 3 minutes (within 1-5m)
        issuer_id: "approver@example.org".to_owned(),
    };

    // Both overlapping keys verify inside the overlap window.
    let env_old = key_old.sign_claims(&claims).unwrap();
    let env_new = key_new.sign_claims(&claims).unwrap();
    let ctx = VerificationContext {
        device_id: "device-alpha-01",
        user_sid: sid,
        target_sha256: &hash_a,
        expected_request_nonce: Some(&[0x77; 16]),
        effective_now_unix_secs: t0 + 60,
        skew_secs: DEFAULT_CLOCK_SKEW_SECS,
    };
    assert!(verify_signed_authorisation(&env_old, &pinned, &ctx).is_ok());
    assert!(verify_signed_authorisation(&env_new, &pinned, &ctx).is_ok());

    // After 180s Mode T expires.
    let expired_ctx = VerificationContext {
        effective_now_unix_secs: t0 + 181,
        ..ctx
    };
    assert!(matches!(
        verify_signed_authorisation(&env_new, &pinned, &expired_ctx),
        Err(CrCryptoError::OutsideValidityWindow(_))
    ));
}

#[test]
fn reconnect_upload_queue_acknowledges_and_drains() {
    let sign_kp = TenantSigningKeyPair::generate().unwrap();
    let pinned = PinnedSigningKeySet::new(vec![sign_kp.pinned_public_key()]);
    let mut store = new_store(ElevationCrPolicy::default());
    let hash_a = [0xee; 32];
    let sid = "S-1-5-21-1000-8001";
    let t0 = 1_750_000_000i64;

    let claims = SignedAuthorisationClaims {
        mode: ElevationCrMode::ModeP,
        jti: [0x61; 16],
        device_id: "device-alpha-01".to_owned(),
        user_sid: Some(sid.to_owned()),
        target_sha256: Some(hash_a),
        action: ElevationAction::Elevate,
        profile_id: ElevationProfileId::ReducedAdmin,
        period: AuthorisationPeriod::Session,
        children: ChildrenPolicy::None,
        request_nonce: None,
        issued_at_unix_secs: t0,
        not_after_unix_secs: t0 + 86_400,
        issuer_id: "helpdesk@example.org".to_owned(),
    };
    let env = sign_kp.sign_claims(&claims).unwrap();
    let grant = store
        .redeem_signed_authorisation(
            &env,
            &pinned,
            sid,
            &hash_a,
            r"C:\Tools\session_app.exe",
            None,
            Some("sess-42"),
            mono(10),
            utc(t0 + 5),
        )
        .unwrap();

    assert_eq!(store.pending_uploads().len(), 1);
    let rec_id = grant.audit_record.record_id;
    assert_eq!(store.acknowledge_uploads(&[rec_id]).unwrap(), 1);
    assert!(store.pending_uploads().is_empty());

    // Ending the logon session purges the Session grant.
    assert_eq!(store.on_session_ended("sess-42").unwrap(), 1);
    assert!(
        store
            .check_persisted_authorisation(
                sid,
                r"C:\Tools\session_app.exe",
                &hash_a,
                Some("sess-42"),
                mono(20),
                utc(t0 + 15),
            )
            .unwrap()
            .is_none()
    );
}
