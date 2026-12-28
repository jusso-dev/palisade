use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use proptest::prelude::*;

use super::*;

#[test]
fn mode_s_challenge_and_response_parse_and_format() {
    let ch = ModeSChallenge::from_parts(42, 7_891).unwrap();
    assert_eq!(ch.context_digest(), 42);
    assert_eq!(ch.nonce(), 7_891);
    assert_eq!(ch.as_digits(), "04207891");
    assert_eq!(ch.formatted(), "0420-7891");
    assert_eq!(ModeSChallenge::parse("0420-7891").unwrap(), ch);
    assert_eq!(ModeSChallenge::parse(" 042 07891 ").unwrap(), ch);
    assert!(ModeSChallenge::from_parts(1_000, 0).is_err());
    assert!(ModeSChallenge::from_parts(0, 100_000).is_err());
    assert!(ModeSChallenge::parse("1234567").is_err());
    assert!(ModeSChallenge::parse("123456789").is_err());
    assert!(ModeSChallenge::parse("1234-ABCD").is_err());

    let tag = [0x12u8; 32];
    let resp = ModeSResponse::from_hmac_tag(&tag);
    assert_eq!(ModeSResponse::parse(&resp.formatted()).unwrap(), resp);
    assert_eq!(resp.as_digits().len(), 8);
}

#[test]
fn mode_s_canonical_encodings_are_distinct_across_fields() {
    let ctx_a = ModeSContext {
        device_id: "dev-1".to_string(),
        user_sid: "S-1-5-21-100-1001".to_string(),
        target_digest: [0xaa; 32],
        profile_id: ElevationProfileId::ReducedAdmin,
    };
    let mut ctx_b = ctx_a.clone();
    ctx_b.profile_id = ElevationProfileId::FullAdmin;

    let ch = ModeSChallenge::from_parts(123, 45_678).unwrap();
    let in_a = canonical_response_input(ch, &ctx_a, ModeSPeriodSpec::Once, 100).unwrap();
    let in_b = canonical_response_input(ch, &ctx_b, ModeSPeriodSpec::Once, 100).unwrap();
    assert_ne!(in_a, in_b);

    // Every HelpdeskDefinedPeriod variant encodes uniquely.
    let encoded_hd: Vec<Vec<u8>> = HelpdeskDefinedPeriod::ALL
        .into_iter()
        .map(|selected| {
            canonical_response_input(
                ch,
                &ctx_a,
                ModeSPeriodSpec::HelpdeskDefined { selected },
                100,
            )
            .unwrap()
        })
        .collect();
    for i in 0..encoded_hd.len() {
        for j in (i + 1)..encoded_hd.len() {
            assert_ne!(encoded_hd[i], encoded_hd[j]);
        }
    }

    // ±10m skew across 15m window boundary returns adjacent windows.
    let windows = candidate_windows(MODE_S_WINDOW_SECS, DEFAULT_CLOCK_SKEW_SECS);
    assert_eq!(windows, vec![0, 1]);
}

#[test]
fn allowed_profiles_defaults_to_reduced_admin_only() {
    let policy = AllowedProfilesPolicy::default();
    assert!(policy.is_allowed(&ElevationProfileId::ReducedAdmin));
    assert!(!policy.is_allowed(&ElevationProfileId::FullAdmin));
    assert!(!policy.is_allowed(&ElevationProfileId::Support));
    assert!(policy.check(&ElevationProfileId::FullAdmin).is_err());
    assert!(policy.check(&ElevationProfileId::Support).is_err());

    let mut opt_in = policy;
    opt_in.allow_full_admin = true;
    opt_in.allow_support = true;
    assert!(opt_in.is_allowed(&ElevationProfileId::FullAdmin));
    assert!(opt_in.is_allowed(&ElevationProfileId::Support));
}

#[test]
fn base32_round_trip_and_checksum_detects_single_char_flip() {
    let payload = ModeLRequestPayload {
        device_id: "host-01".to_string(),
        user_sid: "S-1-5-21-9-1001".to_string(),
        target_sha256: [0x44; 32],
        signer: Some("Example Publisher".to_string()),
        product: Some("Admin Tool".to_string()),
        version: Some("2.0.1".to_string()),
        requested_action: ElevationAction::Elevate,
        requested_profile: ElevationProfileId::ReducedAdmin,
        nonce: [0x55; 16],
        timestamp_unix_secs: 1_750_000_000,
    };
    let encoded = payload.encode_canonical().unwrap();
    let decoded = ModeLRequestPayload::decode_canonical(&encoded).unwrap();
    assert_eq!(decoded, payload);

    let sealed = SealedModeLRequest {
        version: MODE_L_WIRE_VERSION,
        key_id: [1, 2, 3, 4],
        ephemeral_public: [0x11; 32],
        nonce: [0x22; 12],
        ciphertext: vec![0x33; 48],
    };
    let blob = sealed.to_base32_blob();
    assert!(blob.starts_with(REQUEST_BLOB_PREFIX));
    let parsed = SealedModeLRequest::from_base32_blob(&blob).unwrap();
    assert_eq!(parsed, sealed);

    // Lowercase and whitespace tolerant.
    let messy = alloc::format!("  {}  ", blob.to_ascii_lowercase());
    assert_eq!(
        SealedModeLRequest::from_base32_blob(&messy).unwrap(),
        sealed
    );

    // Flip one base32 character -> checksum error (or base32 padding error).
    let mut bytes = blob.into_bytes();
    let last = bytes.len() - 2;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    let corrupted = String::from_utf8(bytes).unwrap();
    assert!(SealedModeLRequest::from_base32_blob(&corrupted).is_err());
}

#[test]
fn signed_claims_bounds_for_mode_l_p_and_t() {
    let base = SignedAuthorisationClaims {
        mode: ElevationCrMode::ModeL,
        jti: [0x77; 16],
        device_id: "dev-1".to_string(),
        user_sid: Some("S-1-5-21-1-1001".to_string()),
        target_sha256: Some([0x99; 32]),
        action: ElevationAction::Elevate,
        profile_id: ElevationProfileId::ReducedAdmin,
        period: AuthorisationPeriod::Once,
        children: ChildrenPolicy::None,
        request_nonce: Some([0x12; 16]),
        issued_at_unix_secs: 1_750_000_000,
        not_after_unix_secs: 1_750_003_600,
        issuer_id: "helpdesk@example.org".to_string(),
    };
    let raw = base.encode_canonical().unwrap();
    assert_eq!(
        SignedAuthorisationClaims::decode_canonical(&raw).unwrap(),
        base
    );

    let env = SignedAuthorisationEnvelope::new([0xaa; 8], raw, [0xbb; 64]);
    let blob = env.to_base32_blob().unwrap();
    assert!(blob.starts_with(AUTH_BLOB_PREFIX));
    assert_eq!(
        SignedAuthorisationEnvelope::from_base32_blob(&blob).unwrap(),
        env
    );

    // Mode L rejects empty user_sid, missing request_nonce, and lifetimes > 120d.
    let mut bad_sid = base.clone();
    bad_sid.user_sid = Some(String::new());
    assert!(matches!(
        bad_sid.validate_bounds(),
        Err(ElevationCrError::Malformed(_))
    ));
    let mut no_nonce = base.clone();
    no_nonce.request_nonce = None;
    assert!(matches!(
        no_nonce.validate_bounds(),
        Err(ElevationCrError::Malformed(_))
    ));
    let mut too_long_l = base.clone();
    too_long_l.not_after_unix_secs =
        too_long_l.issued_at_unix_secs + i64::from(PROACTIVE_MAX_DAYS + 1) * 86_400;
    assert!(matches!(
        too_long_l.validate_bounds(),
        Err(ElevationCrError::LifetimeOutOfBounds(_))
    ));

    // Mode T must be 1..=5 minutes and require request_nonce.
    let mut mode_t = base.clone();
    mode_t.mode = ElevationCrMode::ModeT;
    mode_t.not_after_unix_secs = mode_t.issued_at_unix_secs + 30;
    assert!(matches!(
        mode_t.validate_bounds(),
        Err(ElevationCrError::LifetimeOutOfBounds(_))
    ));
    mode_t.not_after_unix_secs = mode_t.issued_at_unix_secs + 301;
    assert!(matches!(
        mode_t.validate_bounds(),
        Err(ElevationCrError::LifetimeOutOfBounds(_))
    ));
    mode_t.not_after_unix_secs = mode_t.issued_at_unix_secs + 180;
    assert!(mode_t.validate_bounds().is_ok());
    mode_t.request_nonce = None;
    assert!(matches!(
        mode_t.validate_bounds(),
        Err(ElevationCrError::Malformed(_))
    ));

    // Mode P <= 120d and wildcard requires break-glass.
    let mut mode_p = base;
    mode_p.mode = ElevationCrMode::ModeP;
    mode_p.user_sid = None;
    mode_p.target_sha256 = None;
    mode_p.request_nonce = None;
    mode_p.not_after_unix_secs =
        mode_p.issued_at_unix_secs + i64::from(PROACTIVE_MAX_DAYS) * 86_400;
    assert!(mode_p.validate_bounds().is_ok());
    assert!(matches!(
        mode_p.check_proactive_wildcard(false),
        Err(ElevationCrError::WildcardRequiresBreakGlass)
    ));
    assert!(mode_p.check_proactive_wildcard(true).is_ok());

    mode_p.not_after_unix_secs =
        mode_p.issued_at_unix_secs + i64::from(PROACTIVE_MAX_DAYS + 1) * 86_400;
    assert!(matches!(
        mode_p.validate_bounds(),
        Err(ElevationCrError::LifetimeOutOfBounds(_))
    ));
}

#[test]
fn secret_length_and_attempt_limit_lint() {
    assert!(validate_user_shared_secret("too-short").is_err());
    assert!(validate_user_shared_secret("12345678901234567890").is_ok());
    assert!(AttemptLimit::default().lint_warning().is_none());
    assert!(AttemptLimit::Unlimited.lint_warning().is_some());
}

#[test]
fn custom_profile_shadowing_and_envelope_invariants_are_rejected() {
    // Custom("full_admin") must never shadow built-in variants or bypass allow_full_admin=false.
    let mut policy = AllowedProfilesPolicy::default();
    policy.allowed_custom.push("full_admin".to_string());
    policy.allowed_custom.push("ops_team".to_string());
    assert!(!policy.is_allowed(&ElevationProfileId::Custom("full_admin".to_string())));
    assert!(!policy.is_allowed(&ElevationProfileId::Custom("bad name".to_string())));
    assert!(policy.is_allowed(&ElevationProfileId::Custom("ops_team".to_string())));

    // Mode L request and claims reject non-canonical/invalid Custom profile names on encode.
    let mut req = ModeLRequestPayload {
        device_id: "host-01".to_string(),
        user_sid: "S-1-5-21-9-1001".to_string(),
        target_sha256: [0x44; 32],
        signer: None,
        product: None,
        version: None,
        requested_action: ElevationAction::Elevate,
        requested_profile: ElevationProfileId::Custom("full_admin".to_string()),
        nonce: [0x55; 16],
        timestamp_unix_secs: 1_750_000_000,
    };
    assert_eq!(
        req.encode_canonical(),
        Err(ElevationCrError::InvalidProfile)
    );
    req.requested_profile = ElevationProfileId::Custom("a".repeat(65));
    assert_eq!(
        req.encode_canonical(),
        Err(ElevationCrError::InvalidProfile)
    );

    // Mode S canonical inputs also reject shadowing/invalid custom profiles.
    let bad_ctx = ModeSContext {
        device_id: "dev-1".to_string(),
        user_sid: "S-1-5-21-100-1001".to_string(),
        target_digest: [0xaa; 32],
        profile_id: ElevationProfileId::Custom("reduced_admin".to_string()),
    };
    let ch = ModeSChallenge::from_parts(123, 45_678).unwrap();
    assert_eq!(
        canonical_context_digest_input(&bad_ctx),
        Err(ElevationCrError::InvalidProfile)
    );
    assert_eq!(
        canonical_response_input(ch, &bad_ctx, ModeSPeriodSpec::Once, 100),
        Err(ElevationCrError::InvalidProfile)
    );

    // Claims validate_bounds rejects Until deadline <= issued_at and invalid Custom profile.
    let mut claims = SignedAuthorisationClaims {
        mode: ElevationCrMode::ModeL,
        jti: [0x77; 16],
        device_id: "dev-1".to_string(),
        user_sid: Some("S-1-5-21-1-1001".to_string()),
        target_sha256: Some([0x99; 32]),
        action: ElevationAction::Elevate,
        profile_id: ElevationProfileId::ReducedAdmin,
        period: AuthorisationPeriod::Until {
            expires_at_unix_secs: 1_750_000_000,
        },
        children: ChildrenPolicy::None,
        request_nonce: Some([0x12; 16]),
        issued_at_unix_secs: 1_750_000_000,
        not_after_unix_secs: 1_750_003_600,
        issuer_id: "helpdesk@example.org".to_string(),
    };
    assert!(matches!(
        claims.validate_bounds(),
        Err(ElevationCrError::LifetimeOutOfBounds(_))
    ));
    claims.period = AuthorisationPeriod::Once;
    claims.profile_id = ElevationProfileId::Custom("support".to_string());
    assert_eq!(
        claims.validate_bounds(),
        Err(ElevationCrError::InvalidProfile)
    );

    // SignedAuthorisationEnvelope::to_base32_blob enforces version and claims length bounds.
    let empty_env = SignedAuthorisationEnvelope::new([0xaa; 8], Vec::new(), [0xbb; 64]);
    assert!(matches!(
        empty_env.to_base32_blob(),
        Err(ElevationCrError::Malformed(_))
    ));
    let mut bad_ver = SignedAuthorisationEnvelope::new([0xaa; 8], vec![1, 2, 3], [0xbb; 64]);
    bad_ver.version = 2;
    assert!(matches!(
        bad_ver.to_base32_blob(),
        Err(ElevationCrError::Malformed(_))
    ));
    let oversized = SignedAuthorisationEnvelope::new(
        [0xaa; 8],
        vec![0u8; MODE_L_MAX_BLOB_BYTES + 1],
        [0xbb; 64],
    );
    assert!(matches!(
        oversized.to_base32_blob(),
        Err(ElevationCrError::Malformed(_))
    ));
}

proptest! {
    #[test]
    fn base32_round_trips_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let encoded = base32_encode(&data);
        let decoded = base32_decode(&encoded).unwrap();
        prop_assert_eq!(decoded, data);
    }

    #[test]
    fn request_and_auth_decoders_never_panic_on_untrusted_input(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
        text in ".*",
    ) {
        let _ = ModeLRequestPayload::decode_canonical(&raw);
        let _ = SignedAuthorisationClaims::decode_canonical(&raw);
        let _ = SealedModeLRequest::from_base32_blob(&text);
        let _ = SignedAuthorisationEnvelope::from_base32_blob(&text);
        let _ = ModeSChallenge::parse(&text);
        let _ = ModeSResponse::parse(&text);
    }
}
