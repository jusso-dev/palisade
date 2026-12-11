//! Comprehensive unit tests for `palisade_agent::elevation_prompts` (#156).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::elevation_prompts::{
    DEFAULT_TIMEOUT_SECS, HeaderStyle, JustificationStep, JustificationSubmission, MfaOidcStep,
    OidcFlow, OidcVerificationSummary, PromptButtons, PromptDefinition, PromptEvalOutcome,
    PromptKind, PromptStep, PromptStepEvidence, PromptStepExpr, PromptUserAction, ReauthMethod,
    TotpAlgorithm, UserReauthStep, UserReauthVerification,
};

use super::*;

struct MockClock {
    utc_us: AtomicI64,
    mono_us: AtomicU64,
}

impl MockClock {
    fn new(unix_secs: i64) -> Self {
        Self {
            utc_us: AtomicI64::new(unix_secs * 1_000_000),
            mono_us: AtomicU64::new(10_000_000),
        }
    }

    fn advance_secs(&self, secs: u64) {
        let us = secs * 1_000_000;
        self.utc_us
            .fetch_add(i64::try_from(us).unwrap(), Ordering::SeqCst);
        self.mono_us.fetch_add(us, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc_us.load(Ordering::SeqCst))
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono_us.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// Offline TOTP (RFC 6238 Appendix B vectors + skew + replay + Base32)
// ---------------------------------------------------------------------------

#[test]
fn totp_matches_all_official_rfc6238_appendix_b_test_vectors() {
    let sha1_secret = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
    let sha256_secret = TotpSecret::from_bytes(b"12345678901234567890123456789012").unwrap();
    let sha512_secret =
        TotpSecret::from_bytes(b"1234567890123456789012345678901234567890123456789012345678901234")
            .unwrap();

    // Official RFC 6238 Appendix B table (T0 = 0, X = 30, 8 digits):
    let vectors: [(u64, &str, &str, &str); 6] = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];

    for (ts, exp_sha1, exp_sha256, exp_sha512) in vectors {
        let cfg1 = TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period_seconds: 30,
            skew_steps: 1,
        };
        let cfg256 = TotpConfig {
            algorithm: TotpAlgorithm::Sha256,
            ..cfg1
        };
        let cfg512 = TotpConfig {
            algorithm: TotpAlgorithm::Sha512,
            ..cfg1
        };

        assert_eq!(generate_code(&sha1_secret, cfg1, ts).unwrap(), exp_sha1);
        assert_eq!(
            generate_code(&sha256_secret, cfg256, ts).unwrap(),
            exp_sha256
        );
        assert_eq!(
            generate_code(&sha512_secret, cfg512, ts).unwrap(),
            exp_sha512
        );

        // Verify exact match via verify_code too.
        let v1 = verify_code(&sha1_secret, cfg1, exp_sha1, ts, None).unwrap();
        assert_eq!(v1.skew, 0);
        let v256 = verify_code(&sha256_secret, cfg256, exp_sha256, ts, None).unwrap();
        assert_eq!(v256.skew, 0);
        let v512 = verify_code(&sha512_secret, cfg512, exp_sha512, ts, None).unwrap();
        assert_eq!(v512.skew, 0);
    }
}

#[test]
fn totp_skew_window_replay_protection_base32_and_redaction() {
    // RFC 4648 Base32 for "12345678901234567890".
    let secret = TotpSecret::from_base32("GEZD-GNBV GY3T-QOJQ GEZD-GNBV GY3T-QOJQ====").unwrap();
    assert_eq!(secret.as_bytes(), b"12345678901234567890");
    assert_eq!(format!("{secret:?}"), "TotpSecret(..)");

    let cfg = TotpConfig {
        algorithm: TotpAlgorithm::Sha1,
        digits: 6,
        period_seconds: 30,
        skew_steps: 1,
    };

    let t = 1_700_000_010u64;
    let code_prev = generate_code(&secret, cfg, t - 30).unwrap();
    let code_now = generate_code(&secret, cfg, t).unwrap();
    let code_next = generate_code(&secret, cfg, t + 30).unwrap();
    let code_too_old = generate_code(&secret, cfg, t - 60).unwrap();

    // ±1 window accepted with formatting tolerance (spaces/hyphens).
    let spaced = format!("{} {}", &code_prev[..3], &code_prev[3..]);
    let v_prev = verify_code(&secret, cfg, &spaced, t, None).unwrap();
    assert_eq!(v_prev.skew, -1);

    let v_now = verify_code(&secret, cfg, &code_now, t, Some(v_prev.matched_step)).unwrap();
    assert_eq!(v_now.skew, 0);

    // Replaying the same step is rejected!
    assert_eq!(
        verify_code(&secret, cfg, &code_now, t, Some(v_now.matched_step)),
        Err(TotpError::ReplayedCode)
    );

    // +1 step accepted.
    let v_next = verify_code(&secret, cfg, &code_next, t, Some(v_now.matched_step)).unwrap();
    assert_eq!(v_next.skew, 1);

    // Outside ±1 window rejected.
    assert_eq!(
        verify_code(&secret, cfg, &code_too_old, t, None),
        Err(TotpError::Mismatch)
    );

    // Error paths.
    assert_eq!(
        TotpSecret::from_bytes(&[]).unwrap_err(),
        TotpError::EmptySecret
    );
    assert_eq!(
        TotpSecret::from_base32("!!!").unwrap_err(),
        TotpError::InvalidBase32
    );
    assert_eq!(
        verify_code(&secret, cfg, "12ab56", t, None),
        Err(TotpError::MalformedCode)
    );
    assert_eq!(
        generate_code(&secret, TotpConfig { digits: 5, ..cfg }, t),
        Err(TotpError::InvalidDigits(5))
    );
}

// ---------------------------------------------------------------------------
// OIDC Step-Up (PKCE S256, loopback URL, JWT parsing, ID-token claims)
// ---------------------------------------------------------------------------

fn make_test_jwt(header_json: &str, claims_json: &str) -> String {
    let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let p = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(b"mock-jwks-signature");
    format!("{h}.{p}.{s}")
}

#[test]
fn oidc_pkce_loopback_and_authorization_url() {
    let pkce = PkcePair::from_entropy(&[0x5Au8; 32]);
    assert_eq!(pkce.method, "S256");
    assert!(verify_pkce(pkce.verifier(), &pkce.challenge));
    assert!(!verify_pkce("wrong-verifier", &pkce.challenge));
    assert!(!format!("{pkce:?}").contains(pkce.verifier()));

    assert_eq!(
        build_loopback_redirect_uri(0),
        Err(OidcError::InvalidLoopbackPort)
    );
    let redirect = build_loopback_redirect_uri(54_321).unwrap();
    assert_eq!(redirect, "http://127.0.0.1:54321/callback");

    let params = OidcAuthRequestParams {
        client_id: "palisade-agent".to_owned(),
        redirect_uri: redirect,
        scopes: vec!["profile".to_owned(), "email".to_owned()],
        acr_values: vec!["urn:palisade:mfa".to_owned()],
        max_age_secs: Some(300),
        login_hint: Some("alice@corp.test".to_owned()),
        state: "state-123".to_owned(),
        nonce: "nonce-456".to_owned(),
        pkce_challenge: pkce.challenge,
    };

    let url = build_authorization_url("https://idp.example.test/authorize", &params).unwrap();
    assert!(url.starts_with("https://idp.example.test/authorize?"));
    assert!(url.contains("response_type=code"));
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("scope=openid%20profile%20email"));
    assert!(url.contains("max_age=300"));
    assert!(url.contains("login_hint=alice%40corp.test"));

    assert_eq!(
        build_authorization_url("http://insecure.example.test/authorize", &params),
        Err(OidcError::InvalidAuthorizationEndpoint)
    );
}

#[test]
fn oidc_id_token_claims_validation() {
    let now = 1_750_000_000i64;
    let claims_json = format!(
        r#"{{
            "iss": "https://idp.example.test",
            "sub": "user-42",
            "aud": ["palisade-agent", "other-client"],
            "exp": {},
            "iat": {},
            "auth_time": {},
            "nonce": "nonce-xyz",
            "acr": "urn:palisade:mfa",
            "amr": ["pwd", "hwk"],
            "upn": "alice@corp.test",
            "email": "alice@corp.test",
            "device_compliant": true,
            "groups": ["eng", "elev-approvers"]
        }}"#,
        now + 600,
        now - 10,
        now - 30
    );
    let jwt = make_test_jwt(r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#, &claims_json);
    let (header, claims) = decode_jwt_payload(&jwt).unwrap();
    assert_eq!(header.alg, "RS256");

    let policy = OidcValidationPolicy {
        expected_issuer: "https://idp.example.test/".to_owned(),
        expected_audience: "palisade-agent".to_owned(),
        expected_nonce: "nonce-xyz".to_owned(),
        max_age_secs: Some(300),
        required_acr_values: vec!["urn:palisade:mfa".to_owned()],
        required_claims: BTreeMap::from([
            ("device_compliant".to_owned(), "true".to_owned()),
            ("groups".to_owned(), "elev-approvers".to_owned()),
        ]),
        session_user_identifiers: vec!["ALICE@CORP.TEST".to_owned()],
        allow_different_identity: false,
        clock_skew_secs: 60,
    };

    // Unverified signature MUST fail.
    assert_eq!(
        validate_id_token_claims(&claims, &policy, now, false),
        Err(OidcError::SignatureNotVerified)
    );

    // Valid token passes.
    let verified = validate_id_token_claims(&claims, &policy, now, true).unwrap();
    assert_eq!(verified.subject, "user-42");
    assert_eq!(verified.acr.as_deref(), Some("urn:palisade:mfa"));
    assert!(verified.identity_matches_session);

    // "alg": "none" rejected at decode time.
    let alg_none = make_test_jwt(r#"{"alg":"none"}"#, &claims_json);
    assert_eq!(
        decode_jwt_payload(&alg_none),
        Err(OidcError::DisallowedAlgorithm("none".to_owned()))
    );

    // Wrong issuer, wrong audience, expired, wrong nonce, stale auth_time, wrong acr, missing claim, different identity.
    assert_eq!(
        validate_id_token_claims(
            &claims,
            &OidcValidationPolicy {
                expected_issuer: "https://evil.example.test".to_owned(),
                ..policy.clone()
            },
            now,
            true
        ),
        Err(OidcError::IssuerMismatch)
    );
    assert_eq!(
        validate_id_token_claims(
            &claims,
            &OidcValidationPolicy {
                expected_audience: "wrong-client".to_owned(),
                ..policy.clone()
            },
            now,
            true
        ),
        Err(OidcError::AudienceMismatch)
    );
    assert_eq!(
        validate_id_token_claims(&claims, &policy, now + 10_000, true),
        Err(OidcError::TokenExpired)
    );
    assert_eq!(
        validate_id_token_claims(
            &claims,
            &OidcValidationPolicy {
                expected_nonce: "different-nonce".to_owned(),
                ..policy.clone()
            },
            now,
            true
        ),
        Err(OidcError::NonceMismatch)
    );
    assert_eq!(
        validate_id_token_claims(
            &claims,
            &OidcValidationPolicy {
                max_age_secs: Some(5),
                clock_skew_secs: 0,
                ..policy.clone()
            },
            now,
            true
        ),
        Err(OidcError::MaxAgeExceeded)
    );
    assert_eq!(
        validate_id_token_claims(
            &claims,
            &OidcValidationPolicy {
                required_acr_values: vec!["urn:palisade:fido2".to_owned()],
                ..policy.clone()
            },
            now,
            true
        ),
        Err(OidcError::AcrNotSatisfied)
    );
    assert_eq!(
        validate_id_token_claims(
            &claims,
            &OidcValidationPolicy {
                required_claims: BTreeMap::from([(
                    "device_compliant".to_owned(),
                    "false".to_owned()
                )]),
                ..policy.clone()
            },
            now,
            true
        ),
        Err(OidcError::RequiredClaimFailed(
            "device_compliant".to_owned()
        ))
    );

    // Different identity fails unless allow_different_identity is true.
    let diff_policy = OidcValidationPolicy {
        session_user_identifiers: vec!["bob@corp.test".to_owned()],
        allow_different_identity: false,
        ..policy.clone()
    };
    assert_eq!(
        validate_id_token_claims(&claims, &diff_policy, now, true),
        Err(OidcError::SessionIdentityMismatch)
    );
    let delegated = validate_id_token_claims(
        &claims,
        &OidcValidationPolicy {
            allow_different_identity: true,
            ..diff_policy
        },
        now,
        true,
    )
    .unwrap();
    assert!(!delegated.identity_matches_session);
}

// ---------------------------------------------------------------------------
// RADIUS RFC 2865 + PAP obfuscation + RFC 2548 MS-CHAPv2
// ---------------------------------------------------------------------------

#[test]
fn radius_pap_obfuscation_and_response_authenticator_verification() {
    let secret = b"testing123-shared-secret";
    let req_auth = [0x11u8; 16];
    let long_pw = b"CorrectHorseBatteryStaple!42"; // 28 bytes -> 2 MD5 blocks (32 bytes)

    let raw_req = build_pap_access_request(
        7,
        req_auth,
        "alice",
        long_pw,
        secret,
        Some("palisade-host-01"),
    )
    .unwrap();
    let decoded_req = decode_packet(&raw_req).unwrap();
    assert_eq!(decoded_req.code, RadiusCode::AccessRequest);
    assert_eq!(decoded_req.identifier, 7);
    assert_eq!(decoded_req.authenticator, req_auth);

    // Password attribute is obfuscated on wire and redacted in Debug.
    let pw_attr = decoded_req
        .attributes
        .iter()
        .find(|a| a.attr_type == RadiusAttributeType::UserPassword as u8)
        .unwrap();
    assert_eq!(pw_attr.value.len(), 32);
    assert_ne!(&pw_attr.value[..long_pw.len()], long_pw);
    assert!(format!("{pw_attr:?}").contains("<redacted>"));

    // Roundtrip deobfuscation recovers exact password.
    let recovered = deobfuscate_pap_password(&pw_attr.value, secret, &req_auth).unwrap();
    assert_eq!(recovered.as_slice(), long_pw);

    // Build a signed Access-Accept response as a mock RADIUS server would.
    let reply_attr = RadiusAttribute::new(
        RadiusAttributeType::ReplyMessage as u8,
        b"MFA accepted".to_vec(),
    )
    .unwrap();
    let mut accept = RadiusPacket {
        code: RadiusCode::AccessAccept,
        identifier: 7,
        authenticator: [0u8; 16],
        attributes: vec![reply_attr],
    };
    let mut accept_wire = encode_packet(&accept).unwrap();
    let total_len = u16::try_from(accept_wire.len()).unwrap();
    let resp_auth = compute_response_authenticator(
        RadiusCode::AccessAccept,
        7,
        total_len,
        &req_auth,
        &accept_wire[RADIUS_HEADER_LEN..],
        secret,
    );
    accept_wire[4..20].copy_from_slice(&resp_auth);
    accept.authenticator = resp_auth;

    let verified = verify_response_packet(&accept_wire, 7, &req_auth, secret).unwrap();
    assert_eq!(verified.code, RadiusCode::AccessAccept);
    assert_eq!(verified.reply_message().as_deref(), Some("MFA accepted"));

    // Tampering with a single byte fails Response Authenticator verification!
    let mut tampered = accept_wire.clone();
    tampered[RADIUS_HEADER_LEN + 2] ^= 0x01;
    assert_eq!(
        verify_response_packet(&tampered, 7, &req_auth, secret),
        Err(RadiusError::InvalidResponseAuthenticator)
    );

    // Wrong identifier rejected.
    assert_eq!(
        verify_response_packet(&accept_wire, 8, &req_auth, secret),
        Err(RadiusError::IdentifierMismatch {
            expected: 8,
            actual: 7
        })
    );

    // Access-Reject verifies cleanly and reports Reject.
    let mut reject_wire = encode_packet(&RadiusPacket {
        code: RadiusCode::AccessReject,
        identifier: 7,
        authenticator: [0u8; 16],
        attributes: Vec::new(),
    })
    .unwrap();
    let rej_auth = compute_response_authenticator(
        RadiusCode::AccessReject,
        7,
        u16::try_from(reject_wire.len()).unwrap(),
        &req_auth,
        &[],
        secret,
    );
    reject_wire[4..20].copy_from_slice(&rej_auth);
    let rej = verify_response_packet(&reject_wire, 7, &req_auth, secret).unwrap();
    assert_eq!(rej.code, RadiusCode::AccessReject);
}

#[test]
fn radius_mschapv2_vsa_packet_encoding() {
    let mschap = MsChapV2Attributes {
        ident: 0x2A,
        authenticator_challenge: [0xA1; 16],
        peer_challenge: [0xB2; 16],
        nt_response: [0xC3; 24],
    };
    assert!(format!("{mschap:?}").contains("<redacted>"));

    let raw =
        build_mschapv2_access_request(99, [0x55; 16], "corp\\alice", &mschap, Some("palisade-nas"))
            .unwrap();
    let decoded = decode_packet(&raw).unwrap();
    assert_eq!(decoded.code, RadiusCode::AccessRequest);
    let vsas: Vec<&RadiusAttribute> = decoded
        .attributes
        .iter()
        .filter(|a| a.attr_type == RadiusAttributeType::VendorSpecific as u8)
        .collect();
    assert_eq!(vsas.len(), 2);

    // First VSA: Vendor-ID 311, sub-type 11 (MS-CHAP-Challenge, length 18 = 2 + 16).
    assert_eq!(&vsas[0].value[0..4], &MSCHAPV2_VENDOR_ID.to_be_bytes());
    assert_eq!(vsas[0].value[4], 11);
    assert_eq!(vsas[0].value[5], 18);
    assert_eq!(&vsas[0].value[6..], &[0xA1; 16]);

    // Second VSA: Vendor-ID 311, sub-type 25 (MS-CHAP2-Response, length 52 = 2 + 50).
    assert_eq!(&vsas[1].value[0..4], &MSCHAPV2_VENDOR_ID.to_be_bytes());
    assert_eq!(vsas[1].value[4], 25);
    assert_eq!(vsas[1].value[5], 52);
    assert_eq!(vsas[1].value[6], 0x2A);
    assert_eq!(vsas[1].value[7], 0x00);
    assert_eq!(&vsas[1].value[8..24], &[0xB2; 16]);
    assert_eq!(&vsas[1].value[24..32], &[0u8; 8]);
    assert_eq!(&vsas[1].value[32..56], &[0xC3; 24]);
}

// ---------------------------------------------------------------------------
// Session manager: nonce-bound IPC, never-trust-tray, suppression, lockout, audit
// ---------------------------------------------------------------------------

fn prompt_justification_plus_oidc(suppress_minutes: u16) -> PromptDefinition {
    PromptDefinition {
        id: "prompt-elev-mfa".to_owned(),
        name: "Elevation with MFA".to_owned(),
        kind: PromptKind::Modal,
        title: "Step-up MFA Required".to_owned(),
        header_style: HeaderStyle::Warning,
        body: "Elevate {app}".to_owned(),
        buttons: PromptButtons::default(),
        timeout_seconds: DEFAULT_TIMEOUT_SECS,
        secure_desktop: false,
        languages: BTreeMap::new(),
        suppress_for_minutes: suppress_minutes,
        steps: PromptStepExpr::AllOf(vec![
            PromptStepExpr::Step(PromptStep::Justification(JustificationStep {
                min_length: 20,
                ..JustificationStep::default()
            })),
            PromptStepExpr::Step(PromptStep::MfaOidc(MfaOidcStep {
                authority: "https://idp.example.test".to_owned(),
                client_id: "palisade-agent".to_owned(),
                flow: OidcFlow::AuthorizationCodePkce,
                use_embedded_webview: false,
                scopes: vec!["openid".to_owned()],
                acr_values: vec!["urn:palisade:mfa".to_owned()],
                max_age_secs: Some(300),
                send_login_hint: true,
                proxy: None,
                required_claims: BTreeMap::new(),
                allow_different_identity: false,
            })),
        ]),
    }
}

#[test]
fn session_never_trusts_tray_alone_enforces_nonce_replay_and_suppression() {
    let key = IpcSigningKey::from_bytes([0x33; 32]);
    assert_eq!(format!("{key:?}"), "IpcSigningKey(..)");
    let clock = MockClock::new(1_750_000_000);
    let mut mgr = ElevationPromptSessionManager::new(key.clone(), LockoutConfig::default(), false);
    let def = prompt_justification_plus_oidc(60);

    // 1. Begin prompt and verify signed request envelope.
    let req1 = mgr
        .begin_prompt(
            &def,
            "nonce-1",
            "rule-1",
            "S-1-5-21-1000",
            "sha-app-a",
            &clock,
        )
        .unwrap();
    assert!(req1.verify(&key));

    // Tray says "Submit", but agent has NO verified OIDC evidence -> MUST be Denied!
    clock.advance_secs(5);
    let resp1_unverified = SignedPromptResponse::sign(
        &key,
        "nonce-1",
        &def.id,
        PromptUserAction::Submit,
        clock.now_utc().unix_secs(),
    );
    let tray_only_evidence = PromptStepEvidence {
        justification: Some(JustificationSubmission {
            text: "Valid business justification over twenty chars".to_owned(),
            ..JustificationSubmission::default()
        }),
        ..PromptStepEvidence::default()
    };
    let comp_denied = mgr
        .complete_prompt(&def, &resp1_unverified, &tray_only_evidence, &clock)
        .unwrap();
    assert_eq!(
        comp_denied.evaluation.outcome,
        PromptEvalOutcome::Unsatisfied
    );
    assert_eq!(comp_denied.audit_record.outcome, PromptAuditOutcome::Denied);
    assert_eq!(comp_denied.audit_record.duration_ms, 5_000);

    // Replaying nonce-1 fails!
    assert_eq!(
        mgr.complete_prompt(&def, &resp1_unverified, &tray_only_evidence, &clock),
        Err(SessionError::UnknownOrReplayedNonce)
    );

    // 2. Full agent-verified completion succeeds and populates 60-minute in-memory suppression.
    let _req2 = mgr
        .begin_prompt(
            &def,
            "nonce-2",
            "rule-1",
            "S-1-5-21-1000",
            "sha-app-a",
            &clock,
        )
        .unwrap();
    clock.advance_secs(2);
    let resp2 = SignedPromptResponse::sign(
        &key,
        "nonce-2",
        &def.id,
        PromptUserAction::Submit,
        clock.now_utc().unix_secs(),
    );
    let full_evidence = PromptStepEvidence {
        mfa_oidc: Some(OidcVerificationSummary {
            verified: true,
            issuer: "https://idp.example.test".to_owned(),
            subject: "alice@corp.test".to_owned(),
            acr: Some("urn:palisade:mfa".to_owned()),
            amr: vec!["pwd".to_owned(), "hwk".to_owned()],
            identity_matches_session: true,
        }),
        ..tray_only_evidence.clone()
    };
    let comp_ok = mgr
        .complete_prompt(&def, &resp2, &full_evidence, &clock)
        .unwrap();
    assert_eq!(comp_ok.evaluation.outcome, PromptEvalOutcome::Satisfied);
    assert_eq!(comp_ok.audit_record.outcome, PromptAuditOutcome::Approved);
    assert_eq!(
        comp_ok
            .audit_record
            .mfa
            .as_ref()
            .and_then(|m| m.acr.as_deref()),
        Some("urn:palisade:mfa")
    );
    assert!(!mgr.suppression_cache().is_empty());

    // 3. Second launch 30 minutes later skips MFA via in-memory suppression cache!
    clock.advance_secs(30 * 60);
    let _req3 = mgr
        .begin_prompt(
            &def,
            "nonce-3",
            "rule-1",
            "S-1-5-21-1000",
            "sha-app-a",
            &clock,
        )
        .unwrap();
    let resp3 = SignedPromptResponse::sign(
        &key,
        "nonce-3",
        &def.id,
        PromptUserAction::Submit,
        clock.now_utc().unix_secs(),
    );
    let comp_suppressed = mgr
        .complete_prompt(&def, &resp3, &tray_only_evidence, &clock)
        .unwrap();
    assert_eq!(
        comp_suppressed.evaluation.outcome,
        PromptEvalOutcome::Satisfied
    );
    assert_eq!(
        comp_suppressed.evaluation.steps_suppressed,
        vec!["mfa_oidc"]
    );

    // 4. After 61 minutes from last MFA grant, suppression has expired -> MFA required again!
    clock.advance_secs(61 * 60);
    let _req4 = mgr
        .begin_prompt(
            &def,
            "nonce-4",
            "rule-1",
            "S-1-5-21-1000",
            "sha-app-a",
            &clock,
        )
        .unwrap();
    let resp4 = SignedPromptResponse::sign(
        &key,
        "nonce-4",
        &def.id,
        PromptUserAction::Submit,
        clock.now_utc().unix_secs(),
    );
    let comp_expired_sup = mgr
        .complete_prompt(&def, &resp4, &tray_only_evidence, &clock)
        .unwrap();
    assert_eq!(
        comp_expired_sup.evaluation.outcome,
        PromptEvalOutcome::Unsatisfied
    );
}

#[test]
fn session_lockout_three_wrong_passwords_and_distinct_cancelled_outcome() {
    let key = IpcSigningKey::from_bytes([0x77; 32]);
    let clock = MockClock::new(1_750_000_000);
    // Test anonymous_audit = true redacts justification text.
    let mut mgr = ElevationPromptSessionManager::new(key.clone(), LockoutConfig::default(), true);

    let reauth_def = PromptDefinition {
        id: "prompt-reauth".to_owned(),
        name: "Password Reauth".to_owned(),
        kind: PromptKind::Modal,
        title: "Enter Password".to_owned(),
        header_style: HeaderStyle::Standard,
        body: "Verify identity".to_owned(),
        buttons: PromptButtons::default(),
        timeout_seconds: 120,
        secure_desktop: true,
        languages: BTreeMap::new(),
        suppress_for_minutes: 0,
        steps: PromptStepExpr::Step(PromptStep::UserReauth(UserReauthStep {
            methods: vec![ReauthMethod::Password],
        })),
    };

    let bad_reauth = PromptStepEvidence {
        user_reauth: Some(UserReauthVerification {
            method: ReauthMethod::Password,
            verified_sid: String::new(),
            session_user_sid: "S-1-5-21-1000".to_owned(),
        }),
        justification: Some(JustificationSubmission {
            text: "Sensitive text hidden under anonymous audit".to_owned(),
            ..JustificationSubmission::default()
        }),
        ..PromptStepEvidence::default()
    };

    // Three failed password attempts within 15 minutes trigger a 15-minute lockout!
    for attempt in 1..=3 {
        let nonce = format!("n-{attempt}");
        mgr.begin_prompt(
            &reauth_def,
            &nonce,
            "rule-pw",
            "S-1-5-21-1000",
            "sha-app-b",
            &clock,
        )
        .unwrap();
        let resp = SignedPromptResponse::sign(
            &key,
            &nonce,
            &reauth_def.id,
            PromptUserAction::Submit,
            clock.now_utc().unix_secs(),
        );
        let comp = mgr
            .complete_prompt(&reauth_def, &resp, &bad_reauth, &clock)
            .unwrap();
        assert_eq!(comp.audit_record.outcome, PromptAuditOutcome::Denied);
        assert!(comp.audit_record.justification_text.is_none());
        if attempt < 3 {
            assert!(comp.lockout_event.is_none());
        } else {
            let ev = comp
                .lockout_event
                .expect("3rd failure must emit lockout event");
            assert_eq!(ev.failure_count, 3);
            assert_eq!(ev.cooldown_secs, DEFAULT_LOCKOUT_COOLDOWN_SECS);
        }
        clock.advance_secs(60);
    }

    // Immediate next attempt on same app is locked out.
    let err = mgr
        .begin_prompt(
            &reauth_def,
            "n-4",
            "rule-pw",
            "S-1-5-21-1000",
            "sha-app-b",
            &clock,
        )
        .unwrap_err();
    assert!(matches!(err, SessionError::LockedOut { remaining_secs } if remaining_secs > 0));

    // Different app is NOT locked out; test CancelledByUser distinct outcome.
    mgr.begin_prompt(
        &reauth_def,
        "n-other",
        "rule-pw",
        "S-1-5-21-1000",
        "sha-app-c",
        &clock,
    )
    .unwrap();
    let cancel_resp = SignedPromptResponse::sign(
        &key,
        "n-other",
        &reauth_def.id,
        PromptUserAction::Cancel,
        clock.now_utc().unix_secs(),
    );
    let cancel_comp = mgr
        .complete_prompt(
            &reauth_def,
            &cancel_resp,
            &PromptStepEvidence::default(),
            &clock,
        )
        .unwrap();
    assert_eq!(
        cancel_comp.audit_record.outcome,
        PromptAuditOutcome::CancelledByUser
    );
    assert_eq!(
        cancel_comp.audit_record.button_choice,
        PromptButtonChoice::Cancel
    );

    // After 15-minute cooldown expires, sha-app-b is allowed again.
    clock.advance_secs(DEFAULT_LOCKOUT_COOLDOWN_SECS + 1);
    let req_after = mgr
        .begin_prompt(
            &reauth_def,
            "n-5",
            "rule-pw",
            "S-1-5-21-1000",
            "sha-app-b",
            &clock,
        )
        .unwrap();
    // Test agent-side timeout enforcement: advancing past 120s forces TimedOut even if tray says Submit.
    clock.advance_secs(125);
    let late_resp = SignedPromptResponse::sign(
        &key,
        &req_after.nonce,
        &reauth_def.id,
        PromptUserAction::Submit,
        clock.now_utc().unix_secs(),
    );
    let late_comp = mgr
        .complete_prompt(
            &reauth_def,
            &late_resp,
            &PromptStepEvidence::default(),
            &clock,
        )
        .unwrap();
    assert_eq!(late_comp.audit_record.outcome, PromptAuditOutcome::TimedOut);
    assert_eq!(
        late_comp.audit_record.button_choice,
        PromptButtonChoice::Timeout
    );

    // Tampered signature rejected.
    let mut bad_sig = late_resp;
    bad_sig.signature_hex = "00".repeat(32);
    assert_eq!(
        mgr.complete_prompt(
            &reauth_def,
            &bad_sig,
            &PromptStepEvidence::default(),
            &clock
        ),
        Err(SessionError::InvalidSignature)
    );
}
