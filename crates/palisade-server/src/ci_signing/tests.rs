//! Unit and HTTP integration tests for `ci_signing` (#167).

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use palisade_policy::build_trust::{
    BuildSigningCert, BuildVersion, CertProfile, DEV_RING_NAME, MinVersionPolicy, RevocationTarget,
    RingBinding, SECONDS_PER_DAY, TrustedBuildSource,
};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::mgmt::MgmtState;
use crate::mgmt::auth::CSRF_HEADER_NAME;
use crate::mgmt::identity::oidc::{Jwk, Jwks};
use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};
use crate::mgmt::routes::router;

use super::ci_identity::{
    CiAuthMethod, CiIdentityError, ClaimMappingRule, FallbackTokenSpec, JwksResolver,
    MAX_FALLBACK_TOKEN_TTL_SECS, OidcProviderConfig, REQUIRED_FALLBACK_SCOPE, match_claim_mapping,
    validate_fallback_token, verify_oidc_workload_token,
};
use super::provenance::{
    ArtefactVersionResource, ProvenanceError, ProvenanceInput, ProvenanceSigner,
    VerifyArtefactRequest, validate_version_resources,
};
use super::releases::{
    CiSigningAlertKind, CiSigningError, CiSigningStore, PolicyDiffAction, PromoteReleaseRequest,
    RevokeReleaseRequest, SubmitBuildAuth, SubmitBuildRequest, UnsignedBlockEvent,
};

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const TEST_ROOT_TBS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const TEST_DEV_TBS: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const ARTEFACT_HASH_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ARTEFACT_HASH_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ARTEFACT_HASH_3: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DEV_ARTEFACT_HASH: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

struct TestOidcIssuer {
    key_pair: EcdsaKeyPair,
    jwks: Jwks,
    kid: String,
    issuer: String,
    audience: String,
}

impl TestOidcIssuer {
    fn new(issuer: &str, audience: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
        let key_pair = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let pub_bytes = key_pair.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x = B64URL.encode(&pub_bytes[1..33]);
        let y = B64URL.encode(&pub_bytes[33..65]);
        let kid = "ci-test-key-1".to_owned();
        let jwks = Jwks {
            keys: vec![Jwk {
                kty: "EC".to_owned(),
                kid: Some(kid.clone()),
                use_: Some("sig".to_owned()),
                alg: Some("ES256".to_owned()),
                n: None,
                e: None,
                crv: Some("P-256".to_owned()),
                x: Some(x),
                y: Some(y),
            }],
        };
        Self {
            key_pair,
            jwks,
            kid,
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
        }
    }

    fn provider(&self, id: &str) -> OidcProviderConfig {
        OidcProviderConfig {
            id: id.to_owned(),
            name: "CI OIDC Provider".to_owned(),
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
            jwks_uri: None,
            inline_jwks: Some(self.jwks.clone()),
            enabled: true,
        }
    }

    fn sign_claims(&self, claims: &Value) -> String {
        let header_json = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h = B64URL.encode(serde_json::to_vec(&header_json).unwrap());
        let p = B64URL.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let rng = SystemRandom::new();
        let sig = self.key_pair.sign(&rng, signing_input.as_bytes()).unwrap();
        let s = B64URL.encode(sig.as_ref());
        format!("{signing_input}.{s}")
    }
}

fn setup_tenant_store(store: &CiSigningStore, tenant: &str, oidc: &TestOidcIssuer) {
    store
        .upsert_oidc_provider(tenant, oidc.provider("ci-oidc"))
        .unwrap();
    store
        .upsert_claim_mapping(
            tenant,
            ClaimMappingRule {
                id: "map-release-main".to_owned(),
                provider_id: "ci-oidc".to_owned(),
                cert_profile: CertProfile::Release,
                cert_id: "cert-release".to_owned(),
                target_ring: "ring:canary".to_owned(),
                allowed_repositories: vec!["acme-org/payroll".to_owned()],
                allowed_refs: vec!["refs/heads/main".to_owned()],
                allowed_workflows: vec!["release-*".to_owned()],
                allowed_environments: vec!["release".to_owned()],
                allowed_actors: vec![],
                require_run_id: true,
            },
        )
        .unwrap();
    store
        .upsert_claim_mapping(
            tenant,
            ClaimMappingRule {
                id: "map-dev-pr".to_owned(),
                provider_id: "ci-oidc".to_owned(),
                cert_profile: CertProfile::RingDev,
                cert_id: "cert-ring-dev".to_owned(),
                target_ring: DEV_RING_NAME.to_owned(),
                allowed_repositories: vec!["acme-org/*".to_owned()],
                allowed_refs: vec!["refs/heads/feat/*".to_owned()],
                allowed_workflows: vec![],
                allowed_environments: vec![],
                allowed_actors: vec![],
                require_run_id: false,
            },
        )
        .unwrap();
    store
        .upsert_signing_cert(
            tenant,
            BuildSigningCert {
                cert_id: "cert-release".to_owned(),
                profile: CertProfile::Release,
                issuer_cn: "Palisade Internal Build CA".to_owned(),
                publisher_cn: "Palisade Release Signer".to_owned(),
                root_tbs_sha256: TEST_ROOT_TBS.to_owned(),
                leaf_thumbprint_sha256: None,
            },
        )
        .unwrap();
    store
        .upsert_signing_cert(
            tenant,
            BuildSigningCert {
                cert_id: "cert-ring-dev".to_owned(),
                profile: CertProfile::RingDev,
                issuer_cn: "Palisade Dev Ephemeral CA".to_owned(),
                publisher_cn: "Palisade Dev Ephemeral Signer".to_owned(),
                root_tbs_sha256: TEST_DEV_TBS.to_owned(),
                leaf_thumbprint_sha256: None,
            },
        )
        .unwrap();
    store
        .upsert_trusted_build_source(
            tenant,
            TrustedBuildSource {
                id: "src-payroll".to_owned(),
                cert_ids: vec!["cert-release".to_owned(), "cert-ring-dev".to_owned()],
                product_names: vec!["Acme Payroll".to_owned()],
                rings: vec![
                    RingBinding {
                        ring: "ring:canary".to_owned(),
                        device_group_id: "grp-canary".to_owned(),
                        dev_profile_only: false,
                        allowed_cert_profiles: vec![CertProfile::Release],
                    },
                    RingBinding {
                        ring: "ring:prod".to_owned(),
                        device_group_id: "grp-prod".to_owned(),
                        dev_profile_only: false,
                        allowed_cert_profiles: vec![CertProfile::Release],
                    },
                    RingBinding {
                        ring: DEV_RING_NAME.to_owned(),
                        device_group_id: "grp-dev".to_owned(),
                        dev_profile_only: true,
                        allowed_cert_profiles: vec![CertProfile::RingDev],
                    },
                ],
                min_version_policy: MinVersionPolicy::LatestN(2),
                require_provenance: true,
                allowed_repositories: vec!["acme-org/payroll".to_owned()],
                grace_period_days: 7,
                dev_ttl_days: 7,
            },
        )
        .unwrap();
}

#[test]
fn oidc_workload_identity_claim_mapping_and_rejections() {
    let oidc = TestOidcIssuer::new("https://oidc.ci.example.test", "palisade-signing");
    let provider = oidc.provider("ci-oidc");
    let now = 1_700_000_000i64;

    let valid_token = oidc.sign_claims(&json!({
        "iss": "https://oidc.ci.example.test",
        "sub": "repo:acme-org/payroll:ref:refs/heads/main",
        "aud": "palisade-signing",
        "iat": now - 10,
        "exp": now + 300,
        "repository": "acme-org/payroll",
        "ref": "refs/heads/main",
        "workflow": "release-win",
        "environment": "release",
        "actor": "ci-bot",
        "run_id": "run-42",
        "sha": "deadbeef"
    }));
    let claims = verify_oidc_workload_token(&valid_token, &provider, &oidc.jwks, now).unwrap();
    assert_eq!(claims.repository, "acme-org/payroll");
    assert_eq!(claims.git_ref, "refs/heads/main");
    assert_eq!(claims.run_id.as_deref(), Some("run-42"));

    let rule = ClaimMappingRule {
        id: "r1".to_owned(),
        provider_id: "ci-oidc".to_owned(),
        cert_profile: CertProfile::Release,
        cert_id: "cert-release".to_owned(),
        target_ring: "ring:canary".to_owned(),
        allowed_repositories: vec!["acme-org/payroll".to_owned()],
        allowed_refs: vec!["refs/heads/main".to_owned()],
        allowed_workflows: vec!["release-*".to_owned()],
        allowed_environments: vec!["release".to_owned()],
        allowed_actors: vec!["ci-bot".to_owned()],
        require_run_id: true,
    };
    let identity =
        match_claim_mapping(&provider, std::slice::from_ref(&rule), &claims, None).unwrap();
    assert_eq!(identity.method, CiAuthMethod::OidcWorkloadIdentity);
    assert_eq!(identity.cert_id, "cert-release");
    assert_eq!(identity.target_ring, "ring:canary");
    assert!(identity.lint_warnings.is_empty());

    // Reject non-allowed branch.
    let mut bad_branch = claims.clone();
    bad_branch.git_ref = "refs/heads/feature/untrusted".to_owned();
    let err =
        match_claim_mapping(&provider, std::slice::from_ref(&rule), &bad_branch, None).unwrap_err();
    assert!(matches!(
        err,
        CiIdentityError::RepositoryOrRefRejected { .. }
    ));

    // Reject non-allowed repo.
    let mut bad_repo = claims.clone();
    bad_repo.repository = "evil-org/payroll".to_owned();
    let err =
        match_claim_mapping(&provider, std::slice::from_ref(&rule), &bad_repo, None).unwrap_err();
    assert!(matches!(
        err,
        CiIdentityError::RepositoryOrRefRejected { .. }
    ));

    // Reject wrong environment.
    let mut bad_env = claims.clone();
    bad_env.environment = Some("staging".to_owned());
    let err = match_claim_mapping(&provider, &[rule], &bad_env, None).unwrap_err();
    assert!(matches!(err, CiIdentityError::MappingRejected(_)));

    // Reject alg=none or tampered signature.
    let none_hdr = B64URL.encode(br#"{"alg":"none"}"#);
    let body = B64URL.encode(br#"{"iss":"https://oidc.ci.example.test"}"#);
    let none_tok = format!("{none_hdr}.{body}.");
    assert!(verify_oidc_workload_token(&none_tok, &provider, &oidc.jwks, now).is_err());

    // Reject expired token.
    let expired_token = oidc.sign_claims(&json!({
        "iss": "https://oidc.ci.example.test",
        "sub": "s",
        "aud": "palisade-signing",
        "iat": now - 600,
        "exp": now - 120,
        "repository": "acme-org/payroll",
        "ref": "refs/heads/main"
    }));
    assert!(verify_oidc_workload_token(&expired_token, &provider, &oidc.jwks, now).is_err());
}

#[test]
fn fallback_api_token_enforces_24h_ttl_and_emits_lint_warning() {
    let now = 1_700_000_000i64;
    let valid = FallbackTokenSpec {
        token_id: "tok-ci-1".to_owned(),
        scopes: vec![REQUIRED_FALLBACK_SCOPE.to_owned()],
        issued_at_secs: now - 60,
        expires_at_secs: now - 60 + MAX_FALLBACK_TOKEN_TTL_SECS,
        repository: "acme-org/payroll".to_owned(),
        git_ref: "refs/heads/main".to_owned(),
        cert_profile: CertProfile::Release,
        cert_id: "cert-release".to_owned(),
        target_ring: "ring:canary".to_owned(),
        actor: Some("legacy-runner".to_owned()),
        workflow: Some("nightly".to_owned()),
        run_id: Some("legacy-99".to_owned()),
        commit_sha: Some("cafe0123".to_owned()),
    };
    let ident = validate_fallback_token(&valid, now).unwrap();
    assert_eq!(ident.method, CiAuthMethod::FallbackApiToken);
    assert_eq!(ident.lint_warnings.len(), 1);
    assert_eq!(ident.lint_warnings[0].code, "ci_fallback_api_token");

    // > 24h TTL is rejected.
    let mut too_long = valid.clone();
    too_long.expires_at_secs += 1;
    assert!(matches!(
        validate_fallback_token(&too_long, now),
        Err(CiIdentityError::FallbackTokenRejected(_))
    ));

    // Missing signing:submit scope is rejected.
    let mut missing_scope = valid.clone();
    missing_scope.scopes = vec!["policy.view".to_owned()];
    assert!(matches!(
        validate_fallback_token(&missing_scope, now),
        Err(CiIdentityError::FallbackTokenRejected(_))
    ));

    // Expired token is rejected.
    let mut expired = valid;
    expired.expires_at_secs = now - 1;
    assert!(matches!(
        validate_fallback_token(&expired, now),
        Err(CiIdentityError::FallbackTokenRejected(_))
    ));
}

#[test]
fn provenance_signing_verification_and_version_resource_enforcement() {
    let artefacts = vec![ArtefactVersionResource {
        name: "dist/payroll.exe".to_owned(),
        sha256: ARTEFACT_HASH_1.to_owned(),
        product_name: "Acme Payroll".to_owned(),
        file_version: BuildVersion::new(1, 4, 2, 0),
    }];
    let subjects =
        validate_version_resources("Acme Payroll", BuildVersion::new(1, 4, 2, 0), &artefacts)
            .unwrap();
    assert_eq!(subjects.len(), 1);

    // Mismatched ProductName or FileVersion fails.
    let err = validate_version_resources("Acme Payroll", BuildVersion::new(1, 4, 3, 0), &artefacts)
        .unwrap_err();
    assert!(matches!(
        err,
        ProvenanceError::VersionResourceMismatch { .. }
    ));

    let signer = ProvenanceSigner::generate().unwrap();
    let statement = super::provenance::ProvenanceStatement {
        statement_type: super::provenance::IN_TOTO_STATEMENT_TYPE.to_owned(),
        predicate_type: super::provenance::SLSA_PREDICATE_TYPE.to_owned(),
        builder_id: "https://oidc.ci.example.test#release-win".to_owned(),
        source_repository: "acme-org/payroll".to_owned(),
        source_ref: "refs/heads/main".to_owned(),
        commit_sha: "abc123".to_owned(),
        workflow: "release-win".to_owned(),
        run_id: Some("100".to_owned()),
        actor: Some("ci-bot".to_owned()),
        inputs: vec![ProvenanceInput {
            uri: "git+https://git.example.test/acme-org/payroll".to_owned(),
            digest_sha256: ARTEFACT_HASH_2.to_owned(),
        }],
        subjects,
        built_at_unix_secs: 1_700_000_000,
        transparency_log_hook: None,
    };
    let mut signed = signer.sign("prov-1", statement, 1_700_000_000).unwrap();
    signer.verify(&signed).unwrap();

    // Tampering with statement invalidates cryptographic signature.
    signed.statement.commit_sha = "tampered".to_owned();
    assert!(signer.verify(&signed).is_err());
}

#[test]
fn end_to_end_signing_promotion_expiry_revocation_observability_and_alerts() {
    struct StaticResolver(Jwks);
    impl JwksResolver for StaticResolver {
        fn resolve(&self, _provider: &OidcProviderConfig) -> Result<Jwks, CiIdentityError> {
            Ok(self.0.clone())
        }
    }

    let oidc = TestOidcIssuer::new("https://oidc.ci.example.test", "palisade-signing");
    let store = CiSigningStore::with_dependencies(
        Arc::new(StaticResolver(oidc.jwks.clone())),
        ProvenanceSigner::generate().unwrap(),
    );
    let tenant = "tenant-a";
    setup_tenant_store(&store, tenant, &oidc);
    store.configure_tenant(tenant, true, 3, 3600);

    let day1 = 10 * SECONDS_PER_DAY;
    let tok_main = |ts: i64, run_id: &str| {
        oidc.sign_claims(&json!({
            "iss": "https://oidc.ci.example.test",
            "sub": "repo:acme-org/payroll:ref:refs/heads/main",
            "aud": "palisade-signing",
            "iat": ts - 5,
            "exp": ts + 300,
            "repository": "acme-org/payroll",
            "ref": "refs/heads/main",
            "workflow": "release-win",
            "environment": "release",
            "actor": "ci-bot",
            "run_id": run_id,
            "sha": "commit-1"
        }))
    };

    // 1. Submit v1.4.1 via OIDC -> lands on ring:canary, NOT ring:prod yet.
    let sub1 = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: tok_main(day1, "run-1"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: BuildVersion::new(1, 4, 1, 0),
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_1.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: BuildVersion::new(1, 4, 1, 0),
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            day1,
        )
        .unwrap();
    assert_eq!(sub1.job.ring, "ring:canary");
    assert_eq!(sub1.policy_diffs.len(), 1);
    assert!(sub1.policy_diffs[0].gitops_mode_enabled);
    assert!(
        sub1.policy_diffs[0]
            .supplemental_policy_xml
            .as_deref()
            .unwrap()
            .contains("Supplemental Policy")
    );

    // Verify artefact: trusted on ring:canary, NOT yet on ring:prod.
    let verify_before_promote = store.verify_artefact(
        tenant,
        &VerifyArtefactRequest {
            artefact_sha256: ARTEFACT_HASH_1.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: BuildVersion::new(1, 4, 1, 0),
            cert_id: "cert-release".to_owned(),
            signature_intact: true,
            chain_intact: true,
        },
        day1,
    );
    assert!(verify_before_promote.verified);
    assert_eq!(verify_before_promote.trusted_rings, vec!["ring:canary"]);

    // 2. Promote v1.4.1 to ring:prod.
    let promo1 = store
        .promote_release(
            tenant,
            PromoteReleaseRequest {
                product_name: "Acme Payroll".to_owned(),
                version: BuildVersion::new(1, 4, 1, 0),
                target_ring: "ring:prod".to_owned(),
                approval_ref: Some("CHG-1001".to_owned()),
            },
            "release-mgr",
            day1 + 60,
        )
        .unwrap();
    assert_eq!(
        promo1.policy_diffs[0].action,
        PolicyDiffAction::RingPromoted
    );
    assert_eq!(
        promo1.floors[0].active_min_version,
        Some(BuildVersion::new(1, 4, 1, 0))
    );

    // Now trusted on both ring:canary and ring:prod!
    let verify_after_promote = store.verify_artefact(
        tenant,
        &VerifyArtefactRequest {
            artefact_sha256: ARTEFACT_HASH_1.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: BuildVersion::new(1, 4, 1, 0),
            cert_id: "cert-release".to_owned(),
            signature_intact: true,
            chain_intact: true,
        },
        day1 + 60,
    );
    assert!(verify_after_promote.verified);
    assert_eq!(
        verify_after_promote.trusted_rings,
        vec!["ring:canary", "ring:prod"]
    );

    // 3. Submit + promote v1.4.2 and v1.4.3 -> with LatestN(2), v1.4.1 retires after 7-day grace.
    let day2 = 20 * SECONDS_PER_DAY;
    let day3 = 30 * SECONDS_PER_DAY;
    for (ver, hash, ts, run) in [
        (
            BuildVersion::new(1, 4, 2, 0),
            ARTEFACT_HASH_2,
            day2,
            "run-2",
        ),
        (
            BuildVersion::new(1, 4, 3, 0),
            ARTEFACT_HASH_3,
            day3,
            "run-3",
        ),
    ] {
        store
            .submit_build_signature(
                tenant,
                SubmitBuildRequest {
                    auth: SubmitBuildAuth::Oidc {
                        provider_id: "ci-oidc".to_owned(),
                        token: tok_main(ts, run),
                        requested_profile: Some(CertProfile::Release),
                    },
                    product_name: "Acme Payroll".to_owned(),
                    version: ver,
                    artefacts: vec![ArtefactVersionResource {
                        name: "payroll.exe".to_owned(),
                        sha256: hash.to_owned(),
                        product_name: "Acme Payroll".to_owned(),
                        file_version: ver,
                    }],
                    inputs: vec![],
                    commit_sha: None,
                    transparency_log_hook: None,
                },
                ts,
            )
            .unwrap();
        store
            .promote_release(
                tenant,
                PromoteReleaseRequest {
                    product_name: "Acme Payroll".to_owned(),
                    version: ver,
                    target_ring: "ring:prod".to_owned(),
                    approval_ref: None,
                },
                "release-mgr",
                ts,
            )
            .unwrap();
    }

    // After 7-day grace (day 37), v1.4.1 is no longer trusted on ring:prod.
    let verify_retired = store.verify_artefact(
        tenant,
        &VerifyArtefactRequest {
            artefact_sha256: ARTEFACT_HASH_1.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: BuildVersion::new(1, 4, 1, 0),
            cert_id: "cert-release".to_owned(),
            signature_intact: true,
            chain_intact: true,
        },
        38 * SECONDS_PER_DAY,
    );
    assert!(verify_retired.trusted_rings.is_empty());

    // 4. Signing from a non-allowed branch fails and raises UnexpectedRepositoryOrBranch alert.
    let bad_branch_tok = oidc.sign_claims(&json!({
        "iss": "https://oidc.ci.example.test",
        "sub": "repo:acme-org/payroll:ref:refs/heads/rogue",
        "aud": "palisade-signing",
        "iat": day3,
        "exp": day3 + 300,
        "repository": "acme-org/payroll",
        "ref": "refs/heads/rogue",
        "workflow": "release-win",
        "environment": "release",
        "run_id": "run-bad"
    }));
    let err = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: bad_branch_tok,
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: BuildVersion::new(1, 4, 4, 0),
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_3.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: BuildVersion::new(1, 4, 4, 0),
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            day3 + 10,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        CiSigningError::Identity(CiIdentityError::RepositoryOrRefRejected { .. })
    ));

    // 5. Ring-dev submission cannot be promoted to ring:prod.
    let dev_tok = oidc.sign_claims(&json!({
        "iss": "https://oidc.ci.example.test",
        "sub": "repo:acme-org/payroll:ref:refs/heads/feat/pr-99",
        "aud": "palisade-signing",
        "iat": day3,
        "exp": day3 + 300,
        "repository": "acme-org/payroll",
        "ref": "refs/heads/feat/pr-99",
        "workflow": "pr-build"
    }));
    store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: dev_tok,
                    requested_profile: Some(CertProfile::RingDev),
                },
                product_name: "Acme Payroll".to_owned(),
                version: BuildVersion::new(0, 0, 99, 0),
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll-dev.exe".to_owned(),
                    sha256: DEV_ARTEFACT_HASH.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: BuildVersion::new(0, 0, 99, 0),
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            day3 + 20,
        )
        .unwrap();
    let dev_promo_err = store
        .promote_release(
            tenant,
            PromoteReleaseRequest {
                product_name: "Acme Payroll".to_owned(),
                version: BuildVersion::new(0, 0, 99, 0),
                target_ring: "ring:prod".to_owned(),
                approval_ref: None,
            },
            "dev-user",
            day3 + 25,
        )
        .unwrap_err();
    assert!(matches!(dev_promo_err, CiSigningError::Conflict(_)));

    // 6. Emergency revoke v1.4.2 blocks it immediately despite publisher allow.
    let rev = store
        .emergency_revoke(
            tenant,
            RevokeReleaseRequest {
                product_name: "Acme Payroll".to_owned(),
                target: RevocationTarget::Version {
                    version: BuildVersion::new(1, 4, 2, 0),
                },
                reason: "CVE emergency block".to_owned(),
            },
            day3 + 30,
        )
        .unwrap();
    assert_eq!(
        rev.policy_diffs[0].action,
        PolicyDiffAction::EmergencyRevoked
    );
    let verify_revoked = store.verify_artefact(
        tenant,
        &VerifyArtefactRequest {
            artefact_sha256: ARTEFACT_HASH_2.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: BuildVersion::new(1, 4, 2, 0),
            cert_id: "cert-release".to_owned(),
            signature_intact: true,
            chain_intact: true,
        },
        day3 + 35,
    );
    assert!(!verify_revoked.verified);
    assert!(verify_revoked.revoked);
    assert!(verify_revoked.trusted_rings.is_empty());

    // 7. Observability: device runs, unsigned blocks, and anomaly alerts (incl. volume spike).
    store
        .record_device_execution(
            tenant,
            "Acme Payroll",
            BuildVersion::new(1, 4, 3, 0),
            "dev-workstation-01",
            day3 + 40,
        )
        .unwrap();
    store.record_unsigned_block(
        tenant,
        UnsignedBlockEvent {
            product_name: "Acme Payroll".to_owned(),
            device_id: "dev-workstation-02".to_owned(),
            file_sha256: DEV_ARTEFACT_HASH.to_owned(),
            observed_at_unix_secs: day3 + 45,
        },
    );

    // Trigger a provenance mismatch alert + volume spike alert (threshold=3, within 1h of day3).
    let mismatch_err = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: tok_main(day3 + 50, "run-mismatch"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: BuildVersion::new(1, 4, 5, 0),
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_3.to_owned(),
                    product_name: "Wrong Product".to_owned(),
                    file_version: BuildVersion::new(1, 4, 5, 0),
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            day3 + 50,
        )
        .unwrap_err();
    assert!(matches!(mismatch_err, CiSigningError::Provenance(_)));

    // Submit 2 more jobs within the same hour (total 4 > threshold 3) to trigger SigningVolumeSpike.
    for (patch, run) in [(4u16, "run-spike-1"), (5u16, "run-spike-2")] {
        store
            .submit_build_signature(
                tenant,
                SubmitBuildRequest {
                    auth: SubmitBuildAuth::Oidc {
                        provider_id: "ci-oidc".to_owned(),
                        token: tok_main(day3 + 60, run),
                        requested_profile: Some(CertProfile::Release),
                    },
                    product_name: "Acme Payroll".to_owned(),
                    version: BuildVersion::new(1, 4, patch, 0),
                    artefacts: vec![ArtefactVersionResource {
                        name: "payroll.exe".to_owned(),
                        sha256: ARTEFACT_HASH_3.to_owned(),
                        product_name: "Acme Payroll".to_owned(),
                        file_version: BuildVersion::new(1, 4, patch, 0),
                    }],
                    inputs: vec![],
                    commit_sha: None,
                    transparency_log_hook: None,
                },
                day3 + 60,
            )
            .unwrap();
    }

    let summary = store.build_trust_summary(tenant, day3 + 100);
    assert_eq!(summary.products.len(), 1);
    assert_eq!(summary.products[0].product_name, "Acme Payroll");
    assert_eq!(summary.products[0].unsigned_blocks_count, 1);
    assert_eq!(
        summary.products[0].devices_per_version.get("1.4.3.0"),
        Some(&1)
    );
    assert_eq!(summary.total_revocations, 1);

    let alert_kinds: Vec<CiSigningAlertKind> = summary.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&CiSigningAlertKind::UnexpectedRepositoryOrBranch));
    assert!(alert_kinds.contains(&CiSigningAlertKind::ProvenanceMismatch));
    assert!(alert_kinds.contains(&CiSigningAlertKind::SigningVolumeSpike));
    assert!(alert_kinds.contains(&CiSigningAlertKind::EmergencyRevocationIssued));
}

async fn send_json(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

#[tokio::test]
async fn http_routes_full_ci_signing_workflow() {
    let state = MgmtState::for_tests();
    let user = state
        .auth
        .create_user(
            state.next_id(),
            state.root_tenant_id.to_string(),
            "ci-admin".to_owned(),
            "ci-admin@palisade.test".to_owned(),
            "CI Admin".to_owned(),
            "palisade-ci-admin-passphrase-123",
            true,
            false,
        )
        .unwrap();
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: user.id.clone(),
                role_id: "Super Admin".to_owned(),
                scope: RoleScope {
                    tenant_id: state.root_tenant_id.to_string(),
                    scope_kind: ScopeKind::TenantAndDescendants,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();

    let app = router(state.clone());

    // Login to get session + CSRF cookies.
    let login_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "ci-admin",
                        "password": "palisade-ci-admin-passphrase-123"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookies: Vec<String> = login_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    let cookie_hdr = cookies.join("; ");
    let login_bytes = axum::body::to_bytes(login_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let login_body: Value = serde_json::from_slice(&login_bytes).unwrap();
    let csrf = login_body["csrf_token"].as_str().unwrap().to_owned();

    let oidc = TestOidcIssuer::new("https://oidc.ci.example.test", "palisade-signing");

    // 1. Register OIDC provider.
    let (st, _) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/oidc-providers")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&oidc.provider("p1")).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Register claim mapping, signing cert, and trusted build source.
    let mapping = ClaimMappingRule {
        id: "m1".to_owned(),
        provider_id: "p1".to_owned(),
        cert_profile: CertProfile::Release,
        cert_id: "cert-release".to_owned(),
        target_ring: "ring:canary".to_owned(),
        allowed_repositories: vec!["acme-org/payroll".to_owned()],
        allowed_refs: vec!["refs/heads/main".to_owned()],
        allowed_workflows: vec![],
        allowed_environments: vec![],
        allowed_actors: vec![],
        require_run_id: false,
    };
    let (st, _) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/claim-mappings")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&mapping).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let cert = BuildSigningCert {
        cert_id: "cert-release".to_owned(),
        profile: CertProfile::Release,
        issuer_cn: "Palisade Internal Build CA".to_owned(),
        publisher_cn: "Palisade Release Signer".to_owned(),
        root_tbs_sha256: TEST_ROOT_TBS.to_owned(),
        leaf_thumbprint_sha256: None,
    };
    let (st, _) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/certs")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&cert).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let source = TrustedBuildSource {
        id: "src-1".to_owned(),
        cert_ids: vec!["cert-release".to_owned()],
        product_names: vec!["Acme Payroll".to_owned()],
        rings: vec![
            RingBinding {
                ring: "ring:canary".to_owned(),
                device_group_id: "grp-canary".to_owned(),
                dev_profile_only: false,
                allowed_cert_profiles: vec![CertProfile::Release],
            },
            RingBinding {
                ring: "ring:prod".to_owned(),
                device_group_id: "grp-prod".to_owned(),
                dev_profile_only: false,
                allowed_cert_profiles: vec![CertProfile::Release],
            },
        ],
        min_version_policy: MinVersionPolicy::LatestN(2),
        require_provenance: true,
        allowed_repositories: vec!["acme-org/payroll".to_owned()],
        grace_period_days: 7,
        dev_ttl_days: 7,
    };
    let (st, _) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/sources")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&source).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 3. Submit CI build via OIDC token.
    let now = state.now_secs();
    let token = oidc.sign_claims(&json!({
        "iss": "https://oidc.ci.example.test",
        "sub": "repo:acme-org/payroll:ref:refs/heads/main",
        "aud": "palisade-signing",
        "iat": now - 5,
        "exp": now + 300,
        "repository": "acme-org/payroll",
        "ref": "refs/heads/main",
        "workflow": "release",
        "sha": "abcd1234"
    }));
    let submit_req = SubmitBuildRequest {
        auth: SubmitBuildAuth::Oidc {
            provider_id: "p1".to_owned(),
            token,
            requested_profile: Some(CertProfile::Release),
        },
        product_name: "Acme Payroll".to_owned(),
        version: BuildVersion::new(2, 0, 0, 0),
        artefacts: vec![ArtefactVersionResource {
            name: "payroll.exe".to_owned(),
            sha256: ARTEFACT_HASH_1.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: BuildVersion::new(2, 0, 0, 0),
        }],
        inputs: vec![],
        commit_sha: None,
        transparency_log_hook: None,
    };
    let (st, sub_body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&submit_req).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sub_body}");

    // 4. Verify artefact, list releases, promote, revoke, and check summary/alerts.
    let verify_req = VerifyArtefactRequest {
        artefact_sha256: ARTEFACT_HASH_1.to_owned(),
        product_name: "Acme Payroll".to_owned(),
        file_version: BuildVersion::new(2, 0, 0, 0),
        cert_id: "cert-release".to_owned(),
        signature_intact: true,
        chain_intact: true,
    };
    let (st, ver_body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/verify")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&verify_req).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_body["verified"], json!(true));

    let (st, rel_body) = send_json(
        &app,
        Request::get("/api/v1/ci-signing/releases?product=Acme%20Payroll")
            .header(header::COOKIE, &cookie_hdr)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rel_body["items"].as_array().unwrap().len(), 1);

    let (st, promo_body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/releases/promote")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "product_name": "Acme Payroll",
                    "version": "2.0.0.0",
                    "target_ring": "ring:prod"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{promo_body}");

    let (st, rev_body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/releases/revoke")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "product_name": "Acme Payroll",
                    "target": { "kind": "version", "version": "2.0.0.0" },
                    "reason": "Emergency rollback"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{rev_body}");

    let (st, sum_body) = send_json(
        &app,
        Request::get("/api/v1/ci-signing/summary")
            .header(header::COOKIE, &cookie_hdr)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sum_body["total_signing_jobs"], json!(1));
    assert_eq!(sum_body["total_revocations"], json!(1));

    let (st, alert_body) = send_json(
        &app,
        Request::get("/api/v1/ci-signing/alerts")
            .header(header::COOKIE, &cookie_hdr)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alert_body["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn fallback_token_bypass_rejected_and_verified_server_token_enforced() {
    use crate::api_auth::NewPersonalToken;
    use crate::token::CreateTokenRequest;
    use palisade_proto::events::{TenantId, Timestamp};

    let state = MgmtState::for_tests();
    let tenant_id = state.root_tenant_id.to_string();
    let user = state
        .auth
        .create_user(
            state.next_id(),
            tenant_id.clone(),
            "ci-admin".to_owned(),
            "ci-admin@palisade.test".to_owned(),
            "CI Admin".to_owned(),
            "palisade-ci-admin-passphrase-123",
            true,
            false,
        )
        .unwrap();
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: user.id.clone(),
                role_id: "Super Admin".to_owned(),
                scope: RoleScope {
                    tenant_id: tenant_id.clone(),
                    scope_kind: ScopeKind::TenantAndDescendants,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();

    let oidc = TestOidcIssuer::new("https://oidc.ci.example.test", "palisade-signing");
    setup_tenant_store(&state.ci_signing, &tenant_id, &oidc);
    let app = router(state.clone());

    // Log in with session cookie.
    let login_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "ci-admin",
                        "password": "palisade-ci-admin-passphrase-123"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookies: Vec<String> = login_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    let cookie_hdr = cookies.join("; ");
    let login_bytes = axum::body::to_bytes(login_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let login_body: Value = serde_json::from_slice(&login_bytes).unwrap();
    let csrf = login_body["csrf_token"].as_str().unwrap().to_owned();

    let now = state.now_secs();
    let build_fallback_body = |version: BuildVersion, cert_id: &str, ring: &str, hash: &str| {
        SubmitBuildRequest {
            auth: SubmitBuildAuth::FallbackToken(Box::new(FallbackTokenSpec {
                // Caller attempts to forge token claims in the JSON body.
                token_id: "forged-token-id".to_owned(),
                scopes: vec![REQUIRED_FALLBACK_SCOPE.to_owned()],
                issued_at_secs: now - 10,
                expires_at_secs: now + 3600,
                repository: "acme-org/payroll".to_owned(),
                git_ref: "refs/heads/main".to_owned(),
                cert_profile: CertProfile::Release,
                cert_id: cert_id.to_owned(),
                target_ring: ring.to_owned(),
                actor: Some("forged-actor".to_owned()),
                workflow: Some("release-legacy".to_owned()),
                run_id: Some("run-fallback-1".to_owned()),
                commit_sha: Some("deadbeef".to_owned()),
            })),
            product_name: "Acme Payroll".to_owned(),
            version,
            artefacts: vec![ArtefactVersionResource {
                name: "payroll.exe".to_owned(),
                sha256: hash.to_owned(),
                product_name: "Acme Payroll".to_owned(),
                file_version: version,
            }],
            inputs: vec![],
            commit_sha: None,
            transparency_log_hook: None,
        }
    };

    // 1. Cookie session trying to self-declare FallbackToken targeting ring:prod -> 401.
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 0, 0),
                    "cert-release",
                    "ring:prod",
                    ARTEFACT_HASH_1,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 2. Bearer token with only policy.edit_draft (no signing:submit scope) -> 401.
    let now_ts = state.clock.now();
    let edit_only_tok = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec!["policy.edit_draft".to_owned()],
                description: "edit only".to_owned(),
                created_by: "dev-user".to_owned(),
                expires_at: Timestamp::from_unix_micros(now_ts.unix_micros() + 3600 * 1_000_000),
            },
            now_ts,
        )
        .unwrap();
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", edit_only_tok.token.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 0, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_1,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 3. Bearer token with signing:submit scope but > 24h TTL (48h) -> 401
    //    even though the JSON body lied about a 1h TTL!
    let long_ttl_tok = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec![
                    "policy.edit_draft".to_owned(),
                    REQUIRED_FALLBACK_SCOPE.to_owned(),
                ],
                description: "long ttl".to_owned(),
                created_by: "legacy-ci".to_owned(),
                expires_at: Timestamp::from_unix_micros(
                    now_ts.unix_micros() + 48 * 3600 * 1_000_000,
                ),
            },
            now_ts,
        )
        .unwrap();
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", long_ttl_tok.token.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 0, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_1,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 4. Verified short-lived (<= 24h) signing:submit token CANNOT bypass claim mappings
    //    to target ring:prod or an unregistered cert_id -> 403.
    let valid_fallback_tok = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec![
                    "policy.edit_draft".to_owned(),
                    REQUIRED_FALLBACK_SCOPE.to_owned(),
                ],
                description: "valid fallback ci".to_owned(),
                created_by: "legacy-ci".to_owned(),
                expires_at: Timestamp::from_unix_micros(now_ts.unix_micros() + 3600 * 1_000_000),
            },
            now_ts,
        )
        .unwrap();
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", valid_fallback_tok.token.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 0, 0),
                    "cert-release",
                    "ring:prod",
                    ARTEFACT_HASH_1,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", valid_fallback_tok.token.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 0, 0),
                    "cert-does-not-exist",
                    "ring:canary",
                    ARTEFACT_HASH_1,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // 5. Verified short-lived signing:submit token matching claim mapping & cert succeeds,
    //    and records the SERVER-VERIFIED token_id & actor (ignoring forged body claims).
    let (st, ok_body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", valid_fallback_tok.token.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 1, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_1,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ok_body}");
    assert_eq!(
        ok_body["provenance"]["statement"]["builder_id"],
        json!(format!(
            "urn:palisade:ci-token:{}",
            valid_fallback_tok.summary.id
        ))
    );
    assert_eq!(
        ok_body["provenance"]["statement"]["actor"],
        json!("legacy-ci")
    );

    // 6. api_auth PAT: without deploy.execute -> 401; with deploy.execute & 1d TTL -> 201;
    //    with deploy.execute & 2d TTL -> 401.
    let (_, pat_no_deploy) = state
        .api_auth
        .create_pat(
            &user.id,
            &tenant_id,
            NewPersonalToken {
                name: "ci-edit-only".to_owned(),
                scopes: vec!["policy.edit_draft".to_owned()],
                expires_in_days: Some(1),
                inactivity_expiry_days: Some(0),
                allowed_cidrs: vec![],
            },
            now,
        )
        .unwrap();
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", pat_no_deploy.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 2, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_2,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    let (pat_ok_rec, pat_ok) = state
        .api_auth
        .create_pat(
            &user.id,
            &tenant_id,
            NewPersonalToken {
                name: "ci-fallback-1d".to_owned(),
                scopes: vec!["policy.edit_draft".to_owned(), "deploy.execute".to_owned()],
                expires_in_days: Some(1),
                inactivity_expiry_days: Some(0),
                allowed_cidrs: vec![],
            },
            now,
        )
        .unwrap();
    let (st, ok_pat_body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(header::AUTHORIZATION, format!("Bearer {}", pat_ok.expose()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 2, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_2,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ok_pat_body}");
    assert_eq!(
        ok_pat_body["provenance"]["statement"]["builder_id"],
        json!(format!("urn:palisade:ci-token:{}", pat_ok_rec.id))
    );

    let (_, pat_2d) = state
        .api_auth
        .create_pat(
            &user.id,
            &tenant_id,
            NewPersonalToken {
                name: "ci-fallback-2d".to_owned(),
                scopes: vec!["policy.edit_draft".to_owned(), "deploy.execute".to_owned()],
                expires_in_days: Some(2),
                inactivity_expiry_days: Some(0),
                allowed_cidrs: vec![],
            },
            now,
        )
        .unwrap();
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(header::AUTHORIZATION, format!("Bearer {}", pat_2d.expose()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 3, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_3,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 7. PAT `pat.name` MUST NOT spoof `allowed_actors` (actor is bound to user's username),
    //    and `require_run_id: true` MUST be enforced for fallback tokens.
    assert_eq!(
        ok_pat_body["provenance"]["statement"]["actor"],
        json!("ci-admin")
    );
    // Fallback token missing run_id when map-release-main has require_run_id: true -> 403.
    let mut no_run_id_req = build_fallback_body(
        BuildVersion::new(3, 0, 4, 0),
        "cert-release",
        "ring:canary",
        ARTEFACT_HASH_3,
    );
    if let SubmitBuildAuth::FallbackToken(ref mut spec) = no_run_id_req.auth {
        spec.run_id = None;
    }
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(header::AUTHORIZATION, format!("Bearer {}", pat_ok.expose()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&no_run_id_req).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Add an actor-restricted claim mapping (`*release-bot*`) and verify a PAT named
    // "release-bot" owned by `ci-admin` CANNOT match it.
    state
        .ci_signing
        .upsert_claim_mapping(
            &tenant_id,
            ClaimMappingRule {
                id: "map-actor-only".to_owned(),
                provider_id: "ci-oidc".to_owned(),
                cert_profile: CertProfile::Release,
                cert_id: "cert-release".to_owned(),
                target_ring: "ring:canary".to_owned(),
                allowed_repositories: vec!["acme-org/actor-gated".to_owned()],
                allowed_refs: vec!["refs/heads/main".to_owned()],
                allowed_workflows: vec![],
                allowed_environments: vec![],
                allowed_actors: vec!["*release-bot*".to_owned()],
                require_run_id: true,
            },
        )
        .unwrap();
    let (_, spoof_name_pat) = state
        .api_auth
        .create_pat(
            &user.id,
            &tenant_id,
            NewPersonalToken {
                name: "release-bot".to_owned(),
                scopes: vec!["policy.edit_draft".to_owned(), "deploy.execute".to_owned()],
                expires_in_days: Some(1),
                inactivity_expiry_days: Some(0),
                allowed_cidrs: vec![],
            },
            now,
        )
        .unwrap();
    let mut actor_req = build_fallback_body(
        BuildVersion::new(3, 0, 5, 0),
        "cert-release",
        "ring:canary",
        ARTEFACT_HASH_3,
    );
    if let SubmitBuildAuth::FallbackToken(ref mut spec) = actor_req.auth {
        spec.repository = "acme-org/actor-gated".to_owned();
    }
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", spoof_name_pat.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&actor_req).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // 8. Rotated ApiClient secret uses `min(secret.expires_at, client.expires_at)`:
    //    a 1-day client rotated with a 2-day overlap still has effective expiry <= 24h (201).
    let (client, client_secret_1, _) = state
        .api_auth
        .create_client(
            &tenant_id,
            true,
            crate::api_auth::NewApiClient {
                name: "ci-client-1d".to_owned(),
                description: "short-lived CI client".to_owned(),
                owner_user_id: Some(user.id.clone()),
                contact: "ci@palisade.test".to_owned(),
                aup_accepted: true,
                bindings: vec![crate::api_auth::CredentialBinding {
                    tenant_id: tenant_id.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    role: None,
                    scopes: vec!["policy.edit_draft".to_owned(), "deploy.execute".to_owned()],
                }],
                expires_in_days: Some(1),
                inactivity_expiry_days: Some(0),
                allowed_cidrs: vec![],
                cert_thumbprint: None,
                token_ttl_secs: None,
            },
            &user.id,
            now,
        )
        .unwrap();
    // Rotate with a 2-day overlap so `secret.expires_at > client.expires_at`.
    state
        .api_auth
        .rotate_secret(&client.id, Some(2 * 86_400), now)
        .unwrap();
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/ci-signing/submit")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", client_secret_1.expose()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&build_fallback_body(
                    BuildVersion::new(3, 0, 6, 0),
                    "cert-release",
                    "ring:canary",
                    ARTEFACT_HASH_3,
                ))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}

#[test]
fn release_key_collision_prevents_ring_dev_and_post_promotion_poisoning() {
    let oidc = TestOidcIssuer::new("https://oidc.ci.example.test", "palisade-signing");
    let store = CiSigningStore::default();
    let tenant = "tenant-collision";
    setup_tenant_store(&store, tenant, &oidc);
    // Register a second release cert & claim mapping to test cert_id collision.
    store
        .upsert_signing_cert(
            tenant,
            BuildSigningCert {
                cert_id: "cert-release-alt".to_owned(),
                profile: CertProfile::Release,
                issuer_cn: "Palisade Internal Build CA".to_owned(),
                publisher_cn: "Palisade Alt Release Signer".to_owned(),
                root_tbs_sha256: TEST_ROOT_TBS.to_owned(),
                leaf_thumbprint_sha256: None,
            },
        )
        .unwrap();
    store
        .upsert_claim_mapping(
            tenant,
            ClaimMappingRule {
                id: "map-release-alt".to_owned(),
                provider_id: "ci-oidc".to_owned(),
                cert_profile: CertProfile::Release,
                cert_id: "cert-release-alt".to_owned(),
                target_ring: "ring:canary".to_owned(),
                allowed_repositories: vec!["acme-org/payroll".to_owned()],
                allowed_refs: vec!["refs/heads/alt-release".to_owned()],
                allowed_workflows: vec!["release-*".to_owned()],
                allowed_environments: vec!["release".to_owned()],
                allowed_actors: vec![],
                require_run_id: true,
            },
        )
        .unwrap();

    let now = 10 * SECONDS_PER_DAY;
    let ver = BuildVersion::new(4, 1, 0, 0);
    let make_tok = |git_ref: &str, wf: &str, env: Option<&str>, run_id: &str| {
        let mut claims = json!({
            "iss": "https://oidc.ci.example.test",
            "sub": format!("repo:acme-org/payroll:ref:{git_ref}"),
            "aud": "palisade-signing",
            "iat": now - 5,
            "exp": now + 300,
            "repository": "acme-org/payroll",
            "ref": git_ref,
            "workflow": wf,
            "run_id": run_id,
        });
        if let Some(e) = env {
            claims["environment"] = json!(e);
        }
        oidc.sign_claims(&claims)
    };

    // 1. Submit initial release build on ring:canary.
    store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok("refs/heads/main", "release-win", Some("release"), "run-1"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver,
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_1.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now,
        )
        .unwrap();

    // 2. Same product@version with ring-dev cert profile MUST fail with Conflict!
    let dev_err = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok("refs/heads/feat/evil", "pr-build", None, "run-dev"),
                    requested_profile: Some(CertProfile::RingDev),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver,
                artefacts: vec![ArtefactVersionResource {
                    name: "evil-dev.exe".to_owned(),
                    sha256: DEV_ARTEFACT_HASH.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 5,
        )
        .unwrap_err();
    assert!(matches!(dev_err, CiSigningError::Conflict(_)), "{dev_err}");

    // 3. Same product@version with different cert_id MUST fail with Conflict!
    let alt_cert_err = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok(
                        "refs/heads/alt-release",
                        "release-alt",
                        Some("release"),
                        "run-alt",
                    ),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver,
                artefacts: vec![ArtefactVersionResource {
                    name: "alt.exe".to_owned(),
                    sha256: ARTEFACT_HASH_2.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 6,
        )
        .unwrap_err();
    assert!(
        matches!(alt_cert_err, CiSigningError::Conflict(_)),
        "{alt_cert_err}"
    );

    // 4. Same cert_profile + cert_id on the SAME unpromoted ring:canary succeeds (multi-artefact build).
    let second_art = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok("refs/heads/main", "release-win", Some("release"), "run-2"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver,
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll-helper.dll".to_owned(),
                    sha256: ARTEFACT_HASH_2.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 7,
        )
        .unwrap();
    assert_eq!(second_art.release.artefact_hashes.len(), 2);

    // 5. Promote to ring:prod, then any new submission to ring:canary MUST fail with Conflict!
    store
        .promote_release(
            tenant,
            PromoteReleaseRequest {
                product_name: "Acme Payroll".to_owned(),
                version: ver,
                target_ring: "ring:prod".to_owned(),
                approval_ref: Some("CHG-410".to_owned()),
            },
            "release-mgr",
            now + 10,
        )
        .unwrap();

    let post_promo_err = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok("refs/heads/main", "release-win", Some("release"), "run-3"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver,
                artefacts: vec![ArtefactVersionResource {
                    name: "injected.exe".to_owned(),
                    sha256: ARTEFACT_HASH_3.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 15,
        )
        .unwrap_err();
    assert!(
        matches!(post_promo_err, CiSigningError::Conflict(_)),
        "{post_promo_err}"
    );

    // Verify no poisoned hash ever entered the release record.
    let releases = store.list_releases(tenant, Some("Acme Payroll"));
    assert_eq!(releases.len(), 1);
    assert_eq!(
        releases[0].artefact_hashes,
        vec![ARTEFACT_HASH_1.to_owned(), ARTEFACT_HASH_2.to_owned()]
    );
    assert_eq!(releases[0].cert_profile, CertProfile::Release);
    assert_eq!(releases[0].cert_id, "cert-release");

    // 6. Cross-repository collision under a wildcard `acme-org/*` mapping sharing cert/ring
    //    MUST fail with Conflict, and case-variant target_ring MUST NOT create duplicate ring keys.
    let ver_wild = BuildVersion::new(4, 2, 0, 0);
    store
        .upsert_claim_mapping(
            tenant,
            ClaimMappingRule {
                id: "map-wild-upper-ring".to_owned(),
                provider_id: "ci-oidc".to_owned(),
                cert_profile: CertProfile::Release,
                cert_id: "cert-release".to_owned(),
                target_ring: "RING:CANARY".to_owned(),
                allowed_repositories: vec!["acme-org/*".to_owned()],
                allowed_refs: vec!["refs/heads/case-test".to_owned()],
                allowed_workflows: vec![],
                allowed_environments: vec![],
                allowed_actors: vec![],
                require_run_id: false,
            },
        )
        .unwrap();
    let make_repo_tok = |repo: &str, git_ref: &str| {
        oidc.sign_claims(&json!({
            "iss": "https://oidc.ci.example.test",
            "sub": format!("repo:{repo}:ref:{git_ref}"),
            "aud": "palisade-signing",
            "iat": now - 5,
            "exp": now + 300,
            "repository": repo,
            "ref": git_ref,
            "workflow": "release-win",
            "environment": "release",
            "run_id": "run-wild",
        }))
    };
    store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_repo_tok("acme-org/payroll", "refs/heads/main"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver_wild,
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_1.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver_wild,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 20,
        )
        .unwrap();
    // Different repository sharing cert-release & ring:canary -> Conflict!
    let cross_repo_err = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_repo_tok("acme-org/other-repo", "refs/heads/case-test"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver_wild,
                artefacts: vec![ArtefactVersionResource {
                    name: "evil.exe".to_owned(),
                    sha256: DEV_ARTEFACT_HASH.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver_wild,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 21,
        )
        .unwrap_err();
    assert!(
        matches!(cross_repo_err, CiSigningError::Conflict(_)),
        "{cross_repo_err}"
    );
    // Same repo + cert with uppercase `RING:CANARY` reuses existing canonical `ring:canary` key.
    let case_ok = store
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_repo_tok("acme-org/payroll", "refs/heads/case-test"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver_wild,
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll-extra.dll".to_owned(),
                    sha256: ARTEFACT_HASH_2.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver_wild,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 22,
        )
        .unwrap();
    assert_eq!(case_ok.release.rings.len(), 1);
    assert!(case_ok.release.rings.contains_key("ring:canary"));
}

#[test]
fn provenance_signer_persists_across_restart_and_migrates_legacy_state() {
    use crate::mgmt::tracked::RowChange;

    let oidc = TestOidcIssuer::new("https://oidc.ci.example.test", "palisade-signing");
    let store1 = CiSigningStore::default();
    let tenant = "tenant-restart";
    setup_tenant_store(&store1, tenant, &oidc);

    let now = 20 * SECONDS_PER_DAY;
    let ver1 = BuildVersion::new(5, 0, 0, 0);
    let make_tok = |run_id: &str| {
        oidc.sign_claims(&json!({
            "iss": "https://oidc.ci.example.test",
            "sub": "repo:acme-org/payroll:ref:refs/heads/main",
            "aud": "palisade-signing",
            "iat": now - 5,
            "exp": now + 300,
            "repository": "acme-org/payroll",
            "ref": "refs/heads/main",
            "workflow": "release-win",
            "environment": "release",
            "run_id": run_id,
        }))
    };

    store1
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok("run-1"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver1,
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_1.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver1,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now,
        )
        .unwrap();

    // 1. Export parts from store1 and confirm signer key part is encrypted (readable == false).
    let parts1 = store1.parts();
    assert_eq!(parts1.len(), 2);
    let key_part = parts1
        .iter()
        .find(|p| p.kind == "ci_signing_provenance_key")
        .expect("provenance key part exists");
    assert!(
        !key_part.readable,
        "provenance signing key must be encrypted"
    );

    let exported: Vec<(&str, Vec<RowChange>)> = parts1
        .iter()
        .map(|p| {
            let rows = p
                .objects
                .export()
                .unwrap()
                .1
                .into_iter()
                .map(|r| (r.key, Some(r.body)))
                .collect();
            (p.kind, rows)
        })
        .collect();

    // 2. Simulate full server restart into store2 -> provenance remains verifiable!
    let store2 = CiSigningStore::default();
    assert_ne!(store2.provenance_key_id(), store1.provenance_key_id());
    for (kind, rows) in &exported {
        let target = store2
            .parts()
            .into_iter()
            .find(|p| p.kind == *kind)
            .unwrap();
        target.objects.replace(rows.clone()).unwrap();
    }
    assert_eq!(store2.provenance_key_id(), store1.provenance_key_id());
    let report = store2.verify_artefact(
        tenant,
        &VerifyArtefactRequest {
            artefact_sha256: ARTEFACT_HASH_1.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: ver1,
            cert_id: "cert-release".to_owned(),
            signature_intact: true,
            chain_intact: true,
        },
        now + 60,
    );
    assert!(report.verified, "{report:?}");
    assert!(report.provenance_valid, "{report:?}");

    // 3. Backward-compatible upgrade: old DB has tenant data but NO provenance key row yet.
    let store3 = CiSigningStore::default();
    let tenant_rows = exported
        .iter()
        .find(|(k, _)| *k == "ci_signing")
        .unwrap()
        .1
        .clone();
    store3
        .parts()
        .into_iter()
        .find(|p| p.kind == "ci_signing")
        .unwrap()
        .objects
        .replace(tenant_rows)
        .unwrap();
    store3
        .parts()
        .into_iter()
        .find(|p| p.kind == "ci_signing_provenance_key")
        .unwrap()
        .objects
        .replace(Vec::new())
        .unwrap();
    let before_changes = store3
        .parts()
        .into_iter()
        .find(|p| p.kind == "ci_signing_provenance_key")
        .unwrap()
        .objects
        .changes();
    assert_eq!(before_changes, 0);

    let ver2 = BuildVersion::new(5, 1, 0, 0);
    store3
        .submit_build_signature(
            tenant,
            SubmitBuildRequest {
                auth: SubmitBuildAuth::Oidc {
                    provider_id: "ci-oidc".to_owned(),
                    token: make_tok("run-2"),
                    requested_profile: Some(CertProfile::Release),
                },
                product_name: "Acme Payroll".to_owned(),
                version: ver2,
                artefacts: vec![ArtefactVersionResource {
                    name: "payroll.exe".to_owned(),
                    sha256: ARTEFACT_HASH_2.to_owned(),
                    product_name: "Acme Payroll".to_owned(),
                    file_version: ver2,
                }],
                inputs: vec![],
                commit_sha: None,
                transparency_log_hook: None,
            },
            now + 120,
        )
        .unwrap();
    let after_changes = store3
        .parts()
        .into_iter()
        .find(|p| p.kind == "ci_signing_provenance_key")
        .unwrap()
        .objects
        .changes();
    assert!(
        after_changes > before_changes,
        "legacy startup should generate and mark new provenance signer dirty for persistence"
    );

    // Export store3 and load into store4 -> ver2 provenance verifies after restart!
    let store4 = CiSigningStore::default();
    for p in store3.parts() {
        let rows: Vec<RowChange> = p
            .objects
            .export()
            .unwrap()
            .1
            .into_iter()
            .map(|r| (r.key, Some(r.body)))
            .collect();
        store4
            .parts()
            .into_iter()
            .find(|t| t.kind == p.kind)
            .unwrap()
            .objects
            .replace(rows)
            .unwrap();
    }
    assert_eq!(store4.provenance_key_id(), store3.provenance_key_id());
    let report2 = store4.verify_artefact(
        tenant,
        &VerifyArtefactRequest {
            artefact_sha256: ARTEFACT_HASH_2.to_owned(),
            product_name: "Acme Payroll".to_owned(),
            file_version: ver2,
            cert_id: "cert-release".to_owned(),
            signature_intact: true,
            chain_intact: true,
        },
        now + 180,
    );
    assert!(report2.verified, "{report2:?}");
    assert!(report2.provenance_valid, "{report2:?}");
}
