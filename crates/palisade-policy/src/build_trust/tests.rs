//! Unit, deterministic emission, and property tests for `build_trust` (#167).

#![forbid(unsafe_code)]

use palisade_core::Guid;
use proptest::prelude::*;
use schemars::schema_for;

use crate::model::{Action, EnforcementOverride, Field, Match, Operator};
use crate::native::ci::ir::PolicyType;
use crate::native::ci::xml::validate_xml_ir;
use crate::ops::Version;

use super::model::{
    BuildSigningCert, BuildVersion, CertProfile, DEFAULT_DEV_TTL_DAYS, DEFAULT_GRACE_PERIOD_DAYS,
    DEV_RING_NAME, EmergencyRevocation, MinVersionPolicy, RevocationTarget, RingBinding,
    SECONDS_PER_DAY, SignedReleaseRecord, TrustedBuildSource, ValidationSeverity, has_errors,
    is_dev_ring_name, is_valid_sha256_hex,
};
use super::rules::{
    TrustCheckOutcome, compute_all_ring_floors, compute_ring_floor, emit_supplemental_xml,
    generate_emergency_revocation_rule, generate_ring_policy, generate_source_policies,
    is_artefact_trusted_on_ring,
};

const ROOT_TBS_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LEAF_TP_HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DEV_TBS_HEX: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const BAD_HASH_HEX: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn sample_certs() -> Vec<BuildSigningCert> {
    vec![
        BuildSigningCert {
            cert_id: "cert-release".to_owned(),
            profile: CertProfile::Release,
            issuer_cn: "Palisade Internal Build CA".to_owned(),
            publisher_cn: "Palisade Release Signer".to_owned(),
            root_tbs_sha256: ROOT_TBS_HEX.to_owned(),
            leaf_thumbprint_sha256: Some(LEAF_TP_HEX.to_owned()),
        },
        BuildSigningCert {
            cert_id: "cert-ring-test".to_owned(),
            profile: CertProfile::RingTest,
            issuer_cn: "Palisade Internal Build CA".to_owned(),
            publisher_cn: "Palisade Test Signer".to_owned(),
            root_tbs_sha256: ROOT_TBS_HEX.to_owned(),
            leaf_thumbprint_sha256: None,
        },
        BuildSigningCert {
            cert_id: "cert-ring-dev".to_owned(),
            profile: CertProfile::RingDev,
            issuer_cn: "Palisade Dev Ephemeral CA".to_owned(),
            publisher_cn: "Palisade Dev Ephemeral Signer".to_owned(),
            root_tbs_sha256: DEV_TBS_HEX.to_owned(),
            leaf_thumbprint_sha256: None,
        },
    ]
}

fn sample_source(policy: MinVersionPolicy) -> TrustedBuildSource {
    TrustedBuildSource {
        id: "corp-internal-apps".to_owned(),
        cert_ids: vec![
            "cert-release".to_owned(),
            "cert-ring-test".to_owned(),
            "cert-ring-dev".to_owned(),
        ],
        product_names: vec!["Acme Payroll".to_owned()],
        rings: vec![
            RingBinding {
                ring: "ring:canary".to_owned(),
                device_group_id: "grp-canary".to_owned(),
                dev_profile_only: false,
                allowed_cert_profiles: vec![CertProfile::Release, CertProfile::RingTest],
            },
            RingBinding {
                ring: "ring:prod".to_owned(),
                device_group_id: "grp-prod".to_owned(),
                dev_profile_only: false,
                allowed_cert_profiles: vec![CertProfile::Release],
            },
            RingBinding {
                ring: DEV_RING_NAME.to_owned(),
                device_group_id: "grp-dev-workstations".to_owned(),
                dev_profile_only: true,
                allowed_cert_profiles: vec![CertProfile::RingDev],
            },
        ],
        min_version_policy: policy,
        require_provenance: true,
        allowed_repositories: vec!["acme-org/payroll".to_owned()],
        grace_period_days: DEFAULT_GRACE_PERIOD_DAYS,
        dev_ttl_days: DEFAULT_DEV_TTL_DAYS,
    }
}

fn make_release(
    version: &str,
    ring: &str,
    cert_id: &str,
    cert_profile: CertProfile,
    day: i64,
) -> SignedReleaseRecord {
    SignedReleaseRecord {
        product_name: "Acme Payroll".to_owned(),
        version: BuildVersion::parse(version).unwrap(),
        ring: ring.to_owned(),
        cert_id: cert_id.to_owned(),
        cert_profile,
        repository: "acme-org/payroll".to_owned(),
        has_valid_provenance: true,
        signed_at_unix_secs: day * SECONDS_PER_DAY,
        promoted_at_unix_secs: day * SECONDS_PER_DAY,
        artefact_hashes: vec![BAD_HASH_HEX.to_owned()],
    }
}

#[test]
fn build_version_parsing_formatting_serde_and_schema() {
    let v = BuildVersion::parse("1.4.2").unwrap();
    assert_eq!(v, BuildVersion::new(1, 4, 2, 0));
    assert_eq!(v.to_string(), "1.4.2.0");
    assert_eq!(v.to_ops_version(), Version([1, 4, 2, 0]));
    assert_eq!(
        BuildVersion::from(Version([2, 0, 1, 9])),
        BuildVersion::new(2, 0, 1, 9)
    );
    assert_eq!(v.to_version_ex().major, 1);
    assert_eq!(v.to_version_ex().minor, 4);
    assert_eq!(v.to_version_ex().build, 2);
    assert_eq!(v.to_version_ex().revision, 0);

    let parsed: BuildVersion = "3.5.7.9".parse().unwrap();
    assert_eq!(parsed, BuildVersion::new(3, 5, 7, 9));
    assert!("not-a-version".parse::<BuildVersion>().is_err());

    let json = serde_json::to_string(&v).unwrap();
    assert_eq!(json, "\"1.4.2.0\"");
    let back: BuildVersion = serde_json::from_str(&json).unwrap();
    assert_eq!(back, v);
    assert!(serde_json::from_str::<BuildVersion>("\"1.2.bad\"").is_err());

    let schema = schema_for!(TrustedBuildSource);
    let rendered = serde_json::to_string(&schema).unwrap();
    assert!(rendered.contains("BuildVersion"));
}

#[test]
fn cert_profile_and_signing_cert_validation() {
    assert_eq!(CertProfile::Release.as_str(), "release");
    assert_eq!(CertProfile::RingTest.as_str(), "ring-test");
    assert_eq!(CertProfile::RingDev.as_str(), "ring-dev");
    assert!(!CertProfile::Release.is_dev_only());
    assert!(!CertProfile::RingTest.is_dev_only());
    assert!(CertProfile::RingDev.is_dev_only());
    assert!(is_dev_ring_name("ring-dev"));
    assert!(is_dev_ring_name("RING:DEV"));
    assert!(!is_dev_ring_name("ring:prod"));
    assert!(is_valid_sha256_hex(ROOT_TBS_HEX));
    assert!(!is_valid_sha256_hex("short"));

    for cert in sample_certs() {
        assert!(!has_errors(&cert.validate()));
    }

    let bad_cert = BuildSigningCert {
        cert_id: " ".to_owned(),
        profile: CertProfile::Release,
        issuer_cn: String::new(),
        publisher_cn: String::new(),
        root_tbs_sha256: "zz".to_owned(),
        leaf_thumbprint_sha256: Some("bad".to_owned()),
    };
    let issues = bad_cert.validate();
    assert!(has_errors(&issues));
    let codes: Vec<&str> = issues.iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"invalid_cert_id"));
    assert!(codes.contains(&"missing_issuer_cn"));
    assert!(codes.contains(&"missing_publisher_cn"));
    assert!(codes.contains(&"invalid_root_tbs_sha256"));
    assert!(codes.contains(&"invalid_leaf_thumbprint"));
}

#[test]
fn trusted_build_source_validation_and_defaults() {
    let valid = sample_source(MinVersionPolicy::LatestN(2));
    assert!(valid.validate().is_empty());
    assert!(valid.find_ring("RING:PROD").is_some());
    assert!(valid.find_ring("ring:missing").is_none());
    assert!(valid.allows_repository("ACME-ORG/PAYROLL"));
    assert!(!valid.allows_repository("other-org/app"));

    // Verify serde defaults apply when optional fields are omitted.
    let minimal_json = serde_json::json!({
        "id": "src-defaults",
        "cert_ids": ["c1"],
        "product_names": ["App"],
        "rings": [{
            "ring": "ring:prod",
            "device_group_id": "g1",
            "allowed_cert_profiles": ["release"]
        }]
    });
    let deserialised: TrustedBuildSource = serde_json::from_value(minimal_json).unwrap();
    assert_eq!(deserialised.grace_period_days, DEFAULT_GRACE_PERIOD_DAYS);
    assert_eq!(deserialised.dev_ttl_days, DEFAULT_DEV_TTL_DAYS);
    assert_eq!(
        deserialised.min_version_policy,
        MinVersionPolicy::LatestOnly
    );
    assert!(deserialised.allows_repository("any/repo"));
    let issues = deserialised.validate();
    assert!(!has_errors(&issues));
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].severity, ValidationSeverity::Warning);
    assert_eq!(issues[0].code, "unrestricted_repositories");

    // Trigger every rejecting validation branch.
    let broken = TrustedBuildSource {
        id: String::new(),
        cert_ids: vec![],
        product_names: vec![" ".to_owned(), "App".to_owned(), "app".to_owned()],
        rings: vec![],
        min_version_policy: MinVersionPolicy::LatestN(0),
        require_provenance: true,
        allowed_repositories: vec!["badslug".to_owned(), "a/b/c".to_owned()],
        grace_period_days: 7,
        dev_ttl_days: 0,
    };
    let issues = broken.validate();
    let codes: Vec<&str> = issues.iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"invalid_source_id"));
    assert!(codes.contains(&"missing_cert_ids"));
    assert!(codes.contains(&"empty_product_names_entry"));
    assert!(codes.contains(&"duplicate_product_names_entry"));
    assert!(codes.contains(&"missing_rings"));
    assert!(codes.contains(&"invalid_latest_n"));
    assert!(codes.contains(&"invalid_dev_ttl"));
    assert!(codes.contains(&"invalid_repository"));

    // Ring-level validation including strict ring-dev isolation.
    let mut bad_rings = sample_source(MinVersionPolicy::LatestN(2));
    bad_rings.rings = vec![
        RingBinding {
            ring: String::new(),
            device_group_id: String::new(),
            dev_profile_only: false,
            allowed_cert_profiles: vec![],
        },
        RingBinding {
            ring: "ring:prod".to_owned(),
            device_group_id: "g1".to_owned(),
            dev_profile_only: false,
            allowed_cert_profiles: vec![CertProfile::RingDev],
        },
        RingBinding {
            ring: "ring:prod".to_owned(),
            device_group_id: "g2".to_owned(),
            dev_profile_only: false,
            allowed_cert_profiles: vec![CertProfile::Release],
        },
        RingBinding {
            ring: "ring-dev".to_owned(),
            device_group_id: "g3".to_owned(),
            dev_profile_only: false,
            allowed_cert_profiles: vec![CertProfile::Release],
        },
    ];
    let ring_issues = bad_rings.validate();
    let ring_codes: Vec<&str> = ring_issues.iter().map(|i| i.code.as_str()).collect();
    assert!(ring_codes.contains(&"empty_ring_name"));
    assert!(ring_codes.contains(&"empty_device_group"));
    assert!(ring_codes.contains(&"empty_cert_profiles"));
    assert!(ring_codes.contains(&"dev_cert_on_non_dev_ring"));
    assert!(ring_codes.contains(&"duplicate_ring"));
    assert!(ring_codes.contains(&"dev_ring_missing_isolation"));
}

#[test]
fn latest_n_2_retires_n_minus_2_after_grace_period() {
    let source = sample_source(MinVersionPolicy::LatestN(2));
    let prod_ring = source.find_ring("ring:prod").unwrap();
    let releases = vec![
        make_release(
            "1.4.1",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            1,
        ),
        make_release(
            "1.4.2",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            10,
        ),
        make_release(
            "1.4.3",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            20,
        ),
    ];

    // Day 23: within 7-day grace window of 1.4.3 promotion (day 20..27).
    let during_grace = compute_ring_floor(
        &source,
        prod_ring,
        "Acme Payroll",
        &releases,
        23 * SECONDS_PER_DAY,
    );
    assert_eq!(
        during_grace.active_min_version,
        Some(BuildVersion::new(1, 4, 1, 0))
    );
    assert_eq!(
        during_grace.target_min_version,
        Some(BuildVersion::new(1, 4, 2, 0))
    );
    assert_eq!(
        during_grace.grace_until_unix_secs,
        Some(27 * SECONDS_PER_DAY)
    );
    assert!(during_grace.retired_versions.is_empty());

    // Day 27: grace period elapsed; 1.4.1 is retired and active floor advances to 1.4.2.
    let after_grace = compute_ring_floor(
        &source,
        prod_ring,
        "Acme Payroll",
        &releases,
        27 * SECONDS_PER_DAY,
    );
    assert_eq!(
        after_grace.active_min_version,
        Some(BuildVersion::new(1, 4, 2, 0))
    );
    assert_eq!(
        after_grace.target_min_version,
        Some(BuildVersion::new(1, 4, 2, 0))
    );
    assert_eq!(after_grace.grace_until_unix_secs, None);
    assert_eq!(
        after_grace.retired_versions,
        vec![BuildVersion::new(1, 4, 1, 0)]
    );

    // 1.4.1 is now BelowFloor while 1.4.2 is Trusted.
    assert_eq!(
        is_artefact_trusted_on_ring(&after_grace, BuildVersion::new(1, 4, 1, 0), None, &[]),
        TrustCheckOutcome::BelowFloor {
            active_min_version: BuildVersion::new(1, 4, 2, 0)
        }
    );
    assert_eq!(
        is_artefact_trusted_on_ring(&after_grace, BuildVersion::new(1, 4, 2, 0), None, &[]),
        TrustCheckOutcome::Trusted {
            active_min_version: BuildVersion::new(1, 4, 2, 0)
        }
    );
}

#[test]
fn latest_only_and_any_at_or_above_and_dedup_and_multi_grace() {
    let source_latest = sample_source(MinVersionPolicy::LatestOnly);
    let prod = source_latest.find_ring("ring:prod").unwrap();

    // Empty ring returns NoActiveFloor.
    let empty_floor = compute_ring_floor(&source_latest, prod, "Acme Payroll", &[], 100);
    assert_eq!(empty_floor.active_min_version, None);
    assert_eq!(
        is_artefact_trusted_on_ring(&empty_floor, BuildVersion::new(1, 0, 0, 0), None, &[]),
        TrustCheckOutcome::NoActiveFloor
    );

    // Multiple rapid releases exercise multi-deadline grace max and duplicate version merging.
    let mut dup_later = make_release(
        "2.0.0",
        "ring:prod",
        "cert-release",
        CertProfile::Release,
        10,
    );
    dup_later.promoted_at_unix_secs = 12 * SECONDS_PER_DAY;
    dup_later.signed_at_unix_secs = 11 * SECONDS_PER_DAY;
    let releases = vec![
        make_release(
            "1.0.0",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            1,
        ),
        make_release(
            "2.0.0",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            10,
        ),
        dup_later,
        make_release(
            "3.0.0",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            14,
        ),
    ];
    let floor = compute_ring_floor(
        &source_latest,
        prod,
        "Acme Payroll",
        &releases,
        15 * SECONDS_PER_DAY,
    );
    assert_eq!(
        floor.target_min_version,
        Some(BuildVersion::new(3, 0, 0, 0))
    );
    assert_eq!(
        floor.active_min_version,
        Some(BuildVersion::new(1, 0, 0, 0))
    );
    assert_eq!(floor.grace_until_unix_secs, Some(21 * SECONDS_PER_DAY));

    // AnyAtOrAbove splits versions cleanly into trusted vs retired.
    let source_static = sample_source(MinVersionPolicy::AnyAtOrAbove(BuildVersion::new(
        2, 0, 0, 0,
    )));
    let prod_static = source_static.find_ring("ring:prod").unwrap();
    let static_floor = compute_ring_floor(
        &source_static,
        prod_static,
        "Acme Payroll",
        &releases,
        100 * SECONDS_PER_DAY,
    );
    assert_eq!(
        static_floor.active_min_version,
        Some(BuildVersion::new(2, 0, 0, 0))
    );
    assert_eq!(
        static_floor.trusted_versions,
        vec![BuildVersion::new(3, 0, 0, 0), BuildVersion::new(2, 0, 0, 0)]
    );
    assert_eq!(
        static_floor.retired_versions,
        vec![BuildVersion::new(1, 0, 0, 0)]
    );

    let all_floors = compute_all_ring_floors(&source_static, &releases, 100 * SECONDS_PER_DAY);
    assert_eq!(all_floors.len(), 3);
}

#[test]
fn ring_dev_isolation_ttl_expiry_and_eligibility_gates() {
    let source = sample_source(MinVersionPolicy::LatestOnly);
    let dev_ring = source.find_ring(DEV_RING_NAME).unwrap();
    let prod_ring = source.find_ring("ring:prod").unwrap();

    // Even if a misconfigured prod ring were passed directly, RingDev is rejected.
    let misconfigured_prod = RingBinding {
        ring: "ring:prod".to_owned(),
        device_group_id: "grp-prod".to_owned(),
        dev_profile_only: false,
        allowed_cert_profiles: vec![CertProfile::Release, CertProfile::RingDev],
    };

    let mut no_prov = make_release(
        "1.0.0",
        "ring:prod",
        "cert-release",
        CertProfile::Release,
        5,
    );
    no_prov.has_valid_provenance = false;

    let mut wrong_repo = make_release(
        "1.0.1",
        "ring:prod",
        "cert-release",
        CertProfile::Release,
        5,
    );
    wrong_repo.repository = "rogue-org/payroll".to_owned();

    let mut wrong_product = make_release(
        "1.0.2",
        "ring:prod",
        "cert-release",
        CertProfile::Release,
        5,
    );
    wrong_product.product_name = "Other App".to_owned();

    let wrong_cert = make_release(
        "1.0.3",
        "ring:prod",
        "unknown-cert",
        CertProfile::Release,
        5,
    );
    let wrong_profile = make_release(
        "1.0.4",
        "ring:prod",
        "cert-ring-test",
        CertProfile::RingTest,
        5,
    );
    let dev_on_prod = make_release(
        "9.9.9",
        "ring:prod",
        "cert-ring-dev",
        CertProfile::RingDev,
        5,
    );
    let dev_on_dev = make_release(
        "0.1.0",
        DEV_RING_NAME,
        "cert-ring-dev",
        CertProfile::RingDev,
        5,
    );

    let all_releases = vec![
        no_prov,
        wrong_repo,
        wrong_product,
        wrong_cert,
        wrong_profile,
        dev_on_prod,
        dev_on_dev,
    ];

    // Prod ring must reject every ineligible record including ring-dev.
    let prod_floor = compute_ring_floor(
        &source,
        prod_ring,
        "Acme Payroll",
        &all_releases,
        6 * SECONDS_PER_DAY,
    );
    assert_eq!(prod_floor.active_min_version, None);

    let mis_floor = compute_ring_floor(
        &source,
        &misconfigured_prod,
        "Acme Payroll",
        &all_releases,
        6 * SECONDS_PER_DAY,
    );
    assert_eq!(mis_floor.active_min_version, None);

    // Dev ring trusts the ephemeral dev build before dev_ttl (day 5 + 7 = day 12).
    let dev_active = compute_ring_floor(
        &source,
        dev_ring,
        "Acme Payroll",
        &all_releases,
        11 * SECONDS_PER_DAY,
    );
    assert_eq!(
        dev_active.active_min_version,
        Some(BuildVersion::new(0, 1, 0, 0))
    );
    assert_eq!(
        dev_active.dev_expires_at_unix_secs,
        Some(12 * SECONDS_PER_DAY)
    );

    // At day 12, ephemeral dev build has expired and floor drops to None.
    let dev_expired = compute_ring_floor(
        &source,
        dev_ring,
        "Acme Payroll",
        &all_releases,
        12 * SECONDS_PER_DAY,
    );
    assert_eq!(dev_expired.active_min_version, None);
    assert_eq!(dev_expired.dev_expires_at_unix_secs, None);
}

#[test]
fn emergency_revocations_validate_match_and_override_publisher_allow() {
    let hash_rev = EmergencyRevocation {
        id: "rev-hash-1".to_owned(),
        product_name: "Acme Payroll".to_owned(),
        target: RevocationTarget::Hash {
            sha256: BAD_HASH_HEX.to_owned(),
        },
        reason: "Compromised build artefact".to_owned(),
        revoked_at_unix_secs: 1_700_000_000,
    };
    let ver_rev = EmergencyRevocation {
        id: "rev-ver-1".to_owned(),
        product_name: "Acme Payroll".to_owned(),
        target: RevocationTarget::Version {
            version: BuildVersion::new(1, 4, 2, 0),
        },
        reason: "Critical vulnerability in 1.4.2".to_owned(),
        revoked_at_unix_secs: 1_700_000_000,
    };
    let range_rev = EmergencyRevocation {
        id: "rev-range-1".to_owned(),
        product_name: "Acme Payroll".to_owned(),
        target: RevocationTarget::VersionRange {
            min: BuildVersion::new(1, 2, 0, 0),
            max: BuildVersion::new(1, 3, 9, 0),
        },
        reason: "Vulnerable dependency range".to_owned(),
        revoked_at_unix_secs: 1_700_000_000,
    };

    for rev in [&hash_rev, &ver_rev, &range_rev] {
        assert!(!has_errors(&rev.validate()));
    }

    // Invalid revocation cases.
    let bad_hash_rev = EmergencyRevocation {
        id: String::new(),
        product_name: String::new(),
        target: RevocationTarget::Hash {
            sha256: "not-hex".to_owned(),
        },
        reason: String::new(),
        revoked_at_unix_secs: 0,
    };
    let bad_codes: Vec<String> = bad_hash_rev
        .validate()
        .into_iter()
        .map(|i| i.code)
        .collect();
    assert!(bad_codes.contains(&"invalid_revocation_id".to_owned()));
    assert!(bad_codes.contains(&"missing_product_name".to_owned()));
    assert!(bad_codes.contains(&"missing_reason".to_owned()));
    assert!(bad_codes.contains(&"invalid_revocation_hash".to_owned()));

    let inverted_range = EmergencyRevocation {
        id: "rev-bad-range".to_owned(),
        product_name: "Acme Payroll".to_owned(),
        target: RevocationTarget::VersionRange {
            min: BuildVersion::new(2, 0, 0, 0),
            max: BuildVersion::new(1, 0, 0, 0),
        },
        reason: "Inverted".to_owned(),
        revoked_at_unix_secs: 0,
    };
    assert_eq!(inverted_range.validate()[0].code, "inverted_version_range");

    // Matching semantics (including non-matching product name).
    assert!(!hash_rev.matches_artefact(
        "Other Product",
        BuildVersion::new(1, 4, 3, 0),
        Some(BAD_HASH_HEX)
    ));
    assert!(hash_rev.matches_artefact(
        "Acme Payroll",
        BuildVersion::new(1, 4, 3, 0),
        Some(BAD_HASH_HEX)
    ));
    assert!(ver_rev.matches_artefact("Acme Payroll", BuildVersion::new(1, 4, 2, 0), None));
    assert!(range_rev.matches_artefact("Acme Payroll", BuildVersion::new(1, 2, 5, 0), None));
    assert!(!range_rev.matches_artefact("Acme Payroll", BuildVersion::new(1, 4, 0, 0), None));

    // Deny-wins over an active publisher floor.
    let source = sample_source(MinVersionPolicy::LatestN(2));
    let prod = source.find_ring("ring:prod").unwrap();
    let releases = vec![
        make_release(
            "1.4.2",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            10,
        ),
        make_release(
            "1.4.3",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            15,
        ),
    ];
    let floor = compute_ring_floor(
        &source,
        prod,
        "Acme Payroll",
        &releases,
        16 * SECONDS_PER_DAY,
    );
    let outcome = is_artefact_trusted_on_ring(
        &floor,
        BuildVersion::new(1, 4, 2, 0),
        None,
        std::slice::from_ref(&ver_rev),
    );
    assert_eq!(
        outcome,
        TrustCheckOutcome::Revoked {
            revocation_id: "rev-ver-1".to_owned(),
            reason: "Critical vulnerability in 1.4.2".to_owned(),
        }
    );
    // Non-matching revocation leaves a newer version trusted.
    assert_eq!(
        is_artefact_trusted_on_ring(
            &floor,
            BuildVersion::new(1, 4, 3, 0),
            None,
            std::slice::from_ref(&ver_rev),
        ),
        TrustCheckOutcome::Trusted {
            active_min_version: BuildVersion::new(1, 4, 2, 0),
        }
    );

    // Generated deny rules have Action::Deny and EnforcementOverride::AlwaysEnforce.
    let r_hash = generate_emergency_revocation_rule(&hash_rev);
    let r_ver = generate_emergency_revocation_rule(&ver_rev);
    let r_range = generate_emergency_revocation_rule(&range_rev);
    for rule in [&r_hash, &r_ver, &r_range] {
        assert_eq!(rule.action, Action::deny());
        assert_eq!(
            rule.enforcement_override,
            EnforcementOverride::AlwaysEnforce
        );
    }
    assert!(matches!(r_hash.match_, Match::Criterion(ref c) if c.field == Field::HashSha256));
    assert!(matches!(r_ver.match_, Match::All(ref v) if v.len() == 2));
    assert!(matches!(r_range.match_, Match::All(ref v) if v.len() == 2));
}

#[test]
fn rule_and_supplemental_policy_generation_is_deterministic_and_xml_valid() {
    let mut source = sample_source(MinVersionPolicy::LatestN(2));
    // Also exercise long name truncation (> 128 chars).
    let long_product = format!("Acme {}", "X".repeat(140));
    source.product_names.push(long_product.clone());

    let certs = sample_certs();
    let mut long_rel = make_release(
        "1.0.0",
        "ring:prod",
        "cert-release",
        CertProfile::Release,
        10,
    );
    long_rel.product_name = long_product.clone();
    let releases = vec![
        make_release(
            "1.4.2",
            "ring:canary",
            "cert-release",
            CertProfile::Release,
            10,
        ),
        make_release(
            "1.4.2",
            "ring:prod",
            "cert-release",
            CertProfile::Release,
            12,
        ),
        make_release(
            "0.9.0",
            DEV_RING_NAME,
            "cert-ring-dev",
            CertProfile::RingDev,
            12,
        ),
        long_rel,
    ];
    let revocations = vec![
        EmergencyRevocation {
            id: "rev-1".to_owned(),
            product_name: "Acme Payroll".to_owned(),
            target: RevocationTarget::Hash {
                sha256: BAD_HASH_HEX.to_owned(),
            },
            reason: "Revoked hash".to_owned(),
            revoked_at_unix_secs: 12 * SECONDS_PER_DAY,
        },
        EmergencyRevocation {
            id: "rev-2".to_owned(),
            product_name: "Acme Payroll".to_owned(),
            target: RevocationTarget::Version {
                version: BuildVersion::new(1, 4, 1, 0),
            },
            reason: "Revoked version".to_owned(),
            revoked_at_unix_secs: 12 * SECONDS_PER_DAY,
        },
        EmergencyRevocation {
            id: "rev-3".to_owned(),
            product_name: "Acme Payroll".to_owned(),
            target: RevocationTarget::VersionRange {
                min: BuildVersion::new(1, 0, 0, 0),
                max: BuildVersion::new(1, 1, 0, 0),
            },
            reason: "Revoked range".to_owned(),
            revoked_at_unix_secs: 12 * SECONDS_PER_DAY,
        },
    ];
    let base_guid = Guid::from_v4_bytes([0x11; 16]);
    let now = 13 * SECONDS_PER_DAY;

    let generated =
        generate_source_policies(&source, &certs, &releases, &revocations, base_guid, now);
    assert_eq!(generated.len(), 6); // 2 products x 3 rings

    // Verify prod policy for Acme Payroll.
    let prod_bundle = generated
        .iter()
        .find(|g| g.product_name == "Acme Payroll" && g.ring == "ring:prod")
        .unwrap();
    assert_eq!(prod_bundle.palisade_allow_rules.len(), 1);
    assert_eq!(prod_bundle.palisade_deny_rules.len(), 3);
    assert_eq!(
        prod_bundle.supplemental_policy.policy_type,
        PolicyType::Supplemental
    );
    assert_eq!(prod_bundle.supplemental_policy.base_policy_id, base_guid);

    // Every generated supplemental policy must pass XML IR validation with zero errors and emit deterministic XML.
    for bundle in &generated {
        let issues = validate_xml_ir(&bundle.supplemental_policy);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == crate::native::ci::xml::ValidationSeverity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "XML errors for {} {}: {errors:?}",
            bundle.product_name,
            bundle.ring
        );
        let xml_a = emit_supplemental_xml(&bundle.supplemental_policy).unwrap();
        let xml_b = emit_supplemental_xml(&bundle.supplemental_policy).unwrap();
        assert_eq!(xml_a, xml_b);
        assert!(xml_a.contains("Supplemental Policy"));
    }

    // Verify dev-ring allow rule carries profile:dev tag and expires_at timestamp.
    let dev_bundle = generated
        .iter()
        .find(|g| g.product_name == "Acme Payroll" && g.ring == DEV_RING_NAME)
        .unwrap();
    assert_eq!(dev_bundle.palisade_allow_rules.len(), 1);
    let dev_rule = &dev_bundle.palisade_allow_rules[0];
    assert!(dev_rule.expires_at.is_some());
    if let Match::All(criteria) = &dev_rule.match_ {
        assert!(criteria.iter().any(|m| {
            matches!(
                m,
                Match::Criterion(c)
                    if c.field == Field::DeviceTags
                        && c.operator == Operator::MemberOf
                        && c.values == vec!["profile:dev".to_owned()]
            )
        }));
    } else {
        panic!("expected Match::All on dev allow rule");
    }

    // Verify long product rule name was safely truncated to <= 128 chars.
    let long_bundle = generated
        .iter()
        .find(|g| g.product_name == long_product && g.ring == "ring:prod")
        .unwrap();
    assert!(long_bundle.palisade_allow_rules[0].name.chars().count() <= 128);

    // Direct call with empty matching certs emits no FileAttrib or Signers.
    let prod_ring = source.find_ring("ring:prod").unwrap();
    let no_cert_bundle = generate_ring_policy(
        &source,
        prod_ring,
        "Acme Payroll",
        &[],
        &releases,
        &[],
        base_guid,
        now,
    );
    assert!(no_cert_bundle.palisade_allow_rules.is_empty());
    assert!(no_cert_bundle.supplemental_policy.signers.is_empty());
}

proptest! {
    #[test]
    fn prop_version_floor_invariants(
        raw_versions in proptest::collection::vec((1u16..20, 0u16..20, 0u16..50), 1..12),
        days in proptest::collection::vec(1i64..100, 1..12),
        keep in 1u16..=5,
        grace_days in 0u16..=14,
        t1 in 0i64..200,
        delta in 0i64..100,
    ) {
        let mut source = sample_source(MinVersionPolicy::LatestN(keep));
        source.grace_period_days = grace_days;
        let prod = source.find_ring("ring:prod").unwrap();

        let releases: Vec<SignedReleaseRecord> = raw_versions
            .iter()
            .enumerate()
            .map(|(idx, &(maj, min, build))| {
                let day = days[idx % days.len()];
                SignedReleaseRecord {
                    product_name: "Acme Payroll".to_owned(),
                    version: BuildVersion::new(maj, min, build, 0),
                    ring: "ring:prod".to_owned(),
                    cert_id: "cert-release".to_owned(),
                    cert_profile: CertProfile::Release,
                    repository: "acme-org/payroll".to_owned(),
                    has_valid_provenance: true,
                    signed_at_unix_secs: day * SECONDS_PER_DAY,
                    promoted_at_unix_secs: day * SECONDS_PER_DAY,
                    artefact_hashes: Vec::new(),
                }
            })
            .collect();

        let f1 = compute_ring_floor(&source, prod, "Acme Payroll", &releases, t1 * SECONDS_PER_DAY);
        let f2 = compute_ring_floor(&source, prod, "Acme Payroll", &releases, (t1 + delta) * SECONDS_PER_DAY);

        // Active floor never exceeds target floor.
        prop_assert!(f1.active_min_version <= f1.target_min_version);
        prop_assert!(f2.active_min_version <= f2.target_min_version);

        // Advancing time never lowers the active floor on a non-dev ring.
        prop_assert!(f1.active_min_version <= f2.active_min_version);

        // Every retired version is strictly below the active floor.
        if let Some(active) = f1.active_min_version {
            for r in &f1.retired_versions {
                prop_assert!(*r < active);
            }
            for t in &f1.trusted_versions {
                prop_assert!(*t >= active);
            }
        }

        // Far after all grace periods, active floor converges to target floor.
        let far_future = (200 + i64::from(grace_days) + 1) * SECONDS_PER_DAY;
        let f_final = compute_ring_floor(&source, prod, "Acme Payroll", &releases, far_future);
        prop_assert_eq!(f_final.active_min_version, f_final.target_min_version);
        prop_assert_eq!(f_final.grace_until_unix_secs, None);
    }
}
