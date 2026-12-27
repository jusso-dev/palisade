use std::net::IpAddr;

use palisade_core::Uuid7;
use serde_json::json;

use super::*;
use crate::bundle::compile::{Compiled, Source, compile};
use crate::bundle::format::{Body, SourceRevisions, Target, TargetScope};
use crate::bundle::{cbor, keys};
use crate::context::EvaluationContext;
use crate::engine::{Engine, EngineConfig};
use crate::evaluate::Subject;
use crate::facts::PathVariables;
use crate::library::{Catalogue, Library, Visibility};
use crate::model::{ObjectType, PolicyDocument, RuleId};
use crate::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, TRACE, facts, hash, rule_id, rule_set_id,
};

const NET: &str = "01936b2e-8c4a-7004-9f21-000000000001";

fn header() -> Header {
    let id = |n: u8| {
        let mut b = [0u8; 16];
        (b[6], b[8], b[15]) = (0x70, 0x80, n);
        Uuid7::from_bytes(b).unwrap()
    };
    Header::new(
        Target {
            tenant: id(1),
            scope: TargetScope::Group(id(2)),
        },
        3,
        1_764_201_600_000_000,
    )
}

fn policy() -> ValidatedPolicy {
    let mut doc: PolicyDocument = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::mixed(1)
                .rule(RuleBuilder::allow(1, hash('a')))
                .rule(RuleBuilder::deny(2, hash('b'))),
        )
        .build();
    doc.rule_sets[0].rules[0].scope = Some(
        serde_json::from_value(json!({"network": {"include": [{"network_set": {"id": NET}}]}}))
            .unwrap(),
    );
    doc.policy.location_profiles = vec![
        serde_json::from_value(json!({"name": "office", "all": [{"network_set": {"id": NET}}]}))
            .unwrap(),
    ];
    doc.validate().unwrap()
}

fn bytes() -> Vec<u8> {
    let lib: Library = serde_json::from_value(json!({
        "id": NET, "version": 1, "name": "Office", "realm": "global",
        "content": {"kind": "network_set", "entries": ["10.0.0.0/8"]},
    }))
    .unwrap();
    let (policy, cat) = (policy(), Catalogue::new(vec![lib]).unwrap());
    let p = &policy.document().policy;
    let source = Source {
        policy: &policy,
        catalogue: &cat,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(p.id, p.revision)],
            libraries: Vec::new(),
        },
        facts: crate::analysis::Facts::default(),
        admin: None,
    };
    let Compiled { bytes, .. } = compile(&source, header(), &BundleLimits::DEFAULT).unwrap();
    bytes
}

fn context(addr: &str) -> EvaluationContext {
    let mut c = EvaluationContext::default();
    c.network.addresses = Some(vec![addr.parse::<IpAddr>().unwrap()]);
    c
}

fn decide(loaded: &LoadedPolicy, digit: char, addr: &str) -> Option<RuleId> {
    let (f, vars, ctx) = (
        facts().sha256(digit).build(),
        PathVariables::default(),
        context(addr),
    );
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: &f,
        variables: &vars,
        context: &ctx,
    };
    loaded
        .snapshot()
        .evaluator()
        .evaluate(&subject, TRACE)
        .matched_rule()
        .map(|r| r.rule_id)
}

#[test]
fn bundle_loads_hashes_sections_and_evaluates_inlined_sets() {
    let b = bytes();
    let loaded = load(&b, &BundleLimits::DEFAULT, None).unwrap();
    assert_eq!(
        (loaded.header(), loaded.bundle_hash()),
        (&header(), &bundle_hash(&b))
    );
    let cbor::Value::Array(parts) = cbor::decode(&b).unwrap() else {
        panic!("expected bundle")
    };
    let cbor::Value::Map(body) = &parts[1] else {
        panic!("expected bundle body")
    };
    let section = |name| {
        body.get(&cbor::Value::int(keys::id(name).unwrap()))
            .unwrap()
    };
    let hashes = loaded.sections();
    for (name, digest) in [
        ("document", hashes.document),
        ("libraries", hashes.libraries),
        ("source_revisions", hashes.source_revisions),
    ] {
        assert_eq!(
            digest,
            bundle_hash(&cbor::encode(section(name)).unwrap()),
            "{name}"
        );
    }
    assert_eq!(
        section("metadata_digest"),
        &cbor::Value::Bytes(hashes.metadata_digest.to_vec())
    );

    assert_eq!(decide(&loaded, 'a', "10.1.2.3"), Some(rule_id(1)));
    assert_eq!(decide(&loaded, 'a', "192.168.1.1"), None);
    assert_eq!(decide(&loaded, 'b', "192.168.1.1"), Some(rule_id(2)));
    assert_eq!(
        loaded.profiles().active(&context("10.1.2.3").network),
        ["OFFICE"]
    );
    assert!(
        loaded
            .profiles()
            .active(&context("192.168.1.1").network)
            .is_empty()
    );
}

#[test]
fn errors_baseline_and_engine_install() {
    let b = bytes();
    let err = load(b"not a bundle", &BundleLimits::DEFAULT, None).unwrap_err();
    assert!(
        matches!(err, LoadError::Decode(_))
            && err.to_string().starts_with("the bundle does not decode"),
        "{err}"
    );
    let tiny = BundleLimits {
        max_bytes: 16,
        ..BundleLimits::DEFAULT
    };
    assert!(matches!(
        load(&b, &tiny, None),
        Err(LoadError::Decode(BundleError::TooLarge { .. }))
    ));

    let mut doc = policy().into_document();
    doc.policy.rule_sets.push(rule_set_id(9));
    let invalid = PolicyBundle::new(
        header(),
        Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap(),
    )
    .to_bytes()
    .unwrap();
    let err = load(&invalid, &BundleLimits::DEFAULT, None).unwrap_err();
    assert!(
        matches!(&err, LoadError::Invalid(e) if !e.is_empty())
            && err.to_string().contains("not valid"),
        "{err}"
    );

    let baseline = SystemBaseline {
        publishers: vec!["Example OS Publisher".to_owned()],
        writable_dirs: Vec::new(),
    };
    let loaded = load(&b, &BundleLimits::DEFAULT, Some(&baseline)).unwrap();
    assert!(
        loaded
            .policy()
            .document()
            .rule_sets
            .iter()
            .any(crate::unknown::baseline::is_system_baseline)
    );
    let err = load(&b, &BundleLimits::DEFAULT, Some(&SystemBaseline::default())).unwrap_err();
    assert!(
        matches!(err, LoadError::Baseline(_)) && err.to_string().contains("system baseline"),
        "{err}"
    );

    let engine = Engine::from_loaded(
        load(&b, &BundleLimits::DEFAULT, None).unwrap(),
        EngineConfig::default(),
    );
    let first = engine.snapshot().generation();
    engine.install(load(&b, &BundleLimits::DEFAULT, None).unwrap());
    assert_ne!(first, engine.snapshot().generation());
    assert_eq!(
        engine.snapshot().policy().document(),
        load(&b, &BundleLimits::DEFAULT, None)
            .unwrap()
            .policy()
            .document()
    );

    assert!(
        LoadError::Build(BuildError {
            rule_id: rule_id(1),
            errors: Vec::new()
        })
        .to_string()
        .contains("does not compile")
    );
    assert_eq!(
        LoadError::Invalid(Vec::new()).to_string(),
        "the bundle's policy is not valid (0 findings)"
    );
}

#[test]
fn compile_and_load_e8_governance_and_perf_exclusion_policies() {
    use crate::bundle::compile::compile_learning_end;
    use crate::model::{
        CompliancePreset, Date, Mode, ModeTimeBox, PerfExclusion, RiskRating, Timestamp,
    };
    use crate::validate::ErrorCode;

    let cat = Catalogue::new(Vec::new()).unwrap();
    let lim = &BundleLimits::DEFAULT;

    // 1. E8 / require_justification policy with enabled permitting and exception rules.
    let mut e8_doc = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::mixed(1)
                .rule(RuleBuilder::allow(1, hash('a')))
                .rule(RuleBuilder::allow(
                    2,
                    crate::test_util::under(r"C:\Apps\LineOfBusiness\"),
                )),
        )
        .build();
    e8_doc.policy.unknown.preset = Some(CompliancePreset::E8Ml2);
    e8_doc.policy.governance.require_justification = Some(true);
    let now = Timestamp(1_764_201_600);
    let r1 = &mut e8_doc.rule_sets[0].rules[0];
    r1.metadata.justification = Some("Approved line-of-business binary".into());
    r1.metadata.review_by = Some(Date::parse("2026-06-01").unwrap());
    let r2 = &mut e8_doc.rule_sets[0].rules[1];
    r2.metadata.justification = Some("Temporary path exception during migration".into());
    r2.metadata.review_by = Some(Date::parse("2026-03-01").unwrap());
    r2.metadata.approved_by = Some("secops@example.test".into());
    r2.metadata.approved_at = Some(now);
    r2.metadata.risk_rating = Some(RiskRating::Medium);
    r2.expires_at = Some(Timestamp(now.0 + 90 * 86_400));

    let e8_validated = e8_doc.validate().unwrap();
    let e8_source = Source {
        policy: &e8_validated,
        catalogue: &cat,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(
                e8_validated.document().policy.id,
                e8_validated.document().policy.revision,
            )],
            libraries: Vec::new(),
        },
        facts: crate::analysis::Facts::default(),
        admin: None,
    };
    let e8_compiled = compile(&e8_source, header(), lim).unwrap();
    e8_compiled.bundle.validate().unwrap();
    let e8_loaded = load(&e8_compiled.bytes, lim, None).unwrap();
    assert_eq!(
        e8_loaded.policy().document().policy.unknown.preset,
        Some(CompliancePreset::E8Ml2)
    );
    // Authoring validation on the stripped bundle document still enforces governance presence.
    let stripped_errs = e8_compiled
        .bundle
        .body
        .document()
        .clone()
        .validate()
        .unwrap_err();
    assert!(
        stripped_errs
            .iter()
            .any(|e| e.code == ErrorCode::JustificationRequired),
        "{stripped_errs:?}"
    );
    assert!(
        stripped_errs
            .iter()
            .any(|e| e.code == ErrorCode::ReviewDateRequired),
        "{stripped_errs:?}"
    );
    assert!(
        stripped_errs
            .iter()
            .any(|e| e.code == ErrorCode::ExceptionIncomplete),
        "{stripped_errs:?}"
    );

    // 2. Policy with PerfExclusions AND a Learning time box (tests compile, load, and compile_learning_end).
    let mut perf_doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::mixed(1).rule(RuleBuilder::allow(1, hash('c'))))
        .build();
    perf_doc.policy.governance.require_justification = Some(true);
    perf_doc.policy.mode = Mode::Enforce;
    perf_doc.policy.mode_options.time_box = Some(ModeTimeBox {
        mode: Mode::Learning,
        from: Timestamp(1_000),
        until: Timestamp(4_600),
        reason: "Pilot learning window".into(),
        ticket: None,
    });
    let allow_rule = &mut perf_doc.rule_sets[0].rules[0];
    allow_rule.metadata.justification = Some("Build tool hash".into());
    allow_rule.metadata.review_by = Some(Date::parse("2026-06-01").unwrap());
    perf_doc
        .policy
        .exclusions
        .inventory_exclusions
        .push(PerfExclusion {
            pattern: r"D:\Data\Builds".to_owned(),
            owner: "build-team".to_owned(),
            reason: "ephemeral build outputs".to_owned(),
            created_at: Some(now),
            expires_at: Timestamp(now.0 + 30 * 86_400),
        });
    perf_doc
        .policy
        .exclusions
        .monitoring_exclusions
        .push(PerfExclusion {
            pattern: format!("sha256:{}", "a".repeat(64)),
            owner: "dba-team".to_owned(),
            reason: "high-churn helper".to_owned(),
            created_at: None,
            expires_at: Timestamp(now.0 + 30 * 86_400),
        });
    let perf_validated = perf_doc.validate().unwrap();
    let perf_source = Source {
        policy: &perf_validated,
        catalogue: &cat,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(
                perf_validated.document().policy.id,
                perf_validated.document().policy.revision,
            )],
            libraries: Vec::new(),
        },
        facts: crate::analysis::Facts::default(),
        admin: None,
    };
    let h = Header {
        expires_at: Some(9_000_000_000),
        ..header()
    };
    let perf_compiled = compile(&perf_source, h, lim).unwrap();
    perf_compiled.bundle.validate().unwrap();
    let perf_loaded = load(&perf_compiled.bytes, lim, None).unwrap();
    assert_eq!(
        perf_loaded
            .policy()
            .document()
            .policy
            .exclusions
            .inventory_exclusions[0]
            .owner,
        ""
    );
    assert!(
        perf_compiled
            .bundle
            .body
            .document()
            .clone()
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| e.code == ErrorCode::InvalidExclusion && e.path.ends_with("/owner"))
    );

    let ended = compile_learning_end(&perf_compiled.bundle, 1_000_000_000, lim).unwrap();
    load(&ended.bytes, lim, None).unwrap();
}
