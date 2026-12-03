use std::net::IpAddr;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use palisade_core::{SchemaVersion, Uuid7};
use serde_json::{Value as Json, json};

use super::*;
use crate::bundle::format::{Target, TargetScope, decode_header};
use crate::context::EvaluationContext;
use crate::decision::{Decision, Outcome};
use crate::evaluate::{Evaluator, Subject};
use crate::facts::PathVariables;
use crate::library::{Library, LibraryRef};
use crate::model::{
    ActionKind, Criterion, Field, Match, Mode, ModeTimeBox, ObjectType, Operator, PolicyDocument,
    file_signing::FileSigningSettings,
};
use crate::ops::{CompiledCriterion, EvalContext, Note, Tri};
use crate::scope::{CatalogueLibrary, CompiledProfiles, RuleSetScope, Scope};
use crate::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, TRACE, facts, hash};

const NET: &str = "01936b2e-8c4a-7004-9f21-000000000001";
const HASHES: &str = "01936b2e-8c4a-7004-9f21-000000000068";

fn net_lib(id: &str, version: u32, block: &str) -> Library {
    serde_json::from_value(json!({
        "id": id, "version": version, "name": "Office", "realm": "global",
        "content": {"kind": "network_set", "entries": [block]},
    }))
    .unwrap()
}

fn catalogue() -> Catalogue {
    Catalogue::new(vec![
        net_lib(NET, 1, "10.0.0.0/8"),
        net_lib(NET, 2, "192.168.0.0/16"),
    ])
    .unwrap()
}

fn scope_json(v: Json) -> Box<Scope> {
    serde_json::from_value(v).unwrap()
}

fn net_scope(id: &str, pin: Json) -> Box<Scope> {
    let r = if pin.is_null() {
        json!({"id": id})
    } else {
        json!({"id": id, "pin": pin})
    };
    scope_json(json!({"network": {"include": [{"network_set": r}]}}))
}

fn policy(pin: Json) -> ValidatedPolicy {
    let mut doc: PolicyDocument = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::mixed(1)
                .rule(RuleBuilder::allow(1, hash('a')))
                .rule(RuleBuilder::deny(2, hash('b'))),
        )
        .build();
    doc.rule_sets[0].rules[0].scope = Some(net_scope(NET, pin));
    doc.validate().unwrap()
}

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

fn source<'a>(policy: &'a ValidatedPolicy, catalogue: &'a Catalogue) -> Source<'a> {
    let p = &policy.document().policy;
    Source {
        policy,
        catalogue,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(p.id, p.revision)],
            libraries: Vec::new(),
        },
        facts: Facts::default(),
        admin: None,
    }
}

fn comp(p: &ValidatedPolicy, cat: &Catalogue) -> Result<Compiled, CompileError> {
    compile(&source(p, cat), header(), &BundleLimits::DEFAULT)
}

fn context(addr: &str) -> EvaluationContext {
    let mut c = EvaluationContext::default();
    c.network.addresses = Some(vec![addr.parse::<IpAddr>().unwrap()]);
    c
}

fn eval_on(e: &Evaluator<'_>, digit: char, ctx: &EvaluationContext) -> Decision {
    let (f, vars) = (facts().sha256(digit).build(), PathVariables::default());
    e.evaluate(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &f,
            variables: &vars,
            context: ctx,
        },
        TRACE,
    )
}

fn server_lib(cat: &Catalogue) -> CatalogueLibrary<'_> {
    CatalogueLibrary {
        catalogue: cat,
        from: Visibility::Global,
    }
}

fn profile_policy() -> ValidatedPolicy {
    let mut doc: PolicyDocument = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::mixed(1).rule(RuleBuilder::allow(1, hash('a'))))
        .build();
    doc.policy.location_profiles = vec![
        serde_json::from_value(json!({
            "name": "quarantine", "all": [{"network_set": {"id": NET, "pin": 1}}],
        }))
        .unwrap(),
    ];
    doc.rule_sets[0].rules[0].scope = Some(scope_json(
        json!({"network": {"exclude": [{"location_profile": "quarantine"}]}}),
    ));
    doc.validate().unwrap()
}

fn active(policy: &ValidatedPolicy, library: &dyn ScopeLibrary, addr: &str) -> Vec<String> {
    CompiledProfiles::compile(&policy.document().policy.location_profiles, library)
        .active(&context(addr).network)
}

fn hash_lib(version: u32, digits: &[char]) -> Library {
    let hashes: Vec<String> = digits
        .iter()
        .map(|c| std::iter::repeat_n(*c, 64).collect())
        .collect();
    serde_json::from_value(json!({
        "id": HASHES, "version": version, "name": "Approved", "realm": "global",
        "content": {"kind": "hash_set", "field": "hash.sha256", "hashes": hashes},
    }))
    .unwrap()
}

fn hash_ref(pin: Pin) -> LibraryRef {
    LibraryRef {
        id: serde_json::from_value(json!(HASHES)).unwrap(),
        pin,
    }
}

fn hash_policy(field: Field, version: u32, negated: bool) -> ValidatedPolicy {
    let mut doc: PolicyDocument = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::mixed(1).rule(RuleBuilder::allow(1, hash('f'))))
        .build();
    doc.rule_sets[0].rules[0].match_ = Match::Criterion(Criterion::in_hash_set(
        field,
        hash_ref(Pin::Version(version)),
        negated,
    ));
    doc.validate().unwrap()
}

fn compile_set(policy: &ValidatedPolicy, libs: Vec<Library>) -> Result<Compiled, CompileError> {
    let cat = Catalogue::new(libs).unwrap();
    compile(
        &Source {
            policy,
            catalogue: &cat,
            from: Visibility::Global,
            sources: SourceRevisions::default(),
            facts: Facts::default(),
            admin: None,
        },
        header(),
        &BundleLimits::DEFAULT,
    )
}

fn loaded_outcome(bytes: &[u8], c: char) -> Outcome {
    let loaded = crate::bundle::load(bytes, &BundleLimits::DEFAULT, None).unwrap();
    eval_on(
        loaded.snapshot().evaluator(),
        c,
        &EvaluationContext::default(),
    )
    .outcome()
}

#[test]
fn determinism_pinning_limits_headers_and_errors() {
    let (cat, lim) = (catalogue(), &BundleLimits::DEFAULT);
    let (p1, p2) = (policy(json!(1)), policy(json!(2)));

    // Determinism + header decode
    let (a, b) = (
        comp(&p2, &cat).unwrap().bytes,
        comp(&p2, &cat).unwrap().bytes,
    );
    assert_eq!(a, b);
    assert_eq!(decode_header(&a, lim).unwrap(), header());

    // Only pinned version is inlined
    let c1 = comp(&p1, &cat).unwrap();
    let inlined: Vec<_> = c1
        .bundle
        .body
        .libraries()
        .iter()
        .map(|l| (l.resolved_version, &l.content))
        .collect();
    assert_eq!(
        inlined,
        [(1, &SetContent::NetworkSet(vec!["10.0.0.0/8".into()]))]
    );

    // Missing set version & oversized bundle
    let err = comp(&policy(json!(9)), &cat).unwrap_err();
    assert!(
        matches!(
            err,
            CompileError::UnresolvedSet {
                pin: Pin::Version(9),
                ..
            }
        ),
        "{err}"
    );
    let err = compile(
        &source(&p2, &cat),
        header(),
        &BundleLimits {
            max_bytes: 64,
            ..*lim
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CompileError::TooLarge { limit: 64, .. })
            && err.to_string().contains("split it")
    );

    // Latest resolves only when bundle holds one version
    let sets = BundleSets::new(&comp(&policy(Json::Null), &cat).unwrap().bundle);
    let latest = SetRef {
        id: LibraryId(NET.parse().unwrap()),
        pin: Pin::Latest,
    };
    assert_eq!(
        sets.network_set(&latest),
        Some(vec!["192.168.0.0/16".into()])
    );
    assert_eq!(sets.principal_set(&latest), None);
    assert_eq!(
        sets.network_set(&SetRef {
            pin: Pin::Version(1),
            ..latest
        }),
        None
    );

    // Invalid generated_at & mismatched schema version
    for (hdr, needle) in [
        (
            Header {
                generated_at: i64::MAX,
                ..header()
            },
            "generated_at",
        ),
        (
            Header {
                schema_version: SchemaVersion::new(1, 99, 0),
                ..header()
            },
            "schema",
        ),
    ] {
        let err = compile(&source(&p1, &cat), hdr, lim).unwrap_err();
        assert!(
            matches!(&err, CompileError::Invalid(w) if w.contains(needle)),
            "{err}"
        );
    }
    let errs = [
        CompileError::Invalid("x".into()),
        CompileError::UnresolvedSet {
            id: LibraryId(NET.parse().unwrap()),
            pin: Pin::Latest,
        },
        CompileError::Encode(serial::Error::Float),
        CompileError::TooLarge { size: 2, limit: 1 },
    ];
    assert_eq!(
        errs.iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>()
            .len(),
        errs.len()
    );
}

#[test]
fn loaded_bundle_decides_as_server_across_pins_mixed_refs_and_profiles() {
    let (cat, lim) = (catalogue(), &BundleLimits::DEFAULT);
    let slib = server_lib(&cat);
    for pin in [json!(1), json!(2), Json::Null] {
        let p = policy(pin);
        let loaded = PolicyBundle::decode(&comp(&p, &cat).unwrap().bytes, lim).unwrap();
        let (val, sets) = (loaded.validate().unwrap(), BundleSets::new(&loaded));
        let (srv, agt) = (
            Evaluator::with_library(&p, &slib).unwrap(),
            Evaluator::with_library(&val, &sets).unwrap(),
        );
        for d in ['a', 'b', 'c'] {
            for addr in ["10.1.2.3", "192.168.1.1", "172.16.0.1"] {
                let c = context(addr);
                assert_eq!(eval_on(&agt, d, &c), eval_on(&srv, d, &c), "{d} on {addr}");
            }
        }
    }

    // Pinned v1 allows 10.1.2.3 only
    let b1 = comp(&policy(json!(1)), &cat).unwrap().bundle;
    let (v1, s1) = (b1.validate().unwrap(), BundleSets::new(&b1));
    let a1 = Evaluator::with_library(&v1, &s1).unwrap();
    assert!(
        eval_on(&a1, 'a', &context("10.1.2.3"))
            .matched_rule()
            .is_some()
    );
    assert!(
        eval_on(&a1, 'a', &context("192.168.1.1"))
            .matched_rule()
            .is_none()
    );

    // Mixed latest (v2) + pinned (v1) on the same set agree with server
    let mut doc = policy(json!(1)).into_document();
    let mut latest = doc.rule_sets[0].rules[0].clone();
    latest.id = crate::test_util::rule_id(3);
    latest.scope = Some(net_scope(NET, Json::Null));
    latest.match_ = hash('c');
    doc.rule_sets[0].rules.push(latest);
    let mixed = doc.validate().unwrap();
    let bm = comp(&mixed, &cat).unwrap().bundle;
    let (vm, sm) = (bm.validate().unwrap(), BundleSets::new(&bm));
    let (srv, agt) = (
        Evaluator::with_library(&mixed, &slib).unwrap(),
        Evaluator::with_library(&vm, &sm).unwrap(),
    );
    let ctx = context("192.168.1.1");
    assert_eq!(eval_on(&agt, 'c', &ctx), eval_on(&srv, 'c', &ctx));

    // Location profiles: inline sets, record sources, and decide identically
    let pp = profile_policy();
    let cp = comp(&pp, &cat).unwrap();
    assert_eq!(
        cp.bundle.body.source_revisions().libraries,
        [(LibraryId(NET.parse().unwrap()), 1)]
    );
    let loaded = PolicyBundle::decode(&cp.bytes, lim).unwrap();
    let (vp, sp) = (loaded.validate().unwrap(), BundleSets::new(&loaded));
    assert_eq!(active(&pp, &slib, "10.1.2.3"), ["QUARANTINE"]);
    assert_eq!(active(&vp, &sp, "10.1.2.3"), ["QUARANTINE"]);
    let (srv, agt) = (
        Evaluator::with_library(&pp, &slib).unwrap(),
        Evaluator::with_library(&vp, &sp).unwrap(),
    );
    for addr in ["10.1.2.3", "192.168.1.1"] {
        let (mut sc, mut ac) = (context(addr), context(addr));
        sc.network.locations = Some(active(&pp, &slib, addr));
        ac.network.locations = Some(active(&vp, &sp, addr));
        assert_eq!(eval_on(&agt, 'a', &ac), eval_on(&srv, 'a', &sc), "{addr}");
    }
    let mut qc = context("10.1.2.3");
    qc.network.locations = Some(active(&vp, &sp, "10.1.2.3"));
    assert!(eval_on(&agt, 'a', &qc).matched_rule().is_none());
}

#[test]
fn nfc_item_limits_baseline_dedup_and_effective_scopes() {
    use crate::hierarchy::tests::{
        base_nodes, id as h_id, policy as h_policy, rule, set, snapshot, validated,
    };
    let cat = catalogue();

    // NFC folding on tags and expansion on rule name never ship invalid bundles
    let mutators: [fn(&mut PolicyDocument); 2] = [
        |d| d.rule_sets[0].rules[0].effects.tags = vec!["caf\u{e9}".into(), "cafe\u{301}".into()],
        |d| d.rule_sets[0].rules[0].name = "\u{958}".repeat(100),
    ];
    for f in mutators {
        let mut doc = policy(json!(1)).into_document();
        f(&mut doc);
        let Ok(p) = doc.validate() else { continue };
        match comp(&p, &cat) {
            Err(CompileError::Invalid(_)) => {}
            Ok(Compiled { bundle, .. }) => assert!(bundle.validate().is_ok()),
            Err(e) => panic!("{e}"),
        }
    }

    // Tight agent max_items limit enforced at compile time
    let b = (1..=50).fold(RuleSetBuilder::allowlist(1), |b, n| {
        b.rule(RuleBuilder::allow(n, hash('a')))
    });
    let big = PolicyBuilder::new().rule_set(b).validate();
    let agents = BundleLimits {
        max_items: 500,
        ..BundleLimits::DEFAULT
    };
    match compile(&source(&big, &cat), header(), &agents) {
        Err(CompileError::Invalid(w)) => assert!(w.contains("too many"), "{w}"),
        Ok(Compiled { bytes, .. }) => {
            PolicyBundle::decode(&bytes, &agents).unwrap();
        }
        Err(e) => panic!("{e}"),
    }

    // System baseline rejected at compile time; agent adds it after validate
    let bl = crate::unknown::SystemBaseline {
        publishers: vec!["Example OS Publisher".into()],
        writable_dirs: vec![],
    };
    let plain = policy(json!(1));
    let with_bl = plain.clone().with_system_baseline(&bl).unwrap();
    let err = comp(&with_bl, &cat).unwrap_err();
    assert!(
        matches!(&err, CompileError::Invalid(w) if w.contains("system_baseline")),
        "{err}"
    );
    let on_agent = comp(&plain, &cat)
        .unwrap()
        .bundle
        .validate()
        .unwrap()
        .with_system_baseline(&bl)
        .unwrap();
    assert!(
        on_agent
            .document()
            .rule_sets
            .iter()
            .any(crate::unknown::baseline::is_system_baseline)
    );
    assert_eq!(
        on_agent.document().rule_sets.len(),
        with_bl.document().rule_sets.len()
    );

    // Many rules referencing one set version inline it once
    let mut doc = plain.into_document();
    let tpl = doc.rule_sets[0].rules[0].clone();
    for n in 10..60 {
        let mut r = tpl.clone();
        r.id = crate::test_util::rule_id(n);
        doc.rule_sets[0].rules.push(r);
    }
    let bundle = comp(&doc.validate().unwrap(), &cat).unwrap().bundle;
    assert_eq!(bundle.body.libraries().len(), 1);
    assert_eq!(bundle.body.libraries()[0].resolved_version, 1);
    assert_eq!(
        bundle.body.document().rule_sets[0]
            .rules
            .iter()
            .filter(|r| r.scope.is_some())
            .count(),
        51
    );

    // Effective policy preserves source revisions
    let mut nodes = base_nodes();
    for n in &mut nodes {
        if n["id"] == json!(h_id(20)) {
            n["assignments"] = json!([{"policy": h_id(50), "slot_order": 0}]);
        }
    }
    let h = validated(&snapshot(
        nodes,
        vec![h_policy(
            50,
            "enforce",
            vec![set(60, "allowlist", false, vec![rule(70, "allow", 'a')])],
        )],
        vec![],
    ));
    let eff = h
        .effective_policy_as(
            crate::hierarchy::NodeId(h_id(20).parse().unwrap()),
            &crate::hierarchy::Membership::default(),
        )
        .unwrap();
    let src = Source::effective(&eff, h.catalogue(), Visibility::Global).unwrap();
    let p = &eff.policy().unwrap().document().policy;
    assert_eq!(src.sources.policies, [(p.id, p.revision)]);
    assert_eq!(
        compile(&src, header(), &BundleLimits::DEFAULT)
            .unwrap()
            .bundle
            .body
            .source_revisions()
            .policies,
        [(p.id, p.revision)]
    );

    // Sets in rule_set_scopes and unknown.scope_limits are inlined & pinned
    let mut sdoc = policy(json!(1)).into_document();
    let latest: Scope = *net_scope(NET, Json::Null);
    sdoc.policy.rule_set_scopes = vec![RuleSetScope {
        rule_set: sdoc.rule_sets[0].id,
        scopes: vec![latest.clone()],
    }];
    sdoc.policy.unknown.scope_limits = vec![
        serde_json::from_value(json!({"all_of": [latest.clone()], "any_of": [latest]})).unwrap(),
    ];
    if let Ok(vp) = sdoc.validate() {
        let bundle = comp(&vp, &cat).unwrap().bundle;
        let pins: Vec<Pin> = crate::scope::document_scopes(bundle.body.document())
            .into_iter()
            .flat_map(|(_, s)| crate::scope::set_refs(s))
            .map(|(_, r, _)| r.pin)
            .collect();
        assert!(
            !pins.is_empty() && pins.iter().all(|p| matches!(p, Pin::Version(_))),
            "{pins:?}"
        );
    }

    // Each inlined set kind resolves only as its own kind; ambiguous latest -> None
    let lib_id = LibraryId(NET.parse().unwrap());
    let mk_sets = |content: SetContent, versions: &[u32]| {
        let libs = versions
            .iter()
            .map(|&v| InlineLibrary {
                id: lib_id,
                resolved_version: v,
                content: content.clone(),
            })
            .collect();
        let body = Body::new(
            policy(json!(1)).into_document(),
            libs,
            SourceRevisions::default(),
        )
        .unwrap();
        BundleSets::new(&PolicyBundle::new(header(), body))
    };
    let r = |pin| SetRef { id: lib_id, pin };
    let ps = mk_sets(SetContent::PrincipalSet(vec!["S-1-5-32-544".into()]), &[1]);
    assert_eq!(
        ps.principal_set(&r(Pin::Version(1))),
        Some(vec!["S-1-5-32-544".into()])
    );
    assert_eq!(
        (
            ps.network_set(&r(Pin::Version(1))),
            ps.schedule_set(&r(Pin::Version(1)))
        ),
        (None, None)
    );
    let sched =
        json!({"windows": [{"days": ["mon"], "start": "09:00", "end": "17:00"}]}).to_string();
    let ss = mk_sets(SetContent::ScheduleSet(vec![sched]), &[1]);
    assert!(
        ss.schedule_set(&r(Pin::Latest)).is_some() && ss.principal_set(&r(Pin::Latest)).is_none()
    );
    assert!(
        mk_sets(
            SetContent::ScheduleSet(vec!["{}".into(), "{}".into()]),
            &[1]
        )
        .schedule_set(&r(Pin::Version(1)))
        .is_none()
    );
    let both = mk_sets(SetContent::NetworkSet(vec!["10.0.0.0/8".into()]), &[1, 2]);
    assert!(
        both.network_set(&r(Pin::Latest)).is_none()
            && both.network_set(&r(Pin::Version(2))).is_some()
    );
}

#[test]
fn analysis_gate_blocks_errors_and_records_valid_overrides() {
    let p = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            1,
            crate::test_util::publisher("OS Publisher"),
        )))
        .validate();
    let cat = catalogue();
    let src = Source {
        facts: Facts {
            restricted_publishers: vec!["OS Publisher".into()],
            ..Facts::default()
        },
        ..source(&p, &cat)
    };
    let err = compile(&src, header(), &BundleLimits::DEFAULT).unwrap_err();
    let CompileError::Blocked(findings) = &err else {
        panic!("{err}")
    };
    assert!(
        findings
            .iter()
            .any(|f| f.code == analysis::FindingCode::RestrictedPublisherBroad)
    );
    assert!(
        err.to_string().contains("restricted_publisher_broad"),
        "{err}"
    );

    let blank = Source {
        admin: Some(Override {
            actor: "admin@example.org".into(),
            reason: "  ".into(),
        }),
        ..src.clone()
    };
    assert!(matches!(
        compile(&blank, header(), &BundleLimits::DEFAULT),
        Err(CompileError::Blocked(_))
    ));

    let ok_src = Source {
        admin: Some(Override {
            actor: "admin@example.org".into(),
            reason: "vendor tooling, ticket 42".into(),
        }),
        ..src
    };
    let compiled = compile(&ok_src, header(), &BundleLimits::DEFAULT).unwrap();
    match &compiled.gate {
        Gate::Overridden {
            actor,
            reason,
            findings,
        } => {
            assert_eq!(
                (actor.as_str(), reason.as_str()),
                ("admin@example.org", "vendor tooling, ticket 42")
            );
            assert!(!findings.is_empty());
        }
        other => panic!("{other:?}"),
    }
    let plain = comp(&p, &cat).unwrap();
    assert_eq!((plain.gate, plain.bytes), (Gate::Pass, compiled.bytes));
}

#[test]
fn hash_sets_inline_bind_validate_and_fail_closed() {
    let c = compile_set(
        &hash_policy(Field::HashSha256, 2, false),
        vec![hash_lib(1, &['a']), hash_lib(2, &['c', 'b'])],
    )
    .unwrap();
    let libs = c.bundle.body.libraries();
    assert_eq!((libs.len(), libs[0].resolved_version), (1, 2));
    let SetContent::HashSet { field, digests } = &libs[0].content else {
        panic!("{libs:?}")
    };
    assert_eq!(
        (*field, digests.as_bytes().len(), &digests.as_bytes()[..32]),
        (Field::HashSha256, 64, &[0xbb; 32][..])
    );
    assert!(
        c.bundle
            .body
            .source_revisions()
            .libraries
            .contains(&(hash_ref(Pin::Version(2)).id, 2))
    );
    assert_eq!(
        (
            loaded_outcome(&c.bytes, 'b'),
            loaded_outcome(&c.bytes, 'c'),
            loaded_outcome(&c.bytes, 'a')
        ),
        (Outcome::Allowed, Outcome::Allowed, Outcome::Blocked)
    );

    // Unresolved version, wrong kind, and scope sharing same ID/version with network_set
    let p3 = hash_policy(Field::HashSha256, 3, false);
    let wrong_net = net_lib(HASHES, 3, "10.0.0.0/8");
    for ls in [vec![hash_lib(1, &['a'])], vec![wrong_net.clone()]] {
        assert!(matches!(
            compile_set(&p3, ls),
            Err(CompileError::UnresolvedSet { .. })
        ));
    }
    let mut shared = p3.into_document();
    shared.rule_sets[0].rules[0].scope = Some(net_scope(HASHES, json!(3)));
    assert!(matches!(
        compile_set(&shared.validate().unwrap(), vec![wrong_net]),
        Err(CompileError::UnresolvedSet { .. })
    ));

    // Missing, wrong version, wrong field, or wrong kind never matches an allow
    let ok = compile_set(
        &hash_policy(Field::HashSha256, 1, false),
        vec![hash_lib(1, &['a'])],
    )
    .unwrap();
    let rebuild = |ls| {
        PolicyBundle::new(
            header(),
            Body::new(
                ok.bundle.body.document().clone(),
                ls,
                SourceRevisions::default(),
            )
            .unwrap(),
        )
        .to_bytes()
        .unwrap()
    };
    let inlined = ok.bundle.body.libraries()[0].clone();
    let SetContent::HashSet { digests, .. } = inlined.content.clone() else {
        panic!()
    };
    for ls in [
        vec![],
        vec![InlineLibrary {
            resolved_version: 2,
            ..inlined.clone()
        }],
        vec![InlineLibrary {
            content: SetContent::HashSet {
                field: Field::HashAuthenticodeSha256,
                digests,
            },
            ..inlined.clone()
        }],
        vec![InlineLibrary {
            content: SetContent::NetworkSet(vec!["10.0.0.0/8".into()]),
            ..inlined.clone()
        }],
    ] {
        assert_eq!(loaded_outcome(&rebuild(ls), 'a'), Outcome::Blocked);
    }
    assert_eq!(
        loaded_outcome(&rebuild(vec![inlined]), 'a'),
        Outcome::Allowed
    );

    // `not_member_of` alone on allow refused
    let mut doc = ok.bundle.body.document().clone();
    let Match::Criterion(crit) = &mut doc.rule_sets[0].rules[0].match_ else {
        panic!()
    };
    crit.operator = Operator::NotMemberOf;
    assert!(
        doc.validate()
            .unwrap_err()
            .iter()
            .any(|e| e.code.as_str() == "no_identity_anchor")
    );

    // Criterion binding, malformed fact, unpinned latest, and validation rules
    let (r1, latest) = (hash_ref(Pin::Version(1)), hash_ref(Pin::Latest));
    let mut compiled =
        CompiledCriterion::compile(&Criterion::in_hash_set(Field::HashSha256, r1, false)).unwrap();
    assert_eq!(compiled.set(), Some(r1));
    let (vars, ctx) = (PathVariables::new(), EvaluationContext::default());
    let ec = EvalContext {
        action: ActionKind::Allow,
        variables: &vars,
        context: &ctx,
    };
    let obj = facts().sha256('a').build();
    let e = compiled.eval(&obj, &ec);
    assert!(e.result == Tri::Unknown && e.notes.contains(Note::SetUnresolved));
    let cat = Catalogue::new(vec![hash_lib(1, &['a'])]).unwrap();
    let slib = server_lib(&cat);
    compiled.bind_set(&slib);
    assert_eq!(compiled.eval(&obj, &ec).result, Tri::Match);
    let e = compiled.eval(&facts().with(Field::HashSha256, "abc").build(), &ec);
    assert!(e.result == Tri::Unknown && e.notes.contains(Note::FactMalformed));
    assert!(
        slib.hash_set(&latest, Field::HashSha256).is_none()
            && BundleSets::default()
                .hash_set(&latest, Field::HashSha256)
                .is_none()
    );

    let check = |c: Criterion| {
        let mut d: PolicyDocument = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::mixed(1).rule(RuleBuilder::deny(1, hash('f'))))
            .build();
        d.rule_sets[0].rules[0].match_ = Match::Criterion(c);
        d.validate()
            .err()
            .map(|es| es.iter().map(|e| e.code.as_str()).collect::<Vec<_>>())
    };
    assert_eq!(
        check(Criterion::in_hash_set(Field::HashSha256, r1, false)),
        None
    );
    assert_eq!(
        check(Criterion::in_hash_set(Field::HashSha256, latest, false)),
        Some(vec!["unresolved_ref"])
    );
    assert!(check(Criterion::in_hash_set(Field::HashSha1, r1, false)).is_some());
    let mut eq = Criterion::in_hash_set(Field::HashSha256, r1, false);
    eq.operator = Operator::Equals;
    assert!(check(eq).is_some());
    let mut vals = Criterion::in_hash_set(Field::HashSha256, r1, false);
    vals.values = vec!["a".repeat(64)];
    assert_eq!(check(vals), Some(vec!["invalid_value_count"]));
}

#[test]
fn learning_end_and_file_signing_settings() {
    use crate::bundle::{apply, diff, load};
    let (cat, lim) = (catalogue(), &BundleLimits::DEFAULT);
    for restored in [Mode::Audit, Mode::Enforce] {
        let mut doc = policy(json!(2)).into_document();
        doc.policy.mode = restored;
        doc.policy.metadata.tags = vec!["pilot".into()];
        doc.policy.mode_options.time_box = Some(ModeTimeBox {
            mode: Mode::Learning,
            from: Timestamp(1000),
            until: Timestamp(4600),
            reason: "Observe pilot".into(),
            ticket: None,
        });
        let draft = doc.validate().unwrap();
        let h = Header {
            expires_at: Some(9_000_000_000),
            ..header()
        };
        let base = compile(&source(&draft, &cat), h, lim).unwrap().bundle;
        for at in [999_999_999, 4_600_000_000] {
            assert!(compile_learning_end(&base, at, lim).is_err());
        }
        let end = compile_learning_end(&base, 1_000_000_000, lim)
            .unwrap()
            .bundle;
        let mut exp = draft.into_document();
        exp.policy.mode_options.time_box = None;
        exp.policy.revision += 1;
        let exp = compile(
            &source(&exp.validate().unwrap(), &cat),
            Header {
                policy_version: h.policy_version + 1,
                generated_at: 1_000_000_000,
                ..h
            },
            lim,
        )
        .unwrap()
        .bundle;
        assert_eq!(end, exp);
        assert!(compile_learning_end(&end, 1_000_000_001, lim).is_err());
    }

    let legacy = policy(json!(1));
    let mut doc = legacy.document().clone();
    let input = FileSigningSettings {
        code_roots: vec![STANDARD.encode(include_bytes!(
            "../../../../palisade-fileid/tests/fixtures/timestamp/root.der"
        ))],
        ..Default::default()
    };
    doc.policy.settings.file_signing = Some(input.clone());
    let first = compile(&source(&doc.validate().unwrap(), &cat), header(), lim).unwrap();
    assert_eq!(
        load(&first.bytes, lim, None)
            .unwrap()
            .policy()
            .document()
            .policy
            .settings
            .file_signing
            .as_ref(),
        Some(&input)
    );
    let second = compile(
        &source(&legacy, &cat),
        Header {
            policy_version: header().policy_version + 1,
            ..header()
        },
        lim,
    )
    .unwrap();
    let delta = diff(&first.bundle, &second.bundle).unwrap();
    assert_eq!(apply(&first.bytes, &delta, lim).unwrap().1, second.bytes);
    assert!(
        load(&second.bytes, lim, None)
            .unwrap()
            .policy()
            .document()
            .policy
            .settings
            .file_signing
            .is_none()
    );
}
