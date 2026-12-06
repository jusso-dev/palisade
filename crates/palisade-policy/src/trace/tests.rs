//! Tests of the decision trace, explain and simulation (#41).
//! Regenerate snapshots with `PALISADE_BLESS=1 cargo test -p palisade-policy trace::`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use palisade_core::path::VolumeMap;
use proptest::prelude::*;
use serde_json::{Value, json};

use super::simulate::{
    Candidate, ChangeSet, FactsSnapshot, SimOutcome, Simulator, SnapshotFacts, SnapshotPath,
    SnapshotSigner, SnapshotSignerStatus, SnapshotState, read_snapshots,
};
use super::*;
use crate::context::{BootPhase, EvaluationContext, Probe, SessionType};
use crate::decision::{Outcome, ReasonCode};
use crate::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use crate::lifecycle::RuleClock;
use crate::mode::{Connectivity, SessionKind};
use crate::model::{
    EnforcementOverride, PolicyDocument, Rule, RuleSetKind, Timestamp, unknown::Level,
};
use crate::scope::{ScopeLibrary, ScopeNote, SetRef, Token, TrustedTime};

const TRACE: TraceId = TraceId([0x41; 16]);
const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const IT_ADMINS: &str = "S-1-5-21-1000-2000-3000-1100";
const USER_SID: &str = "S-1-5-21-1000-2000-3000-1001";
const TENANT_ID: &str = "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
const CLOUD_GRP: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e";
const SNAPSHOTS: &str = include_str!("../../tests/fixtures/trace/snapshots.yaml");

type Set = (u32, &'static str, bool, Vec<Value>);

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn rule_id(n: u32) -> String {
    format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
}
fn set_id(n: u32) -> String {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d{n:04x}")
}
fn day(d: i64) -> Timestamp {
    Timestamp(1_795_564_800 + d * 86_400)
}
fn validated(doc: PolicyDocument) -> ValidatedPolicy {
    doc.validate().unwrap_or_else(|e| panic!("{e:#?}"))
}
fn enforce(policy: &ValidatedPolicy) -> DeviceState {
    DeviceState::of(&policy.document().policy)
}
fn crit(field: &str, operator: &str, values: &[&str]) -> Value {
    json!({"criterion": {"field": field, "operator": operator, "values": values}})
}
fn rule(n: u32, name: &str, tree: Value, action: Value) -> Value {
    json!({"id": rule_id(n), "display_id": format!("R-{n:06}"), "name": name, "object_types": ["executable"], "match": tree, "action": action})
}
fn with(mut v: Value, k: &str, x: Value) -> Value {
    v.as_object_mut().unwrap().insert(k.to_owned(), x);
    v
}

fn policy_doc(mode: &str, sets: Vec<Set>) -> PolicyDocument {
    let j = json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "Trace", "revision": 7, "mode": mode, "rule_sets": sets.iter().map(|s| set_id(s.0)).collect::<Vec<_>>()},
        "rule_sets": sets.iter().map(|(n, kind, mandatory, rules)| json!({"id": set_id(*n), "name": format!("Set {n}"), "kind": kind, "mandatory": mandatory, "rules": rules})).collect::<Vec<_>>(),
    });
    PolicyDocument::from_json(&j.to_string()).unwrap()
}

fn bare_doc(extra_policy: Value, rule_sets: Value) -> PolicyDocument {
    let mut pol = json!({"id": POLICY, "name": "P", "revision": 1, "mode": "enforce"});
    for (k, v) in extra_policy.as_object().unwrap() {
        pol[k] = v.clone();
    }
    let mut root = json!({"schema_version": "1.0.0", "policy": pol});
    if !rule_sets.is_null() {
        root["rule_sets"] = rule_sets;
    }
    PolicyDocument::from_json(&root.to_string()).unwrap()
}

fn fixture() -> ValidatedPolicy {
    let (allow, deny) = (|| json!({"type": "allow"}), || json!({"type": "deny"}));
    validated(policy_doc(
        "enforce",
        vec![
            (
                1,
                "mixed",
                false,
                vec![
                    rule(
                        1,
                        "Example signed tools",
                        json!({"all": [crit("signer.publisher", "equals", &["Example Ltd"]), crit("meta.product_name", "equals", &["Example Tools"])]}),
                        allow(),
                    ),
                    rule(
                        2,
                        "Pinned build",
                        crit("hash.sha256", "equals", &[&sha('c')]),
                        allow(),
                    ),
                    rule(
                        3,
                        "Tools folder",
                        json!({"all": [crit("signer.publisher", "equals", &["Example Ltd"]), crit("path.directory", "starts_with", &["C:\\Tools"])]}),
                        allow(),
                    ),
                    rule(
                        4,
                        "Block script hosts for standard users",
                        json!({"all": [crit("path.file_name", "equals", &["script.exe"]), {"not": crit("user.groups", "member_of", &[IT_ADMINS])}]}),
                        deny(),
                    ),
                    with(
                        rule(
                            5,
                            "Retired allow",
                            crit("hash.sha256", "equals", &[&sha('a')]),
                            allow(),
                        ),
                        "enabled",
                        false.into(),
                    ),
                    rule(
                        6,
                        "Watch Example",
                        crit("signer.publisher", "equals", &["Example Ltd"]),
                        json!({"type": "audit"}),
                    ),
                ],
            ),
            (
                2,
                "blocklist",
                true,
                vec![rule(
                    10,
                    "Known bad",
                    crit("hash.sha256", "equals", &[&sha('d')]),
                    deny(),
                )],
            ),
        ],
    ))
}

fn audit_fixture() -> ValidatedPolicy {
    let mut doc = fixture().into_document();
    doc.policy.mode = Mode::Audit;
    validated(doc)
}

struct Obj {
    facts: ObjectFacts,
    context: EvaluationContext,
}

fn signer(publisher: &str, status: SignerStatus) -> SignerFact {
    SignerFact {
        status,
        source: SignatureSource::Embedded,
        publisher: Some(publisher.to_owned()),
        issuer: None,
        leaf_thumbprint_sha256: None,
        details: Default::default(),
    }
}

fn object(hash: char, publisher: &str, product: &str, path: &str, writable: Option<bool>) -> Obj {
    let mut p = PathFact::new(path, &VolumeMap::new());
    p.user_writable = writable;
    Obj {
        facts: ObjectFacts::new()
            .with(Field::HashSha256, sha(hash))
            .with(Field::MetaProductName, product)
            .with(Field::MetaFileVersion, "2.1.0.7")
            .with_path(p)
            .with_signers(vec![signer(publisher, SignerStatus::Valid)]),
        context: EvaluationContext::default(),
    }
}

fn fixed_path(raw: &str, writable: bool) -> PathFact {
    PathFact::new(raw, &VolumeMap::new())
        .with_user_writable(writable)
        .with_volume(crate::unknown::VolumeKind::Fixed)
}
fn in_group(mut o: Obj, groups: &[&str]) -> Obj {
    o.context.user.groups = Some(groups.iter().map(|g| (*g).to_owned()).collect());
    o
}
fn user_token(groups: &[(&str, bool)]) -> Token {
    Token::new()
        .with_user(Some(USER_SID), None)
        .with_groups(groups.iter().copied())
}
fn cloud_token() -> Token {
    Token::new().with_cloud_groups(0, [(TENANT_ID, CLOUD_GRP)])
}

fn trace_with(
    policy: &ValidatedPolicy,
    o: &Obj,
    state: &DeviceState,
    options: &TraceOptions,
    extras: &ObjectExtras,
) -> Trace {
    let vars = PathVariables::new();
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: &o.facts,
        variables: &vars,
        context: &o.context,
    };
    Tracer::new(policy)
        .unwrap()
        .trace(&subject, extras, state, TRACE, options)
}
fn trace_of(policy: &ValidatedPolicy, o: &Obj, state: &DeviceState, level: TraceLevel) -> Trace {
    trace_with(
        policy,
        o,
        state,
        &TraceOptions::at(level),
        &ObjectExtras::default(),
    )
}
fn trace_full(p: &ValidatedPolicy, o: &Obj) -> Trace {
    trace_of(p, o, &enforce(p), TraceLevel::Full)
}
fn trace_std(p: &ValidatedPolicy, o: &Obj) -> Trace {
    trace_of(p, o, &enforce(p), TraceLevel::Standard)
}
fn eval_trace(
    p: &ValidatedPolicy,
    t: ObjectType,
    facts: &ObjectFacts,
    ctx: &EvaluationContext,
    state: &DeviceState,
) -> Trace {
    let vars = PathVariables::new();
    Tracer::new(p).unwrap().trace(
        &Subject {
            object_type: t,
            facts,
            variables: &vars,
            context: ctx,
        },
        &ObjectExtras::default(),
        state,
        TRACE,
        &TraceOptions::at(TraceLevel::Standard),
    )
}

fn add_draft_rule(
    policy: ValidatedPolicy,
    object_types: &impl Serialize,
    r#match: &impl Serialize,
) -> PolicyDocument {
    let mut doc = policy.into_document();
    doc.rule_sets[0].kind = RuleSetKind::Mixed;
    let r: Rule = serde_json::from_value(json!({"id": rule_id(99), "name": "Draft", "object_types": object_types, "match": r#match, "action": {"type": "allow"}})).unwrap();
    doc.rule_sets[0].rules.push(r);
    doc
}

fn snapshot_text(file: &str, text: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/trace")
        .join(file);
    if std::env::var_os("PALISADE_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == text,
        "{} differs:\n{text}\nRegenerate it with:\n  PALISADE_BLESS=1 cargo test -p palisade-policy trace::",
        path.display()
    );
}

fn snapshot(name: &str, value: &impl Serialize) {
    let mut t = serde_json::to_string_pretty(value).unwrap();
    t.push('\n');
    snapshot_text(&format!("{name}.json"), &t);
}

fn explained(name: &str, t: &Trace) {
    let (doc, c) = (explain(t, Verbosity::Detailed), Catalog::english());
    snapshot_text(&format!("{name}.txt"), &render_text(&doc, &c));
    snapshot_text(&format!("{name}.md"), &render_markdown(&doc, &c));
    snapshot_text(
        &format!("{name}.tray.txt"),
        &format!("{}\n", render_tray(&doc, &c)),
    );
}

fn snap_of(facts: SnapshotFacts) -> FactsSnapshot {
    FactsSnapshot {
        event_id: "e".to_owned(),
        device_id: None,
        timestamp: None,
        object_type: ObjectType::Executable,
        facts,
        variables: Default::default(),
        context: Default::default(),
        device_state: SnapshotState::default(),
        recorded: None,
    }
}
fn snap_path(path: &str) -> SnapshotPath {
    SnapshotPath {
        path: path.to_owned(),
        alias: None,
        short_name_unresolved: false,
        fold_unknown: false,
        user_writable: None,
        volume: None,
    }
}
fn snap_signer(status: SnapshotSignerStatus, publisher: Option<String>) -> SnapshotSigner {
    SnapshotSigner {
        status,
        catalog: false,
        publisher,
        issuer: None,
        leaf_thumbprint_sha256: None,
        leaf_thumbprint_sha1: None,
        leaf_tbs_hash: None,
        timestamp: None,
    }
}

// -------------------------------------------------- core trace & snapshots

#[test]
fn allow_deny_mandatory_near_miss_and_minimal_snapshots() {
    let p = fixture();
    let st = enforce(&p);

    // Allow + annotation + near miss on folder + minimal snapshot.
    let tool = object(
        'b',
        "Example Ltd",
        "Example Tools",
        "C:\\Apps\\tool.exe",
        Some(false),
    );
    let t = trace_full(&p, &tool);
    assert_eq!(t.decision.as_ref().unwrap().outcome(), Outcome::Allowed);
    assert_eq!(
        t.decisive
            .as_ref()
            .unwrap()
            .rule
            .display_id
            .unwrap()
            .to_string(),
        "R-000001"
    );
    assert!(
        t.matched.iter().any(|m| m.role == MatchRole::Annotation)
            && t.near_misses.iter().any(|n| n.name == "Tools folder")
    );
    snapshot("allow", &t);
    explained("allow", &t);

    let tm = trace_of(&p, &tool, &st, TraceLevel::Minimal);
    assert!(
        tm.decisive.as_ref().unwrap().criteria.is_empty()
            && tm.matched.is_empty()
            && tm.stages.is_empty()
            && tm.mode_resolution.is_empty()
    );
    snapshot("minimal", &tm);

    // Deny names rule and group reason; Standard omits near misses and facts.
    let script = in_group(
        object(
            'b',
            "Other Ltd",
            "Other",
            "C:\\Apps\\script.exe",
            Some(false),
        ),
        &[],
    );
    let td = trace_std(&p, &script);
    assert_eq!(
        td.decision.as_ref().unwrap().reason_code(),
        ReasonCode::ExplicitDeny
    );
    assert_eq!(
        render_tray(&explain(&td, Verbosity::Short), &Catalog::english()),
        format!(
            "Blocked by rule 'Block script hosts for standard users' (R-000004). This is because you are not in {IT_ADMINS}."
        )
    );
    assert!(td.near_misses.is_empty() && td.facts_used.is_empty());
    snapshot("deny", &td);
    explained("deny", &td);

    // Admin is not blocked; R-000004 is a near miss under `not`.
    let ta = trace_full(
        &p,
        &in_group(
            object(
                'b',
                "Other Ltd",
                "Other",
                "C:\\Apps\\script.exe",
                Some(false),
            ),
            &[IT_ADMINS],
        ),
    );
    assert!(ta.decisive.is_none());
    let n = ta
        .near_misses
        .iter()
        .find(|n| n.name.starts_with("Block"))
        .unwrap();
    assert_eq!(n.failing.len(), 1);
    assert!(n.failing[0].under_not);
    assert_eq!(
        (n.failing[0].field, n.failing[0].needed, n.failing[0].result),
        (Field::UserGroups, TriState::NoMatch, TriState::Match)
    );

    // Mandatory deny skips all other stages and adds caveat to draft.
    let t_mand = trace_full(
        &p,
        &object(
            'd',
            "Example Ltd",
            "Example Tools",
            "C:\\Apps\\tool.exe",
            Some(false),
        ),
    );
    assert_eq!(
        t_mand.decision.as_ref().unwrap().reason_code(),
        ReasonCode::MandatoryDeny
    );
    assert_eq!(
        t_mand
            .stages
            .iter()
            .find(|s| s.name == StageName::MandatoryDeny)
            .unwrap()
            .outcome,
        StageOutcome::Decided
    );
    assert!(
        t_mand
            .stages
            .iter()
            .filter(|s| s.name != StageName::MandatoryDeny)
            .all(|s| s.outcome == StageOutcome::Skipped)
    );
    assert_eq!(
        t_mand.allow_suggestion.as_ref().unwrap().caveats,
        ["mandatory_deny_matched"]
    );
    snapshot("mandatory", &t_mand);
    explained("mandatory", &t_mand);

    // Near miss names failing leaf with observed/expected; non-anchor R-000003 excluded.
    let tnm = trace_full(
        &p,
        &object(
            'b',
            "Example Pty Ltd",
            "Example Tools",
            "C:\\Apps\\tool.exe",
            Some(false),
        ),
    );
    assert!(tnm.decisive.is_none());
    let r1 = tnm
        .near_misses
        .iter()
        .find(|n| n.name == "Example signed tools")
        .unwrap();
    assert_eq!(
        (r1.matched_criteria, r1.total_criteria, r1.failing.len()),
        (1, 2, 1)
    );
    let f = &r1.failing[0];
    assert_eq!(
        (f.pointer.as_str(), f.field),
        ("/match/all/0/criterion", Field::SignerPublisher)
    );
    assert_eq!(f.expected, ["Example Ltd"]);
    assert_eq!(f.observed.as_ref().unwrap().values, ["Example Pty Ltd"]);
    assert!(tnm.near_misses.iter().all(|n| n.name != "Tools folder"));
    assert_eq!(
        Catalog::english().format(&explain(&tnm, Verbosity::Normal).why_not[0]),
        "Rule 'Example signed tools' (R-000001) would allow this file, but the signer.publisher on this file is `Example Pty Ltd` (expected equals `Example Ltd`)."
    );
    snapshot("near-miss", &tnm);
    explained("near-miss", &tnm);

    // Unknown facts reported with effect.
    let unk = Obj {
        facts: ObjectFacts::new()
            .with(Field::HashSha256, sha('b'))
            .with_path(
                PathFact::new("C:\\Tools\\script.exe", &VolumeMap::new()).with_user_writable(false),
            ),
        context: EvaluationContext::default(),
    };
    let tu = trace_full(&p, &unk);
    let s = tu
        .unknown_facts
        .iter()
        .find(|u| u.field == Field::SignerPublisher)
        .unwrap();
    assert!(
        s.effects.contains(&UnknownEffect::AllowNotApplied) && s.notes.contains(&"fact_missing")
    );
    assert_eq!(
        tu.unknown_facts
            .iter()
            .find(|u| u.field == Field::UserGroups)
            .unwrap()
            .effects,
        [UnknownEffect::DenyNotApplied]
    );
    snapshot("unknown", &tu);
    explained("unknown", &tu);

    // Inactive disabled rule listed.
    let ti = trace_std(
        &p,
        &object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false)),
    );
    assert!(ti.inactive_matches.len() == 1 && ti.scope_rejections.is_empty());
    assert_eq!(
        (
            ti.inactive_matches[0].name.as_str(),
            ti.inactive_matches[0].reason
        ),
        ("Retired allow", InactiveReason::Disabled)
    );
    snapshot("inactive", &ti);
    explained("inactive", &ti);

    // User-writable path warns and explains why not.
    let tw = trace_full(
        &p,
        &object(
            'b',
            "Example Ltd",
            "Other",
            "C:\\Tools\\tool.exe",
            Some(true),
        ),
    );
    assert!(tw.decisive.is_none());
    assert_eq!(
        tw.warnings
            .iter()
            .find(|w| w.code == WarningCode::PathAclUnsafe)
            .unwrap()
            .rules[0]
            .display_id
            .unwrap()
            .to_string(),
        "R-000003"
    );
    let lines: Vec<String> = explain(&tw, Verbosity::Normal)
        .why_not
        .iter()
        .map(|m| Catalog::english().format(m))
        .collect();
    assert!(lines.iter().any(|l| l == "Rule 'Tools folder' (R-000003) would allow this file, but the path may be user-writable or is not on a fixed local disk."), "{lines:?}");
    snapshot("path-acl-unsafe", &tw);
    explained("path-acl-unsafe", &tw);

    // Override session, audit would-block, lockdown, and disabled device.
    let tov = trace_of(
        &p,
        &script,
        &DeviceState {
            session: Some(SessionKind::Audit),
            ..st
        },
        TraceLevel::Standard,
    );
    assert_eq!(
        (tov.decision.as_ref().unwrap().outcome(), tov.effective_mode),
        (Outcome::AllowedOverride, Mode::Audit)
    );
    assert_eq!(
        tov.mode_resolution
            .iter()
            .map(|s| s.kind)
            .collect::<Vec<_>>(),
        [
            ModeStepKind::DeviceMode,
            ModeStepKind::Session,
            ModeStepKind::Effective,
            ModeStepKind::Applied
        ]
    );
    assert_eq!(
        tov.stages
            .iter()
            .find(|s| s.name == StageName::SessionOverride)
            .unwrap()
            .outcome,
        StageOutcome::Passed
    );
    snapshot("override-session", &tov);
    explained("override-session", &tov);

    let pa = audit_fixture();
    let twb = trace_std(
        &pa,
        &object('b', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false)),
    );
    assert_eq!(
        (
            twb.decision.as_ref().unwrap().outcome(),
            twb.decision.as_ref().unwrap().would_have_been()
        ),
        (Outcome::AllowedAudit, Outcome::Blocked)
    );
    assert!(twb.allow_suggestion.is_some());
    snapshot("would-block", &twb);
    explained("would-block", &twb);

    let lock = DeviceState {
        session: Some(SessionKind::Audit),
        lockdown: true,
        ..st
    };
    assert_eq!(
        trace_of(&p, &script, &lock, TraceLevel::Standard)
            .stages
            .iter()
            .find(|s| s.name == StageName::SessionOverride)
            .unwrap()
            .outcome,
        StageOutcome::Skipped
    );
    let tdis = trace_of(
        &p,
        &object('d', "X", "Y", "C:\\a.exe", Some(false)),
        &DeviceState {
            mode: Mode::Disabled,
            ..st
        },
        TraceLevel::Full,
    );
    assert!(
        tdis.decision.is_none()
            && tdis.effective_mode == Mode::Disabled
            && tdis.matched.is_empty()
            && tdis.near_misses.is_empty()
            && tdis.unknown_facts.is_empty()
    );
    assert_eq!(
        tdis.mode_resolution.last().unwrap().kind,
        ModeStepKind::Effective
    );
    assert!(
        tdis.stages
            .iter()
            .all(|s| s.outcome == StageOutcome::Skipped)
    );
    assert_eq!(
        render_tray(&explain(&tdis, Verbosity::Short), &Catalog::english()),
        "Protection is disabled on this device: nothing was decided."
    );
}

#[test]
fn safety_critical_fold_unknown_and_absorbed_unknowns() {
    let ver = json!({"criterion": {"field": "meta.file_version", "operator": "version_lt", "values": ["3.2"], "safety_critical": true}});
    let p = validated(policy_doc(
        "enforce",
        vec![(
            10,
            "blocklist",
            true,
            vec![rule(
                10,
                "Vulnerable versions",
                json!({"all": [crit("signer.publisher", "equals", &["Example Ltd"]), ver]}),
                json!({"type": "deny"}),
            )],
        )],
    ));
    let o = Obj {
        facts: ObjectFacts::new()
            .with(Field::HashSha256, sha('b'))
            .with_signers(vec![signer("Example Ltd", SignerStatus::Valid)]),
        context: EvaluationContext::default(),
    };
    let t = trace_full(&p, &o);
    assert_eq!(
        t.decision.as_ref().unwrap().reason_code(),
        ReasonCode::MandatoryDeny
    );
    let dec = t.decisive.as_ref().unwrap();
    let leaf = dec
        .criteria
        .iter()
        .find(|c| c.field == Field::MetaFileVersion)
        .unwrap();
    assert_eq!(
        (leaf.raw_result, leaf.result),
        (TriState::Unknown, TriState::Match)
    );
    assert!(t.matched.iter().any(|m| m.rule == dec.rule));

    let pf = fixture();
    let mut of = object(
        'b',
        "Example Ltd",
        "Other",
        "C:\\Tools\\tool.exe",
        Some(false),
    );
    of.facts.path = Some(fixed_path("C:\\Tools\\tool.exe", false).with_fold_unknown());
    let tf = trace_full(&pf, &of);
    assert!(tf.decisive.is_none());
    assert!(
        tf.warnings
            .iter()
            .find(|w| w.code == WarningCode::FoldUnknown)
            .unwrap()
            .rules
            .iter()
            .any(|r| r.display_id.unwrap().to_string() == "R-000003")
    );
    let lines: Vec<String> = explain(&tf, Verbosity::Normal)
        .why_not
        .iter()
        .map(|m| Catalog::english().format(m))
        .collect();
    assert!(lines.iter().any(|l| l == "Rule 'Tools folder' (R-000003) would allow this file, but the path is on a volume whose case rules are not known."), "{lines:?}");
    of.facts.path = Some(fixed_path("C:\\Tools\\tool.exe", false));
    assert!(
        trace_full(&pf, &of)
            .warnings
            .iter()
            .all(|w| w.code != WarningCode::FoldUnknown)
    );

    let pn = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "allowlist",
            false,
            vec![rule(
                1,
                "Nested",
                json!({"any": [{"all": [crit("hash.sha256", "equals", &[&sha('a')]), crit("meta.product_name", "equals", &["Suite"])]}, crit("signer.publisher", "equals", &["Example Ltd"])]}),
                json!({"type": "allow"}),
            )],
        )],
    ));
    let on = Obj {
        facts: ObjectFacts::new().with(Field::HashSha256, sha('b')),
        context: EvaluationContext::default(),
    };
    assert_eq!(
        trace_full(&pn, &on)
            .unknown_facts
            .iter()
            .map(|u| u.field)
            .collect::<Vec<_>>(),
        [Field::SignerPublisher]
    );
}

#[test]
fn near_miss_ranking_caps_omitted_count_and_byte_bound() {
    let rules: Vec<Value> = (1..=12u32)
        .map(|i| {
            let mut all = vec![crit("hash.sha256", "equals", &[&sha('a')])];
            for j in 0..i {
                all.push(crit("meta.product_name", "equals", &[&format!("P{j}")]));
            }
            rule(
                i,
                &format!("R{i}"),
                json!({"all": all}),
                json!({"type": "allow"}),
            )
        })
        .collect();
    let p = validated(policy_doc("enforce", vec![(1, "allowlist", false, rules)]));
    let o = object('a', "X", "Q", "C:\\a.exe", Some(false));
    let t = trace_full(&p, &o);
    assert_eq!(
        (t.near_misses.len(), t.omitted.near_misses),
        (limits::MAX_NEAR_MISSES, 2)
    );
    assert_eq!(
        t.near_misses
            .iter()
            .take(3)
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        ["R1", "R2", "R3"]
    );
    assert_eq!(trace_full(&p, &o), t, "deterministic");
    assert!(
        t.near_misses
            .iter()
            .all(|n| n.failing.len() <= limits::MAX_FAILING)
    );

    // Why-not counts omitted failing criteria.
    let extra = limits::MAX_FAILING + 2;
    let mut all = vec![crit("hash.sha256", "equals", &[&sha('a')])];
    for j in 0..extra {
        all.push(crit("meta.product_name", "equals", &[&format!("P{j}")]));
    }
    let pw = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "allowlist",
            false,
            vec![rule(
                1,
                "Wide",
                json!({"all": all}),
                json!({"type": "allow"}),
            )],
        )],
    ));
    let tw = trace_full(&pw, &o);
    let n = &tw.near_misses[0];
    assert_eq!(
        (n.failing.len(), n.failing_omitted),
        (limits::MAX_FAILING, 2)
    );
    let doc = explain(&tw, Verbosity::Normal);
    assert_eq!(doc.why_not[0].args["more"], (extra - 1).to_string());
    assert!(render_text(&doc, &Catalog::english()).contains(&format!(
        "{} more criteria of that rule also failed.",
        extra - 1
    )));
    let mut one = n.clone();
    one.failing.truncate(1);
    one.failing_omitted = 2;
    let mut t2 = tw.clone();
    t2.near_misses = vec![one.clone()];
    assert_eq!(explain(&t2, Verbosity::Normal).why_not[0].args["more"], "2");
    one.failing_omitted = 0;
    t2.near_misses = vec![one];
    assert!(
        !render_text(&explain(&t2, Verbosity::Normal), &Catalog::english())
            .contains("more criteria")
    );

    // Largest possible trace stays within MAX_TRACE_BYTES.
    let long = "x".repeat(2040);
    let mut big_rules = Vec::new();
    for i in 1..=200u32 {
        let mut all = vec![crit("hash.sha256", "equals", &[&sha('a')])];
        for j in 0..20 {
            all.push(crit(
                "meta.product_name",
                "equals",
                &[&format!("{long}{i}-{j}"), &long, &long, &long, &long, &long],
            ));
        }
        big_rules.push(rule(
            i,
            &"n".repeat(128),
            json!({"all": all}),
            json!({"type": "allow"}),
        ));
        big_rules.push(rule(
            1000 + i,
            &"m".repeat(128),
            crit("hash.sha256", "equals", &[&sha('a')]),
            json!({"type": "audit"}),
        ));
        big_rules.push(with(
            rule(
                2000 + i,
                "d",
                crit("hash.sha256", "equals", &[&sha('a')]),
                json!({"type": "allow"}),
            ),
            "enabled",
            false.into(),
        ));
    }
    let pb = validated(policy_doc("enforce", vec![(1, "mixed", false, big_rules)]));
    let mut ob = object(
        'a',
        &long,
        &"y".repeat(2040),
        &format!("C:\\{}\\a.exe", "p".repeat(200)),
        Some(true),
    );
    ob.facts.signers = Some(
        (0..20)
            .map(|_| signer(&long, SignerStatus::Revoked))
            .collect(),
    );
    let mut opts = TraceOptions::at(TraceLevel::Full);
    opts.bundle_hash = Some(long);
    let tb = trace_with(&pb, &ob, &enforce(&pb), &opts, &ObjectExtras::default());
    assert!(serde_json::to_vec(&tb).unwrap().len() <= limits::MAX_TRACE_BYTES);
    assert_eq!(
        (
            tb.matched.len(),
            tb.near_misses.len(),
            tb.inactive_matches.len()
        ),
        (
            limits::MAX_MATCHED,
            limits::MAX_NEAR_MISSES,
            limits::MAX_INACTIVE
        )
    );
    assert!(tb.omitted.matched > 0);
    let v = serde_json::to_value(&tb).unwrap();
    assert_eq!(
        (
            v["decision"]["annotations"].as_array().unwrap().len(),
            &v["decision"]["annotations_omitted"],
            tb.decision.as_ref().unwrap().annotations().len()
        ),
        (limits::MAX_DECISION_LIST, &json!(190), 200)
    );
}

// ------------------------------------ levels, privacy, timing, explain

#[test]
fn level_policy_privacy_redaction_relaxations_and_timing() {
    let p = fixture();
    let allowed = object(
        'b',
        "Example Ltd",
        "Example Tools",
        "C:\\a.exe",
        Some(false),
    );
    let blocked = object('d', "X", "Y", "C:\\a.exe", Some(false));
    let (t1, t2) = (
        trace_of(&p, &allowed, &enforce(&p), TraceLevel::Minimal),
        trace_of(&p, &blocked, &enforce(&p), TraceLevel::Minimal),
    );
    let l = LevelPolicy::default();
    assert_eq!(
        (
            l.level_for(t1.decision.as_ref(), 0),
            l.level_for(t2.decision.as_ref(), 0),
            l.level_for(None, 0)
        ),
        (
            TraceLevel::Minimal,
            TraceLevel::Standard,
            TraceLevel::Minimal
        )
    );
    assert_eq!(
        LevelPolicy {
            debug_full: true,
            ..l
        }
        .level_for(t1.decision.as_ref(), 0),
        TraceLevel::Full
    );
    let diag = l.with_diagnostic_session(100, DIAGNOSTIC_SESSION_SECS);
    assert_eq!(
        (
            diag.level_for(t1.decision.as_ref(), 1899),
            diag.level_for(t1.decision.as_ref(), 1900)
        ),
        (TraceLevel::Full, TraceLevel::Minimal)
    );
    let audit = audit_fixture();
    assert_eq!(
        trace_of(&audit, &blocked, &enforce(&audit), TraceLevel::Minimal)
            .decision
            .unwrap()
            .outcome(),
        Outcome::Blocked
    );
    let t4 = trace_of(
        &audit,
        &object('b', "X", "Y", "C:\\a.exe", Some(false)),
        &enforce(&audit),
        TraceLevel::Minimal,
    );
    assert_eq!(
        (
            t4.decision.as_ref().unwrap().outcome(),
            l.level_for(t4.decision.as_ref(), 0)
        ),
        (Outcome::AllowedAudit, TraceLevel::Standard)
    );

    // Privacy withholding, keyed digests, debug masking, redactor rules & limits.
    let o = in_group(
        object(
            'b',
            "Other Ltd",
            "Other",
            "C:\\Users\\alice\\script.exe",
            Some(false),
        ),
        &["S-1-5-21-9"],
    );
    let g = trace_full(&p, &o)
        .facts_used
        .into_iter()
        .find(|f| f.field == "user.groups")
        .unwrap();
    assert!(g.withheld && g.values.is_empty() && g.digests.is_empty());
    let mut opts = TraceOptions::at(TraceLevel::Full);
    opts.privacy.digest_key = Some([7; 32]);
    opts.privacy.redactor = Redactor::new(&[r"\\Users\\[^\\]+"]).unwrap();
    let tr = trace_with(&p, &o, &enforce(&p), &opts, &ObjectExtras::default());
    let g = tr
        .facts_used
        .iter()
        .find(|f| f.field == "user.groups")
        .unwrap();
    assert!(
        g.digests.len() == 1
            && g.digests[0].starts_with("hmac-sha256:")
            && g.digests[0].len() == 76
    );
    assert_eq!(
        tr.facts_used
            .iter()
            .find(|f| f.field == "path.file_name")
            .unwrap()
            .values,
        ["script.exe"]
    );
    let json = serde_json::to_string(&tr).unwrap();
    assert!(!json.contains("alice") && !json.contains("S-1-5-21-9\""));
    let dbg = format!("{:?}", opts.privacy);
    assert!(dbg.contains("[set]") && !dbg.contains("7, 7"));
    assert_eq!(
        trace_with(&p, &o, &enforce(&p), &opts, &ObjectExtras::default()),
        tr
    );

    for (pats, input, want) in [
        (
            &["secret=[^ ]+", "token"][..],
            "run --secret=abc --x token y",
            "run --[redacted] --x [redacted] y",
        ),
        (&["secret=[^ ]+", "token"][..], "SECRET=X", "[redacted]"),
        (
            &["token", r"token=\S+"][..],
            "x --token=supersecret y",
            "x --[redacted] y",
        ),
        (
            &["secret", "red", "e", r"\."][..],
            "a secret.",
            "a [redacted]",
        ),
        (&["a", "b"][..], "abab cab", "[redacted] c[redacted]"),
    ] {
        assert_eq!(Redactor::new(pats).unwrap().redact(input), want);
    }
    let input = "x".repeat(1000);
    assert_eq!(
        Redactor::new(&["."]).unwrap().redact(&input),
        privacy::REDACTED
    );
    assert!(
        Redactor::new(&["secret", "red", "e", r"\."])
            .unwrap()
            .redact(&input)
            .len()
            <= input.len() * privacy::REDACTED.len()
    );
    assert!(
        Redactor::new(&["(?<=a)b"]).is_err()
            && Redactor::new(&["x".repeat(privacy::MAX_PATTERN_BYTES + 1)]).is_err()
    );
    let many: Vec<String> = (0..=privacy::MAX_REDACTION_PATTERNS)
        .map(|i| format!("p{i}"))
        .collect();
    assert!(Redactor::new(&many).is_err());

    // Signature relaxations warn with and without a matching signer rule.
    let tool = object(
        'b',
        "Example Ltd",
        "Example Tools",
        "C:\\Apps\\tool.exe",
        Some(false),
    );
    let extras = ObjectExtras {
        signature_relaxations: vec![SignatureRelaxation {
            signature: 0,
            flag: RelaxationFlag::AllowUntrustedRoot,
            suppressed: palisade_core::VerificationError::UntrustedRoot,
        }],
        ..ObjectExtras::default()
    };
    let ts = trace_with(
        &p,
        &tool,
        &enforce(&p),
        &TraceOptions::at(TraceLevel::Standard),
        &extras,
    );
    let w = ts
        .warnings
        .iter()
        .find(|w| w.code == WarningCode::SignatureRelaxed)
        .unwrap();
    assert_eq!(
        w.details,
        ["signature 0: allow_untrusted_root suppressed untrusted_root (7)"]
    );
    assert_eq!(
        w.rules
            .iter()
            .map(|r| r.display_id.unwrap().to_string())
            .collect::<Vec<_>>(),
        ["R-000001", "R-000006"]
    );

    let pe = validated(policy_doc("enforce", vec![(1, "blocklist", false, vec![])]));
    let exp = ObjectExtras {
        signature_relaxations: vec![SignatureRelaxation {
            signature: 0,
            flag: RelaxationFlag::IgnoreExpiry,
            suppressed: palisade_core::VerificationError::Expired,
        }],
        ..ObjectExtras::default()
    };
    let te = trace_with(
        &pe,
        &object('a', "X", "Y", "C:\\a.exe", Some(false)),
        &enforce(&pe),
        &TraceOptions::at(TraceLevel::Standard),
        &exp,
    );
    let lines: Vec<String> = explain(&te, Verbosity::Normal)
        .paragraphs
        .iter()
        .map(|m| Catalog::english().format(m))
        .collect();
    assert!(
        lines.contains(
            &"Warning: a signature was accepted only because a certificate option relaxed a check."
                .to_owned()
        )
    );
    assert!(
        lines.contains(&"Detail: signature 0: ignore_expiry suppressed expired (5).".to_owned())
    );
    assert!(lines.iter().all(|l| !l.contains(": .")));

    // Stage timing uses the supplied clock.
    struct Tick(std::cell::Cell<u64>);
    impl NanoClock for Tick {
        fn now_ns(&self) -> u64 {
            let v = self.0.get();
            self.0.set(v + 10);
            v
        }
    }
    let vars = PathVariables::new();
    let subj = Subject {
        object_type: ObjectType::Executable,
        facts: &tool.facts,
        variables: &vars,
        context: &tool.context,
    };
    let timed = Tracer::new(&p).unwrap().trace_timed(
        &subj,
        &ObjectExtras::default(),
        &enforce(&p),
        TRACE,
        &TraceOptions::at(TraceLevel::Standard),
        &Tick(std::cell::Cell::new(0)),
    );
    for s in &timed.stages {
        assert_eq!(
            s.duration_ns,
            matches!(
                s.name,
                StageName::MandatoryDeny
                    | StageName::Exclusion
                    | StageName::Policy
                    | StageName::Attribute
            )
            .then_some(10)
        );
    }
    assert!(
        trace_std(&p, &tool)
            .stages
            .iter()
            .all(|s| s.duration_ns.is_none())
    );
}

#[test]
fn explain_templates_translations_markdown_and_booleans() {
    let ids: BTreeSet<&str> = explain::ENGLISH.iter().map(|(k, _)| *k).collect();
    assert_eq!(ids.len(), explain::ENGLISH.len(), "duplicate IDs");
    let src = include_str!("explain.rs");
    let code = &src[..src.find("pub const ENGLISH").unwrap()];
    let prefixes = [
        "summary-",
        "reason-",
        "why-not-",
        "suggest-",
        "warning-",
        "unknown-",
        "heading-",
        "column-",
        "mode-step",
    ];
    let singles = [
        "mode",
        "stage",
        "overridden",
        "inactive",
        "scope-rejected",
        "scope-rejected-schedule",
        "inactive-not-yet",
        "inactive-expired",
        "tray-with-reason",
    ];
    let mut checked = 0;
    for lit in code.split('"').skip(1).step_by(2) {
        if lit.contains(' ')
            || !(prefixes.iter().any(|p| lit.starts_with(p)) || singles.contains(&lit))
        {
            continue;
        }
        checked += 1;
        if ["summary-would-block", "summary-override"].contains(&lit) {
            for suf in ["-rule", "-implicit"] {
                assert!(ids.contains(format!("{lit}{suf}").as_str()), "{lit}{suf}");
            }
            continue;
        }
        assert!(ids.contains(lit), "no English template for {lit}");
    }
    assert!(checked > 40, "{checked}");

    let (p, c) = (fixture(), Catalog::english());
    let doc = explain(
        &trace_full(
            &p,
            &object(
                'b',
                "Example Pty Ltd",
                "Example Tools",
                "C:\\Apps\\tool.exe",
                Some(false),
            ),
        ),
        Verbosity::Detailed,
    );
    for m in std::iter::once(&doc.summary)
        .chain(&doc.paragraphs)
        .chain(&doc.why_not)
    {
        assert_ne!(c.format(m), m.id);
    }

    let fr =
        Catalog::with_translation("# Test\nsummary-blocked = Bloqué par { $rule }.\n").unwrap();
    let ds = explain(
        &trace_std(
            &p,
            &in_group(
                object(
                    'b',
                    "Other Ltd",
                    "Other",
                    "C:\\Apps\\script.exe",
                    Some(false),
                ),
                &[],
            ),
        ),
        Verbosity::Short,
    );
    assert_eq!(
        fr.format(&ds.summary),
        "Bloqué par 'Block script hosts for standard users' (R-000004)."
    );
    assert!(
        fr.format(ds.reason.as_ref().unwrap())
            .starts_with("you are not in")
    );
    assert!(
        Catalog::with_translation("nope = x").is_err()
            && Catalog::with_translation("just text").is_err()
    );

    let pm = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "blocklist",
            false,
            vec![rule(
                1,
                "[click](https://evil.example) <b>*x*</b>",
                crit("hash.sha256", "equals", &[&sha('a')]),
                json!({"type": "deny"}),
            )],
        )],
    ));
    let md = render_markdown(
        &explain(
            &trace_std(&pm, &object('a', "X", "Y", "C:\\a.exe", Some(false))),
            Verbosity::Normal,
        ),
        &c,
    );
    assert!(
        !md.contains("[click](https")
            && !md.contains("<b>")
            && md.contains(r"\[click\]\(https://evil.example\)"),
        "{md}"
    );

    let pb = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "blocklist",
            false,
            vec![rule(
                1,
                "No elevated tools",
                json!({"all": [crit("hash.sha256", "equals", &[&sha('a')]), {"criterion": {"field": "user.is_elevated", "operator": "is_true"}}]}),
                json!({"type": "deny"}),
            )],
        )],
    ));
    let mut ob = object('a', "X", "Y", "C:\\a.exe", Some(false));
    ob.context.user.is_elevated = Some(true);
    let db = explain(&trace_full(&pb, &ob), Verbosity::Short);
    assert_eq!(
        render_tray(&db, &c),
        "Blocked by rule 'No elevated tools' (R-000001). This is because user.is_elevated is true."
    );
    assert!(render_markdown(&db, &c).contains("_user.is\\_elevated is true_"));
    ob.context.user.is_elevated = Some(false);
    let df = explain(&trace_full(&pb, &ob), Verbosity::Detailed);
    assert!(df.paragraphs.iter().chain(&df.why_not).map(|m| c.format(m)).any(|l| l == "Rule 'No elevated tools' (R-000001) would block this file, but user.is_elevated is not true."));
}

// ---------------------------------------------- draft rules & mode steps

#[test]
fn draft_identity_fallbacks_nfc_and_precedence_suggestions() {
    let p = validated(policy_doc("enforce", vec![(1, "blocklist", false, vec![])]));
    let draft = |facts: ObjectFacts| {
        trace_std(
            &p,
            &Obj {
                facts,
                context: EvaluationContext::default(),
            },
        )
        .allow_suggestion
    };

    let mut o = object(
        'a',
        "Example Ltd",
        "Example Tools",
        "C:\\a.exe",
        Some(false),
    );
    assert_eq!(
        trace_std(&p, &o).allow_suggestion.unwrap().identity,
        DraftIdentity::Hash
    );
    o.facts = ObjectFacts::new()
        .with(Field::MetaProductName, "Example Tools")
        .with(Field::MetaFileVersion, "2.1 (beta)")
        .with_signers(vec![signer("Example Ltd", SignerStatus::Valid)]);
    let d = trace_std(&p, &o).allow_suggestion.unwrap();
    assert_eq!(d.identity, DraftIdentity::PublisherProductVersion);
    let p2 = validated(add_draft_rule(
        validated(policy_doc("enforce", vec![(1, "blocklist", false, vec![])])),
        &d.object_types,
        &d.r#match,
    ));
    assert_eq!(
        trace_of(&p2, &o, &enforce(&p2), TraceLevel::Minimal)
            .decision
            .unwrap()
            .outcome(),
        Outcome::Allowed
    );

    // Invalid/unsafe facts fall back or yield no draft.
    for facts in [
        ObjectFacts::new()
            .with_path(PathFact::new("C:\\a.exe", &VolumeMap::new()).with_user_writable(true))
            .with_signers(vec![signer("Example Ltd", SignerStatus::Revoked)]),
        ObjectFacts::new().with_path(fixed_path("C:\\Tools\\%TEMP%\\a.exe", false)),
        ObjectFacts::new().with_path(fixed_path("C:\\Apps\\a.exe", false).with_fold_unknown()),
        ObjectFacts::new().with_path(fixed_path("C:\\Apps\\cafe\u{301}.exe", false)),
    ] {
        assert!(draft(facts).is_none());
    }
    for (facts, want) in [
        (
            ObjectFacts::new()
                .with(Field::HashSha256, "abcd")
                .with_signers(vec![signer("Example Ltd", SignerStatus::Valid)]),
            DraftIdentity::Publisher,
        ),
        (
            ObjectFacts::new()
                .with(Field::MetaProductName, "")
                .with_signers(vec![signer("Example Ltd", SignerStatus::Valid)]),
            DraftIdentity::Publisher,
        ),
        (
            ObjectFacts::new()
                .with(Field::MetaProductName, "Tools\tX")
                .with_signers(vec![signer("Example Ltd", SignerStatus::Valid)]),
            DraftIdentity::Publisher,
        ),
        (
            ObjectFacts::new().with_path(fixed_path("C:\\Apps\\a.exe", false)),
            DraftIdentity::Path,
        ),
        (
            ObjectFacts::new().with_path(fixed_path("C:\\Apps\\caf\u{e9}.exe", false)),
            DraftIdentity::Path,
        ),
    ] {
        assert_eq!(draft(facts).unwrap().identity, want);
    }

    let mut opts = TraceOptions::at(TraceLevel::Standard);
    opts.privacy.redactor = Redactor::new(&["beta"]).unwrap();
    let o_red = Obj {
        facts: ObjectFacts::new()
            .with(Field::MetaProductName, "Tools")
            .with(Field::MetaFileVersion, "2.0 beta")
            .with_signers(vec![signer("Example Ltd", SignerStatus::Valid)])
            .with_path(fixed_path("C:\\Apps\\a.exe", false)),
        context: EvaluationContext::default(),
    };
    assert_eq!(
        trace_with(&p, &o_red, &enforce(&p), &opts, &ObjectExtras::default())
            .allow_suggestion
            .unwrap()
            .identity,
        DraftIdentity::PublisherProduct
    );
    let relaxed = ObjectExtras {
        signature_relaxations: vec![SignatureRelaxation {
            signature: 0,
            flag: RelaxationFlag::IgnoreExpiry,
            suppressed: palisade_core::VerificationError::Expired,
        }],
        ..ObjectExtras::default()
    };
    assert_eq!(
        trace_with(
            &p,
            &o_red,
            &enforce(&p),
            &TraceOptions::at(TraceLevel::Standard),
            &relaxed
        )
        .allow_suggestion
        .unwrap()
        .identity,
        DraftIdentity::Path
    );

    // Suggestion respects precedence model.
    let deny_model = |model: &str| {
        let mut doc = policy_doc(
            "enforce",
            vec![(
                1,
                "mixed",
                false,
                vec![rule(
                    1,
                    "Block tool",
                    crit("path.file_name", "equals", &["tool.exe"]),
                    json!({"type": "deny"}),
                )],
            )],
        );
        doc.policy.precedence_model = serde_json::from_value(model.into()).unwrap();
        validated(doc)
    };
    let tool = object(
        'b',
        "Example Ltd",
        "Example Tools",
        "C:\\Apps\\tool.exe",
        Some(false),
    );
    let suggestion = |pol: &ValidatedPolicy| {
        let t = trace_std(pol, &tool);
        assert_eq!(
            t.allow_suggestion.as_ref().unwrap().caveats,
            ["deny_rule_matched"]
        );
        let (doc, c) = (explain(&t, Verbosity::Normal), Catalog::english());
        let heading = c.format(&explain::Message {
            id: "heading-suggestion",
            args: Default::default(),
        });
        let line = render_text(&doc, &c)
            .lines()
            .skip_while(|l| *l != heading)
            .nth(1)
            .unwrap()
            .to_owned();
        (
            doc.suggestion.as_ref().unwrap().args["effect"].clone(),
            line,
        )
    };
    let pd = deny_model("deny_wins");
    let (eff, txt) = suggestion(&pd);
    assert!(
        eff == "deny_wins"
            && !txt.contains("would allow")
            && txt.contains("no allow rule can stop it"),
        "{txt}"
    );
    let d_ref = trace_std(&pd, &tool).allow_suggestion.unwrap();
    let pd2 = validated(add_draft_rule(pd, &d_ref.object_types, &d_ref.r#match));
    assert_eq!(
        trace_of(&pd2, &tool, &enforce(&pd2), TraceLevel::Minimal)
            .decision
            .unwrap()
            .outcome(),
        Outcome::Blocked
    );

    let pa = deny_model("allow_wins");
    let (eff, txt) = suggestion(&pa);
    assert!(eff == "deny" && txt.contains("may allow"), "{txt}");
    let pa2 = validated(add_draft_rule(pa, &d_ref.object_types, &d_ref.r#match));
    assert_eq!(
        trace_of(&pa2, &tool, &enforce(&pa2), TraceLevel::Minimal)
            .decision
            .unwrap()
            .outcome(),
        Outcome::Allowed
    );

    let tx = trace_std(
        &fixture(),
        &object('b', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false)),
    );
    assert!(tx.allow_suggestion.as_ref().unwrap().caveats.is_empty());
    let dx = explain(&tx, Verbosity::Normal);
    assert_eq!(dx.suggestion.as_ref().unwrap().args["effect"], "allow");
    assert!(render_text(&dx, &Catalog::english()).contains("it would allow this file"));
}

#[test]
fn mode_steps_cover_type_modes_rule_overrides_and_offline() {
    let mut doc = fixture().into_document();
    doc.policy.mode = Mode::Audit;
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Executable, Mode::Monitor);
    doc.policy.mode_options.mode_disconnected = Some(Mode::Enforce);
    doc.rule_sets[0].rules[3].enforcement_override = EnforcementOverride::NeverEnforce;
    let p = validated(doc);
    let o = in_group(
        object(
            'b',
            "Other Ltd",
            "Other",
            "C:\\Apps\\script.exe",
            Some(false),
        ),
        &[],
    );
    let offline = DeviceState {
        connectivity: Connectivity::Disconnected,
        ..enforce(&p)
    };
    let t = trace_of(&p, &o, &offline, TraceLevel::Standard);
    assert_eq!(
        (
            t.decision.as_ref().unwrap().outcome(),
            t.decision.as_ref().unwrap().reason_code()
        ),
        (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown)
    );
    assert_eq!(
        t.mode_resolution
            .iter()
            .map(|s| (s.kind, s.mode))
            .collect::<Vec<_>>(),
        [
            (ModeStepKind::DeviceMode, Mode::Audit),
            (ModeStepKind::Disconnected, Mode::Enforce),
            (ModeStepKind::ObjectType, Mode::Enforce),
            (ModeStepKind::Effective, Mode::Enforce),
            (ModeStepKind::Applied, Mode::Enforce),
        ]
    );
    assert_eq!(
        t.matched
            .iter()
            .find(|m| m.name.starts_with("Block"))
            .unwrap()
            .role,
        MatchRole::Overridden
    );
    assert_eq!(
        trace_of(
            &p,
            &o,
            &DeviceState {
                lockdown: true,
                ..offline
            },
            TraceLevel::Standard
        )
        .mode_resolution[0]
            .kind,
        ModeStepKind::Lockdown
    );

    let mut doc = fixture().into_document();
    doc.policy.mode = Mode::Audit;
    doc.rule_sets[0].rules[3].enforcement_override = EnforcementOverride::AlwaysEnforce;
    let p = validated(doc);
    assert_eq!(
        trace_std(&p, &o)
            .mode_resolution
            .iter()
            .map(|s| (s.kind, s.applied, s.mode))
            .collect::<Vec<_>>(),
        [
            (ModeStepKind::DeviceMode, false, Mode::Audit),
            (ModeStepKind::RuleOverride, true, Mode::Enforce),
            (ModeStepKind::Effective, true, Mode::Enforce),
            (ModeStepKind::Applied, false, Mode::Enforce),
        ]
    );
}

// --------------------------------------------------------- proptests

fn any_state() -> impl Strategy<Value = DeviceState> {
    (
        proptest::sample::select(vec![
            Mode::Disabled,
            Mode::Monitor,
            Mode::Audit,
            Mode::Learning,
            Mode::Enforce,
        ]),
        any::<bool>(),
        proptest::sample::select(vec![
            None,
            Some(SessionKind::Audit),
            Some(SessionKind::FullBypass),
        ]),
        proptest::bool::weighted(0.2),
    )
        .prop_map(|(mode, offline, session, lockdown)| DeviceState {
            mode,
            connectivity: if offline {
                Connectivity::Disconnected
            } else {
                Connectivity::Connected
            },
            session,
            lockdown,
        })
}

fn any_facts() -> impl Strategy<Value = ObjectFacts> {
    (
        proptest::option::of(proptest::sample::select(vec!['a', 'b'])),
        proptest::option::of(proptest::sample::select(vec!["Example Ltd", "Other"])),
        proptest::option::of(any::<bool>()),
        proptest::option::of(proptest::sample::select(vec![
            "1.0",
            "2.5.1",
            "not a version",
        ])),
    )
        .prop_map(|(h, p, w, v)| {
            let mut f = ObjectFacts::new();
            if let Some(h) = h {
                f.set(Field::HashSha256, sha(h));
            }
            if let Some(v) = v {
                f.set(Field::MetaFileVersion, v);
            }
            if let Some(p) = p {
                f.signers = Some(vec![signer(p, SignerStatus::Valid)]);
            }
            let mut path = PathFact::new("C:\\Tools\\Sub\\tool.exe", &VolumeMap::new());
            path.user_writable = w;
            f.with_path(path)
        })
}

fn retree(doc: &mut PolicyDocument, picks: &[u8]) {
    let leaves = [
        crit("hash.sha256", "equals", &[&sha('a')]),
        crit("signer.publisher", "equals", &["Example Ltd"]),
        crit("path.directory", "starts_with", &["C:\\Tools"]),
        crit("meta.file_version", "version_ge", &["2.0"]),
    ];
    for (i, r) in doc
        .rule_sets
        .iter_mut()
        .flat_map(|s| s.rules.iter_mut())
        .enumerate()
    {
        let p = picks.get(i % picks.len().max(1)).copied().unwrap_or(0);
        let (a, b) = (
            leaves[usize::from(p % 3)].clone(),
            leaves[usize::from((p / 3) % 4)].clone(),
        );
        let tree = match (p / 12) % 4 {
            0 => a,
            1 => json!({"all": [a, b]}),
            2 => json!({"any": [a, b]}),
            _ => json!({"all": [a, {"not": b}]}),
        };
        r.match_ = serde_json::from_value(tree).unwrap();
    }
}

fn to_snapshot(i: usize, f: &ObjectFacts, s: &DeviceState, t: ObjectType) -> FactsSnapshot {
    FactsSnapshot {
        event_id: format!("e{i:04}"),
        device_id: Some(format!("d{}", i % 3)),
        timestamp: Some(1_000 + i64::try_from(i).unwrap()),
        object_type: t,
        facts: SnapshotFacts {
            values: [Field::HashSha256, Field::MetaFileVersion]
                .into_iter()
                .filter_map(|k| f.get(k).map(|v| (k, v.to_owned())))
                .collect(),
            path: f.path.as_ref().map(|p| SnapshotPath {
                short_name_unresolved: p.short_name_unresolved,
                fold_unknown: p.fold_unknown,
                user_writable: p.user_writable,
                ..snap_path(p.path.as_str())
            }),
            signers: f.signers.as_ref().map(|v| {
                v.iter()
                    .map(|s| snap_signer(SnapshotSignerStatus::Valid, s.publisher.clone()))
                    .collect()
            }),
        },
        device_state: SnapshotState {
            mode: Some(s.mode),
            disconnected: s.connectivity == Connectivity::Disconnected,
            session: s.session.map(|k| match k {
                SessionKind::Audit => simulate::SnapshotSession::Audit,
                SessionKind::FullBypass => simulate::SnapshotSession::FullBypass,
            }),
            lockdown: s.lockdown,
        },
        ..snap_of(SnapshotFacts::default())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Trace agrees with Evaluator across random policies, clocks, windows, and states.
    #[test]
    fn the_trace_agrees_with_the_evaluator(
        mut doc in crate::model::arbitrary::document(),
        picks in proptest::collection::vec(any::<u8>(), 1..16),
        facts in any_facts(),
        state in any_state(),
        t in proptest::sample::select(ObjectType::ALL.to_vec()),
        early in any::<bool>(),
        clock in proptest::option::of((-20i64..20, -20i64..20, any::<bool>())),
        windows in proptest::collection::vec(proptest::option::of((-10i64..10, 1i64..10, any::<bool>())), 1..6),
    ) {
        retree(&mut doc, &picks);
        for (r, w) in doc.rule_sets.iter_mut().flat_map(|s| s.rules.iter_mut()).zip(windows.iter().cycle()) {
            if let Some((start, len, open_start)) = w {
                r.activates_at = (!open_start).then_some(day(*start));
                r.expires_at = Some(day(start + len));
            }
        }
        let policy = doc.validate();
        prop_assume!(policy.is_ok());
        let policy = policy.unwrap();
        let vars = PathVariables::new();
        let mut ctx = EvaluationContext::new();
        if early { ctx.device.boot_phase = Some(BootPhase::Early); }
        let subject = Subject { object_type: t, facts: &facts, variables: &vars, context: &ctx };
        let (mut tracer, mut evaluator) = (Tracer::new(&policy).unwrap(), Evaluator::new(&policy).unwrap());
        if let Some((now, floor, anchored)) = clock {
            let c = RuleClock { now: day(now), floor: day(floor), anchored };
            tracer.set_clock(c);
            evaluator.set_clock(c);
        }
        let tr = tracer.trace(&subject, &ObjectExtras::default(), &state, TRACE, &TraceOptions::at(TraceLevel::Full));
        let direct = evaluator.evaluate_in(&subject, &state, TRACE);
        for i in &tr.inactive_matches {
            let r = policy.document().rule_sets.iter().flat_map(|s| &s.rules).find(|r| r.id == i.rule.rule_id).unwrap();
            prop_assert!(!evaluator.activity_of(r).is_active());
        }
        prop_assert_eq!(&tr.decision, &direct);
        let ids: Vec<RuleId> = tr.matched.iter().map(|m| m.rule.rule_id).collect();
        let mut expect = if direct.is_some() { tracer.evaluator().matching_ids(&subject) } else { Vec::new() };
        expect.sort();
        expect.truncate(limits::MAX_MATCHED);
        prop_assert_eq!(ids, expect);
        for r in &tracer.rules {
            let res = r.evaluate(&subject);
            if !res.type_applies { continue; }
            let compiled = crate::condition::CompiledMatch::compile(&r.rule.match_).unwrap();
            let ctx2 = crate::ops::EvalContext { action: r.action(), variables: &vars, context: &ctx };
            let un = match &r.rule.action {
                crate::model::Action::Deny(o) if o.on_unparseable == UnknownAs::Match => crate::condition::Unparseable::FavourMatch,
                _ => crate::condition::Unparseable::Unknown,
            };
            prop_assert_eq!(res.tree, compiled.eval_with(&facts, &ctx2, un).result);
            prop_assert_eq!(r.failing(&res).is_empty(), res.tree == Tri::Match);
        }
        if let Some(d) = &tr.decision {
            let last = tr.mode_resolution.iter().rev().nth(1).unwrap();
            prop_assert_eq!((last.kind, tr.mode_resolution.last().unwrap().mode, last.mode), (ModeStepKind::Effective, d.mode(), tr.effective_mode));
            prop_assert_eq!(tr.mode_resolution[tr.mode_resolution.len() - 3].mode, last.mode, "{:?}", tr.mode_resolution);
            prop_assert_eq!(tr.stages.iter().filter(|s| s.outcome == StageOutcome::Decided).count(), 1);
        }
        prop_assert!(serde_json::to_vec(&tr).unwrap().len() <= limits::MAX_TRACE_BYTES);
    }

    /// Simulator reproduces agent decisions identically across thread counts.
    #[test]
    fn the_simulator_reproduces_agent_decisions(
        mut doc in crate::model::arbitrary::document(),
        picks in proptest::collection::vec(any::<u8>(), 1..16),
        events in proptest::collection::vec((any_facts(), any_state(), proptest::sample::select(ObjectType::ALL.to_vec())), 1..24),
    ) {
        retree(&mut doc, &picks);
        let policy = doc.validate();
        prop_assume!(policy.is_ok());
        let policy = policy.unwrap();
        let mut recorded: Vec<FactsSnapshot> = events.iter().enumerate().map(|(i, (f, s, t))| to_snapshot(i, f, s, *t)).collect();
        let evaluator = Evaluator::new(&policy).unwrap();
        for (snap, (f, s, t)) in recorded.iter_mut().zip(&events) {
            let (vars, ctx) = (PathVariables::new(), EvaluationContext::new());
            let d = evaluator.evaluate_in(&Subject { object_type: *t, facts: f, variables: &vars, context: &ctx }, s, simulate::trace_id(&snap.event_id));
            snap.recorded = Some(simulate::RecordedDecision { outcome: SimOutcome::of(d.as_ref()), rule_id: d.as_ref().and_then(|d| d.matched_rule()).map(|r| r.rule_id) });
            prop_assert_eq!(Simulator::new(&policy).unwrap().decide_all(std::slice::from_ref(snap)).unwrap().remove(0), d);
        }
        let (one, many) = (Simulator::new(&policy).unwrap().with_threads(1), Simulator::new(&policy).unwrap().with_threads(4));
        prop_assert!(simulate::cross_check(&one, &recorded).unwrap().is_empty());
        prop_assert_eq!(one.run(&recorded, None).unwrap(), many.run(&recorded, None).unwrap());
    }

    /// Every draft rule validates and allows the subject it was built from.
    #[test]
    fn every_draft_is_a_valid_rule_that_allows(
        hash in proptest::option::of(proptest::sample::select(vec!["abcd".to_owned(), sha('a'), String::new(), format!("0x{}", sha('a')), sha('A')])),
        product in proptest::option::of(proptest::sample::select(vec!["".to_owned(), "Tools".to_owned(), "a\u{7}b".to_owned()])),
        version in proptest::option::of(proptest::sample::select(vec!["2.0".to_owned(), "x".to_owned(), "1.2 (b)".to_owned()])),
        publisher in proptest::option::of(proptest::sample::select(vec!["Example Ltd".to_owned(), "".to_owned()])),
        path in proptest::sample::select(vec!["C:\\Apps\\a.exe", "C:\\%TEMP%\\a.exe", "relative.exe"]),
    ) {
        let p = validated(policy_doc("enforce", vec![(1, "mixed", false, vec![])]));
        let mut f = ObjectFacts::new().with_path(fixed_path(path, false));
        if let Some(h) = &hash { f.set(Field::HashSha256, h.clone()); }
        if let Some(v) = &product { f.set(Field::MetaProductName, v.clone()); }
        if let Some(v) = &version { f.set(Field::MetaFileVersion, v.clone()); }
        if let Some(v) = &publisher { f.signers = Some(vec![signer(v, SignerStatus::Valid)]); }
        let o = Obj { facts: f, context: EvaluationContext::default() };
        let Some(d) = trace_std(&p, &o).allow_suggestion else { return Ok(()) };
        let p2 = add_draft_rule(p, &d.object_types, &d.r#match).validate();
        prop_assert!(p2.is_ok(), "{:?}", p2.err());
        let p2 = p2.unwrap();
        prop_assert_eq!(trace_of(&p2, &o, &enforce(&p2), TraceLevel::Minimal).decision.unwrap().outcome(), Outcome::Allowed);
    }
}

// ------------------------------------ simulator, readiness, policy tests

#[test]
fn simulator_snapshots_diff_readiness_and_object_keys() {
    let f = read_snapshots(SNAPSHOTS).unwrap();
    assert_eq!(f.snapshots.len(), 7);
    assert!(matches!(
        read_snapshots(&SNAPSHOTS.replacen(
            "facts_schema_version: \"1.0.0\"",
            "facts_schema_version: \"2.0.0\"",
            1
        )),
        Err(simulate::SnapshotError::UnsupportedVersion(_))
    ));
    assert!(matches!(
        read_snapshots(&SNAPSHOTS.replacen("\"1.0.0\"", "\"1.1.0\"", 1)),
        Err(simulate::SnapshotError::UnsupportedVersion(_))
    ));
    assert!(matches!(
        read_snapshots(&format!(
            "{SNAPSHOTS}  - event_id: e1\n    object_type: executable\n"
        )),
        Err(simulate::SnapshotError::DuplicateEvent(_))
    ));
    assert!(
        read_snapshots(&SNAPSHOTS.replacen(
            "object_type: executable",
            "object_type: executable\n    unknown_field: 1",
            1
        ))
        .is_err()
    );

    let base = "facts_schema_version: \"1.0.0\"\nsnapshots:\n  - event_id: e1\n    object_type: executable\n";
    for bad_vars in [
        format!(
            "{SNAPSHOTS}  - event_id: e99\n    object_type: executable\n    variables: {{NOPE: ['C:\\\\x']}}\n"
        ),
        format!("{base}    variables: {{TEMP: ['C:\\\\t'], TMP: ['C:\\\\u']}}\n"),
        format!("{base}    variables: {{windir: ['C:\\\\w'], WINDIR: ['C:\\\\w']}}\n"),
    ] {
        assert!(matches!(
            read_snapshots(&bad_vars),
            Err(simulate::SnapshotError::Invalid { .. })
        ));
    }
    assert!(
        read_snapshots(&base.replace("1.0.0", "1.0.7")).is_ok()
            && read_snapshots(&base.replace("1.0.0", "1.1.0")).is_err()
    );

    let t = Simulator::new(&fixture())
        .unwrap()
        .trace(&f.snapshots[3], &TraceOptions::at(TraceLevel::Full))
        .unwrap();
    assert!(
        t.unknown_facts
            .iter()
            .any(|u| u.field == Field::MetaProductName)
    );

    // Diff summary, aggregates, change sets, events, and simulation snapshot.
    let p = audit_fixture();
    let r = Simulator::new(&p)
        .unwrap()
        .run(&f.snapshots, Some(&Candidate::Mode(Mode::Enforce)))
        .unwrap();
    assert_eq!(
        (
            r.summary.events,
            r.summary.newly_blocked,
            r.summary.newly_allowed,
            r.summary.unchanged
        ),
        (7, 3, 0, 4)
    );
    assert_eq!(
        r.changes
            .iter()
            .map(|c| c.event_id.as_str())
            .collect::<Vec<_>>(),
        ["e2", "e4", "e5"]
    );
    assert_eq!(
        (
            r.by_device[0].key.as_str(),
            r.by_device[0].counts.newly_blocked
        ),
        ("dev-1", 2)
    );
    snapshot("simulation", &r);

    let fx = fixture();
    let change = ChangeSet {
        remove_rules: vec![rule_id(4).parse().unwrap()],
        enable_rules: vec![rule_id(5).parse().unwrap()],
        ..ChangeSet::default()
    };
    let rc = Simulator::new(&fx)
        .unwrap()
        .run(&f.snapshots, Some(&Candidate::Change(change)))
        .unwrap();
    let by: BTreeMap<&str, simulate::Change> = rc
        .changes
        .iter()
        .map(|c| (c.event_id.as_str(), c.change))
        .collect();
    assert_eq!(
        (by.get("e4"), by.get("e5"), rc.candidate_revision),
        (
            Some(&simulate::Change::ChangedAttribution),
            Some(&simulate::Change::NewlyAllowed),
            Some(8)
        )
    );
    let events = Simulator::new(&fx)
        .unwrap()
        .events(&f.snapshots, Some(&Candidate::Mode(Mode::Audit)))
        .unwrap();
    assert_eq!(events.len(), 7);
    let e3 = events.iter().find(|e| e.event_id == "e3").unwrap();
    assert_eq!(
        (
            e3.current.reason_code,
            e3.candidate.as_ref().unwrap().outcome
        ),
        (Some(ReasonCode::MandatoryDeny), SimOutcome::Blocked)
    );
    let bad = ChangeSet {
        remove_rules: vec![rule_id(77).parse().unwrap()],
        ..ChangeSet::default()
    };
    assert!(
        Simulator::new(&fx)
            .unwrap()
            .run(&f.snapshots, Some(&Candidate::Change(bad)))
            .is_err()
    );

    // Changed outcomes rank device aggregates first.
    let mut snaps: Vec<FactsSnapshot> = (0..5)
        .map(|i| FactsSnapshot {
            event_id: format!("a{i}"),
            device_id: Some("dev-a".to_owned()),
            ..f.snapshots[0].clone()
        })
        .collect();
    snaps.push(FactsSnapshot {
        device_id: Some("dev-b".to_owned()),
        ..f.snapshots[1].clone()
    });
    let rm = Candidate::Change(ChangeSet {
        remove_rules: vec![rule_id(1).parse().unwrap()],
        ..ChangeSet::default()
    });
    let rr = Simulator::new(&p).unwrap().run(&snaps, Some(&rm)).unwrap();
    assert_eq!(
        (
            rr.summary.changed_outcome,
            rr.by_device[0].key.as_str(),
            rr.by_device[0].counts.changed_outcome
        ),
        (5, "dev-a", 5)
    );

    // Readiness report, gate thresholds, and snapshot.
    let opts = readiness::ReadinessOptions {
        until: 1_700_000_000 + 86_400,
        days: 1,
        max_would_block: 1,
        ack_threshold: Some(2),
        top_objects: 5,
    };
    let rd = readiness::readiness(&p, &f.snapshots, &opts).unwrap();
    assert_eq!(
        (
            rd.gate.would_block_events,
            rd.gate.devices_affected,
            rd.events_outside_window
        ),
        (3, 2, 1)
    );
    assert!(rd.gate.ack_required && rd.top_objects[0].recommended_rule.is_some());
    assert_eq!(
        rd.gate.message,
        "3 would-block events across 2 devices in the last 1 day"
    );
    assert_eq!(
        rd.devices
            .iter()
            .map(|d| (d.device_id.as_str(), d.ready))
            .collect::<Vec<_>>(),
        [("dev-1", false), ("dev-2", true), ("dev-3", true)]
    );
    snapshot("readiness", &rd);
    for ack in [Some(3), None] {
        assert!(
            !readiness::readiness(
                &p,
                &f.snapshots,
                &readiness::ReadinessOptions {
                    ack_threshold: ack,
                    ..opts
                }
            )
            .unwrap()
            .gate
            .ack_required
        );
    }

    // Object keys across spellings, short names, and unknown fold (#399).
    let key = |facts| simulate::object_key(&snap_of(facts));
    let hashed = |h: String| SnapshotFacts {
        values: [(Field::HashSha256, h)].into_iter().collect(),
        ..Default::default()
    };
    let pathed = |raw: &str| SnapshotFacts {
        path: Some(snap_path(raw)),
        ..Default::default()
    };
    let signed = |st, pub_name: &str| SnapshotFacts {
        signers: Some(vec![snap_signer(st, Some(pub_name.to_owned()))]),
        ..Default::default()
    };
    assert_eq!(key(hashed(sha('A'))), key(hashed(sha('a'))));
    assert_eq!(
        key(pathed("C:/Apps/Tool.exe")),
        key(pathed("c:\\apps\\tool.exe"))
    );
    assert_eq!(
        key(signed(SnapshotSignerStatus::Valid, "Example Ltd")),
        key(signed(SnapshotSignerStatus::Valid, "EXAMPLE LTD"))
    );
    for f_none in [
        hashed(format!("0x{}", sha('a'))),
        pathed("relative.exe"),
        signed(SnapshotSignerStatus::Revoked, "Example Ltd"),
        signed(SnapshotSignerStatus::Valid, ""),
    ] {
        assert_eq!(key(f_none), None);
    }
    let s_valid = snap_signer(SnapshotSignerStatus::Valid, Some("Example Ltd".to_owned()));
    let short = SnapshotFacts {
        path: Some(SnapshotPath {
            short_name_unresolved: true,
            ..snap_path("C:\\PROGRA~1\\Tools\\x.exe")
        }),
        signers: Some(vec![s_valid.clone()]),
        ..Default::default()
    };
    assert_eq!(
        key(short.clone()),
        key(SnapshotFacts {
            signers: Some(vec![s_valid]),
            ..Default::default()
        })
    );
    assert_eq!(key(short.clone()).as_deref(), Some("publisher:EXAMPLE LTD"));
    let mut odd = SnapshotFacts {
        path: Some(SnapshotPath {
            fold_unknown: true,
            ..snap_path("\\\\srv\\share\\x.exe")
        }),
        ..short.clone()
    };
    assert_eq!(key(odd.clone()).as_deref(), Some("publisher:EXAMPLE LTD"));
    odd.path.as_mut().unwrap().fold_unknown = false;
    assert_eq!(key(odd).as_deref(), Some("path:\\\\SRV\\SHARE\\X.EXE"));
    assert_eq!(
        key(SnapshotFacts {
            signers: None,
            ..short
        }),
        None
    );
}

#[test]
fn policy_tests_junit_and_programmatic_validation() {
    let fx = fixture();
    let file =
        policy_test::read_tests(include_str!("../../tests/fixtures/trace/policy-tests.yaml"))
            .unwrap();
    let r = policy_test::run(&fx, "fixture", &file).unwrap();
    assert_eq!((r.failed(), r.exit_code()), (1, 1), "{r:#?}");
    let failed = r.results.iter().find(|x| !x.passed).unwrap();
    assert_eq!(failed.name, "a deliberately wrong expectation");
    assert_eq!(failed.failures, ["outcome: expected allowed, got blocked"]);
    assert!(
        failed
            .explanation
            .as_deref()
            .unwrap()
            .starts_with("Blocked: no rule allows")
    );
    snapshot_text("policy-tests.junit.xml", &r.junit());

    let passing = policy_test::TestFile {
        tests: file
            .tests
            .into_iter()
            .filter(|t| t.name != "a deliberately wrong expectation")
            .collect(),
        ..file
    };
    assert_eq!(
        policy_test::run(&fx, "fixture", &passing)
            .unwrap()
            .exit_code(),
        0
    );
    assert!(policy_test::read_tests("policy_tests_version: \"1.0.0\"\ntests:\n  - name: x\n    given: {object_type: executable}\n    expect: {}\n").is_err());

    let given = policy_test::Given {
        object_type: ObjectType::Executable,
        facts: Default::default(),
        variables: Default::default(),
        context: Default::default(),
        device_state: Default::default(),
    };
    let case = |name: &str, expect| policy_test::TestCase {
        name: name.to_owned(),
        given: given.clone(),
        expect,
    };
    let tf = |tests| policy_test::TestFile {
        policy_tests_version: policy_test::POLICY_TESTS_VERSION.to_owned(),
        tests,
    };
    let no_rule = policy_test::Expect {
        no_rule: true,
        ..Default::default()
    };
    assert!(matches!(
        policy_test::run(&fx, "s", &tf(vec![case("nothing", Default::default())])),
        Err(simulate::SimError::Tests(
            policy_test::TestFileError::Invalid(_)
        ))
    ));
    assert!(
        policy_test::run(
            &fx,
            "s",
            &tf(vec![case(
                "both",
                policy_test::Expect {
                    rule: Some("R-000001".into()),
                    no_rule: true,
                    ..Default::default()
                }
            )])
        )
        .is_err()
    );
    assert!(
        policy_test::run(
            &fx,
            "s",
            &tf(vec![case("a", no_rule.clone()), case("a", no_rule)])
        )
        .is_err()
    );
    assert!(matches!(
        policy_test::run(
            &fx,
            "s",
            &policy_test::TestFile {
                policy_tests_version: "2.0.0".into(),
                ..tf(vec![])
            }
        ),
        Err(simulate::SimError::Tests(
            policy_test::TestFileError::UnsupportedVersion(_)
        ))
    ));
    let ok = tf(vec![case(
        "implicit deny",
        policy_test::Expect {
            outcome: Some(SimOutcome::Blocked),
            no_rule: true,
            ..Default::default()
        },
    )]);
    assert_eq!(policy_test::run(&fx, "s", &ok).unwrap().exit_code(), 0);
}

#[test]
fn effective_view_snapshot_disabled_lockdown_and_windows() {
    let pa = audit_fixture();
    let v = effective::effective_view(
        &pa,
        &DeviceState {
            session: Some(SessionKind::Audit),
            ..enforce(&pa)
        },
        None,
    );
    assert_eq!(
        (
            v.device_mode,
            v.protection,
            v.override_session,
            v.rules.len(),
            v.modes.len()
        ),
        (
            Mode::Audit,
            crate::mode::ProtectionStatus::OverrideActive,
            Some("audit"),
            7,
            ObjectType::ALL.len()
        )
    );
    let retired = v.rules.iter().find(|r| r.name == "Retired allow").unwrap();
    assert!(
        !retired.active
            && retired.inactive_reason == Some("disabled")
            && v.settings
                .iter()
                .any(|s| s.key == "mode" && s.source == "policy")
    );
    snapshot("effective-view", &v);

    let p = fixture();
    let disabled = DeviceState {
        mode: Mode::Disabled,
        ..enforce(&p)
    };
    let vd = effective::effective_view(&p, &disabled, None);
    assert!(vd.device_mode == Mode::Disabled && vd.rules.iter().all(|r| !r.active));
    assert_eq!(
        vd.rules
            .iter()
            .find(|r| r.name == "Retired allow")
            .unwrap()
            .inactive_reason,
        Some("disabled")
    );
    assert!(
        vd.rules
            .iter()
            .filter(|r| r.name != "Retired allow")
            .all(|r| r.inactive_reason == Some("device_disabled"))
    );
    let tool = object(
        'b',
        "Example Ltd",
        "Example Tools",
        "C:\\Apps\\tool.exe",
        Some(false),
    );
    assert!(
        trace_of(&p, &tool, &disabled, TraceLevel::Standard)
            .decision
            .is_none()
    );
    let locked = DeviceState {
        lockdown: true,
        ..disabled
    };
    let vl = effective::effective_view(&p, &locked, None);
    assert!(
        vl.device_mode == Mode::Enforce
            && vl
                .rules
                .iter()
                .all(|r| r.active == (r.name != "Retired allow"))
    );
    assert!(
        trace_of(&p, &tool, &locked, TraceLevel::Standard)
            .decision
            .is_some()
    );

    let h = crit("hash.sha256", "equals", &[&sha('a')]);
    let mk = |n: u32, act: &str, k: Option<(&str, String)>| {
        let mut r =
            json!({"id": rule_id(n), "name": format!("R{n}"), "match": h, "action": {"type": act}});
        if let Some((key, val)) = k {
            r[key] = val.into();
        }
        r
    };
    let pol = validated(bare_doc(
        json!({"rule_sets": [set_id(1)]}),
        json!([{"id": set_id(1), "name": "S", "kind": "mixed", "rules": [
            mk(1, "allow", Some(("expires_at", day(-1).to_string()))), mk(2, "allow", Some(("activates_at", day(1).to_string()))),
            mk(3, "deny", Some(("expires_at", day(5).to_string()))), mk(4, "allow", None),
        ]}]),
    ));
    let st = enforce(&pol);
    let reasons = |c: Option<&RuleClock>| {
        effective::effective_view(&pol, &st, c)
            .rules
            .iter()
            .map(|r| (r.active, r.inactive_reason))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        reasons(Some(&RuleClock::at(day(0)))),
        [
            (false, Some("expired")),
            (false, Some("not_yet_active")),
            (true, None),
            (true, None)
        ]
    );
    assert_eq!(
        reasons(None),
        [
            (false, Some("not_yet_active")),
            (false, Some("not_yet_active")),
            (true, None),
            (true, None)
        ]
    );
    let mut ev = Evaluator::new(&pol).unwrap();
    ev.set_clock(RuleClock::at(day(0)));
    for (r, rule) in effective::effective_view(&pol, &st, Some(&RuleClock::at(day(0))))
        .rules
        .iter()
        .zip(&pol.document().rule_sets[0].rules)
    {
        assert_eq!(r.active, ev.activity_of(rule).is_active());
    }
}

#[test]
fn a_simulated_run_is_fast_enough() {
    let p = fixture();
    let base = read_snapshots(SNAPSHOTS).unwrap().snapshots;
    let snaps: Vec<FactsSnapshot> = (0..20_000)
        .map(|i| FactsSnapshot {
            event_id: format!("x{i}"),
            ..base[i % base.len()].clone()
        })
        .collect();
    let sim = Simulator::new(&p).unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "times the operation to check its performance bound"
    )]
    let start = std::time::Instant::now();
    let r = sim
        .run(&snaps, Some(&Candidate::Mode(Mode::Audit)))
        .unwrap();
    assert_eq!(r.summary.events, 20_000);
    assert!(start.elapsed() < std::time::Duration::from_secs(60));
}

// ------------------------------------------------------------ scopes (#38)

fn scoped_policy(scope: Value) -> ValidatedPolicy {
    validated(policy_doc(
        "enforce",
        vec![(
            1,
            "allowlist",
            false,
            vec![
                with(
                    rule(
                        1,
                        "Admins only",
                        crit("hash.sha256", "equals", &[&sha('a')]),
                        json!({"type": "allow"}),
                    ),
                    "scope",
                    scope,
                ),
                rule(
                    2,
                    "Example publisher",
                    json!({"all": [crit("signer.publisher", "equals", &["Example Ltd"]), crit("meta.product_name", "equals", &["Example Tools"])]}),
                    json!({"type": "allow"}),
                ),
            ],
        )],
    ))
}

#[test]
fn scopes_rejections_schedules_stale_warnings_library_and_limits() {
    let p = scoped_policy(json!({"principals": {"include": [{"sid": IT_ADMINS}]}}));
    let mut o = object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    o.context.scope.process_token = Some(user_token(&[("S-1-5-32-545", false)]));
    let tf = trace_full(&p, &o);
    assert_eq!(
        (
            tf.decision.as_ref().unwrap().outcome(),
            tf.scope_rejections.len()
        ),
        (Outcome::Blocked, 1)
    );
    let r = &tf.scope_rejections[0];
    assert_eq!(
        (r.name.as_str(), r.level, r.dimension),
        ("Admins only", "rule", Some("principals"))
    );
    assert!(
        tf.matched.iter().all(|m| m.name != "Admins only")
            && tf.near_misses.iter().all(|m| m.name != "Admins only")
    );
    let c = Catalog::english();
    assert!(
        explain(&tf, Verbosity::Detailed)
            .paragraphs
            .iter()
            .any(|m| m.id == "scope-rejected" && c.format(m).contains("principals"))
    );

    let ts = trace_std(&p, &o);
    assert_eq!(ts.scope_rejections.len(), 1);
    snapshot("scope-rejected", &ts);
    explained("scope-rejected", &ts);

    o.context.scope.process_token = Some(user_token(&[(IT_ADMINS, false)]));
    let ta = trace_std(&p, &o);
    assert!(ta.scope_rejections.is_empty() && ta.decisive.as_ref().unwrap().name == "Admins only");

    // Schedule rejection (not inactive).
    let ps = scoped_policy(
        json!({"schedule": {"timezone_basis": "utc", "windows": [{"days": ["mon"], "start": "09:00", "end": "17:00"}]}}),
    );
    let mut os = object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    os.context.scope.time = Some(TrustedTime {
        unix_secs: 1_789_948_800,
        trusted: true,
    });
    let tsch = trace_std(&ps, &os);
    assert!(
        tsch.inactive_matches.is_empty()
            && tsch.scope_rejections.len() == 1
            && tsch.scope_rejections[0].dimension == Some("schedule")
    );
    assert!(
        explain(&tsch, Verbosity::Detailed)
            .paragraphs
            .iter()
            .any(|m| m.id == "scope-rejected-schedule"
                && c.format(m).contains("outside its schedule"))
    );

    // Stale cloud groups and untrusted clock warn.
    let stale_scope = json!({"principals": {"include": [{"cloud_group": {"tenant_id": TENANT_ID, "object_id": CLOUD_GRP}}]}});
    let pst = scoped_policy(
        json!({"principals": stale_scope["principals"], "schedule": {"timezone_basis": "utc", "windows": [{"days": ["mon"], "start": "00:00", "end": "00:00"}]}}),
    );
    let mut ost = object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    ost.context.scope.process_token = Some(cloud_token());
    ost.context.scope.time = Some(TrustedTime {
        unix_secs: 1_789_948_800,
        trusted: false,
    });
    let tst = trace_std(&pst, &ost);
    let wcodes: Vec<WarningCode> = tst.warnings.iter().map(|w| w.code).collect();
    assert!(
        wcodes.contains(&WarningCode::ScopeStale) && wcodes.contains(&WarningCode::ClockUntrusted),
        "{wcodes:?}"
    );
    assert_eq!(
        tst.decision.as_ref().unwrap().scope_notes(),
        &[ScopeNote::ScopeStale, ScopeNote::ClockUntrusted]
    );

    // Trace agrees with evaluator on scoped rules.
    for scope in [
        json!({"principals": {"include": [{"sid": IT_ADMINS}]}}),
        json!({"principals": {"exclude": [{"sid": IT_ADMINS}]}}),
        json!({"sessions": {"types": ["console"]}, "negate": true}),
    ] {
        let p = scoped_policy(scope);
        for groups in [&[][..], &[(IT_ADMINS, false)][..], &[(IT_ADMINS, true)][..]] {
            let mut o = object(
                'a',
                "Example Ltd",
                "Example Tools",
                "C:\\Apps\\x.exe",
                Some(false),
            );
            o.context.scope.process_token = Some(user_token(groups));
            o.context.session.session_type = Some(SessionType::Rdp);
            let t = trace_std(&p, &o);
            let vars = PathVariables::new();
            let subj = Subject {
                object_type: ObjectType::Executable,
                facts: &o.facts,
                variables: &vars,
                context: &o.context,
            };
            let mut expect = Tracer::new(&p).unwrap().evaluator().matching_ids(&subj);
            expect.sort();
            let got: Vec<_> = t.matched.iter().map(|m| m.rule.rule_id).collect();
            assert_eq!(got, expect);
            assert!(
                t.scope_rejections
                    .iter()
                    .all(|r| !got.contains(&r.rule.rule_id))
            );
        }
    }

    // Unknown scope is no near miss; warnings name only matching rules; fail-closed deny sets via_unknown.
    let pm = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "mixed",
            false,
            vec![
                with(
                    rule(
                        1,
                        "Stale allow",
                        crit("hash.sha256", "equals", &[&sha('a')]),
                        json!({"type": "allow"}),
                    ),
                    "scope",
                    stale_scope.clone(),
                ),
                with(
                    rule(
                        2,
                        "Unrelated",
                        crit("hash.sha256", "equals", &[&sha('f')]),
                        json!({"type": "allow"}),
                    ),
                    "scope",
                    stale_scope.clone(),
                ),
                with(
                    rule(
                        3,
                        "Fail-closed deny",
                        crit("hash.sha256", "equals", &[&sha('a')]),
                        json!({"type": "deny", "unknown_as": "match"}),
                    ),
                    "scope",
                    stale_scope,
                ),
            ],
        )],
    ));
    let mut om = object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    om.context.scope.process_token = Some(cloud_token());
    om.context.scope.time = Some(TrustedTime {
        unix_secs: 1_789_948_800,
        trusted: true,
    });
    let tm = trace_full(&pm, &om);
    assert!(tm.near_misses.iter().all(|n| n.name != "Stale allow"));
    let stale_nums: Vec<u32> = tm
        .warnings
        .iter()
        .find(|w| w.code == WarningCode::ScopeStale)
        .unwrap()
        .rules
        .iter()
        .map(|r| r.display_id.unwrap().to_string()[2..].parse().unwrap())
        .collect();
    assert_eq!(stale_nums, [1, 3]);
    assert!(
        tm.matched
            .iter()
            .find(|m| m.name == "Fail-closed deny")
            .unwrap()
            .via_unknown
    );

    // Instance limit suggests no allow.
    let pl = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "allowlist",
            false,
            vec![with(
                rule(
                    1,
                    "Licensed",
                    crit("hash.sha256", "equals", &[&sha('a')]),
                    json!({"type": "allow"}),
                ),
                "scope",
                json!({"max_instances_per_session": 1}),
            )],
        )],
    ));
    let mut ol = object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    ol.context.scope.instances_in_session = Some(1);
    let tl = trace_std(&pl, &ol);
    assert_eq!(
        tl.decision.as_ref().unwrap().reason_code(),
        ReasonCode::InstanceLimit
    );
    assert!(
        tl.allow_suggestion.is_none()
            && explain(&tl, Verbosity::Detailed).summary.id == "summary-instance-limit"
    );

    // Tracer resolves library sets.
    #[derive(Debug)]
    struct Admins;
    impl ScopeLibrary for Admins {
        fn principal_set(&self, _: &SetRef) -> Option<Vec<String>> {
            Some(vec![IT_ADMINS.to_owned()])
        }
        fn network_set(&self, _: &SetRef) -> Option<Vec<String>> {
            None
        }
        fn schedule_set(&self, _: &SetRef) -> Option<crate::scope::Schedule> {
            None
        }
    }
    let plib = scoped_policy(
        json!({"principals": {"include": [{"principal_set": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70"}}]}}),
    );
    let mut olib = object('a', "Other Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    olib.context.scope.process_token = Some(user_token(&[(IT_ADMINS, false)]));
    let vars = PathVariables::new();
    let subj = Subject {
        object_type: ObjectType::Executable,
        facts: &olib.facts,
        variables: &vars,
        context: &olib.context,
    };
    let (st, opts) = (enforce(&plib), TraceOptions::at(TraceLevel::Standard));
    assert_eq!(
        Tracer::with_library(&plib, &Admins)
            .unwrap()
            .trace(&subj, &ObjectExtras::default(), &st, TRACE, &opts)
            .decisive
            .unwrap()
            .name,
        "Admins only"
    );
    assert_eq!(
        Tracer::new(&plib)
            .unwrap()
            .trace(&subj, &ObjectExtras::default(), &st, TRACE, &opts)
            .decision
            .unwrap()
            .outcome(),
        Outcome::Blocked
    );
}

// ------------------------------------ unknown, lifecycle, probes, attrs

#[test]
fn early_boot_prompts_out_of_scope_unknown_and_rule_clocks() {
    let empty_origin = ObjectFacts::new().with_origin([]);

    // Early boot driver audited via BootPhase step.
    let mut doc = bare_doc(json!({}), Value::Null);
    let pol = validated(doc.clone());
    let mut early_ctx = EvaluationContext::new();
    early_ctx.device.boot_phase = Some(BootPhase::Early);
    let tr = eval_trace(
        &pol,
        ObjectType::Driver,
        &empty_origin,
        &early_ctx,
        &enforce(&pol),
    );
    assert_eq!(tr.effective_mode, Mode::Audit);
    assert!(
        tr.mode_resolution
            .iter()
            .any(|s| s.kind == ModeStepKind::BootPhase)
    );

    // Prompt relaxed in override session vs audit mode.
    doc.policy.unknown.default = Level::Prompt;
    let prompt_pol = validated(doc.clone());
    let mut console_ctx = EvaluationContext::new();
    console_ctx.session.session_type = Some(SessionType::Console);
    console_ctx.user.is_system = Some(false);
    let sess = DeviceState {
        session: Some(SessionKind::Audit),
        ..enforce(&prompt_pol)
    };
    let tov = eval_trace(
        &prompt_pol,
        ObjectType::Executable,
        &empty_origin,
        &console_ctx,
        &sess,
    );
    let dov = tov.decision.as_ref().unwrap();
    assert_eq!(
        (dov.reason_code(), dov.would_have_been()),
        (ReasonCode::OverrideSession, Outcome::PendingUser)
    );
    let dov_exp = explain(&tov, Verbosity::Short);
    assert_eq!(dov_exp.summary.id, "summary-override-ask");
    assert!(
        Catalog::english()
            .format(&dov_exp.summary)
            .contains("override session")
    );

    doc.policy.mode = Mode::Audit;
    let audit_pol = validated(doc);
    let taud = eval_trace(
        &audit_pol,
        ObjectType::Executable,
        &empty_origin,
        &console_ctx,
        &enforce(&audit_pol),
    );
    assert!(
        taud.mode_resolution
            .last()
            .unwrap()
            .detail
            .starts_with("would have asked the user")
    );
    assert_eq!(
        explain(&taud, Verbosity::Short).summary.id,
        "summary-would-ask"
    );

    // Out-of-scope unknown decision explains policy scope.
    let ps = validated(bare_doc(
        json!({"scope": {"sessions": {"types": ["console"]}}, "unknown": {"default": "detect"}}),
        Value::Null,
    ));
    let mut batch_ctx = EvaluationContext::new();
    batch_ctx.session.session_type = Some(SessionType::Batch);
    let ts = eval_trace(
        &ps,
        ObjectType::Executable,
        &empty_origin,
        &batch_ctx,
        &enforce(&ps),
    );
    assert_eq!(
        ts.decision.as_ref().unwrap().reason_code(),
        ReasonCode::ImplicitDenyUnknown
    );
    let ex = explain(&ts, Verbosity::Normal);
    assert!(
        ex.summary.id == "summary-implicit"
            && ex.paragraphs.iter().any(|p| p.id == "unknown-out-of-scope")
    );

    // Expired, future, and disabled rules listed as inactive with reasons.
    let h = crit("hash.sha256", "equals", &[&sha('a')]);
    let mk_allow = |n: u32, k: &str, v: Value| {
        let mut r = json!({"id": rule_id(n), "name": format!("R{n}"), "match": h, "action": {"type": "allow"}});
        r[k] = v;
        r
    };
    let p_exp = validated(bare_doc(
        json!({"rule_sets": [set_id(1)]}),
        json!([{"id": set_id(1), "name": "S", "kind": "allowlist", "rules": [
            mk_allow(1, "expires_at", json!("2026-01-01T00:00:00Z")),
            mk_allow(2, "activates_at", json!("2027-01-01T00:00:00Z")),
            mk_allow(3, "enabled", json!(false)),
        ]}]),
    ));
    let (hash_a, vars, empty_ctx) = (
        ObjectFacts::new().with(Field::HashSha256, sha('a')),
        PathVariables::new(),
        EvaluationContext::new(),
    );
    let subj_a = Subject {
        object_type: ObjectType::Executable,
        facts: &hash_a,
        variables: &vars,
        context: &empty_ctx,
    };
    let opts = TraceOptions::at(TraceLevel::Standard);
    let te = Tracer::new(&p_exp)
        .unwrap()
        .at(RuleClock::at(day(0)))
        .trace(
            &subj_a,
            &ObjectExtras::default(),
            &enforce(&p_exp),
            TRACE,
            &opts,
        );
    assert_eq!(te.decision.as_ref().unwrap().outcome(), Outcome::Blocked);
    assert_eq!(
        te.inactive_matches
            .iter()
            .map(|i| i.reason)
            .collect::<Vec<_>>(),
        [
            InactiveReason::Expired,
            InactiveReason::NotYetActive,
            InactiveReason::Disabled
        ]
    );
    let txt = render_text(&explain(&te, Verbosity::Detailed), &Catalog::english());
    assert!(
        txt.contains("but it has expired") && txt.contains("but it is not active yet"),
        "{txt}"
    );

    // Trace judges activity at evaluator's clock across before/inside/after windows.
    let timed = |n: u32, act: &str, from: i64, to: i64| json!({"id": rule_id(n), "name": format!("R{n}"), "match": h, "action": {"type": act}, "activates_at": day(from).to_string(), "expires_at": day(to).to_string()});
    let p_clk = validated(bare_doc(
        json!({"rule_sets": [set_id(1)]}),
        json!([{"id": set_id(1), "name": "S", "kind": "mixed", "rules": [timed(1, "allow", 0, 10), timed(2, "deny", 5, 15)]}]),
    ));
    let st_clk = enforce(&p_clk);
    let mut seen = BTreeSet::new();
    for (now, floor) in [
        (-1, -1),
        (2, 2),
        (7, 7),
        (12, 12),
        (20, 20),
        (7, 12),
        (2, 7),
    ] {
        let clock = RuleClock {
            now: day(now),
            floor: day(floor),
            anchored: true,
        };
        let (mut tracer, mut evaluator) = (
            Tracer::new(&p_clk).unwrap(),
            Evaluator::new(&p_clk).unwrap(),
        );
        tracer.set_clock(clock);
        evaluator.set_clock(clock);
        let (tr, direct) = (
            tracer.trace(&subj_a, &ObjectExtras::default(), &st_clk, TRACE, &opts),
            evaluator.evaluate_in(&subj_a, &st_clk, TRACE),
        );
        assert_eq!(tr.decision, direct, "at {now}/{floor}");
        for i in &tr.inactive_matches {
            let r = p_clk.document().rule_sets[0]
                .rules
                .iter()
                .find(|r| r.id == i.rule.rule_id)
                .unwrap();
            assert!(!evaluator.activity_of(r).is_active(), "at {now}/{floor}");
        }
        let d = direct.unwrap();
        seen.insert((
            d.outcome() == Outcome::Allowed,
            d.reason_code() == ReasonCode::ExplicitDeny,
        ));
    }
    assert_eq!(seen.len(), 3, "{seen:?}");
}

fn with_attribute(allow: bool, attribute: Value) -> ValidatedPolicy {
    let mut rules = vec![with(attribute, "attribute", true.into())];
    if allow {
        rules.push(rule(
            1,
            "Pinned build",
            crit("hash.sha256", "equals", &[&sha('a')]),
            json!({"type": "allow"}),
        ));
    }
    validated(policy_doc("enforce", vec![(1, "mixed", false, rules)]))
}

#[test]
fn probes_timeouts_and_attribute_stage_tracing() {
    let file = json!({"criterion": {"field": "fs.file", "operator": "not_exists", "target": "C:\\Tools\\stop.flag", "evaluate": "once_per_session"}});
    let pf = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "mixed",
            false,
            vec![rule(
                1,
                "Tool unless stopped",
                json!({"all": [crit("hash.sha256", "equals", &[&sha('a')]), file]}),
                json!({"type": "allow"}),
            )],
        )],
    ));
    let mut of = object('a', "Example Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    let t0 = trace_full(&pf, &of);
    assert!(
        t0.decisive.is_none()
            && t0
                .warnings
                .iter()
                .all(|w| w.code != WarningCode::UserControlledContext)
    );
    of.context
        .probes
        .insert(Field::FsFile, "C:\\Tools\\stop.flag", None, Probe::Absent);
    let t1 = trace_full(&pf, &of);
    assert_eq!(t1.decisive.as_ref().unwrap().name, "Tool unless stopped");
    assert_eq!(
        t1.warnings
            .iter()
            .find(|w| w.code == WarningCode::UserControlledContext)
            .unwrap()
            .rules[0]
            .display_id
            .unwrap()
            .to_string(),
        "R-000001"
    );

    let key = json!({"criterion": {"field": "reg.key", "operator": "exists", "target": "HKLM\\Software\\Approved"}});
    let pk = validated(policy_doc(
        "enforce",
        vec![(
            1,
            "mixed",
            false,
            vec![rule(
                1,
                "Approved tool",
                json!({"all": [crit("hash.sha256", "equals", &[&sha('a')]), key]}),
                json!({"type": "allow"}),
            )],
        )],
    ));
    let mut ok = object('a', "Example Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    ok.context.probes.insert(
        Field::RegKey,
        "HKLM\\Software\\Approved",
        None,
        Probe::TimedOut,
    );
    let tk = trace_full(&pk, &ok);
    assert!(tk.decisive.is_none());
    assert_eq!(
        tk.warnings
            .iter()
            .find(|w| w.code == WarningCode::ConditionTimeout)
            .unwrap()
            .rules[0]
            .display_id
            .unwrap()
            .to_string(),
        "R-000001"
    );
    assert!(
        tk.unknown_facts
            .iter()
            .any(|u| u.field == Field::RegKey && u.notes.contains(&"condition_timeout"))
    );

    let tool = object(
        'a',
        "Example Ltd",
        "Example Tools",
        "C:\\Apps\\tool.exe",
        Some(false),
    );
    let deny = rule(
        2,
        "Narrow to admins",
        json!({"not": crit("user.groups", "member_of", &[IT_ADMINS])}),
        json!({"type": "deny", "unknown_as": "match"}),
    );
    let groups = |t: &Trace| {
        t.unknown_facts
            .iter()
            .find(|u| u.field == Field::UserGroups)
            .cloned()
    };
    let t_no = trace_full(&with_attribute(false, deny.clone()), &tool);
    assert!(t_no.decisive.is_none() && groups(&t_no).is_none());
    let t_yes = trace_full(&with_attribute(true, deny), &tool);
    assert_eq!(t_yes.decisive.as_ref().unwrap().stage, RuleStage::Attribute);
    assert_eq!(
        groups(&t_yes).unwrap().effects,
        [UnknownEffect::DenyAppliedFailClosed]
    );

    let watch = rule(
        2,
        "Watch tool",
        crit("path.file_name", "equals", &["tool.exe"]),
        json!({"type": "audit"}),
    );
    let stage =
        |t: &Trace, name: StageName| t.stages.iter().find(|s| s.name == name).unwrap().outcome;
    let tw = trace_full(&with_attribute(true, watch.clone()), &tool);
    assert!(
        tw.decision.as_ref().unwrap().outcome() == Outcome::Allowed
            && tw.matched.iter().any(|m| m.role == MatchRole::Annotation)
    );
    assert_eq!(
        (
            stage(&tw, StageName::Policy),
            stage(&tw, StageName::Attribute),
            stage(&tw, StageName::Unknown)
        ),
        (
            StageOutcome::Decided,
            StageOutcome::Passed,
            StageOutcome::Skipped
        )
    );
    assert_eq!(
        stage(
            &trace_full(&with_attribute(false, watch), &tool),
            StageName::Attribute
        ),
        StageOutcome::Skipped
    );

    let deny_k = rule(
        2,
        "Block when the key exists",
        json!({"criterion": {"field": "reg.key", "operator": "exists", "target": "HKLM\\Software\\Blocked"}}),
        json!({"type": "deny"}),
    );
    let mut ob = object('a', "Example Ltd", "Other", "C:\\Apps\\x.exe", Some(false));
    ob.context.probes.insert(
        Field::RegKey,
        "HKLM\\Software\\Blocked",
        None,
        Probe::TimedOut,
    );
    let has_to = |t: &Trace| {
        t.warnings
            .iter()
            .any(|w| w.code == WarningCode::ConditionTimeout)
    };
    let tt0 = trace_full(&with_attribute(false, deny_k.clone()), &ob);
    assert!(tt0.decisive.is_none() && !has_to(&tt0));
    assert!(has_to(&trace_full(&with_attribute(true, deny_k), &ob)));
}
