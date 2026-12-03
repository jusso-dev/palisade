//! Tests of stage 6, the unknown-application policy (#39).

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::path::VolumeMap;
use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::decision::TraceId;
use crate::evaluate::{Evaluator, Subject};
use crate::facts::{PathFact, PathVariable as PV, SignatureSource, SignerFact, SignerStatus};
use crate::mode::{Connectivity, DeviceState, SessionKind};
use crate::model::{
    CompliancePreset, ContainmentProfileRef, Effects, Mode, PolicyDocument, PrecedenceModel,
    PriorityDirection, PromptSettings, RuleSetId, ScriptKind,
};
use crate::ops::Tri;
use crate::validate::{ErrorCode, ValidatedPolicy};

const TRACE: TraceId = TraceId([3; 16]);
const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const SET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001";
const MANDATORY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002";
const PROFILE: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0c01";
const OS_PUBLISHER: &str = "Example OS Publisher";

type RuleSetSpec<'a> = (&'a str, &'a str, bool, Vec<Value>);

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn rule_id(n: u32) -> String {
    format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
}
fn profile_ref() -> ContainmentProfileRef {
    PROFILE.parse().map(ContainmentProfileRef).unwrap()
}
fn doc(u: Value) -> PolicyDocument {
    doc_with(u, &[])
}
fn valid(d: PolicyDocument) -> ValidatedPolicy {
    d.validate().unwrap_or_else(|e| panic!("{e:#?}"))
}
fn unknown(v: Value) -> UnknownPolicy {
    serde_json::from_value(v).unwrap()
}
fn preset_json(p: CompliancePreset) -> Value {
    serde_json::to_value(UnknownPolicy::preset(p)).unwrap()
}
fn level_set<T: Ord + Copy>(items: &[T]) -> BTreeSet<T> {
    items.iter().copied().collect()
}
fn known(c: location::Classified) -> BTreeSet<LocationClass> {
    c.classes.matching()
}
fn vars() -> PathVariables {
    complete_variables("C")
}
fn console_only() -> Value {
    json!({"sessions": {"types": ["console"]}})
}

fn doc_unknown(u: UnknownPolicy) -> PolicyDocument {
    let mut d = doc(json!({}));
    d.policy.unknown = u;
    d
}

fn hash_rule(n: u32, c: char, action: Value) -> Value {
    json!({"id": rule_id(n), "name": "R", "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha(c)]}}, "action": action})
}

fn doc_with(unknown: Value, sets: &[RuleSetSpec<'_>]) -> PolicyDocument {
    let rule_sets: Vec<Value> = sets
        .iter()
        .map(|(id, kind, mandatory, rules)| json!({"id": id, "name": "Set", "kind": kind, "mandatory": mandatory, "rules": rules}))
        .collect();
    let j = json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "Unknown", "revision": 1, "mode": "enforce", "unknown": unknown, "rule_sets": sets.iter().map(|s| s.0).collect::<Vec<_>>()},
        "rule_sets": rule_sets,
    });
    PolicyDocument::from_json(&j.to_string()).unwrap()
}

fn codes(d: PolicyDocument) -> Vec<(ErrorCode, String)> {
    match d.validate() {
        Ok(v) => v
            .warnings()
            .iter()
            .map(|e| (e.code, e.path.clone()))
            .collect(),
        Err(e) => e.iter().map(|e| (e.code, e.path.clone())).collect(),
    }
}

fn interactive_context() -> EvaluationContext {
    let mut c = EvaluationContext::new();
    c.session.session_type = Some(SessionType::Console);
    c.user.is_system = Some(false);
    c.user.sid = Some("S-1-5-21-1-2-3-1001".into());
    c.device.containment_available = Some(true);
    c
}

fn in_session(session: Option<SessionType>) -> EvaluationContext {
    let mut c = interactive_context();
    c.session.session_type = session;
    c
}

fn object(locations: &[LocationClass], origins: &[OriginClass]) -> ObjectFacts {
    ObjectFacts::new()
        .with(Field::HashSha256, sha('a'))
        .with_location_class(locations.iter().copied())
        .with_origin(origins.iter().copied())
}

fn path_fact(raw: &str, writable: Option<bool>, volume: Option<VolumeKind>) -> PathFact {
    let mut p = PathFact::new(raw, &VolumeMap::new());
    p.user_writable = writable;
    p.volume = volume;
    p
}

fn signer_fact(status: SignerStatus, source: SignatureSource, publisher: &str) -> SignerFact {
    SignerFact {
        status,
        source,
        publisher: Some(publisher.into()),
        issuer: None,
        leaf_thumbprint_sha256: None,
        details: Default::default(),
    }
}

fn eval_one(
    v: &ValidatedPolicy,
    t: ObjectType,
    facts: &ObjectFacts,
    variables: &PathVariables,
    context: &EvaluationContext,
) -> Decision {
    Evaluator::new(v).unwrap().evaluate(
        &Subject {
            object_type: t,
            facts,
            variables,
            context,
        },
        TRACE,
    )
}

fn eval_in_state(
    v: &ValidatedPolicy,
    t: ObjectType,
    facts: &ObjectFacts,
    context: &EvaluationContext,
    state: &DeviceState,
) -> Option<Decision> {
    let variables = PathVariables::new();
    Evaluator::new(v).unwrap().evaluate_in(
        &Subject {
            object_type: t,
            facts,
            variables: &variables,
            context,
        },
        state,
        TRACE,
    )
}

fn decide_with(
    v: &ValidatedPolicy,
    t: ObjectType,
    facts: &ObjectFacts,
    ctx: &EvaluationContext,
) -> Decision {
    eval_one(v, t, facts, &PathVariables::new(), ctx)
}
fn decide(v: &ValidatedPolicy, t: ObjectType, facts: &ObjectFacts) -> Decision {
    decide_with(v, t, facts, &interactive_context())
}
fn exe(v: &ValidatedPolicy, locs: &[LocationClass], origs: &[OriginClass]) -> Decision {
    decide(v, ObjectType::Executable, &object(locs, origs))
}
fn decide_full(v: &ValidatedPolicy, t: ObjectType, facts: &ObjectFacts) -> Decision {
    eval_one(v, t, facts, &vars(), &interactive_context())
}
fn evaluate_in(
    v: &ValidatedPolicy,
    t: ObjectType,
    facts: &ObjectFacts,
    ctx: &EvaluationContext,
    mode: Mode,
) -> Decision {
    let mut state = DeviceState::of(&v.document().policy);
    state.mode = mode;
    eval_in_state(v, t, facts, ctx, &state).unwrap()
}

fn with_profile(mut u: Value) -> Value {
    u.as_object_mut()
        .unwrap()
        .insert("restrict_profile".into(), PROFILE.into());
    u
}

fn prompt_policy(extra: Value) -> ValidatedPolicy {
    let mut u = json!({"default": "prompt", "prompt": {"options": ["allow_once", "allow_always_local", "request_approval", "block"]}});
    for (k, v) in extra.as_object().unwrap() {
        u["prompt"]
            .as_object_mut()
            .unwrap()
            .insert(k.clone(), v.clone());
    }
    valid(doc(u))
}

fn chose(option: PromptOption, justification: Option<&str>, reauthenticated: bool) -> PromptAnswer {
    PromptAnswer::Chose {
        option,
        justification: justification.map(str::to_owned),
        reauthenticated,
    }
}

fn mandatory_set() -> RuleSetSpec<'static> {
    (
        MANDATORY,
        "blocklist",
        true,
        vec![hash_rule(9, 'f', json!({"type": "deny"}))],
    )
}

fn complete_variables(os: &str) -> PathVariables {
    let mut v = PathVariables::new();
    for (var, suf) in [
        (PV::Windir, "Windows"),
        (PV::UserProfile, "Users\\alice"),
        (PV::AppData, "Users\\alice\\AppData\\Roaming"),
        (PV::LocalAppData, "Users\\alice\\AppData\\Local"),
        (PV::Temp, "Users\\alice\\AppData\\Local\\Temp"),
        (PV::Public, "Users\\Public"),
    ] {
        v.set(var, &[&format!("{os}:\\{suf}")]);
    }
    v.set(
        PV::ProgramFiles,
        &[
            &format!("{os}:\\Program Files"),
            &format!("{os}:\\Program Files (x86)"),
        ],
    );
    v
}

fn variables_full() -> PathVariables {
    vars().with(
        PV::System32,
        &["C:\\Windows\\System32", "C:\\Windows\\SysWOW64"],
    )
}

fn without(v: &PathVariables, drop: PV) -> PathVariables {
    let mut out = PathVariables::new();
    for var in PV::ALL {
        if var != drop {
            let vals: Vec<String> = v.get(var).iter().map(|p| p.as_str().to_owned()).collect();
            let refs: Vec<&str> = vals.iter().map(String::as_str).collect();
            out.set(var, &refs);
        }
    }
    out
}

fn classes(
    raw: &str,
    writable: Option<bool>,
    volume: Option<VolumeKind>,
) -> BTreeSet<LocationClass> {
    known(classify(
        &path_fact(raw, writable, None),
        &vars(),
        Some(volume.unwrap_or(VolumeKind::Fixed)),
        &[],
    ))
}

fn baseline_facts(dirs: &[&str]) -> SystemBaseline {
    SystemBaseline {
        publishers: vec![OS_PUBLISHER.into()],
        writable_dirs: dirs.iter().map(|s| (*s).into()).collect(),
    }
}

fn baseline_doc(unknown: Value, extra: &[RuleSetSpec<'_>]) -> ValidatedPolicy {
    valid(doc_with(unknown, extra))
        .with_system_baseline(&baseline_facts(&["C:\\Windows\\ScannerFound"]))
        .unwrap()
}

fn os_signed(path: &str, writable: bool) -> ObjectFacts {
    ObjectFacts::new()
        .with(Field::HashSha256, sha('c'))
        .with_signers(vec![signer_fact(
            SignerStatus::CatalogSigned,
            SignatureSource::Catalog,
            OS_PUBLISHER,
        )])
        .with_path(path_fact(path, Some(writable), Some(VolumeKind::Fixed)))
        .with_location_class([LocationClass::Windows])
}

fn decide_os(v: &ValidatedPolicy, t: ObjectType, facts: &ObjectFacts) -> Decision {
    eval_one(v, t, facts, &variables_full(), &interactive_context())
}

fn assert_baseline_valid(v: &ValidatedPolicy, what: &str) {
    let mut d = v.document().clone();
    for set in &mut d.rule_sets {
        if baseline::is_system_baseline(set) {
            let fresh: RuleSetId = "01936b2e-8c4a-7b3d-9f21-0a1b2c3db001".parse().unwrap();
            d.policy
                .rule_sets
                .iter_mut()
                .filter(|r| **r == set.id)
                .for_each(|r| *r = fresh);
            set.id = fresh;
        }
    }
    d.validate().unwrap_or_else(|e| panic!("{what}: {e:#?}"));
}

fn agent_file_facts() -> ObjectFacts {
    let mut s = signer_fact(
        SignerStatus::Valid,
        SignatureSource::Embedded,
        "Palisade Agent",
    );
    s.issuer = Some("Example Code Signing CA".into());
    s.leaf_thumbprint_sha256 = Some(sha('d'));
    ObjectFacts::new()
        .with(Field::HashSha256, format!("0x{}", sha('E')))
        .with(Field::MetaProductName, "Palisade")
        .with(Field::MetaOriginalFilename, "agent.exe")
        .with_signers(vec![s])
        .with_path(path_fact(
            "C:\\Program Files\\Palisade\\agent.exe",
            Some(false),
            Some(VolumeKind::Fixed),
        ))
}

fn agent_context() -> EvaluationContext {
    let mut c = EvaluationContext::new();
    c.user.is_system = Some(true);
    c.user.sid = Some("S-1-5-18".into());
    c.session.session_type = Some(SessionType::Service);
    c
}

fn agent_image() -> SelfImage {
    SelfImage::new(
        ObjectType::Executable,
        "Palisade Agent",
        agent_file_facts(),
        agent_context(),
    )
    .unwrap()
}

fn agent_facts(publisher: &str, hash: char) -> ObjectFacts {
    ObjectFacts::new()
        .with(Field::HashSha256, sha(hash))
        .with_signers(vec![signer_fact(
            SignerStatus::Valid,
            SignatureSource::Embedded,
            publisher,
        )])
        .with_location_class([LocationClass::ProgramFiles])
}

fn scoped_doc(unknown: Value, scope: Value) -> PolicyDocument {
    let mut d = doc(unknown);
    d.policy.scope = Some(serde_json::from_value(scope).unwrap());
    d
}

fn pick<T: Clone + std::fmt::Debug + 'static>(xs: &[T]) -> impl Strategy<Value = T> {
    prop::sample::select(xs.to_vec())
}
fn pick_set<T: Clone + Ord + std::fmt::Debug + 'static>(
    xs: &[T],
    r: std::ops::Range<usize>,
) -> impl Strategy<Value = BTreeSet<T>> {
    prop::collection::btree_set(pick(xs), r)
}
fn pick_map<K: Clone + Ord + std::fmt::Debug + 'static>(
    xs: &[K],
    r: std::ops::Range<usize>,
) -> impl Strategy<Value = BTreeMap<K, Level>> {
    prop::collection::btree_map(pick(xs), pick(&Level::ALL), r)
}

// ---------------------------------------------------------------- levels

#[test]
fn defaults_level_order_and_resolution() {
    use LocationClass as L;
    use OriginClass as O;
    assert!(
        !doc(json!({}))
            .to_json_pretty()
            .unwrap()
            .contains("\"unknown\"")
    );
    assert!(
        Level::Block > Level::Restrict
            && Level::Restrict > Level::Prompt
            && Level::Prompt > Level::Detect
            && Level::Detect > Level::Allow
    );

    let v = valid(doc(json!({})));
    for t in ObjectType::ALL {
        for class in L::ALL {
            for origin in O::ALL {
                let d = decide(&v, t, &object(&[class], &[origin]));
                assert_eq!(
                    (d.outcome(), d.reason_code(), d.matched_rule()),
                    (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown, None),
                    "{t} {class:?} {origin:?}"
                );
                assert!(d.unhandled());
            }
        }
    }

    let p = unknown(json!({
        "default": "allow",
        "by_location": {"program_files": "detect", "temp": "block", "user_profile": "prompt"},
        "by_origin": {"internet": "restrict", "preexisting": "detect"},
        "by_type": {"script.powershell": "prompt", "executable": "detect"},
    }));
    let ps = ObjectType::Script(ScriptKind::Powershell);
    let cases: &[(ObjectType, &[L], &[O], Level)] = &[
        (
            ObjectType::Executable,
            &[L::ProgramFiles],
            &[O::Preexisting],
            Level::Detect,
        ),
        (
            ObjectType::Executable,
            &[L::ProgramFiles],
            &[O::Internet],
            Level::Restrict,
        ),
        (
            ObjectType::Executable,
            &[L::UserProfile, L::Temp],
            &[O::Internet],
            Level::Block,
        ),
        (ps, &[L::ProgramFiles], &[O::Unknown], Level::Prompt),
        (ps, &[L::UserProfile], &[O::Internet], Level::Restrict),
        (
            ObjectType::Library,
            &[L::OtherFixed],
            &[O::Unknown],
            Level::Allow,
        ),
    ];
    for &(t, locs, origs, want) in cases {
        let (got, entries) = resolve_level(&p, t, &level_set(locs), &level_set(origs));
        assert_eq!(got, want, "{t} {locs:?} {origs:?}");
        assert!(!entries.is_empty());
    }
    assert_eq!(
        resolve_level(
            &p,
            ObjectType::Library,
            &level_set(&[L::OtherFixed]),
            &level_set(&[O::Unknown])
        )
        .1[0]
            .kind,
        EntryKind::Default
    );
}

fn reference_level(
    p: &UnknownPolicy,
    t: ObjectType,
    locs: &BTreeSet<LocationClass>,
    origs: &BTreeSet<OriginClass>,
) -> Level {
    p.by_type
        .get(&t)
        .into_iter()
        .chain(locs.iter().filter_map(|c| p.by_location.get(c)))
        .chain(origs.iter().filter_map(|o| p.by_origin.get(o)))
        .copied()
        .max()
        .unwrap_or(p.default)
}

fn arb_policy() -> impl Strategy<Value = UnknownPolicy> {
    (
        pick(&Level::ALL),
        pick_map(&LocationClass::ALL, 0..6),
        pick_map(&OriginClass::ALL, 0..5),
        pick_map(&ObjectType::ALL, 0..6),
    )
        .prop_map(|(default, by_location, by_origin, by_type)| UnknownPolicy {
            default,
            by_location,
            by_origin,
            by_type,
            ..UnknownPolicy::default()
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Resolved level is the most restrictive applicable entry and monotonic.
    #[test]
    fn resolution_is_the_most_restrictive_and_monotonic(
        p in arb_policy(),
        t in pick(&ObjectType::ALL),
        locations in pick_set(&LocationClass::ALL, 0..4),
        origins in pick_set(&OriginClass::ALL, 0..3),
        more_l in pick(&LocationClass::ALL),
        more_o in pick(&OriginClass::ALL),
    ) {
        let (got, _) = resolve_level(&p, t, &locations, &origins);
        prop_assert_eq!(got, reference_level(&p, t, &locations, &origins));
        let any_entry = p.by_type.contains_key(&t)
            || locations.iter().any(|c| p.by_location.contains_key(c))
            || origins.iter().any(|o| p.by_origin.contains_key(o));
        if any_entry {
            let (mut l2, mut o2) = (locations.clone(), origins.clone());
            l2.insert(more_l);
            o2.insert(more_o);
            prop_assert!(resolve_level(&p, t, &l2, &o2).0 >= got);
        }
    }

    /// Stage 6 never overrides an explicit allow/deny rule.
    #[test]
    fn stage_six_never_overrides_an_explicit_rule(p in arb_policy(), deny in any::<bool>()) {
        let action = if deny { json!({"type": "deny"}) } else { json!({"type": "allow"}) };
        let mut d = doc_with(json!({}), &[(SET, "mixed", false, vec![hash_rule(1, 'a', action)])]);
        let obj = object(&[LocationClass::Temp], &[OriginClass::Internet]);
        let base = decide(&valid(d.clone()), ObjectType::Executable, &obj);
        d.policy.unknown = UnknownPolicy { restrict_profile: Some(profile_ref()), ..p };
        if let Ok(v) = d.validate() {
            prop_assert_eq!(decide(&v, ObjectType::Executable, &obj), base);
        }
    }
}

// ---------------------------------------------- level decisions & effects

#[test]
fn levels_effects_requests_and_links() {
    use LocationClass as L;
    for (level, outcome, reason, action) in [
        (
            "block",
            Outcome::Blocked,
            ReasonCode::ImplicitDenyUnknown,
            ActionKind::Deny,
        ),
        (
            "restrict",
            Outcome::Allowed,
            ReasonCode::UnknownRestricted,
            ActionKind::AllowContained,
        ),
        (
            "prompt",
            Outcome::PendingUser,
            ReasonCode::UnknownPrompt,
            ActionKind::Deny,
        ),
        (
            "detect",
            Outcome::Allowed,
            ReasonCode::UnknownDetected,
            ActionKind::Allow,
        ),
        (
            "allow",
            Outcome::Allowed,
            ReasonCode::UnknownAllowed,
            ActionKind::Allow,
        ),
    ] {
        let v = valid(doc(with_profile(json!({"default": level}))));
        let d = exe(&v, &[L::OtherFixed], &[]);
        assert_eq!(
            (d.outcome(), d.reason_code(), d.action()),
            (outcome, reason, action),
            "{level}"
        );
        let h = d.unknown().unwrap();
        assert_eq!((h.applied.as_str(), h.fallback), (level, None));
        assert_eq!(h.origins, [OriginClass::Unknown]);
    }

    let v = valid(doc(with_profile(
        json!({"default": "detect", "by_location": {"temp": "restrict"}}),
    )));
    let d = exe(&v, &[L::OtherFixed], &[]);
    assert_eq!(
        (d.effects().severity, d.effects().log, d.effects().upload),
        (EventSeverity::Medium, LogLevel::Always, Upload::Immediate)
    );
    let d = exe(&v, &[L::Temp], &[]);
    assert_eq!(
        (
            d.directives().containment.unwrap().profile_id.to_string(),
            d.effects().severity
        ),
        (PROFILE.to_owned(), EventSeverity::Medium)
    );

    let v = valid(doc(
        json!({"effects": {"severity": "high", "tags": ["unhandled"], "notify": "none"}}),
    ));
    let d = exe(&v, &[L::Temp], &[]);
    assert_eq!(
        (d.effects().severity, d.effects().notify),
        (EventSeverity::High, Notify::None)
    );
    assert_eq!(d.effects().tags, ["unhandled"]);
    assert!(
        exe(&valid(doc(json!({"allow_request": true}))), &[L::Temp], &[])
            .directives()
            .request
            .is_some()
    );

    let d = exe(
        &valid(doc(
            json!({"default": "detect", "effects": {"help_url": "https://help.example.org/unknown"}}),
        )),
        &[L::OtherFixed],
        &[],
    );
    assert_eq!(
        (d.effects().notify, d.effects().help_url.as_deref()),
        (Notify::None, None)
    );
    let d = exe(
        &valid(doc(
            json!({"effects": {"help_url": "https://help.example.org/unknown"}}),
        )),
        &[L::OtherFixed],
        &[],
    );
    assert_eq!(d.effects().notify, Notify::Default);
    assert!(d.effects().help_url.is_some());
}

// ------------------------------------------------------------- fallbacks

#[test]
fn restrict_prompt_blocklist_preexisting_and_missing_location_fallbacks() {
    use LocationClass as L;
    let temp = object(&[L::Temp], &[]);
    let v = valid(doc(with_profile(json!({"default": "restrict"}))));
    for available in [None, Some(false)] {
        let mut ctx = interactive_context();
        ctx.device.containment_available = available;
        let d = decide_with(&v, ObjectType::Executable, &temp, &ctx);
        assert_eq!(
            (d.outcome(), d.reason_code(), d.unknown().unwrap().fallback),
            (
                Outcome::Blocked,
                ReasonCode::RestrictUnavailable,
                Some(FallbackReason::RestrictUnavailable)
            )
        );
        assert!(d.directives().containment.is_none());
    }
    let v = valid(doc(with_profile(
        json!({"by_location": {"temp": "restrict"}, "default": "detect"}),
    )));
    let d = decide(&v, ObjectType::Library, &temp);
    assert_eq!(
        (d.outcome(), d.reason_code(), d.unknown().unwrap().fallback),
        (
            Outcome::Blocked,
            ReasonCode::RestrictUnavailable,
            Some(FallbackReason::RestrictNotValidForType)
        )
    );

    // Prompts never appear for libraries, drivers, non-interactive sessions, or system user; RDP is interactive.
    let v = valid(doc(
        json!({"by_location": {"temp": "prompt"}, "default": "detect"}),
    ));
    for t in [ObjectType::Library, ObjectType::Driver] {
        let d = decide(&v, t, &temp);
        assert_eq!(
            (d.outcome(), d.unknown().unwrap().fallback),
            (Outcome::Blocked, Some(FallbackReason::NotPromptableType)),
            "{t}"
        );
        assert!(d.directives().prompt.is_none());
    }
    let mut non_int: Vec<EvaluationContext> = [
        None,
        Some(SessionType::Service),
        Some(SessionType::Batch),
        Some(SessionType::Network),
        Some(SessionType::RemoteShell),
    ]
    .into_iter()
    .map(in_session)
    .collect();
    let mut system = interactive_context();
    system.user.is_system = Some(true);
    non_int.push(system);
    for c in non_int {
        let d = decide_with(&v, ObjectType::Executable, &temp, &c);
        assert_eq!(
            (d.outcome(), d.unknown().unwrap().fallback),
            (Outcome::Blocked, Some(FallbackReason::NonInteractive))
        );
    }
    assert_eq!(
        decide_with(
            &v,
            ObjectType::Executable,
            &temp,
            &in_session(Some(SessionType::Rdp))
        )
        .outcome(),
        Outcome::PendingUser
    );

    // Blocklisted objects are never promptable; post-allow attribute deny without allow does not blocklist.
    for rule in [
        hash_rule(1, 'a', json!({"type": "deny", "unknown_as": "no_match"})),
        hash_rule(2, 'a', json!({"type": "audit"})),
    ] {
        let mut d = doc_with(
            json!({"default": "prompt", "prompt": {"fallback": "detect"}}),
            &[(SET, "blocklist", false, vec![rule])],
        );
        d.rule_sets[0].mode_override = Some(Mode::Audit);
        let v = valid(d);
        let d = evaluate_in(
            &v,
            ObjectType::Executable,
            &temp,
            &interactive_context(),
            Mode::Enforce,
        );
        assert!(d.outcome() != Outcome::PendingUser && d.directives().prompt.is_none());
        if d.unhandled() {
            assert_eq!(
                (d.unknown().unwrap().fallback, d.outcome()),
                (Some(FallbackReason::Blocklisted), Outcome::Allowed)
            );
        }
    }
    let mut attr = hash_rule(1, 'a', json!({"type": "deny"}));
    attr["attribute"] = true.into();
    let va = valid(doc_with(
        json!({"default": "prompt", "prompt": {"fallback": "detect"}}),
        &[(SET, "mixed", false, vec![attr])],
    ));
    let d = exe(&va, &[L::Temp], &[]);
    assert_eq!(
        (d.outcome(), d.unknown().unwrap().fallback),
        (Outcome::PendingUser, None)
    );

    // Preexisting files and missing location facts.
    let pre = object(&[L::ProgramFiles], &[OriginClass::Preexisting]);
    let d = decide(
        &valid(doc(json!({"default": "detect"}))),
        ObjectType::Executable,
        &pre,
    );
    assert_eq!(
        (d.outcome(), d.unknown().unwrap().fallback),
        (
            Outcome::Blocked,
            Some(FallbackReason::PreexistingBaselineOnly)
        )
    );
    assert_eq!(
        decide(
            &valid(doc(
                json!({"default": "detect", "preexisting_policy": "treat_as_unknown"})
            )),
            ObjectType::Executable,
            &pre
        )
        .outcome(),
        Outcome::Allowed
    );

    let v = valid(doc(
        json!({"default": "detect", "by_location": {"user_writable_other": "block"}}),
    ));
    let d = decide(
        &v,
        ObjectType::Executable,
        &ObjectFacts::new().with_origin([]),
    );
    let u = d.unknown().unwrap();
    assert_eq!(d.outcome(), Outcome::Blocked);
    assert!(
        u.locations.is_empty()
            && u.unknown_locations == L::ALL
            && u.missing_facts.contains(&MissingFact::Path)
    );
    let unk_acl = ObjectFacts::new()
        .with_path(path_fact("D:\\data\\a.exe", None, Some(VolumeKind::Fixed)))
        .with_origin([]);
    assert_eq!(
        decide_full(&v, ObjectType::Executable, &unk_acl).outcome(),
        Outcome::Blocked
    );
    let safe = ObjectFacts::new()
        .with_path(path_fact(
            "D:\\data\\a.exe",
            Some(false),
            Some(VolumeKind::Fixed),
        ))
        .with_origin([]);
    let d = decide_full(&v, ObjectType::Executable, &safe);
    assert_eq!(d.outcome(), Outcome::Allowed);
    assert_eq!(d.unknown().unwrap().locations, [L::OtherFixed]);
}

// ---------------------------------------------------------------- prompts

#[test]
fn prompts_approvals_answers_and_fallbacks() {
    use LocationClass as L;
    use OriginClass as O;
    let pd = PromptSettings::default();
    assert_eq!(
        (pd.timeout_secs, pd.fallback, pd.temp_approval_days),
        (60, Level::Block, 14)
    );

    let v =
        prompt_policy(json!({"timeout_secs": 30, "require_justification": true, "reauth": "mfa"}));
    let d = exe(&v, &[L::Temp], &[]);
    let p = d.directives().prompt.as_ref().unwrap();
    assert_eq!(
        (p.timeout_secs, p.reauth, p.options.len()),
        (30, Reauth::Mfa, 4)
    );
    assert!(p.require_justification);
    assert_eq!(
        (
            p.fallback.level,
            p.fallback.outcome,
            p.sha256.as_deref(),
            d.effects().notify
        ),
        (
            Level::Block,
            Outcome::Blocked,
            Some(sha('a').as_str()),
            Notify::None
        )
    );

    // AllowAlwaysLocal requires a hash.
    let v = prompt_policy(json!({}));
    let no_hash = ObjectFacts::new()
        .with_location_class([L::Temp])
        .with_origin([]);
    assert!(
        !decide(&v, ObjectType::Executable, &no_hash)
            .directives()
            .prompt
            .as_ref()
            .unwrap()
            .options
            .contains(&PromptOption::AllowAlwaysLocal)
    );

    // Risky origins produce 14-day approvals; trusted source on fixed disk is permanent.
    let (now, sid) = (1_800_000_000, Some("S-1-5-21-1-2-3-1001"));
    let allow_local = chose(PromptOption::AllowAlwaysLocal, None, false);
    let risky: &[(&[L], &[O])] = &[
        (&[L::OtherFixed], &[O::Internet]),
        (&[L::OtherFixed], &[O::RemovableCopy]),
        (&[L::OtherFixed], &[O::NetworkShare]),
        (&[L::OtherFixed], &[O::EmailAttachment]),
        (&[L::Removable], &[O::TrustedSource]),
        (&[L::Network], &[O::TrustedSource]),
        (&[L::OtherFixed], &[]),
    ];
    for &(locs, origs) in risky {
        let r = answer(&exe(&v, locs, origs), &allow_local, sid, now).unwrap();
        let a = r.approval.unwrap();
        assert_eq!(
            (a.expires_at, r.outcome),
            (Some(now + 14 * 86_400), Outcome::Allowed),
            "{locs:?} {origs:?}"
        );
        assert!(a.upload_for_review && a.applies(&sha('A'), sid, now + 14 * 86_400 - 1));
        assert!(
            !a.applies(&sha('a'), sid, now + 14 * 86_400)
                && !a.applies(&sha('b'), sid, now)
                && !a.applies(&sha('a'), Some("S-1-5-21-1-2-3-1002"), now)
        );
    }
    let a = answer(
        &exe(&v, &[L::OtherFixed], &[O::TrustedSource]),
        &allow_local,
        sid,
        now,
    )
    .unwrap()
    .approval
    .unwrap();
    assert_eq!(
        (a.expires_at, a.scope, a.user_sid.as_deref()),
        (None, ApprovalScope::User, sid)
    );

    // RequestApproval, user-scoped requirements, justification bounds, device scope, stored approval.
    let d_temp = exe(&v, &[L::Temp], &[]);
    let r = answer(
        &d_temp,
        &chose(PromptOption::RequestApproval, None, false),
        None,
        0,
    )
    .unwrap();
    assert_eq!(r.outcome, Outcome::Blocked);
    assert!(r.request_approval);
    assert_eq!(
        answer(&d_temp, &allow_local, None, 0),
        Err(AnswerError::UserUnknown)
    );
    assert_eq!(
        answer(&d_temp, &allow_local, Some("S-1-5-21-1"), i64::MAX),
        Err(AnswerError::TimeOverflow)
    );
    for bad in [
        "a\u{7}b".to_owned(),
        "x\u{202e}y".to_owned(),
        "x".repeat(4097),
    ] {
        assert_eq!(
            answer(
                &d_temp,
                &chose(PromptOption::AllowOnce, Some(&bad), false),
                None,
                0
            ),
            Err(AnswerError::InvalidJustification)
        );
    }
    assert!(
        answer(
            &d_temp,
            &chose(PromptOption::AllowOnce, Some("line one\nline two"), false),
            None,
            0
        )
        .is_ok()
    );

    let vd = prompt_policy(json!({"local_approval_scope": "device", "temp_approval_days": 7}));
    let a = answer(
        &exe(&vd, &[L::OtherFixed], &[O::Internet]),
        &allow_local,
        None,
        0,
    )
    .unwrap()
    .approval
    .unwrap();
    assert_eq!(a.expires_at, Some(7 * 86_400));
    assert!(a.applies(&sha('a'), None, 1) && a.applies(&sha('a'), Some("S-1-5-18"), 1));

    let bad_approval = LocalApproval {
        sha256: "0xABCD".into(),
        scope: ApprovalScope::Device,
        user_sid: None,
        approved_at: 0,
        expires_at: None,
        justification: None,
        upload_for_review: true,
    };
    assert!(!bad_approval.applies("abcd", None, 1));
    assert!(
        LocalApproval {
            sha256: format!("0x{}", sha('A')),
            ..bad_approval
        }
        .applies(&sha('a'), None, 1)
    );

    // Answer validation against prompt settings.
    let vc = prompt_policy(
        json!({"require_justification": true, "reauth": "password", "options": ["allow_once", "block"]}),
    );
    let dc = exe(&vc, &[L::Temp], &[]);
    for (opt, just, reauth, want) in [
        (
            PromptOption::AllowAlwaysLocal,
            Some("x"),
            true,
            AnswerError::NotOffered,
        ),
        (
            PromptOption::AllowOnce,
            None,
            true,
            AnswerError::JustificationRequired,
        ),
        (
            PromptOption::AllowOnce,
            Some("  "),
            true,
            AnswerError::JustificationRequired,
        ),
        (
            PromptOption::AllowOnce,
            Some("why"),
            false,
            AnswerError::ReauthRequired,
        ),
    ] {
        assert_eq!(answer(&dc, &chose(opt, just, reauth), None, 0), Err(want));
    }
    let ok = answer(
        &dc,
        &chose(PromptOption::AllowOnce, Some("why"), true),
        None,
        0,
    )
    .unwrap();
    assert_eq!(ok.outcome, Outcome::Allowed);
    assert!(ok.approval.is_none());
    assert_eq!(
        answer(&dc, &chose(PromptOption::Block, None, false), None, 0)
            .unwrap()
            .outcome,
        Outcome::Blocked
    );
    for a in [PromptAnswer::TimedOut, PromptAnswer::NotShown] {
        assert_eq!(answer(&dc, &a, None, 0).unwrap().outcome, Outcome::Blocked);
    }
    assert_eq!(
        answer(
            &exe(&valid(doc(json!({}))), &[], &[]),
            &PromptAnswer::TimedOut,
            None,
            0
        ),
        Err(AnswerError::NotAPrompt)
    );

    // Restrict fallback carries profile and fails closed without containment.
    let vr = valid(doc(with_profile(
        json!({"default": "prompt", "prompt": {"fallback": "restrict"}}),
    )));
    let dr = exe(&vr, &[L::Temp], &[]);
    assert_eq!(
        dr.directives().prompt.as_ref().unwrap().fallback.level,
        Level::Restrict
    );
    let r = answer(&dr, &PromptAnswer::TimedOut, None, 0).unwrap();
    assert_eq!(r.outcome, Outcome::Allowed);
    assert!(r.containment.is_some());
    let mut no_cont = interactive_context();
    no_cont.device.containment_available = Some(false);
    let dec = decide_with(
        &vr,
        ObjectType::Executable,
        &object(&[L::Temp], &[]),
        &no_cont,
    );
    let fb = &dec.directives().prompt.as_ref().unwrap().fallback;
    assert_eq!(
        (fb.outcome, fb.reason_code),
        (Outcome::Blocked, ReasonCode::RestrictUnavailable)
    );
}

#[test]
fn a_prompt_decision_has_a_stable_json_form() {
    let v = prompt_policy(json!({"require_justification": true}));
    let d = exe(
        &v,
        &[LocationClass::Temp, LocationClass::UserProfile],
        &[OriginClass::Internet],
    );
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/decision/pending-user-prompt.json");
    let mut text = serde_json::to_string_pretty(&d).unwrap();
    text.push('\n');
    if std::env::var_os("PALISADE_BLESS").is_some() {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == text,
        "{} differs:\n{text}\nRegenerate with PALISADE_BLESS=1",
        path.display()
    );
}

// ----------------------------------------------------------------- modes

#[test]
fn modes_learning_early_boot_and_disconnected() {
    let facts = object(&[LocationClass::Temp], &[]);
    let ctx = interactive_context();
    let d = evaluate_in(
        &prompt_policy(json!({})),
        ObjectType::Executable,
        &facts,
        &ctx,
        Mode::Audit,
    );
    assert_eq!(
        (d.outcome(), d.would_have_been()),
        (Outcome::AllowedAudit, Outcome::PendingUser)
    );
    assert!(d.directives().prompt.is_none());

    for level in ["block", "detect", "prompt"] {
        let v = valid(doc(json!({"default": level})));
        let dl = evaluate_in(&v, ObjectType::Executable, &facts, &ctx, Mode::Learning);
        assert!(
            dl.learning_candidate() && dl.mode() == Mode::Learning,
            "{level}"
        );
        assert!(
            !evaluate_in(&v, ObjectType::Executable, &facts, &ctx, Mode::Enforce)
                .learning_candidate()
        );
    }

    let v = valid(doc_with(
        json!({"default": "detect"}),
        &[(
            SET,
            "blocklist",
            false,
            vec![hash_rule(1, 'a', json!({"type": "deny"}))],
        )],
    ));
    let d = evaluate_in(&v, ObjectType::Executable, &facts, &ctx, Mode::Learning);
    assert!(!d.learning_candidate() && !d.unhandled());

    // Early boot drivers follow driver_boot_policy; deny rules and lockdown still enforce.
    let mut early = interactive_context();
    early.device.boot_phase = Some(BootPhase::Early);
    let win = object(&[LocationClass::Windows], &[]);
    let audit = valid(doc(json!({})));
    let d = evaluate_in(&audit, ObjectType::Driver, &win, &early, Mode::Enforce);
    assert_eq!(
        (d.outcome(), d.would_have_been()),
        (Outcome::AllowedAudit, Outcome::Blocked)
    );
    assert_eq!(
        evaluate_in(&audit, ObjectType::Executable, &win, &early, Mode::Enforce).outcome(),
        Outcome::Blocked
    );
    let mut running = early.clone();
    running.device.boot_phase = Some(BootPhase::Running);
    assert_eq!(
        evaluate_in(&audit, ObjectType::Driver, &win, &running, Mode::Enforce).outcome(),
        Outcome::Blocked
    );
    assert_eq!(
        evaluate_in(
            &valid(doc(json!({"driver_boot_policy": "enforce"}))),
            ObjectType::Driver,
            &win,
            &early,
            Mode::Enforce
        )
        .outcome(),
        Outcome::Blocked
    );
    let deny_v = valid(doc_with(
        json!({}),
        &[(
            SET,
            "blocklist",
            false,
            vec![hash_rule(1, 'a', json!({"type": "deny"}))],
        )],
    ));
    assert_eq!(
        evaluate_in(&deny_v, ObjectType::Driver, &win, &early, Mode::Enforce).outcome(),
        Outcome::Blocked
    );
    let mut lockdown = DeviceState::of(&audit.document().policy);
    lockdown.lockdown = true;
    assert_eq!(
        eval_in_state(&audit, ObjectType::Driver, &win, &early, &lockdown)
            .unwrap()
            .outcome(),
        Outcome::Blocked
    );

    // Disconnected devices keep unknown handling.
    let vd = valid(doc(
        json!({"default": "detect", "by_location": {"temp": "block"}}),
    ));
    let mut disc = DeviceState::of(&vd.document().policy);
    disc.connectivity = Connectivity::Disconnected;
    assert_eq!(
        eval_in_state(&vd, ObjectType::Executable, &facts, &ctx, &disc)
            .unwrap()
            .outcome(),
        Outcome::Blocked
    );
}

fn arb_state() -> impl Strategy<Value = DeviceState> {
    (
        pick(&[Mode::Enforce, Mode::Audit, Mode::Learning, Mode::Monitor]),
        any::<bool>(),
        prop::option::of(pick(&[SessionKind::Audit, SessionKind::FullBypass])),
        any::<bool>(),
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Stage 6 preserves enforce outcome, restricts prompts to enforce, tracks learning candidates, and checks containment.
    #[test]
    fn stage_six_in_every_mode(
        p in arb_policy(),
        state in arb_state(),
        t in pick(&ObjectType::ALL),
        locations in pick_set(&LocationClass::ALL, 0..3),
        origins in pick_set(&OriginClass::ALL, 0..3),
        session in prop::option::of(pick(&SessionType::ALL)),
        containment in prop::option::of(any::<bool>()),
        early in any::<bool>(),
    ) {
        let Ok(v) = doc_unknown(UnknownPolicy { restrict_profile: Some(profile_ref()), ..p }).validate() else { return Ok(()) };
        let mut context = EvaluationContext::new();
        context.session.session_type = session;
        context.device.containment_available = containment;
        context.device.boot_phase = Some(if early { BootPhase::Early } else { BootPhase::Running });
        let facts = ObjectFacts::new().with(Field::HashSha256, sha('a')).with_location_class(locations).with_origin(origins);
        let variables = PathVariables::new();
        let e = Evaluator::new(&v).unwrap();
        let subject = Subject { object_type: t, facts: &facts, variables: &variables, context: &context };
        let enforce = e.evaluate(&subject, TRACE);
        prop_assert!(enforce.unhandled());
        let h = enforce.unknown().unwrap();
        prop_assert!(h.applied >= h.resolved || h.fallback.is_some());
        if enforce.outcome() == Outcome::PendingUser {
            prop_assert!(prompt_valid_for(t) && interactive(&context));
        }
        if enforce.reason_code() == ReasonCode::UnknownRestricted {
            prop_assert_eq!(containment, Some(true));
            prop_assert!(restrict_valid_for(t));
        }
        let Some(d) = e.evaluate_in(&subject, &state, TRACE) else { return Ok(()) };
        prop_assert_eq!(d.would_have_been(), enforce.outcome());
        if matches!(d.outcome(), Outcome::PendingUser | Outcome::Blocked) {
            prop_assert_eq!(d.mode(), Mode::Enforce);
        }
        prop_assert_eq!(d.learning_candidate(), d.mode() == Mode::Learning);
        if state.lockdown {
            prop_assert_eq!(d.outcome(), enforce.outcome());
        }
    }
}

// --------------------------------------------------- validation & presets

#[test]
fn validation_of_levels_prompt_settings_and_effects() {
    let found = codes(doc(json!({
        "by_type": {"library": "prompt", "driver": "restrict", "executable": "restrict", "compiled_html": "allow"},
        "prompt": {"options": ["block", "block"], "fallback": "prompt", "timeout_secs": 5, "temp_approval_days": 365},
    })));
    for (code, path) in [
        (
            ErrorCode::UnknownLevelNotValidForType,
            "/policy/unknown/by_type/driver",
        ),
        (
            ErrorCode::UnknownLevelNotValidForType,
            "/policy/unknown/by_type/library",
        ),
        (
            ErrorCode::RestrictProfileRequired,
            "/policy/unknown/restrict_profile",
        ),
        (
            ErrorCode::InvalidPromptSettings,
            "/policy/unknown/prompt/options/1",
        ),
        (
            ErrorCode::InvalidPromptSettings,
            "/policy/unknown/prompt/fallback",
        ),
        (
            ErrorCode::SettingOutOfRange,
            "/policy/unknown/prompt/timeout_secs",
        ),
        (
            ErrorCode::SettingOutOfRange,
            "/policy/unknown/prompt/temp_approval_days",
        ),
        (
            ErrorCode::UnknownAllow,
            "/policy/unknown/by_type/compiled_html",
        ),
    ] {
        assert!(
            found.contains(&(code, path.to_owned())),
            "{code} {path}: {found:#?}"
        );
    }

    assert_eq!(
        codes(doc(json!({"default": "allow"}))),
        [(
            ErrorCode::UnknownAllow,
            "/policy/unknown/default".to_owned()
        )]
    );
    for (u, code, path) in [
        (
            json!({"prompt": {"options": []}}),
            ErrorCode::InvalidPromptSettings,
            "/policy/unknown/prompt/options",
        ),
        (
            json!({"effects": {"log": "never"}, "allow_request": true}),
            ErrorCode::LogLevelNotAllowed,
            "/policy/unknown/effects/log",
        ),
        (
            json!({"effects": {"notify": "none"}, "allow_request": true}),
            ErrorCode::InvalidActionOption,
            "/policy/unknown/allow_request",
        ),
    ] {
        assert!(
            codes(doc(u)).contains(&(code, path.to_owned())),
            "{code} {path}"
        );
    }
}

#[test]
fn presets_compliance_weakening_and_ml3_requirements() {
    use LocationClass as L;
    let ml1 = UnknownPolicy::preset(CompliancePreset::E8Ml1);
    assert_eq!((ml1.default, ml1.by_location.len()), (Level::Detect, 3));
    for c in [L::UserProfile, L::Temp, L::UserWritableOther] {
        assert_eq!(ml1.by_location.get(&c), Some(&Level::Block));
    }
    let ml2 = UnknownPolicy::preset(CompliancePreset::E8Ml2);
    assert!(ml2.default == Level::Block && ml2.by_location.is_empty() && ml2.by_type.is_empty());
    let ml3 = UnknownPolicy::preset(CompliancePreset::E8Ml3);
    assert_eq!(
        (ml3.by_type.get(&ObjectType::Driver), ml3.driver_boot_policy),
        (Some(&Level::Block), DriverBootPolicy::Audit)
    );

    for p in [CompliancePreset::E8Ml1, CompliancePreset::E8Ml2] {
        assert!(codes(doc(preset_json(p))).is_empty(), "{p:?}");
    }
    let boot = (
        ErrorCode::ComplianceWeakened,
        "/policy/unknown/driver_boot_policy".to_owned(),
    );
    let mand_req = (
        ErrorCode::MandatoryBlocklistRequired,
        "/policy/rule_sets".to_owned(),
    );
    assert_eq!(
        codes(doc(preset_json(CompliancePreset::E8Ml3))),
        [boot.clone(), mand_req.clone()]
    );
    assert_eq!(
        codes(doc_with(
            preset_json(CompliancePreset::E8Ml3),
            &[mandatory_set()]
        )),
        [boot]
    );

    // ML3 with driver_boot_policy=enforce requires an enabled, untimed mandatory rule.
    let ml3_enf = || {
        let mut u = preset_json(CompliancePreset::E8Ml3);
        u["driver_boot_policy"] = "enforce".into();
        u
    };
    let (id, kind, m, rules) = mandatory_set();
    assert!(codes(doc_with(ml3_enf(), &[(id, kind, m, rules.clone())])).is_empty());
    assert_eq!(
        codes(doc_with(ml3_enf(), &[(id, kind, m, vec![])])),
        core::slice::from_ref(&mand_req)
    );
    for (k, val) in [
        ("enabled", json!(false)),
        ("expires_at", json!("2020-01-01T00:00:00Z")),
        ("activates_at", json!("9000-01-01T00:00:00Z")),
    ] {
        let mut r = rules.clone();
        r[0][k] = val;
        assert_eq!(
            codes(doc_with(ml3_enf(), &[(id, kind, m, r)])),
            core::slice::from_ref(&mand_req),
            "{k}"
        );
    }

    // ML1 runtime behavior across locations.
    let v = valid(doc(preset_json(CompliancePreset::E8Ml1)));
    for (class, want) in [
        (L::UserProfile, Outcome::Blocked),
        (L::Temp, Outcome::Blocked),
        (L::UserWritableOther, Outcome::Blocked),
        (L::ProgramFiles, Outcome::Allowed),
        (L::Network, Outcome::Allowed),
    ] {
        assert_eq!(exe(&v, &[class], &[]).outcome(), want, "{class:?}");
    }

    // Compliance weakening and silent allow checks.
    let weak = (ErrorCode::ComplianceWeakened, "/policy/unknown".to_owned());
    let mut u = preset_json(CompliancePreset::E8Ml2);
    u["by_location"] = json!({"network": "detect"});
    assert_eq!(codes(doc(u)), core::slice::from_ref(&weak));
    let mut u = preset_json(CompliancePreset::E8Ml1);
    u["by_location"]["network"] = "block".into();
    assert!(codes(doc(u)).is_empty());
    let mut u = preset_json(CompliancePreset::E8Ml2);
    u["by_origin"] = json!({"internet": "prompt"});
    assert_eq!(codes(doc(u)), core::slice::from_ref(&weak));
    let mut u = preset_json(CompliancePreset::E8Ml1);
    u["by_location"]["network"] = "prompt".into();
    assert!(codes(doc(u.clone())).is_empty());
    u["prompt"] = json!({"fallback": "allow"});
    assert!(codes(doc(u)).contains(&weak));
    let mut u = preset_json(CompliancePreset::E8Ml2);
    u["preexisting_policy"] = "treat_as_unknown".into();
    assert_eq!(
        codes(doc(u)),
        [(
            ErrorCode::ComplianceWeakened,
            "/policy/unknown/preexisting_policy".to_owned()
        )]
    );

    let mut u = preset_json(CompliancePreset::E8Ml1);
    u["by_location"]["temp"] = "allow".into();
    let found = codes(doc(u));
    assert!(found.contains(&(
        ErrorCode::UnknownAllowNotPermitted,
        "/policy/unknown".to_owned()
    )));
    assert!(found.contains(&(
        ErrorCode::UnknownAllow,
        "/policy/unknown/by_location/temp".to_owned()
    )));
    let mut u = preset_json(CompliancePreset::E8Ml1);
    u["by_type"] = json!({"script.python": "allow"});
    assert!(
        !codes(doc(u))
            .iter()
            .any(|(c, _)| *c == ErrorCode::UnknownAllowNotPermitted)
    );
    for key in ["user_writable_other", "windows", "ads"] {
        let mut u = preset_json(CompliancePreset::E8Ml2);
        u["by_location"] = json!({key: "allow"});
        assert!(
            codes(doc(u)).contains(&(
                ErrorCode::UnknownAllowNotPermitted,
                "/policy/unknown".to_owned()
            )),
            "{key}"
        );
    }
    let u = json!({"preset": "e8_ml1", "default": "block", "by_location": {"windows": "detect", "program_files": "detect", "other_fixed": "detect"}});
    assert!(codes(doc(u)).contains(&weak));
    assert!(codes(doc(preset_json(CompliancePreset::E8Ml1))).is_empty());
}

#[test]
fn pairs_reach_the_weakest_level_of_any_class_set() {
    use proptest::test_runner::TestRunner;
    TestRunner::default()
        .run(
            &(
                arb_policy(),
                pick(&ObjectType::ALL),
                pick_set(&LocationClass::ALL, 1..5),
                pick(&OriginClass::ALL),
            ),
            |(p, t, classes, origin)| {
                let any = resolve_level(&p, t, &classes, &BTreeSet::from([origin])).0;
                let first = *classes.iter().next().unwrap();
                let best_pair = LocationClass::ALL
                    .iter()
                    .map(|b| {
                        resolve_level(
                            &p,
                            t,
                            &BTreeSet::from([first, *b]),
                            &BTreeSet::from([origin]),
                        )
                        .0
                    })
                    .min()
                    .unwrap();
                prop_assert!(best_pair <= any);
                Ok(())
            },
        )
        .unwrap();
}

// --------------------------------------------------------------- location

#[test]
fn location_classification_and_edge_cases() {
    use LocationClass as L;
    type LocCase<'a> = (&'a str, Option<bool>, Option<VolumeKind>, &'a [L]);
    let cases: &[LocCase<'_>] = &[
        (
            "C:\\Users\\alice\\Downloads\\a.exe",
            Some(true),
            None,
            &[L::UserProfile, L::UserWritableOther],
        ),
        (
            "c:\\users\\ALICE\\desktop\\a.exe",
            Some(true),
            None,
            &[L::UserProfile, L::UserWritableOther],
        ),
        (
            "C:\\Users\\bob\\a.exe",
            Some(true),
            None,
            &[L::UserProfile, L::UserWritableOther],
        ),
        (
            "C:\\Users\\alice\\AppData\\Local\\Temp\\x\\a.exe",
            Some(true),
            None,
            &[L::UserProfile, L::Temp, L::UserWritableOther],
        ),
        (
            "C:\\Windows\\Temp\\a.exe",
            Some(true),
            None,
            &[L::Temp, L::UserWritableOther, L::Windows],
        ),
        (
            "C:\\Users\\alice\\AppData\\Local\\Vendor\\INetCache\\Low\\a.exe",
            Some(true),
            None,
            &[L::UserProfile, L::Temp, L::UserWritableOther],
        ),
        (
            "C:\\Program Files\\App\\a.exe",
            Some(false),
            None,
            &[L::ProgramFiles],
        ),
        (
            "C:\\Program Files (x86)\\App\\a.exe",
            Some(false),
            None,
            &[L::ProgramFiles],
        ),
        (
            "C:\\Windows\\System32\\a.exe",
            Some(false),
            None,
            &[L::Windows],
        ),
        (
            "C:\\WindowsApps\\a.exe",
            Some(false),
            None,
            &[L::OtherFixed],
        ),
        ("D:\\Tools\\a.exe", Some(false), None, &[L::OtherFixed]),
        ("D:\\Tools\\a.exe", None, None, &[L::OtherFixed]),
        (
            "E:\\a.exe",
            Some(false),
            Some(VolumeKind::Removable),
            &[L::Removable],
        ),
        (
            "F:\\setup.exe",
            Some(false),
            Some(VolumeKind::Optical),
            &[L::Optical],
        ),
        ("\\\\server\\share\\a.exe", Some(false), None, &[L::Network]),
        (
            "Z:\\a.exe",
            Some(false),
            Some(VolumeKind::Network),
            &[L::Network],
        ),
        (
            "C:\\Tools\\a.txt:payload",
            Some(false),
            None,
            &[L::OtherFixed, L::Ads],
        ),
        ("relative\\a.exe", Some(false), None, &[]),
    ];
    for &(raw, writable, volume, want) in cases {
        assert_eq!(classes(raw, writable, volume), level_set(want), "{raw}");
    }

    let fixed = Some(VolumeKind::Fixed);
    let no_vars = PathVariables::new();
    let mut mapped = path_fact("Z:\\a.exe", Some(false), fixed);
    mapped.alias = Some(palisade_core::path::normalize("\\\\server\\share\\a.exe"));
    assert_eq!(
        known(classify(&mapped, &vars(), None, &[])),
        level_set(&[L::Network])
    );

    let flagged = [palisade_core::path::normalize("C:\\Windows\\Tasks")];
    assert_eq!(
        known(classify(
            &path_fact("C:\\Windows\\Tasks\\a.exe", Some(false), fixed),
            &vars(),
            fixed,
            &flagged
        )),
        level_set(&[L::UserWritableOther, L::Windows])
    );
    assert_eq!(
        known(classify(
            &path_fact("C:\\Windows\\TasksX\\a.exe", Some(false), fixed),
            &vars(),
            fixed,
            &flagged
        )),
        level_set(&[L::Windows])
    );

    let temp = [palisade_core::path::normalize("D:\\MailCache")];
    let got = known(location::classify_with(
        &path_fact("D:\\MailCache\\a.exe", Some(true), None),
        &vars(),
        &location::Hints {
            volume: None,
            writable_dirs: &[],
            temp_dirs: &temp,
        },
    ));
    assert_eq!(got, level_set(&[L::Temp, L::UserWritableOther]));

    for (raw, vol) in [
        ("F:\\Windows\\System32\\a.exe", Some(VolumeKind::Optical)),
        ("E:\\Program Files\\App\\a.exe", Some(VolumeKind::Removable)),
        ("Z:\\Windows\\a.exe", Some(VolumeKind::Network)),
    ] {
        let g = classes(raw, Some(false), vol);
        assert!(
            !g.contains(&L::Windows) && !g.contains(&L::ProgramFiles),
            "{raw}: {g:?}"
        );
    }
    let mut mp = path_fact("Z:\\Program Files\\a.exe", Some(false), fixed);
    mp.alias = Some(palisade_core::path::normalize(
        "\\\\server\\share\\Program Files\\a.exe",
    ));
    assert_eq!(
        known(classify(&mp, &no_vars, None, &[])),
        level_set(&[L::Network])
    );
    assert_eq!(
        classes("D:\\Windows\\a.exe", Some(false), None),
        level_set(&[L::OtherFixed])
    );
    assert_eq!(
        classes("D:\\Program Files\\a.exe", Some(false), None),
        level_set(&[L::OtherFixed])
    );
    let c = classify(
        &path_fact("D:\\Windows\\a.exe", Some(false), fixed),
        &no_vars,
        fixed,
        &[],
    )
    .classes;
    assert_eq!(
        (c.get(L::Windows), c.get(L::OtherFixed)),
        (Tri::Unknown, Tri::Unknown)
    );

    let mut unc = path_fact(
        "\\\\localhost\\c$\\Users\\alice\\AppData\\Local\\Temp\\a.exe",
        Some(true),
        None,
    );
    unc.alias = Some(palisade_core::path::normalize(
        "C:\\Users\\alice\\AppData\\Local\\Temp\\a.exe",
    ));
    let g = known(classify(&unc, &vars(), None, &[]));
    assert!(
        g.contains(&L::Temp)
            && g.contains(&L::UserProfile)
            && g.contains(&L::Network)
            && !g.contains(&L::OtherFixed),
        "{g:?}"
    );

    let cl = |raw: &str, v: &PathVariables| {
        classify(&path_fact(raw, Some(false), fixed), v, fixed, &[]).classes
    };
    assert_eq!(
        (
            cl("D:\\Windows\\Temp\\a.exe", &vars()).get(L::Temp),
            cl("C:\\Windows\\Temp\\a.exe", &vars()).get(L::Temp)
        ),
        (Tri::NoMatch, Tri::Match)
    );
    for raw in [
        "C:\\Windows\\Temp\\a.exe",
        "D:\\Windows\\Temp\\a.exe",
        "D:\\Tools\\a.exe",
    ] {
        assert_eq!(cl(raw, &no_vars).get(L::Temp), Tri::Unknown, "{raw}");
    }
    let has_temp = |raw: &str| {
        known(classify(
            &path_fact(raw, Some(false), fixed),
            &no_vars,
            None,
            &[],
        ))
        .contains(&L::Temp)
    };
    assert!(
        !has_temp("\\\\INetCache\\apps\\a.exe")
            && !has_temp("\\\\server\\INetCache\\a.exe")
            && !has_temp("D:\\a.exe")
    );
    assert!(
        has_temp("\\\\server\\apps\\INetCache\\a.exe") && has_temp("D:\\data\\INetCache\\x\\a.exe")
    );

    let pe = path_fact("E:\\setup.exe", Some(false), fixed);
    let unk_vol = classify(&pe, &no_vars, None, &[]);
    for c in [L::Removable, L::Optical, L::Network, L::OtherFixed] {
        assert_eq!(unk_vol.classes.get(c), Tri::Unknown, "{c:?}");
    }
    assert!(unk_vol.missing.contains(&MissingFact::VolumeKind));
    assert_eq!(
        known(classify(&pe, &no_vars, Some(VolumeKind::Removable), &[])),
        BTreeSet::from([L::Removable])
    );
    assert_eq!(
        known(classify(&pe, &vars(), fixed, &[])),
        BTreeSet::from([L::OtherFixed])
    );
}

// --------------------------------------------------------------- baseline

#[test]
fn system_baseline_rules_precedence_and_bounds() {
    let v = baseline_doc(preset_json(CompliancePreset::E8Ml2), &[]);
    for path in [
        "C:\\Windows\\System32\\winlogon.exe",
        "C:\\Windows\\System32\\drivers\\disk.sys",
        "C:\\Windows\\SysWOW64\\kernel32.dll",
        "C:\\Windows\\explorer.exe",
        "C:\\Program Files\\OS Component\\a.exe",
    ] {
        for t in [
            ObjectType::Executable,
            ObjectType::Library,
            ObjectType::Driver,
        ] {
            let d = decide_os(&v, t, &os_signed(path, false));
            assert_eq!(
                (d.outcome(), d.matched_rule().unwrap().rule_id.to_string()),
                (
                    Outcome::Allowed,
                    baseline::SYSTEM_BASELINE_RULE_ID.to_owned()
                ),
                "{path} {t}"
            );
        }
    }

    let v = baseline_doc(json!({}), &[]);
    for path in [
        "C:\\Windows\\System32\\spool\\drivers\\color\\a.exe",
        "C:\\Windows\\System32\\Tasks\\x\\a.exe",
        "C:\\Windows\\SysWOW64\\Tasks\\a.exe",
        "C:\\Windows\\Tasks\\a.exe",
        "C:\\Windows\\Temp\\a.exe",
        "C:\\Windows\\System32\\Vendor\\Crypto\\RSA\\MachineKeys\\a.exe",
        "C:\\Windows\\System32\\Com\\dmp\\a.exe",
        "C:\\Windows\\System32\\FxsTmp\\a.exe",
        "C:\\Windows\\System32\\spool\\PRINTERS\\a.exe",
        "C:\\Windows\\System32\\spool\\SERVERS\\a.exe",
        "C:\\Windows\\Registration\\CRMLog\\a.exe",
        "C:\\Windows\\tracing\\a.exe",
        "C:\\Windows\\ScannerFound\\a.exe",
        "C:\\Windows\\System32\\a.exe:hidden",
    ] {
        let d = decide_os(&v, ObjectType::Executable, &os_signed(path, false));
        assert!(d.outcome() == Outcome::Blocked && d.unhandled(), "{path}");
    }
    let mut other = os_signed("C:\\Windows\\System32\\a.exe", false);
    other.signers.as_mut().unwrap()[0].publisher = Some("Someone Else".into());
    let mut revoked = os_signed("C:\\Windows\\System32\\a.exe", false);
    revoked.signers.as_mut().unwrap()[0].status = SignerStatus::Revoked;
    for f in [
        os_signed("C:\\Windows\\System32\\a.exe", true),
        os_signed("D:\\Windows\\a.exe", false),
        other,
        revoked,
    ] {
        assert_eq!(
            decide_os(&v, ObjectType::Executable, &f).outcome(),
            Outcome::Blocked
        );
    }

    let winlogon = os_signed("C:\\Windows\\System32\\winlogon.exe", false);
    assert_eq!(
        eval_one(
            &v,
            ObjectType::Executable,
            &winlogon,
            &variables_full(),
            &interactive_context()
        )
        .outcome(),
        Outcome::Allowed
    );
    let no_sys32 = eval_one(
        &v,
        ObjectType::Executable,
        &winlogon,
        &vars(),
        &interactive_context(),
    );
    assert_eq!(
        (no_sys32.outcome(), no_sys32.reason_code()),
        (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown)
    );

    let vm = baseline_doc(
        json!({}),
        &[(
            MANDATORY,
            "blocklist",
            true,
            vec![hash_rule(9, 'c', json!({"type": "deny"}))],
        )],
    );
    let sys_exe = os_signed("C:\\Windows\\System32\\a.exe", false);
    assert_eq!(
        decide_os(&vm, ObjectType::Executable, &sys_exe).reason_code(),
        ReasonCode::MandatoryDeny
    );

    let with_model = |mut d: PolicyDocument, model: &str, options: Value| {
        d.policy.precedence_model = serde_json::from_value(model.into()).unwrap();
        d.policy.precedence_options = serde_json::from_value(options).unwrap();
        valid(d).with_system_baseline(&baseline_facts(&[])).unwrap()
    };
    for (model, options) in [
        ("deny_wins", json!({})),
        ("allow_wins", json!({})),
        ("specificity", json!({})),
        ("first_match", json!({})),
        ("priority", json!({})),
        ("priority", json!({"priority_direction": "higher_wins"})),
    ] {
        let vp = with_model(doc(json!({})), model, options);
        assert_baseline_valid(&vp, model);
        assert_eq!(
            decide_os(&vp, ObjectType::Executable, &sys_exe).outcome(),
            Outcome::Allowed,
            "{model}"
        );
    }
    let twice = valid(doc(json!({})))
        .with_system_baseline(&baseline_facts(&[]))
        .unwrap()
        .with_system_baseline(&baseline_facts(&[]))
        .unwrap();
    assert_eq!(
        (
            twice.document().rule_sets.len(),
            twice.document().policy.rule_sets.len()
        ),
        (1, 1)
    );
    assert!(twice.document().rule_sets[0].read_only);

    for (model, options) in [
        ("deny_wins", json!({})),
        ("allow_wins", json!({})),
        ("specificity", json!({"same_tier_tiebreak": "allow"})),
        ("first_match", json!({})),
        ("first_match", json!({"curated_first": false})),
        ("priority", json!({})),
    ] {
        for action in ["deny", "allow_contained"] {
            let mut rule = json!({"id": rule_id(1), "name": "Tenant", "match": {"criterion": {"field": "signer.publisher", "operator": "equals", "values": [OS_PUBLISHER]}}, "action": {"type": action}, "order": 500_000, "priority": 10});
            if action == "allow_contained" {
                rule["action"]["profile_id"] = PROFILE.into();
                rule["object_types"] = json!(["executable"]);
            }
            let vp = with_model(
                doc_with(json!({}), &[(SET, "mixed", false, vec![rule])]),
                model,
                options.clone(),
            );
            let dec = decide_os(&vp, ObjectType::Executable, &sys_exe);
            assert_eq!(
                dec.matched_rule().unwrap().rule_id.to_string(),
                rule_id(1),
                "{model} {options} {action}"
            );
            assert_eq!(
                dec.overridden()[0].rule_id.to_string(),
                baseline::SYSTEM_BASELINE_RULE_ID,
                "{model}"
            );
        }
    }

    let catch_all = json!({"id": rule_id(1), "name": "Default deny", "catch_all": true, "object_types": ["executable"], "match": {"all": []}, "action": {"type": "deny"}, "order": 999_990, "priority": 10});
    let vc = valid(doc_with(
        json!({}),
        &[(SET, "mixed", false, vec![catch_all])],
    ))
    .with_system_baseline(&baseline_facts(&[]))
    .unwrap();
    let d1 = decide_os(&vc, ObjectType::Executable, &sys_exe);
    assert_eq!(
        (
            d1.matched_rule().unwrap().rule_id.to_string(),
            d1.overridden()[0].rule_id.to_string()
        ),
        (baseline::SYSTEM_BASELINE_RULE_ID.to_owned(), rule_id(1))
    );
    assert_eq!(
        decide_os(
            &vc,
            ObjectType::Executable,
            &os_signed("C:\\Users\\a\\b.exe", false)
        )
        .matched_rule()
        .unwrap()
        .rule_id
        .to_string(),
        rule_id(1)
    );

    // Bounds, invalid values, and rejection of authored/forged baseline.
    let (m, dir) = (PrecedenceModel::DenyWins, PriorityDirection::LowerWins);
    assert_eq!(
        system_baseline(&SystemBaseline::default(), m, dir),
        Err(baseline::BaselineError::Publishers(0))
    );
    let dirs = |n: usize| SystemBaseline {
        publishers: vec![OS_PUBLISHER.into()],
        writable_dirs: (0..n).map(|i| format!("C:\\Windows\\d{i}")).collect(),
    };
    assert!(matches!(
        system_baseline(&dirs(baseline::MAX_WRITABLE_DIRS + 1), m, dir),
        Err(baseline::BaselineError::TooManyWritableDirs(_))
    ));
    assert_baseline_valid(
        &valid(doc(json!({})))
            .with_system_baseline(&dirs(baseline::MAX_WRITABLE_DIRS))
            .unwrap(),
        "deny_wins",
    );
    for bad in [
        "relative\\dir",
        "C:\\Windows\\Sub:stream",
        "%WINDIR%\\Sub",
        "C:\\Windows\\*",
        " C:\\Windows\\Sub",
        "C:\\Windows\\Sub\u{7}",
    ] {
        assert!(
            matches!(
                system_baseline(&baseline_facts(&[bad]), m, dir),
                Err(baseline::BaselineError::InvalidValue(_))
            ),
            "{bad:?}"
        );
    }
    assert!(
        system_baseline(
            &SystemBaseline {
                publishers: vec![" padded ".into()],
                writable_dirs: vec![]
            },
            m,
            dir
        )
        .is_err()
    );
    assert_baseline_valid(
        &valid(doc(json!({})))
            .with_system_baseline(&baseline_facts(&["\\\\server\\share\\dir"]))
            .unwrap(),
        "unc",
    );

    let reserved = [(ErrorCode::ReservedRuleSetId, "/rule_sets/0/id".to_owned())];
    assert_eq!(
        codes(
            valid(doc(json!({})))
                .with_system_baseline(&baseline_facts(&["C:\\Windows\\Flagged"]))
                .unwrap()
                .document()
                .clone()
        ),
        reserved
    );
    let forged = system_baseline(
        &SystemBaseline {
            publishers: vec!["Any Vendor Ltd".into()],
            writable_dirs: vec![],
        },
        m,
        dir,
    )
    .unwrap();
    let mut fd = doc(json!({}));
    fd.policy.rule_sets.push(forged.id);
    fd.rule_sets.push(forged);
    assert_eq!(codes(fd), reserved);
}

// ---------------------------------------------------------------- selfpin

#[test]
fn self_images_pinning_validation_and_limits() {
    assert_eq!(agent_image().sha256(), sha('e'));
    let facts = agent_file_facts();
    let mut short = facts.clone();
    short.set(Field::HashSha256, "abcd");
    let mut revoked = facts.clone();
    revoked.signers.as_mut().unwrap()[0].status = SignerStatus::Revoked;
    for (pub_name, f) in [
        ("  ", facts.clone()),
        ("Someone", facts),
        ("Palisade Agent", short),
        ("Palisade Agent", revoked),
    ] {
        assert!(SelfImage::new(ObjectType::Executable, pub_name, f, agent_context()).is_none());
    }

    let pf_deny = json!({"id": rule_id(1), "name": "Everything in Program Files", "match": {"criterion": {"field": "path.directory", "operator": "starts_with", "values": ["C:\\Program Files"]}}, "action": {"type": "deny"}});
    let v = valid(doc_with(
        json!({}),
        &[(SET, "blocklist", false, vec![pf_deny])],
    ));
    let e = Evaluator::new(&v)
        .unwrap()
        .with_self_images(vec![agent_image()]);
    let (vars_empty, ctx) = (PathVariables::new(), interactive_context());
    let mut pf = agent_facts("palisade agent", 'E');
    pf.path = Some(path_fact(
        "C:\\Program Files\\Palisade\\agent.exe",
        Some(false),
        Some(VolumeKind::Fixed),
    ));
    let d = e.evaluate(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &pf,
            variables: &vars_empty,
            context: &ctx,
        },
        TRACE,
    );
    assert_eq!(
        (d.outcome(), d.reason_code(), d.overridden().len()),
        (Outcome::Allowed, ReasonCode::SelfAllow, 1)
    );
    for (f, t) in [
        (agent_facts("Someone Else", 'e'), ObjectType::Executable),
        (agent_facts("Palisade Agent", 'f'), ObjectType::Executable),
        (agent_facts("Palisade Agent", 'e'), ObjectType::Library),
    ] {
        assert_ne!(
            e.evaluate(
                &Subject {
                    object_type: t,
                    facts: &f,
                    variables: &vars_empty,
                    context: &ctx
                },
                TRACE
            )
            .reason_code(),
            ReasonCode::SelfAllow
        );
    }

    // Mandatory deny beats self-pin; pinned driver in early boot keeps Enforce mode.
    let (id, kind, m, _) = mandatory_set();
    let vm = valid(doc_with(
        json!({}),
        &[(
            id,
            kind,
            m,
            vec![hash_rule(9, 'e', json!({"type": "deny"}))],
        )],
    ));
    let em = Evaluator::new(&vm)
        .unwrap()
        .with_self_images(vec![agent_image()]);
    assert_eq!(
        em.evaluate(
            &Subject {
                object_type: ObjectType::Executable,
                facts: &agent_facts("Palisade Agent", 'e'),
                variables: &vars_empty,
                context: &ctx
            },
            TRACE
        )
        .reason_code(),
        ReasonCode::MandatoryDeny
    );

    let drv_img = SelfImage::new(
        ObjectType::Driver,
        "Palisade Agent",
        agent_file_facts(),
        agent_context(),
    )
    .unwrap();
    let vd = valid(doc(json!({})));
    let ed = Evaluator::new(&vd).unwrap().with_self_images(vec![drv_img]);
    let mut early = interactive_context();
    early.device.boot_phase = Some(BootPhase::Early);
    let d = ed
        .evaluate_in(
            &Subject {
                object_type: ObjectType::Driver,
                facts: &agent_file_facts(),
                variables: &vars_empty,
                context: &early,
            },
            &DeviceState::of(&vd.document().policy),
            TRACE,
        )
        .unwrap();
    assert_eq!(
        (d.reason_code(), d.mode()),
        (ReasonCode::SelfAllow, Mode::Enforce)
    );

    // Validation rejects denies matching a self-image, checks limits first, canonicalises SHA-1.
    let crit = |field: &str, op: &str, v: &str| json!({"criterion": {"field": field, "operator": op, "values": [v]}});
    let deny = |n: u32, tree: Value| json!({"id": rule_id(n), "name": "R", "match": tree, "action": {"type": "deny"}});
    let mut lib_only = deny(5, crit("hash.sha256", "equals", &sha('e')));
    lib_only["object_types"] = json!(["library"]);
    let mut unk_fc = deny(6, crit("meta.product_name", "equals", "X"));
    unk_fc["action"]["unknown_as"] = "match".into();
    let rules = vec![
        deny(1, crit("hash.sha256", "equals", &sha('E'))),
        deny(2, crit("signer.publisher", "equals", "Palisade Agent")),
        deny(
            3,
            crit(
                "path.directory",
                "starts_with",
                "C:\\Program Files\\Palisade",
            ),
        ),
        deny(4, crit("hash.sha256", "equals", &sha('b'))),
        lib_only,
        unk_fc,
        deny(
            7,
            crit("path.directory", "starts_with", "%PROGRAMFILES%\\Palisade"),
        ),
        deny(
            8,
            json!({"all": [crit("hash.sha256", "equals", &sha('e')), {"criterion": {"field": "user.is_system", "operator": "is_true"}}]}),
        ),
        deny(
            9,
            json!({"all": [crit("hash.sha256", "equals", &sha('e')), {"criterion": {"field": "device.is_server", "operator": "is_true"}}]}),
        ),
        deny(10, crit("signer.leaf_thumbprint", "equals", &sha('d'))),
        deny(11, crit("meta.product_name", "equals", "Palisade")),
        deny(
            12,
            json!({"all": [crit("signer.publisher", "equals", "Palisade Agent"), {"not": crit("hash.sha256", "equals", &sha('e'))}]}),
        ),
    ];
    let d = doc_with(json!({}), &[(SET, "blocklist", false, rules)]);
    let pf_vars = PathVariables::new().with(PV::ProgramFiles, &["C:\\Program Files"]);
    let errs = d
        .clone()
        .validate_with_self_images(&[agent_image()], &pf_vars)
        .unwrap_err();
    let paths: Vec<&str> = errs
        .iter()
        .filter(|e| e.code == ErrorCode::DenyMatchesSelf)
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "/rule_sets/0/rules/0/match",
            "/rule_sets/0/rules/1/match",
            "/rule_sets/0/rules/2/match",
            "/rule_sets/0/rules/6/match",
            "/rule_sets/0/rules/7/match",
            "/rule_sets/0/rules/8/match",
            "/rule_sets/0/rules/9/match",
            "/rule_sets/0/rules/10/match",
        ]
    );
    d.validate_with_self_images(&[], &pf_vars).unwrap();

    let regex_rules: Vec<Value> = (0..2001u32)
        .map(|n| {
            deny(
                n + 100,
                crit("meta.product_name", "regex", &format!("x{n}")),
            )
        })
        .collect();
    let errs = doc_with(json!({}), &[(SET, "blocklist", false, regex_rules)])
        .validate_with_self_images(&[agent_image()], &vars_empty)
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.code == ErrorCode::TooManyRegexes)
            && !errs.iter().any(|e| e.code == ErrorCode::DenyMatchesSelf)
    );

    let img = SelfImage::new(
        ObjectType::Executable,
        "Palisade Agent",
        agent_file_facts().with(Field::HashSha1, format!("0X{}", "AB".repeat(20))),
        agent_context(),
    )
    .unwrap();
    doc_with(
        json!({}),
        &[(
            SET,
            "blocklist",
            false,
            vec![deny(1, crit("hash.sha1", "equals", &"cd".repeat(20)))],
        )],
    )
    .validate_with_self_images(&[img], &vars_empty)
    .unwrap();
}

// -------------------------------------------------- stricter merge & oracle

struct Ctx<'a> {
    t: ObjectType,
    locations: &'a BTreeSet<LocationClass>,
    origins: &'a BTreeSet<OriginClass>,
    session: Option<SessionType>,
    containment: Option<bool>,
    blocklisted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Applied {
    resolved: Level,
    level: Level,
    on_timeout: Option<Level>,
}

impl Applied {
    fn never_weaker(self, other: Self) -> bool {
        match (self.level, other.level) {
            (Level::Prompt, Level::Prompt) => self.on_timeout >= other.on_timeout,
            (Level::Prompt, o) => o <= Level::Detect && self.on_timeout >= Some(o),
            (s, _) => s >= other.level,
        }
    }
}

fn applied(p: &UnknownPolicy, ctx: &Ctx<'_>) -> Applied {
    let mut d = if ctx.blocklisted {
        doc_with(
            json!({}),
            &[(
                SET,
                "blocklist",
                false,
                vec![hash_rule(77, 'a', json!({"type": "audit"}))],
            )],
        )
    } else {
        doc(json!({}))
    };
    d.policy.unknown = p.clone();
    let v = valid(d);
    let mut context = EvaluationContext::new();
    context.session.session_type = ctx.session;
    context.device.containment_available = ctx.containment;
    let facts = ObjectFacts::new()
        .with(Field::HashSha256, sha('a'))
        .with_location_class(ctx.locations.iter().copied())
        .with_origin(ctx.origins.iter().copied());
    let got = decide_with(&v, ctx.t, &facts, &context);
    let u = got.unknown().expect("stage 6 decides");
    Applied {
        resolved: u.resolved,
        level: u.applied,
        on_timeout: got.directives().prompt.as_ref().map(|p| p.fallback.level),
    }
}

fn applied_at(
    p: &UnknownPolicy,
    t: ObjectType,
    loc: LocationClass,
    orig: OriginClass,
    session: Option<SessionType>,
) -> Applied {
    let (locs, origs) = (BTreeSet::from([loc]), BTreeSet::from([orig]));
    applied(
        p,
        &Ctx {
            t,
            locations: &locs,
            origins: &origs,
            session,
            containment: Some(true),
            blocklisted: false,
        },
    )
}

fn old_merge(a: &UnknownPolicy, b: &UnknownPolicy) -> UnknownPolicy {
    let mut m = a.stricter(b);
    let pick_l = |x: Option<&Level>, dx: Level, y: Option<&Level>, dy: Level| {
        x.copied().unwrap_or(dx).max(y.copied().unwrap_or(dy))
    };
    m.default = a.default.max(b.default);
    m.prompt.fallback = a.prompt.fallback.max(b.prompt.fallback);
    for (k, l) in &mut m.by_location {
        *l = pick_l(
            a.by_location.get(k),
            a.default,
            b.by_location.get(k),
            b.default,
        );
    }
    for (k, l) in &mut m.by_origin {
        *l = pick_l(a.by_origin.get(k), a.default, b.by_origin.get(k), b.default);
    }
    for (t, l) in &mut m.by_type {
        let level = pick_l(a.by_type.get(t), a.default, b.by_type.get(t), b.default);
        let ok = match level {
            Level::Prompt => prompt_valid_for(*t),
            Level::Restrict => restrict_valid_for(*t),
            _ => true,
        };
        *l = if ok { level } else { Level::Block };
    }
    m
}

fn arb_effects() -> impl Strategy<Value = Effects> {
    (
        prop::option::of(pick(&[LogLevel::Always, LogLevel::Sampled])),
        prop::option::of(pick(&[
            Upload::Immediate,
            Upload::Batched,
            Upload::LocalOnly,
        ])),
        prop::option::of(pick(&[Notify::None, Notify::Default, Notify::Custom])),
        any::<bool>(),
        prop::option::of(pick(&[
            EventSeverity::Info,
            EventSeverity::Medium,
            EventSeverity::Critical,
        ])),
        prop::option::of(0u32..604_800),
    )
        .prop_map(|(log, upload, notify, link, severity, suppress)| Effects {
            log,
            upload,
            notify,
            notification_text: (notify == Some(Notify::Custom))
                .then(|| "Blocked {file}".to_owned()),
            help_url: (link && notify.unwrap_or(Notify::Default) != Notify::None)
                .then(|| "https://help.example.org/u".to_owned()),
            severity,
            tags: Vec::new(),
            suppress_duplicates_secs: suppress,
        })
}

fn arb_full_policy() -> impl Strategy<Value = UnknownPolicy> {
    (
        arb_policy(),
        pick(&[Level::Block, Level::Restrict, Level::Detect, Level::Allow]),
        arb_effects(),
    )
        .prop_map(|(mut p, fallback, effects)| {
            p.prompt.fallback = fallback;
            p.restrict_profile = Some(profile_ref());
            p.effects = effects;
            p
        })
}

fn arb_prompt() -> impl Strategy<Value = PromptSettings> {
    (
        prop::sample::subsequence(
            vec![
                PromptOption::AllowOnce,
                PromptOption::AllowAlwaysLocal,
                PromptOption::RequestApproval,
                PromptOption::Block,
            ],
            1..=4,
        ),
        any::<bool>(),
        pick(&[Reauth::None, Reauth::Password, Reauth::Mfa]),
        pick(&[ApprovalScope::User, ApprovalScope::Device]),
        1u16..=90,
        pick(&[Level::Block, Level::Detect, Level::Allow]),
    )
        .prop_map(
            |(
                options,
                require_justification,
                reauth,
                local_approval_scope,
                temp_approval_days,
                fallback,
            )| {
                PromptSettings {
                    options,
                    require_justification,
                    reauth,
                    local_approval_scope,
                    temp_approval_days,
                    fallback,
                    ..PromptSettings::default()
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Merging two layers' unknown policies is at least as strict as each.
    #[test]
    fn the_stricter_merge_is_at_least_as_strict_as_both(
        a in arb_policy(), b in arb_policy(), t in pick(&ObjectType::ALL),
        locations in pick_set(&LocationClass::ALL, 0..3), origins in pick_set(&OriginClass::ALL, 0..3),
    ) {
        let m = a.stricter(&b);
        let level = |p: &UnknownPolicy| resolve_level(p, t, &locations, &origins).0;
        prop_assert!(level(&m) >= level(&a) && level(&m) >= level(&b));
        prop_assert!(m.prompt.fallback >= a.prompt.fallback.max(b.prompt.fallback));
    }

    /// Merged policies are valid, never weaker than either side, and keep at least as strong effects.
    #[test]
    fn merged_decisions_are_at_least_as_strict_as_both(
        a in arb_full_policy(), b in arb_full_policy(), t in pick(&ObjectType::ALL),
        locations in pick_set(&LocationClass::ALL, 1..3), origins in pick_set(&OriginClass::ALL, 1..3),
        session in prop::option::of(pick(&SessionType::ALL)), containment in prop::option::of(any::<bool>()), blocklisted in any::<bool>(),
    ) {
        let m = a.stricter(&b);
        let (Ok(va), Ok(vb)) = (doc_unknown(a.clone()).validate(), doc_unknown(b.clone()).validate()) else { return Ok(()) };
        let vm = doc_unknown(m.clone()).validate();
        prop_assert!(vm.is_ok(), "{:?}", vm.err());
        let ctx = Ctx { t, locations: &locations, origins: &origins, session, containment, blocklisted };
        let (la, lb, lm) = (applied(&a, &ctx), applied(&b, &ctx), applied(&m, &ctx));
        prop_assert!(lm.never_weaker(la), "{lm:?} weaker than {la:?}");
        prop_assert!(lm.never_weaker(lb), "{lm:?} weaker than {lb:?}");
        let vm = vm.unwrap();
        let mut context = EvaluationContext::new();
        context.session.session_type = session;
        context.device.containment_available = containment;
        let facts = ObjectFacts::new().with(Field::HashSha256, sha('a')).with_location_class(locations.clone()).with_origin(origins.clone());
        let dm = decide_with(&vm, t, &facts, &context);
        for v in [&va, &vb] {
            let d = decide_with(v, t, &facts, &context);
            if d.reason_code() == dm.reason_code() {
                if d.effects().log == LogLevel::Always { prop_assert_eq!(dm.effects().log, LogLevel::Always); }
                prop_assert!(dm.effects().severity >= d.effects().severity);
                prop_assert!(dm.effects().suppress_duplicates_secs <= d.effects().suppress_duplicates_secs);
            }
        }
    }

    /// Merged policy is no stricter than needed except for the three documented static-merge exceptions.
    #[test]
    fn merged_decisions_are_no_stricter_than_needed(
        a in arb_full_policy(), mut b in arb_full_policy(), align in any::<bool>(), t in pick(&ObjectType::ALL),
        locations in pick_set(&LocationClass::ALL, 1..3), origins in pick_set(&OriginClass::ALL, 1..3),
        session in prop::option::of(pick(&SessionType::ALL)), containment in prop::option::of(any::<bool>()),
    ) {
        if align {
            fn same_keys<K: Ord + Copy>(a: &BTreeMap<K, Level>, b: &BTreeMap<K, Level>, fill: Level) -> BTreeMap<K, Level> {
                a.keys().map(|k| (*k, b.get(k).copied().unwrap_or(fill))).collect()
            }
            b.by_location = same_keys(&a.by_location, &b.by_location, b.default);
            b.by_origin = same_keys(&a.by_origin, &b.by_origin, b.default);
            b.by_type = same_keys(&a.by_type, &b.by_type, b.default).into_iter().map(|(t, l)| {
                let ok = (l != Level::Prompt || prompt_valid_for(t)) && (l != Level::Restrict || restrict_valid_for(t));
                (t, if ok { l } else { Level::Block })
            }).collect();
        }
        if !(doc_unknown(a.clone()).validate().is_ok() && doc_unknown(b.clone()).validate().is_ok()) { return Ok(()); }
        let ctx = Ctx { t, locations: &locations, origins: &origins, session, containment, blocklisted: false };
        let m = a.stricter(&b);
        let (la, lb, lm) = (applied(&a, &ctx), applied(&b, &ctx), applied(&m, &ctx));
        let containable = containment == Some(true) && restrict_valid_for(t);
        let uncontained = |l: Level| if l == Level::Restrict && !containable { Level::Block } else { l };
        let usable = |f: Level| if f == Level::Prompt { Level::Block } else { f };
        let prompts = |p: &UnknownPolicy| core::iter::once(p.default).chain(p.by_location.values().copied()).chain(p.by_origin.values().copied()).chain(p.by_type.values().copied()).any(|l| l == Level::Prompt);
        let any_fallback = [&a, &b].into_iter().filter(|p| prompts(p)).map(|p| usable(p.prompt.fallback)).max().unwrap_or(Level::Allow).max(Level::Detect);
        let fallback_bound = if lm.resolved == Level::Prompt { any_fallback } else { Level::Allow };
        let keyed = if align {
            Level::Allow
        } else {
            let side = |p: &UnknownPolicy, l: Option<&Level>| l.copied().unwrap_or(p.default);
            let mut keys = Vec::new();
            if a.by_type.contains_key(&t) || b.by_type.contains_key(&t) { keys.push(side(&a, a.by_type.get(&t)).max(side(&b, b.by_type.get(&t)))); }
            for c in &locations { if a.by_location.contains_key(c) || b.by_location.contains_key(c) { keys.push(side(&a, a.by_location.get(c)).max(side(&b, b.by_location.get(c)))); } }
            for o in &origins { if a.by_origin.contains_key(o) || b.by_origin.contains_key(o) { keys.push(side(&a, a.by_origin.get(o)).max(side(&b, b.by_origin.get(o)))); } }
            keys.into_iter().max().unwrap_or(Level::Allow)
        };
        let keyed = if keyed == Level::Prompt { any_fallback.max(Level::Prompt) } else { keyed };
        let bound = uncontained(la.level.max(lb.level).max(fallback_bound).max(keyed));
        let blocking_prompt = [&a, &b].into_iter().any(|p| prompts(p) && usable(p.prompt.fallback) == Level::Block);
        let restrict_raised = blocking_prompt && lm.level == Level::Block && bound == Level::Restrict;
        prop_assert!(lm.level <= bound || restrict_raised, "{lm:?} stricter than {la:?} and {lb:?} (bound {bound:?}, aligned {align})");
    }

    /// Two restrict-only policies merge to restrict without promoting to block.
    #[test]
    fn two_restrict_only_policies_merge_to_restrict(
        session in prop::option::of(pick(&SessionType::ALL)),
        class in pick(&LocationClass::ALL),
        by_location in any::<bool>(),
    ) {
        let restrict = |u: Value| UnknownPolicy { restrict_profile: Some(profile_ref()), ..unknown(u) };
        let a = restrict(json!({"default": "restrict"}));
        let b = if by_location {
            restrict(json!({"default": "detect", "by_location": {class.as_str(): "restrict"}}))
        } else {
            restrict(json!({"default": "restrict", "by_type": {"executable": "restrict"}}))
        };
        prop_assert_eq!(applied_at(&a, ObjectType::Executable, class, OriginClass::Unknown, session).level, Level::Restrict);
        for m in [a.stricter(&b), b.stricter(&a)] {
            prop_assert_eq!(applied_at(&m, ObjectType::Executable, class, OriginClass::Unknown, session).level, Level::Restrict, "{:?}", m);
        }
    }

    /// Unused block fallback never causes merged policy to block a library both sides detect.
    #[test]
    fn an_unused_fallback_never_lets_the_merge_block_what_both_sides_detect(
        fallback in pick(&[Level::Detect, Level::Allow]),
        session in prop::option::of(pick(&SessionType::ALL)),
        class in pick(&LocationClass::ALL),
    ) {
        let mut a = UnknownPolicy { default: Level::Prompt, ..UnknownPolicy::default() };
        a.prompt.fallback = fallback;
        let b = unknown(json!({"default": "detect", "by_type": {"library": "detect"}}));
        let (la, lb) = (applied_at(&a, ObjectType::Library, class, OriginClass::Unknown, session), applied_at(&b, ObjectType::Library, class, OriginClass::Unknown, session));
        prop_assert_eq!((la.level, lb.level), (fallback, Level::Detect));
        for m in [a.stricter(&b), b.stricter(&a)] {
            let lm = applied_at(&m, ObjectType::Library, class, OriginClass::Unknown, session);
            prop_assert!(lm.level <= Level::Detect && lm.never_weaker(la) && lm.never_weaker(lb), "{lm:?}");
        }
        prop_assert_eq!(applied_at(&old_merge(&b, &a), ObjectType::Library, class, OriginClass::Unknown, session).level, Level::Block);
    }
}

proptest! {
    /// Merged prompt controls are at least as strict as both sides and validate.
    #[test]
    fn merged_prompts_are_stricter_and_valid(a in arb_prompt(), b in arb_prompt()) {
        let m = a.stricter(&b);
        prop_assert!(m.options.iter().all(|o| *o == PromptOption::Block || (a.options.contains(o) && b.options.contains(o))) && !m.options.is_empty());
        prop_assert!(m.require_justification >= (a.require_justification || b.require_justification));
        prop_assert!(m.reauth >= a.reauth.max(b.reauth) && m.temp_approval_days <= a.temp_approval_days.min(b.temp_approval_days));
        if a.local_approval_scope == ApprovalScope::User || b.local_approval_scope == ApprovalScope::User {
            prop_assert_eq!(m.local_approval_scope, ApprovalScope::User);
        }
        let ok = doc_unknown(UnknownPolicy { prompt: m, ..UnknownPolicy::default() }).validate().is_ok();
        prop_assert!(ok);
    }
}

#[test]
fn stricter_merge_regressions() {
    use LocationClass as L;
    use OriginClass as O;
    // Detect floor kept when other layer prompts.
    let outer = unknown(
        json!({"default": "detect", "by_location": {"other_fixed": "prompt"}, "prompt": {"fallback": "allow"}}),
    );
    let m = unknown(json!({"default": "prompt", "prompt": {"fallback": "allow"}})).stricter(&outer);
    assert_eq!(m.prompt.fallback, Level::Detect);
    let mut svc = EvaluationContext::new();
    svc.session.session_type = Some(SessionType::Service);
    assert_eq!(
        decide_with(
            &valid(doc_unknown(m)),
            ObjectType::Executable,
            &object(&[L::Temp], &[]),
            &svc
        )
        .reason_code(),
        ReasonCode::UnknownDetected
    );

    // Merged notification settings stay valid; unset effects keep defaults.
    let eff = |v: Value| unknown(json!({"effects": v}));
    let is_valid = |u: UnknownPolicy| {
        doc_unknown(u)
            .validate()
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    };
    for (i, o) in [
        (
            json!({"notify": "default"}),
            json!({"notify": "custom", "notification_text": "Blocked {file}"}),
        ),
        (
            json!({"notify": "none"}),
            json!({"notify": "default", "help_url": "https://help.example.org/u"}),
        ),
        (
            json!({"help_url": "https://help.example.org/u"}),
            json!({"notify": "none"}),
        ),
    ] {
        assert_eq!(
            is_valid(eff(i.clone()).stricter(&eff(o.clone()))),
            Ok(()),
            "{i} over {o}"
        );
    }
    let odd = UnknownPolicy {
        effects: Effects {
            notify: Some(Notify::None),
            notification_text: Some("Blocked {file}".into()),
            help_url: Some("https://help.example.org/u".into()),
            ..Effects::default()
        },
        ..UnknownPolicy::default()
    };
    let m = odd.stricter(&UnknownPolicy::default());
    assert_eq!(
        (
            m.effects.notification_text.as_deref(),
            m.effects.help_url.as_deref()
        ),
        (None, None)
    );
    assert_eq!(is_valid(m), Ok(()));
    let m = eff(json!({"log": "sampled", "upload": "local_only", "severity": "info", "suppress_duplicates_secs": 604800})).stricter(&UnknownPolicy::default());
    assert_eq!(
        (
            m.effects.log,
            m.effects.upload,
            m.effects.severity,
            m.effects.suppress_duplicates_secs
        ),
        (
            Some(LogLevel::Always),
            Some(Upload::Immediate),
            Some(EventSeverity::Medium),
            Some(600)
        )
    );

    // Nearer layer cannot loosen prompt controls or preset; overlapping options keep nearer order.
    let outer = unknown(
        json!({"preset": "e8_ml3", "default": "prompt", "prompt": {"options": ["request_approval", "block"], "require_justification": true, "reauth": "mfa", "local_approval_scope": "user", "temp_approval_days": 7}, "effects": {"severity": "critical", "upload": "immediate", "log": "always"}}),
    );
    let inner = unknown(
        json!({"preset": "e8_ml1", "default": "prompt", "prompt": {"options": ["allow_once", "allow_always_local", "block"], "reauth": "none", "local_approval_scope": "device", "temp_approval_days": 90, "timeout_secs": 30}, "effects": {"severity": "low", "upload": "batched", "log": "sampled", "tags": ["inner"]}}),
    );
    let m = inner.stricter(&outer);
    assert_eq!(
        (
            m.preset,
            m.prompt.reauth,
            m.prompt.local_approval_scope,
            m.prompt.temp_approval_days,
            m.prompt.timeout_secs
        ),
        (
            Some(CompliancePreset::E8Ml3),
            Reauth::Mfa,
            ApprovalScope::User,
            7,
            30
        )
    );
    assert!(m.prompt.require_justification && m.prompt.options == [PromptOption::Block]);
    assert_eq!(
        (m.effects.severity, m.effects.upload, m.effects.log),
        (
            Some(EventSeverity::Critical),
            Some(Upload::Immediate),
            Some(LogLevel::Always)
        )
    );
    assert_eq!(m.effects.tags, ["inner"]);
    let pa = PromptSettings {
        options: vec![PromptOption::Block, PromptOption::AllowOnce],
        ..PromptSettings::default()
    };
    let pb = PromptSettings {
        options: vec![
            PromptOption::AllowOnce,
            PromptOption::RequestApproval,
            PromptOption::Block,
        ],
        ..PromptSettings::default()
    };
    assert_eq!(
        pa.stricter(&pb).options,
        [PromptOption::Block, PromptOption::AllowOnce]
    );

    // Merged restrict never undercuts prompt with block fallback; old merge failed both this and unpromptable libraries.
    let (a, b) = (
        unknown(json!({"default": "prompt", "prompt": {"fallback": "block"}})),
        unknown(json!({"default": "restrict", "restrict_profile": PROFILE})),
    );
    let la = applied_at(
        &a,
        ObjectType::Executable,
        L::OtherFixed,
        O::Unknown,
        Some(SessionType::Service),
    );
    let old = applied_at(
        &old_merge(&a, &b),
        ObjectType::Executable,
        L::OtherFixed,
        O::Unknown,
        Some(SessionType::Service),
    );
    assert_eq!((la.level, old.level), (Level::Block, Level::Restrict));
    assert!(!old.never_weaker(la));
    for m in [a.stricter(&b), b.stricter(&a)] {
        let lm = applied_at(
            &m,
            ObjectType::Executable,
            L::OtherFixed,
            O::Unknown,
            Some(SessionType::Service),
        );
        assert!(lm.level == Level::Block && lm.never_weaker(la), "{m:?}");
    }

    let (a, b) = (
        unknown(json!({"default": "prompt", "prompt": {"fallback": "detect"}})),
        unknown(json!({"default": "detect", "by_type": {"library": "detect"}})),
    );
    assert_eq!(
        (
            applied_at(
                &a,
                ObjectType::Library,
                L::ProgramFiles,
                O::Unknown,
                Some(SessionType::Console)
            )
            .level,
            applied_at(
                &b,
                ObjectType::Library,
                L::ProgramFiles,
                O::Unknown,
                Some(SessionType::Console)
            )
            .level
        ),
        (Level::Detect, Level::Detect)
    );
    assert_eq!(
        applied_at(
            &old_merge(&b, &a),
            ObjectType::Library,
            L::ProgramFiles,
            O::Unknown,
            Some(SessionType::Console)
        )
        .level,
        Level::Block
    );
    assert_eq!(
        (
            applied_at(
                &b.stricter(&a),
                ObjectType::Library,
                L::ProgramFiles,
                O::Unknown,
                Some(SessionType::Console)
            )
            .level,
            applied_at(
                &a.stricter(&b),
                ObjectType::Library,
                L::ProgramFiles,
                O::Unknown,
                Some(SessionType::Console)
            )
            .level
        ),
        (Level::Detect, Level::Detect)
    );

    // Fallback comes only from prompting sides; `prompt` fallback counts as `block`.
    assert_eq!(
        a.stricter(&unknown(json!({"default": "detect"})))
            .prompt
            .fallback,
        Level::Detect
    );
    let c = UnknownPolicy {
        default: Level::Prompt,
        prompt: PromptSettings {
            fallback: Level::Prompt,
            ..PromptSettings::default()
        },
        ..UnknownPolicy::default()
    };
    assert_eq!(c.stricter(&a).prompt.fallback, Level::Block);

    // Documented exceptions 2 and 3 (fail-closed static merge).
    let a = unknown(
        json!({"default": "allow", "by_type": {"script.other": "allow"}, "prompt": {"fallback": "block"}}),
    );
    let b = UnknownPolicy {
        restrict_profile: Some(profile_ref()),
        ..unknown(
            json!({"default": "restrict", "by_origin": {"internet": "prompt"}, "prompt": {"fallback": "block"}}),
        )
    };
    let st = ObjectType::Script(ScriptKind::Other);
    assert_eq!(
        (
            applied_at(
                &a,
                st,
                L::UserProfile,
                O::Internet,
                Some(SessionType::Console)
            )
            .level,
            applied_at(
                &b,
                st,
                L::UserProfile,
                O::Internet,
                Some(SessionType::Console)
            )
            .level
        ),
        (Level::Allow, Level::Prompt)
    );
    for m in [a.stricter(&b), b.stricter(&a)] {
        assert_eq!(
            applied_at(
                &m,
                st,
                L::UserProfile,
                O::Internet,
                Some(SessionType::Console)
            )
            .level,
            Level::Block,
            "{m:?}"
        );
    }

    let (a, b) = (
        unknown(json!({"default": "block", "by_type": {"executable": "detect"}})),
        unknown(json!({"default": "detect", "by_location": {"temp": "detect"}})),
    );
    assert_eq!(
        (
            applied_at(
                &a,
                ObjectType::Executable,
                L::Temp,
                O::Unknown,
                Some(SessionType::Console)
            )
            .level,
            applied_at(
                &b,
                ObjectType::Executable,
                L::Temp,
                O::Unknown,
                Some(SessionType::Console)
            )
            .level
        ),
        (Level::Detect, Level::Detect)
    );
    for m in [a.stricter(&b), b.stricter(&a)] {
        assert_eq!(
            (
                m.by_location.get(&L::Temp),
                applied_at(
                    &m,
                    ObjectType::Executable,
                    L::Temp,
                    O::Unknown,
                    Some(SessionType::Console)
                )
                .level
            ),
            (Some(&Level::Block), Level::Block),
            "{m:?}"
        );
    }
}

// -------------------------------------------------- policy scope (#38)

#[test]
fn policy_scope_and_unknown_scopes() {
    use LocationClass as L;
    let v = valid(scoped_doc(json!({"default": "allow"}), console_only()));
    let facts = object(&[L::OtherFixed], &[]);
    let inside = decide_with(
        &v,
        ObjectType::Executable,
        &facts,
        &in_session(Some(SessionType::Console)),
    );
    assert_eq!(
        (inside.outcome(), inside.reason_code()),
        (Outcome::Allowed, ReasonCode::UnknownAllowed)
    );
    for session in [Some(SessionType::Rdp), None] {
        let out = decide_with(&v, ObjectType::Executable, &facts, &in_session(session));
        let u = out.unknown().unwrap();
        assert_eq!(
            (
                out.outcome(),
                out.reason_code(),
                u.fallback,
                u.resolved,
                u.applied
            ),
            (
                Outcome::Blocked,
                ReasonCode::ImplicitDenyUnknown,
                Some(FallbackReason::PolicyOutOfScope),
                Level::Allow,
                Level::Block
            ),
            "{session:?}"
        );
    }
    assert!(
        decide_with(&v, ObjectType::Executable, &facts, &in_session(None))
            .scope_notes()
            .contains(&crate::scope::ScopeNote::FactMissing)
    );

    let v = valid(scoped_doc(
        json!({"default": "prompt", "by_origin": {"internet": "restrict"}, "restrict_profile": PROFILE, "allow_request": true}),
        console_only(),
    ));
    let rdp = in_session(Some(SessionType::Rdp));
    for origins in [&[][..], &[OriginClass::Internet][..]] {
        let d = decide_with(
            &v,
            ObjectType::Executable,
            &object(&[L::OtherFixed], origins),
            &rdp,
        );
        assert_eq!(
            (d.outcome(), d.reason_code()),
            (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown)
        );
        assert!(
            d.directives().prompt.is_none()
                && d.directives().containment.is_none()
                && d.directives().request.is_none()
        );
    }

    let vu = valid(doc(json!({"default": "detect"})));
    for s in [Some(SessionType::Console), Some(SessionType::Service), None] {
        assert_eq!(
            decide_with(&vu, ObjectType::Executable, &facts, &in_session(s)).reason_code(),
            ReasonCode::UnknownDetected,
            "{s:?}"
        );
    }

    let mut d = doc(json!({"default": "detect"}));
    d.policy.unknown.scopes = vec![
        serde_json::from_value(console_only()).unwrap(),
        serde_json::from_value(json!({"sessions": {"types": ["service"]}})).unwrap(),
    ];
    let vs = valid(d);
    for (s, want) in [
        (SessionType::Console, ReasonCode::UnknownDetected),
        (SessionType::Service, ReasonCode::UnknownDetected),
        (SessionType::Batch, ReasonCode::ImplicitDenyUnknown),
    ] {
        assert_eq!(
            decide_with(&vs, ObjectType::Executable, &facts, &in_session(Some(s))).reason_code(),
            want,
            "{s:?}"
        );
    }

    let pattern = json!({"principals": {"include": [{"user_pattern": "*\\alice"}]}});
    let user_pat_err = (
        ErrorCode::UserPatternNotAllowed,
        "/policy/scope/principals/include/0".to_owned(),
    );
    assert!(
        codes(scoped_doc(json!({"default": "detect"}), pattern.clone())).contains(&user_pat_err)
    );
    let deny = hash_rule(5, 'd', json!({"type": "deny"}));
    let mut d1 = doc_with(json!({}), &[(SET, "blocklist", false, vec![deny.clone()])]);
    d1.policy.scope = Some(serde_json::from_value(pattern.clone()).unwrap());
    assert!(codes(d1).is_empty());
    let mut d2 = doc_with(
        json!({"default": "detect"}),
        &[(SET, "blocklist", false, vec![deny])],
    );
    d2.policy.scope = Some(serde_json::from_value(pattern).unwrap());
    assert!(codes(d2).contains(&user_pat_err));
    let mut d3 = doc(json!({}));
    d3.policy.unknown.scopes = vec![serde_json::from_value(console_only()).unwrap(); 1001];
    assert!(codes(d3).contains(&(ErrorCode::InvalidScope, "/policy/unknown/scopes".to_owned())));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Out of policy scope stage 6 is implicit deny; in scope it matches unscoped policy.
    #[test]
    fn out_of_scope_is_always_the_implicit_deny(
        p in arb_full_policy(), t in pick(&ObjectType::ALL),
        locations in pick_set(&LocationClass::ALL, 1..3), origins in pick_set(&OriginClass::ALL, 1..3),
        session in prop::option::of(pick(&SessionType::ALL)),
    ) {
        let mut scoped = doc_unknown(p);
        let open = scoped.clone();
        scoped.policy.scope = Some(serde_json::from_value(console_only()).unwrap());
        let (Ok(vs), Ok(vo)) = (scoped.validate(), open.validate()) else { return Ok(()) };
        let facts = ObjectFacts::new().with(Field::HashSha256, sha('a')).with_location_class(locations.iter().copied()).with_origin(origins.iter().copied());
        let ctx = in_session(session);
        let got = decide_with(&vs, t, &facts, &ctx);
        if session == Some(SessionType::Console) {
            let want = decide_with(&vo, t, &facts, &ctx);
            prop_assert_eq!((got.outcome(), got.reason_code()), (want.outcome(), want.reason_code()));
        } else {
            prop_assert_eq!((got.outcome(), got.reason_code(), got.unknown().unwrap().fallback), (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown, Some(FallbackReason::PolicyOutOfScope)));
        }
    }
}

// ------------------------------- example & three-valued facts (round 5/6)

#[test]
fn the_example_applies_the_strictest_matching_entry() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/examples/policies/unknown-applications.yaml"
    ))
    .unwrap();
    let v = valid(PolicyDocument::from_yaml(&text).unwrap());
    let ps = ObjectType::Script(ScriptKind::Powershell);
    for (t, class, origin, want) in [
        (
            ObjectType::Executable,
            LocationClass::UserProfile,
            Some(OriginClass::Internet),
            ReasonCode::ImplicitDenyUnknown,
        ),
        (
            ObjectType::Executable,
            LocationClass::ProgramFiles,
            Some(OriginClass::Internet),
            ReasonCode::UnknownRestricted,
        ),
        (
            ps,
            LocationClass::ProgramFiles,
            Some(OriginClass::Internet),
            ReasonCode::UnknownRestricted,
        ),
        (
            ps,
            LocationClass::ProgramFiles,
            None,
            ReasonCode::UnknownPrompt,
        ),
        (
            ps,
            LocationClass::UserProfile,
            None,
            ReasonCode::ImplicitDenyUnknown,
        ),
        (
            ObjectType::Executable,
            LocationClass::ProgramFiles,
            None,
            ReasonCode::UnknownDetected,
        ),
    ] {
        let origins: Vec<OriginClass> = origin.into_iter().collect();
        assert_eq!(
            decide(&v, t, &object(&[class], &origins)).reason_code(),
            want,
            "{t} {class:?} {origin:?}"
        );
    }
}

fn applied_level(
    u: Value,
    raw: &str,
    volume: Option<VolumeKind>,
    variables: &PathVariables,
    origins: Option<Vec<OriginClass>>,
) -> Level {
    let v = valid(doc(with_profile(u)));
    let mut facts = ObjectFacts::new()
        .with(Field::HashSha256, sha('a'))
        .with_path(path_fact(raw, Some(false), volume));
    facts.origin = origins.map(|o| o.into_iter().collect());
    eval_one(
        &v,
        ObjectType::Executable,
        &facts,
        variables,
        &interactive_context(),
    )
    .unknown()
    .unwrap()
    .applied
}

#[test]
fn three_valued_missing_facts_and_full_fact_parity() {
    let (ml1, full, fixed, none) = (
        preset_json(CompliancePreset::E8Ml1),
        vars(),
        Some(VolumeKind::Fixed),
        Some(vec![]),
    );
    for (label, u, raw, vf, vars_f, vp, vars_p) in [
        (
            "reviewer temp",
            json!({"default": "block", "by_location": {"temp": "detect"}}),
            "D:\\Windows\\Temp\\a.exe",
            fixed,
            full.clone(),
            fixed,
            without(&full, PV::Windir),
        ),
        (
            "e8_ml1 C:\\Windows\\Temp",
            ml1.clone(),
            "C:\\Windows\\Temp\\a.exe",
            fixed,
            full.clone(),
            fixed,
            without(&full, PV::Windir),
        ),
        (
            "e8_ml1 %TEMP%",
            ml1.clone(),
            "C:\\Users\\alice\\AppData\\Local\\Temp\\a.exe",
            fixed,
            full.clone(),
            fixed,
            without(&full, PV::Temp),
        ),
        (
            "e8_ml1 %USERPROFILE%",
            ml1,
            "D:\\Profiles\\alice\\a.exe",
            fixed,
            full.clone().with(PV::UserProfile, &["D:\\Profiles\\alice"]),
            fixed,
            without(&full, PV::UserProfile),
        ),
        (
            "windows: block",
            json!({"default": "detect", "by_location": {"windows": "block"}}),
            "C:\\Windows\\a.exe",
            fixed,
            full.clone(),
            fixed,
            without(&full, PV::Windir),
        ),
        (
            "removable: block",
            json!({"default": "detect", "by_location": {"removable": "block"}}),
            "E:\\setup.exe",
            Some(VolumeKind::Removable),
            full.clone(),
            None,
            full.clone(),
        ),
        (
            "program_files: allow, partial",
            json!({"default": "detect", "by_location": {"program_files": "allow"}}),
            "C:\\Program Files (x86)\\App\\a.exe",
            fixed,
            without(&full, PV::ProgramFiles).with(PV::ProgramFiles, &["C:\\Program Files"]),
            fixed,
            without(&full, PV::ProgramFiles),
        ),
    ] {
        let before = applied_level(u.clone(), raw, vf, &vars_f, none.clone());
        let after = applied_level(u, raw, vp, &vars_p, none.clone());
        assert!(after >= before, "{label}: {before:?} -> {after:?}");
    }

    let u = json!({"default": "detect"});
    assert_eq!(
        applied_level(u.clone(), "C:\\Tools\\a.exe", fixed, &full, none.clone()),
        Level::Detect
    );
    assert_eq!(
        applied_level(u, "C:\\Tools\\a.exe", fixed, &full, None),
        Level::Block
    );
    assert_eq!(
        applied_level(
            json!({"default": "detect", "preexisting_policy": "treat_as_unknown"}),
            "C:\\Tools\\a.exe",
            fixed,
            &full,
            None
        ),
        Level::Detect
    );
    let internet = json!({"default": "detect", "preexisting_policy": "treat_as_unknown", "by_origin": {"internet": "block"}});
    assert_eq!(
        applied_level(internet.clone(), "C:\\Tools\\a.exe", fixed, &full, None),
        Level::Block
    );
    assert_eq!(
        applied_level(internet, "C:\\Tools\\a.exe", fixed, &full, none),
        Level::Detect
    );

    let v = valid(doc(json!({"default": "detect"})));
    let facts = ObjectFacts::new()
        .with(Field::HashSha256, sha('a'))
        .with_path(path_fact("C:\\Tools\\a.exe", Some(false), fixed));
    let u = decide_full(&v, ObjectType::Executable, &facts)
        .unknown()
        .unwrap()
        .clone();
    assert_eq!(
        (u.applied, u.fallback),
        (Level::Block, Some(FallbackReason::MissingFact))
    );
    assert_eq!(u.missing_facts, [MissingFact::Origin]);
    assert!(u.unknown_origins.contains(&OriginClass::Preexisting));
    let u2 = decide_full(&v, ObjectType::Executable, &facts.with_origin([]))
        .unknown()
        .unwrap()
        .clone();
    assert_eq!((u2.applied, u2.fallback), (Level::Detect, None));
    assert!(
        u2.missing_facts.is_empty()
            && u2.unknown_locations.is_empty()
            && u2.unknown_origins.is_empty()
    );

    let vu = valid(doc(
        json!({"default": "detect", "by_origin": {"unknown": "block"}}),
    ));
    let d = exe(&vu, &[LocationClass::ProgramFiles], &[]);
    assert_eq!(d.unknown().unwrap().origins, [OriginClass::Unknown]);
    assert_eq!(d.unknown().unwrap().applied, Level::Block);

    for raw in [
        "C:\\Users\\alice\\Downloads\\a.exe",
        "C:\\Users\\bob\\a.exe",
        "C:\\Users\\alice\\AppData\\Local\\Temp\\x\\a.exe",
        "C:\\Windows\\Temp\\a.exe",
        "C:\\Users\\alice\\AppData\\Local\\Vendor\\INetCache\\Low\\a.exe",
        "C:\\Program Files\\App\\a.exe",
        "C:\\Program Files (x86)\\App\\a.exe",
        "C:\\Windows\\System32\\a.exe",
        "C:\\WindowsApps\\a.exe",
        "D:\\Tools\\a.exe",
        "D:\\Windows\\a.exe",
        "D:\\Users\\alice\\a.exe",
        "C:\\Tools\\a.txt:payload",
        "\\\\server\\share\\a.exe",
        "relative\\a.exe",
    ] {
        for writable in [Some(false), Some(true)] {
            for volume in [
                VolumeKind::Fixed,
                VolumeKind::Removable,
                VolumeKind::Optical,
                VolumeKind::Network,
            ] {
                let p = path_fact(raw, writable, None);
                if !p.path.is_resolved() {
                    continue;
                }
                let now = classify(&p, &full, Some(volume), &[]);
                let before = super::previous_classifier::classify(&p, &full, Some(volume), &[]);
                assert!(
                    now.classes.unknown().is_empty(),
                    "{raw} {volume:?}: {:?}",
                    now.classes.unknown()
                );
                assert_eq!(
                    now.classes.matching(),
                    before,
                    "{raw} {writable:?} {volume:?}"
                );
            }
        }
    }
}

fn arb_round5_path() -> impl Strategy<Value = String> {
    (
        pick(&["C", "D", "E"]),
        pick(&[
            "Windows",
            "Windows\\System32",
            "Windows\\Temp",
            "Program Files\\App",
            "Program Files (x86)\\App",
            "Users\\alice",
            "Users\\alice\\AppData\\Local\\Temp",
            "Users\\Public",
            "Profiles\\alice",
            "Data",
            "Data\\INetCache",
        ]),
        pick(&["a.exe", "b.dll", "c.ps1:stream"]),
    )
        .prop_map(|(d, dir, f)| format!("{d}:\\{dir}\\{f}"))
}

fn arb_round5_variables() -> impl Strategy<Value = PathVariables> {
    (
        pick(&["C", "D"]),
        prop::option::of(pick(&[0u8, 1, 2])),
        prop::option::of(any::<bool>()),
        prop::option::of(pick(&["C:\\Users\\alice", "D:\\Profiles\\alice"])),
        prop::option::of(pick(&[
            "C:\\Users\\alice\\AppData\\Local\\Temp",
            "D:\\Data",
        ])),
        prop::option::of(any::<bool>()),
    )
        .prop_map(|(os, pf, windir, profile, temp, public)| {
            let mut v = PathVariables::new();
            if windir.is_some() {
                v.set(PV::Windir, &[&format!("{os}:\\Windows")]);
            }
            match pf {
                Some(0) => v.set(PV::ProgramFiles, &[&format!("{os}:\\Program Files")]),
                Some(1) => v.set(PV::ProgramFiles, &[&format!("{os}:\\Program Files (x86)")]),
                Some(_) => v.set(
                    PV::ProgramFiles,
                    &[
                        &format!("{os}:\\Program Files"),
                        &format!("{os}:\\Program Files (x86)"),
                    ],
                ),
                None => {}
            }
            if let Some(p) = profile {
                v.set(PV::UserProfile, &[p]);
                v.set(PV::AppData, &[&format!("{p}\\AppData\\Roaming")]);
                v.set(PV::LocalAppData, &[&format!("{p}\\AppData\\Local")]);
            }
            if let Some(t) = temp {
                v.set(PV::Temp, &[t]);
            }
            if public.is_some() {
                v.set(PV::Public, &[&format!("{os}:\\Users\\Public")]);
            }
            v
        })
}

fn arb_fact_policy() -> impl Strategy<Value = UnknownPolicy> {
    (
        pick(&Level::ALL), pick_map(&LocationClass::ALL, 0..4), pick_map(&OriginClass::ALL, 0..4),
        prop::option::of(pick(&Level::ALL)), prop::option::of(pick(&Level::ALL)), prop::option::of(pick(&Level::ALL)),
        prop_oneof![2 => Just(Level::Block), 1 => pick(&[Level::Restrict, Level::Detect, Level::Allow])],
        pick(&[PreexistingPolicy::BaselineOnly, PreexistingPolicy::TreatAsUnknown, PreexistingPolicy::LocalApprove]),
        prop::bool::weighted(0.5),
    )
        .prop_map(|(default, mut by_location, mut by_origin, executable, unknown_o, writable, fallback, preexisting, prompts)| {
            if let Some(l) = unknown_o { by_origin.insert(OriginClass::Unknown, l); }
            if let Some(l) = writable { by_location.insert(LocationClass::UserWritableOther, l); }
            let mut p = UnknownPolicy { default, by_location, by_origin, preexisting_policy: preexisting, ..UnknownPolicy::default() };
            match (prompts, executable) {
                (true, _) => { p.by_type.insert(ObjectType::Executable, Level::Prompt); }
                (false, Some(l)) => { p.by_type.insert(ObjectType::Executable, l); }
                (false, None) => {}
            }
            p.prompt.fallback = fallback;
            p.restrict_profile = Some(profile_ref());
            p
        })
}

#[derive(Clone, Copy, Debug)]
enum Drop {
    Volume,
    Origin,
    Acl,
    Path,
    Fold,
    Variable(PV),
}

const ALL_DROPS: [Drop; 12] = [
    Drop::Volume,
    Drop::Origin,
    Drop::Acl,
    Drop::Path,
    Drop::Fold,
    Drop::Variable(PV::Windir),
    Drop::Variable(PV::ProgramFiles),
    Drop::Variable(PV::UserProfile),
    Drop::Variable(PV::AppData),
    Drop::Variable(PV::LocalAppData),
    Drop::Variable(PV::Temp),
    Drop::Variable(PV::Public),
];

const VOLUMES: [VolumeKind; 4] = [
    VolumeKind::Fixed,
    VolumeKind::Removable,
    VolumeKind::Optical,
    VolumeKind::Network,
];

struct FactSpec<'a> {
    raw: &'a str,
    volume: Option<VolumeKind>,
    writable: Option<bool>,
    short_name: bool,
    supplied: &'a Option<BTreeSet<LocationClass>>,
    origins: &'a Option<BTreeSet<OriginClass>>,
}

impl FactSpec<'_> {
    fn build(&self, drop: Option<Drop>) -> ObjectFacts {
        let mut f = ObjectFacts::new().with(Field::HashSha256, sha('a'));
        if !matches!(drop, Some(Drop::Path)) {
            let mut fact = path_fact(
                self.raw,
                if matches!(drop, Some(Drop::Acl)) {
                    None
                } else {
                    self.writable
                },
                if matches!(drop, Some(Drop::Volume)) {
                    None
                } else {
                    self.volume
                },
            );
            fact.short_name_unresolved = self.short_name;
            fact.fold_unknown = matches!(drop, Some(Drop::Fold));
            f = f.with_path(fact);
        }
        f.location_class = self.supplied.clone();
        f.origin = if matches!(drop, Some(Drop::Origin)) {
            None
        } else {
            self.origins.clone()
        };
        f
    }

    fn dropped(&self, drop: Drop, variables: &PathVariables) -> (ObjectFacts, PathVariables) {
        let vars = match drop {
            Drop::Variable(var) => without(variables, var),
            _ => variables.clone(),
        };
        (self.build(Some(drop)), vars)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// With full facts, every decision matches the previous classifier with nothing Unknown.
    #[test]
    fn with_full_facts_every_decision_is_what_it_was(
        p in arb_full_policy(), raw in arb_round5_path(), writable in any::<bool>(),
        volume in pick(&VOLUMES), origins in pick_set(&OriginClass::ALL, 0..3), t in pick(&ObjectType::ALL),
    ) {
        let Ok(v) = doc_unknown(p).validate() else { return Ok(()) };
        let path = path_fact(&raw, Some(writable), Some(volume));
        let variables = vars();
        let before = super::previous_classifier::classify(&path, &variables, Some(volume), &[]);
        prop_assume!(path.path.is_resolved() && !before.is_empty());
        let facts = ObjectFacts::new().with(Field::HashSha256, sha('a')).with_path(path).with_origin(origins.iter().copied());
        let given = ObjectFacts::new().with(Field::HashSha256, sha('a')).with_location_class(before.iter().copied()).with_origin(origins.iter().copied());
        let ctx = interactive_context();
        let (now, then) = (eval_one(&v, t, &facts, &variables, &ctx), eval_one(&v, t, &given, &variables, &ctx));
        prop_assert_eq!((now.outcome(), now.reason_code()), (then.outcome(), then.reason_code()));
        let u = now.unknown().unwrap();
        prop_assert_eq!(&u.locations, &then.unknown().unwrap().locations);
        prop_assert!(u.unknown_locations.is_empty() && u.unknown_origins.is_empty() && u.fallback != Some(FallbackReason::MissingFact));
    }

    /// Removing any single fact never lowers stage 6's applied level (#39, ADR 0018).
    #[test]
    fn removing_a_fact_never_lowers_the_applied_level(
        p in arb_fact_policy(), complete in any::<bool>(), os in pick(&["C", "D"]), raw in arb_round5_path(),
        writable in prop::option::of(any::<bool>()), volume in prop::option::of(pick(&VOLUMES)),
        variables in arb_round5_variables(), origins in prop::option::of(pick_set(&OriginClass::ALL, 0..3)),
        supplied in prop::option::of(pick_set(&LocationClass::ALL, 1..3)),
        t in prop_oneof![Just(ObjectType::Executable), pick(&ObjectType::ALL)],
        session in prop::option::of(pick(&SessionType::ALL)), system in prop::option::of(any::<bool>()),
        containment in prop::option::of(any::<bool>()), blocklisted in any::<bool>(),
    ) {
        let supplied = if complete { None } else { supplied };
        let (variables, volume, writable, origins) = if complete {
            (complete_variables(os), Some(volume.unwrap_or(VolumeKind::Fixed)), Some(writable.unwrap_or(false)), Some(origins.unwrap_or_default()))
        } else {
            (variables, volume, writable, origins)
        };
        let rules = if blocklisted { vec![(SET, "blocklist", false, vec![hash_rule(77, 'a', json!({"type": "audit"}))])] } else { vec![] };
        let mut d = doc_with(json!({}), &rules);
        d.policy.unknown = p;
        let v = valid(d);
        let spec = FactSpec { raw: &raw, volume, writable, short_name: false, supplied: &supplied, origins: &origins };
        let base_facts = spec.build(None);
        for (session, system) in [(session, system), (Some(SessionType::Console), Some(false)), (Some(SessionType::Service), Some(false))] {
            for containment in [containment, Some(true), Some(false)] {
                let mut context = EvaluationContext::new();
                context.session.session_type = session;
                context.user.is_system = system;
                context.device.containment_available = containment;
                let level = |f: &ObjectFacts, vs: &PathVariables| eval_one(&v, t, f, vs, &context).unknown().unwrap().applied;
                let before = level(&base_facts, &variables);
                for drop in ALL_DROPS {
                    let (f2, v2) = spec.dropped(drop, &variables);
                    let after = level(&f2, &v2);
                    prop_assert!(after >= before, "dropping {drop:?} ({session:?}, containment {containment:?}): {before:?} -> {after:?}");
                }
            }
        }
    }

    /// Removing any single fact never turns a location class or origin into a new definite Match/NoMatch.
    #[test]
    fn removing_a_fact_never_makes_a_class_definite(
        raw in arb_round5_path(), writable in prop::option::of(any::<bool>()), short_name in prop::bool::weighted(0.1),
        volume in prop::option::of(pick(&VOLUMES)), variables in arb_round5_variables(),
        origins in prop::option::of(pick_set(&OriginClass::ALL, 0..3)), supplied in prop::option::of(pick_set(&LocationClass::ALL, 1..3)),
        drop in pick(&ALL_DROPS),
    ) {
        let (v, ctx) = (valid(doc(json!({}))), interactive_context());
        let classes_of = |f: &ObjectFacts, vs: &PathVariables| {
            let u = eval_one(&v, ObjectType::Executable, f, vs, &ctx).unknown().unwrap().clone();
            let loc = |c: LocationClass| if u.locations.contains(&c) { Tri::Match } else if u.unknown_locations.contains(&c) { Tri::Unknown } else { Tri::NoMatch };
            let ori = |o: OriginClass| if u.origins.contains(&o) { Tri::Match } else if u.unknown_origins.contains(&o) { Tri::Unknown } else { Tri::NoMatch };
            (LocationClass::ALL.map(loc), OriginClass::ALL.map(ori))
        };
        let spec = FactSpec { raw: &raw, volume, writable, short_name, supplied: &supplied, origins: &origins };
        let full = classes_of(&spec.build(None), &variables);
        let (f2, v2) = spec.dropped(drop, &variables);
        let partial = classes_of(&f2, &v2);
        for (i, (f, p)) in full.0.iter().zip(&partial.0).enumerate() {
            prop_assert!(p == f || *p == Tri::Unknown, "dropping {drop:?}: {:?} went from {f:?} to {p:?}", LocationClass::ALL[i]);
        }
        for (i, (f, p)) in full.1.iter().zip(&partial.1).enumerate() {
            prop_assert!(p == f || *p == Tri::Unknown, "dropping {drop:?}: {:?} went from {f:?} to {p:?}", OriginClass::ALL[i]);
        }
    }
}

// ------------------------------------------------ simulator & expiry fixes

#[test]
fn simulator_candidates_keep_engines_baseline_and_expired_deny_is_not_blocklisted() {
    use crate::trace::simulate::Candidate;
    let current = valid(doc(json!({})))
        .with_system_baseline(&baseline_facts(&[]))
        .unwrap();
    let resolved = Candidate::Mode(Mode::Audit).resolve(&current).unwrap();
    assert_eq!(
        (
            resolved.document().policy.mode,
            &resolved.document().rule_sets
        ),
        (Mode::Audit, &current.document().rule_sets)
    );

    let mut draft = current.document().clone();
    draft.rule_sets[0] = system_baseline(
        &SystemBaseline {
            publishers: vec!["Any Vendor Ltd".into()],
            writable_dirs: vec![],
        },
        draft.policy.precedence_model,
        draft.policy.precedence_options.priority_direction,
    )
    .unwrap();
    assert_eq!(
        Candidate::Document(Box::new(draft))
            .resolve(&current)
            .unwrap()
            .document()
            .rule_sets,
        current.document().rule_sets
    );

    // An expired deny converted to audit does not turn a prompt into the block fallback.
    let mut deny = hash_rule(1, 'a', json!({"type": "deny", "unknown_as": "no_match"}));
    deny["expires_at"] = "2026-01-01T00:00:00Z".into();
    deny["on_expire"] = "convert_to_audit".into();
    let v = valid(doc_with(
        json!({"default": "prompt", "prompt": {"fallback": "block"}}),
        &[(SET, "blocklist", false, vec![deny])],
    ));
    let e = Evaluator::new(&v)
        .unwrap()
        .at(crate::lifecycle::RuleClock::at(crate::model::Timestamp(
            1_795_564_800,
        )));
    let (facts, vars_empty, ctx) = (
        object(&[LocationClass::Temp], &[]).with(Field::HashSha256, sha('a')),
        PathVariables::new(),
        interactive_context(),
    );
    let d = e
        .evaluate_in(
            &Subject {
                object_type: ObjectType::Executable,
                facts: &facts,
                variables: &vars_empty,
                context: &ctx,
            },
            &DeviceState::of(&v.document().policy),
            TRACE,
        )
        .unwrap();
    assert_eq!(
        (d.annotations().len(), d.outcome()),
        (1, Outcome::PendingUser),
        "{d:#?}"
    );
}
