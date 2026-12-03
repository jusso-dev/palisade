//! Tests of the hierarchy and the effective policy (#37).

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::context::{EvaluationContext, SessionType};
use crate::decision::{Outcome, ReasonCode, TraceId};
use crate::evaluate::{Evaluator, Subject};
use crate::facts::{ObjectFacts, PathFact, PathVariables};
use crate::library::{LibraryCode, LibraryId, Pin, Visibility};
use crate::mode::{DeviceState, strictness};
use crate::model::{
    ControlLevel, EnforcementOverride, Field, FindingSeverity, Level, LocationClass, ObjectType,
    PolicyDocument, RuleSetId, ScopeLimit, ScriptKind,
};
use crate::scope::{CatalogueLibrary, ScopeLibrary, SetRef};
use palisade_core::path::VolumeMap;

/// Fixed UUIDv7 for `n` (uses last field too for `n >= 0x10000`).
pub(crate) fn id(n: u32) -> String {
    let (hi, lo) = (n & 0xffff, n >> 16);
    if lo == 0 {
        format!("01936b2e-{hi:04x}-7b3d-9f21-0a1b2c3d4e5f")
    } else {
        format!("01936b2e-{hi:04x}-7b3d-9f21-{lo:012x}")
    }
}

fn node_id(n: u32) -> NodeId {
    NodeId(id(n).parse().unwrap())
}
fn rule_id(n: u32) -> RuleId {
    RuleId(id(n).parse().unwrap())
}
fn lib_id(n: u32) -> LibraryId {
    LibraryId(id(n).parse().unwrap())
}
fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn hash_crit(c: char) -> Value {
    json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha(c)]}})
}

pub(crate) fn rule(n: u32, action: &str, c: char) -> Value {
    json!({"id": id(n), "name": format!("Rule {n}"), "object_types": ["executable"], "match": hash_crit(c), "action": {"type": action}})
}

pub(crate) fn set(n: u32, kind: &str, mandatory: bool, rules: Vec<Value>) -> Value {
    json!({"id": id(n), "name": format!("Set {n}"), "kind": kind, "mandatory": mandatory, "rules": rules})
}

pub(crate) fn policy(n: u32, mode: &str, sets: Vec<Value>) -> Value {
    policy_with(n, mode, sets, json!({}))
}

fn policy_with(n: u32, mode: &str, sets: Vec<Value>, extra: Value) -> Value {
    let mut p = json!({
        "id": id(n), "name": format!("Policy {n}"), "revision": 1, "mode": mode,
        "rule_sets": sets.iter().map(|s| s["id"].clone()).collect::<Vec<_>>(),
    });
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    json!({"realm": "global", "document": {"schema_version": "1.0.0", "policy": p, "rule_sets": sets}})
}

pub(crate) fn node(n: u32, kind: &str, parent: Option<u32>, extra: Value) -> Value {
    let mut v = json!({"id": id(n), "name": format!("Node {n}"), "kind": kind});
    if let Some(p) = parent {
        v["parent"] = json!(id(p));
    }
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn assign(policies: &[(u32, u32)]) -> Value {
    json!(
        policies
            .iter()
            .map(|(p, slot)| json!({"policy": id(*p), "slot_order": slot}))
            .collect::<Vec<_>>()
    )
}
fn asgn(policies: &[(u32, u32)]) -> Value {
    json!({"assignments": assign(policies)})
}

/// Standard tree: global 1 -> tenant 2 -> unassigned 3, group 10 -> group 11 -> device 20.
pub(crate) fn base_nodes() -> Vec<Value> {
    vec![
        node(1, "global", None, json!({})),
        node(2, "tenant", Some(1), json!({})),
        node(3, "group", Some(2), json!({"builtin": "unassigned"})),
        node(10, "group", Some(2), json!({})),
        node(11, "group", Some(10), json!({})),
        node(20, "device", Some(11), json!({})),
    ]
}

pub(crate) fn snapshot(nodes: Vec<Value>, policies: Vec<Value>, libraries: Vec<Value>) -> Value {
    json!({"schema_version": "1.0.0", "revision": 7, "nodes": nodes, "policies": policies, "libraries": libraries})
}

fn snap_p(nodes: Vec<Value>, policies: Vec<Value>) -> Value {
    snapshot(nodes, policies, vec![])
}
fn p_enf(n: u32, sets: Vec<Value>) -> Value {
    policy(n, "enforce", sets)
}
fn p_ext(n: u32, extra: Value) -> Value {
    policy_with(n, "enforce", vec![], extra)
}
fn p_set_ext(n: u32, sets: Vec<Value>, extra: Value) -> Value {
    policy_with(n, "enforce", sets, extra)
}
fn allow_set(n: u32, r: u32, c: char) -> Value {
    set(n, "allowlist", false, vec![rule(r, "allow", c)])
}
fn deny_set(n: u32, mand: bool, r: u32, c: char) -> Value {
    set(n, "blocklist", mand, vec![rule(r, "deny", c)])
}
fn with_field(mut v: Value, key: &str, val: Value) -> Value {
    v[key] = val;
    v
}

fn set_node(nodes: &mut [Value], n: u32, extra: Value) {
    let target = json!(id(n));
    for v in nodes.iter_mut().filter(|v| v["id"] == target) {
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
    }
}

fn nodes_with(edits: &[(u32, Value)]) -> Vec<Value> {
    let mut nodes = base_nodes();
    for (n, extra) in edits {
        set_node(&mut nodes, *n, extra.clone());
    }
    nodes
}

fn nodes_plus(extra: Vec<Value>) -> Vec<Value> {
    let mut nodes = base_nodes();
    nodes.extend(extra);
    nodes
}

pub(crate) fn validated(v: &Value) -> ValidatedHierarchy {
    HierarchyDocument::from_json(&v.to_string())
        .unwrap()
        .validate()
        .unwrap_or_else(|e| panic!("{e:#?}"))
}

fn raw_errors(v: &Value) -> Vec<HierarchyError> {
    HierarchyDocument::from_json(&v.to_string())
        .unwrap()
        .validate()
        .err()
        .unwrap_or_default()
}

fn errors(v: &Value) -> Vec<(String, String)> {
    raw_errors(v)
        .into_iter()
        .map(|e| (e.code.to_string(), e.path))
        .collect()
}

fn assert_has_err(v: &Value, code: &str, path: &str) {
    let found = errors(v);
    assert!(
        found.contains(&(code.to_owned(), path.to_owned())),
        "want ({code}, {path}) in {found:?}"
    );
}

fn assert_err_code(v: &Value, code: &str, pred: impl Fn(&str) -> bool) {
    let found = errors(v);
    assert!(
        found.iter().any(|(c, p)| c == code && pred(p)),
        "want {code} in {found:?}"
    );
}

fn effective(h: &ValidatedHierarchy, n: u32) -> EffectivePolicy {
    h.effective_policy_as(node_id(n), &Membership::default())
        .unwrap_or_else(|e| panic!("{e:#?}"))
}

fn eff20(nodes: Vec<Value>, policies: Vec<Value>) -> EffectivePolicy {
    effective(&validated(&snap_p(nodes, policies)), 20)
}

fn doc_of(e: &EffectivePolicy) -> &PolicyDocument {
    e.policy().unwrap().document()
}

fn set_lib(n: u32, version: u32, name: &str, realm: Value, content: Value) -> Value {
    json!({"id": id(n), "version": version, "name": name, "realm": realm, "content": content})
}
fn blocklist_library(v: u32, mandatory: bool, realm: Value) -> Value {
    set_lib(
        100,
        v,
        "Blocklist",
        realm,
        json!({"kind": "rule_set", "rule_set": deny_set(100, mandatory, 500 + v, 'a')}),
    )
}
fn principal_set_library(v: u32, sid: &str) -> Value {
    set_lib(
        100,
        v,
        "Admins",
        json!("global"),
        json!({"kind": "principal_set", "principals": [sid]}),
    )
}
fn network_set_library(v: u32, entry: &str) -> Value {
    set_lib(
        100,
        v,
        "Corp nets",
        json!("global"),
        json!({"kind": "network_set", "entries": [entry]}),
    )
}

fn within_secs<T>(secs: u64, f: impl FnOnce() -> T) -> T {
    #[expect(
        clippy::disallowed_methods,
        reason = "times the operation to check its performance bound"
    )]
    let start = std::time::Instant::now();
    let out = f();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(secs),
        "{:?}",
        start.elapsed()
    );
    out
}

fn decide(e: &EffectivePolicy, c: char) -> Outcome {
    let p = e.policy().unwrap();
    let (variables, context) = (PathVariables::new(), EvaluationContext::new());
    let f = ObjectFacts::new()
        .with(Field::HashSha256, sha(c))
        .with_path(
            PathFact::new("C:\\Tools\\tool.exe", &VolumeMap::new())
                .with_user_writable(false)
                .with_volume(crate::unknown::VolumeKind::Fixed),
        );
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: &f,
        variables: &variables,
        context: &context,
    };
    Evaluator::new(p)
        .unwrap()
        .evaluate_in(
            &subject,
            &DeviceState::of(&p.document().policy),
            TraceId([1; 16]),
        )
        .map_or(Outcome::Allowed, |d| d.outcome())
}

// --- Layer union, deduplication, conflicts & suppression -----------------

#[test]
fn layers_union_dedup_conflicts_and_contributions() {
    let h = validated(&snap_p(
        nodes_with(&[
            (1, asgn(&[(50, 0)])),
            (10, asgn(&[(51, 0)])),
            (20, asgn(&[(52, 0)])),
        ]),
        vec![
            p_enf(50, vec![deny_set(60, false, 70, 'a')]),
            p_enf(51, vec![allow_set(61, 71, 'b')]),
            p_enf(52, vec![allow_set(62, 72, 'c')]),
        ],
    ));
    let e = effective(&h, 20);
    let doc = doc_of(&e);
    assert_eq!(
        (doc.rule_sets.len(), doc.policy.id.0, doc.policy.revision),
        (3, node_id(20).0, 7)
    );
    for (rid, nid) in [(70, 1), (71, 10), (72, 20)] {
        assert_eq!(
            e.rule(rule_id(rid)).unwrap().inherited_from(),
            Some(node_id(nid))
        );
    }
    assert_eq!(
        e.rule_set(RuleSetId(id(60).parse().unwrap()))
            .unwrap()
            .len(),
        1
    );
    for (ch, want) in [
        ('a', Outcome::Blocked),
        ('b', Outcome::Allowed),
        ('c', Outcome::Allowed),
        ('d', Outcome::Blocked),
    ] {
        assert_eq!(decide(&e, ch), want, "{ch}");
    }
    let g = effective(&h, 10);
    assert!(g.rule(rule_id(72)).is_none() && decide(&g, 'c') == Outcome::Blocked);

    // Duplicate rule set included once with both contributions; conflicting ID rejected.
    let shared = allow_set(60, 70, 'b');
    let two = nodes_with(&[(1, asgn(&[(50, 0)])), (11, asgn(&[(51, 0)]))]);
    let e = eff20(
        two.clone(),
        vec![p_enf(50, vec![shared.clone()]), p_enf(51, vec![shared])],
    );
    assert_eq!(doc_of(&e).rule_sets.len(), 1);
    assert_eq!(
        e.rule(rule_id(70))
            .unwrap()
            .contributions
            .iter()
            .map(|c| c.node)
            .collect::<Vec<_>>(),
        [node_id(1), node_id(11)]
    );
    assert_err_code(
        &snap_p(
            two,
            vec![
                p_enf(50, vec![allow_set(60, 70, 'b')]),
                p_enf(51, vec![allow_set(60, 71, 'c')]),
            ],
        ),
        "rule_set_conflict",
        |p| p.starts_with("/nodes/4"),
    );
}

#[test]
fn suppression_reassertion_and_disabled_rules() {
    let h = validated(&snap_p(
        nodes_with(&[
            (1, asgn(&[(50, 0)])),
            (11, json!({"suppress_inherited": [id(70)]})),
        ]),
        vec![p_enf(50, vec![allow_set(60, 70, 'b')])],
    ));
    let e = effective(&h, 20);
    assert_eq!(
        e.rule(rule_id(70)).unwrap().status,
        RuleStatus::Suppressed { by: node_id(11) }
    );
    assert_eq!(
        (
            decide(&e, 'b'),
            decide(&effective(&h, 10), 'b'),
            doc_of(&e).rule_sets[0].rules[0].enabled
        ),
        (Outcome::Blocked, Outcome::Allowed, false)
    );

    // Suppressing a non-inherited rule is rejected.
    let unk = snap_p(
        nodes_with(&[(
            11,
            json!({"assignments": assign(&[(50, 0)]), "suppress_inherited": [id(70), id(999)]}),
        )]),
        vec![p_enf(50, vec![allow_set(60, 70, 'b')])],
    );
    assert_has_err(
        &unk,
        "suppress_unknown_rule",
        "/nodes/4/suppress_inherited/0",
    );
    assert_has_err(
        &unk,
        "suppress_unknown_rule",
        "/nodes/4/suppress_inherited/1",
    );

    // Reassertion restores suppressed rule; disabled rule stays disabled.
    let re = nodes_with(&[
        (1, asgn(&[(50, 0)])),
        (10, json!({"suppress_inherited": [id(70)]})),
        (20, asgn(&[(51, 0)])),
    ]);
    let s = allow_set(60, 70, 'b');
    let h = validated(&snap_p(
        re.clone(),
        vec![p_enf(50, vec![s.clone()]), p_enf(51, vec![s])],
    ));
    let e = effective(&h, 20);
    assert_eq!(
        e.rule(rule_id(70)).unwrap().status,
        RuleStatus::Reasserted {
            suppressed_by: node_id(10)
        }
    );
    assert_eq!(
        (decide(&e, 'b'), decide(&effective(&h, 11), 'b')),
        (Outcome::Allowed, Outcome::Blocked)
    );

    let off = set(
        60,
        "allowlist",
        false,
        vec![with_field(rule(70, "allow", 'b'), "enabled", json!(false))],
    );
    let e = eff20(re, vec![p_enf(50, vec![off.clone()]), p_enf(51, vec![off])]);
    assert_eq!(
        (e.rule(rule_id(70)).unwrap().status, decide(&e, 'b')),
        (RuleStatus::Disabled, Outcome::Blocked)
    );
}

#[test]
fn a_blocklist_cannot_be_suppressed_by_default_and_a_mandatory_one_never() {
    let sup11 = nodes_with(&[
        (1, asgn(&[(50, 0)])),
        (11, json!({"suppress_inherited": [id(70)]})),
    ]);
    for mandatory in [false, true] {
        assert_has_err(
            &snap_p(
                sup11.clone(),
                vec![p_enf(50, vec![deny_set(60, mandatory, 70, 'a')])],
            ),
            "suppress_not_allowed",
            "/nodes/4/suppress_inherited/0",
        );
    }
    let mand_opt = with_field(
        deny_set(60, true, 70, 'a'),
        "allow_child_suppress",
        json!(true),
    );
    assert_err_code(
        &snap_p(
            nodes_with(&[(1, asgn(&[(50, 0)]))]),
            vec![p_enf(50, vec![mand_opt])],
        ),
        "suppress_not_allowed",
        |p| p.ends_with("/allow_child_suppress"),
    );
    let opt_in = with_field(
        deny_set(60, false, 70, 'a'),
        "allow_child_suppress",
        json!(true),
    );
    assert_eq!(
        decide(&eff20(sup11, vec![p_enf(50, vec![opt_in])]), 'a'),
        Outcome::Blocked
    );
}

// --- Settings & modes ----------------------------------------------------

#[test]
fn settings_are_override_by_nearest_and_locks_hold() {
    let e = eff20(
        nodes_with(&[
            (
                1,
                json!({"settings": {"poll_interval_secs": 600, "capture_command_line": true}, "locked_settings": ["capture_command_line"]}),
            ),
            (
                10,
                json!({"settings": {"poll_interval_secs": 300, "capture_command_line": false}}),
            ),
            (20, json!({"settings": {"poll_interval_secs": 120}})),
        ]),
        vec![],
    );
    let s = &doc_of(&e).policy.settings;
    assert_eq!((s.poll_interval_secs, s.capture_command_line), (120, true));
    let cap = e.setting("capture_command_line").unwrap();
    assert_eq!(
        (cap.source, cap.locked_at, &cap.steps[1].outcome),
        (
            Some(node_id(1)),
            Some(node_id(1)),
            &StepOutcome::BlockedByLock {
                locked_at: node_id(1)
            }
        )
    );
    let poll = e.setting("poll_interval_secs").unwrap();
    assert_eq!(poll.source, Some(node_id(20)));
    assert_eq!(
        poll.steps
            .iter()
            .map(|s| s.outcome.clone())
            .collect::<Vec<_>>(),
        [
            StepOutcome::Overridden,
            StepOutcome::Overridden,
            StepOutcome::Applied
        ]
    );
    assert_eq!(e.setting("dll_control").unwrap().source, None);
    for (k, val) in [
        ("override_durations", json!([])),
        ("script_control_by_kind", json!({})),
        ("advanced", json!({})),
    ] {
        assert_eq!(e.setting(k).unwrap().value, val);
    }
}

#[test]
fn settings_precedence_locks_defaults_and_validation() {
    // Lower slot wins on one node; node settings beat policies.
    let policies = vec![
        policy_with(
            50,
            "audit",
            vec![],
            json!({"settings": {"poll_interval_secs": 300}}),
        ),
        policy_with(
            51,
            "enforce",
            vec![],
            json!({"settings": {"poll_interval_secs": 600}}),
        ),
    ];
    let mut nodes = nodes_with(&[(10, asgn(&[(51, 5), (50, 1)]))]);
    let e = eff20(nodes.clone(), policies.clone());
    assert_eq!(
        (
            doc_of(&e).policy.settings.poll_interval_secs,
            doc_of(&e).policy.mode
        ),
        (300, Mode::Audit)
    );
    set_node(
        &mut nodes,
        10,
        json!({"settings": {"poll_interval_secs": 900}}),
    );
    assert_eq!(
        doc_of(&eff20(nodes, policies))
            .policy
            .settings
            .poll_interval_secs,
        900
    );

    // Every offer below a lock is blocked.
    let e = eff20(
        nodes_with(&[
            (
                1,
                json!({"settings": {"poll_interval_secs": 600}, "locked_settings": ["poll_interval_secs"]}),
            ),
            (
                10,
                json!({"settings": {"poll_interval_secs": 300}, "assignments": assign(&[(50, 0)])}),
            ),
        ]),
        vec![policy_with(
            50,
            "audit",
            vec![],
            json!({"settings": {"poll_interval_secs": 120}}),
        )],
    );
    let blocked = StepOutcome::BlockedByLock {
        locked_at: node_id(1),
    };
    let steps: Vec<_> = e
        .setting("poll_interval_secs")
        .unwrap()
        .steps
        .iter()
        .map(|s| s.outcome.clone())
        .collect();
    assert_eq!(steps, [StepOutcome::Applied, blocked.clone(), blocked]);

    // Invalid keys/values and out-of-range merged settings.
    let bad = snap_p(
        nodes_with(&[(
            10,
            json!({"settings": {"poll_interval_secs": "often", "no_such_setting": 1}, "locked_settings": ["nope"]}),
        )]),
        vec![],
    );
    for path in [
        "/nodes/3/settings/poll_interval_secs",
        "/nodes/3/settings/no_such_setting",
        "/nodes/3/locked_settings/0",
    ] {
        assert_has_err(&bad, "invalid_setting", path);
    }
    assert_has_err(
        &snap_p(
            nodes_with(&[(10, json!({"settings": {"poll_interval_secs": 5}}))]),
            vec![],
        ),
        "setting_out_of_range",
        "/nodes/3/effective/policy/settings/poll_interval_secs",
    );
}

#[test]
fn mode_merge_locks_floors_defaults_and_unmanaged() {
    let e = eff20(
        nodes_with(&[
            (2, json!({"tenant_options": {"mode_merge": "strictest"}})),
            (1, json!({"mode": "enforce"})),
            (10, asgn(&[(50, 0), (51, 1)])),
        ]),
        vec![policy(50, "monitor", vec![]), policy(51, "audit", vec![])],
    );
    assert_eq!(
        (e.mode().unwrap().mode, e.mode().unwrap().source),
        (Mode::Enforce, Some(node_id(1)))
    );

    // Locked mode floors mode, type modes, control settings, set & rule overrides.
    let deny = with_field(
        rule(70, "deny", 'a'),
        "enforcement_override",
        json!("never_enforce"),
    );
    let bl = with_field(
        set(60, "blocklist", false, vec![deny]),
        "mode_override",
        json!("monitor"),
    );
    let e = eff20(
        nodes_with(&[
            (10, json!({"mode": "enforce", "lock_mode": true})),
            (
                20,
                json!({"assignments": assign(&[(50, 0)]), "mode": "audit", "settings": {"script_control": "off", "dll_control": "audit"}}),
            ),
        ]),
        vec![policy_with(
            50,
            "audit",
            vec![bl],
            json!({"mode_options": {"mode_by_type": {"script.powershell": "monitor"}}}),
        )],
    );
    let doc = doc_of(&e);
    assert_eq!(doc.policy.mode, Mode::Enforce);
    assert_eq!(
        doc.policy
            .mode_options
            .mode_by_type
            .get(&ObjectType::Script(ScriptKind::Powershell)),
        Some(&Mode::Enforce)
    );
    assert_eq!(
        (
            doc.policy.settings.script_control,
            doc.policy.settings.dll_control
        ),
        (ControlLevel::Enforce, ControlLevel::Enforce)
    );
    assert_eq!(
        (
            doc.rule_sets[0].mode_override,
            doc.rule_sets[0].rules[0].enforcement_override
        ),
        (Some(Mode::Enforce), EnforcementOverride::Inherit)
    );
    assert_eq!(
        (e.mode().unwrap().floor, e.mode().unwrap().adjustments.len()),
        (Some((Mode::Enforce, node_id(10))), 6)
    );
    assert!(
        e.setting("script_control").unwrap().raised_by_floor && decide(&e, 'a') == Outcome::Blocked
    );

    // Lock without a mode floors at Audit; raising allowed.
    for (m_str, want) in [("monitor", Mode::Audit), ("enforce", Mode::Enforce)] {
        assert_eq!(
            eff20(
                nodes_with(&[
                    (10, json!({"lock_mode": true})),
                    (11, json!({"mode": m_str}))
                ]),
                vec![]
            )
            .mode()
            .unwrap()
            .mode,
            want
        );
    }

    // Defaults: no mode -> Audit(None), unassigned -> Audit(3), unmanaged -> no policy.
    let h = validated(&snap_p(
        nodes_plus(vec![
            node(21, "device", Some(3), json!({})),
            node(4, "group", Some(2), json!({"builtin": "unmanaged"})),
            node(22, "device", Some(4), json!({})),
        ]),
        vec![],
    ));
    let (e20, e21, e22) = (effective(&h, 20), effective(&h, 21), effective(&h, 22));
    assert_eq!(
        (e20.mode().unwrap().mode, e20.mode().unwrap().source),
        (Mode::Audit, None)
    );
    assert_eq!(
        (e21.mode().unwrap().mode, e21.mode().unwrap().source),
        (Mode::Audit, Some(node_id(3)))
    );
    assert_eq!(
        (
            e22.management(),
            e22.policy().is_none(),
            e22.content_hash().len()
        ),
        (Management::Unmanaged, true, 64)
    );
}

#[test]
fn no_node_can_be_disabled() {
    for n in [1, 2, 10, 20] {
        let mut ns = nodes_with(&[(1, json!({"mode": "enforce", "lock_mode": true}))]);
        set_node(&mut ns, n, json!({"mode": "disabled"}));
        assert_err_code(&snap_p(ns, vec![]), "mode_not_allowed", |p| {
            p.ends_with("/mode")
        });
    }
    let dis = snap_p(
        nodes_plus(vec![
            node(
                30,
                "dynamic_group",
                Some(2),
                json!({"mode": "disabled", "lock_mode": true}),
            ),
            node(40, "template", Some(2), json!({"mode": "disabled"})),
        ]),
        vec![],
    );
    assert_has_err(&dis, "mode_not_allowed", "/nodes/6/mode");
    assert_has_err(&dis, "mode_not_allowed", "/nodes/7/mode");
}

#[test]
fn mode_options_can_be_locked() {
    let h = validated(&snap_p(
        nodes_with(&[
            (
                2,
                json!({"assignments": assign(&[(50, 0)]), "locked_settings": ["mode_options.mode_disconnected", "mode_options.mode_by_type", "mode_options.disconnected_after_secs"]}),
            ),
            (11, asgn(&[(51, 0)])),
        ]),
        vec![
            policy_with(
                50,
                "audit",
                vec![],
                json!({"mode_options": {"mode_disconnected": "enforce", "mode_by_type": {"script.powershell": "enforce"}}}),
            ),
            policy_with(
                51,
                "audit",
                vec![],
                json!({"mode_options": {"mode_disconnected": "audit", "mode_by_type": {"script.powershell": "monitor", "script.batch": "monitor"}}}),
            ),
        ],
    ));
    let e = effective(&h, 20);
    let o = &doc_of(&e).policy.mode_options;
    assert_eq!(
        (
            o.mode_disconnected,
            o.mode_by_type
                .get(&ObjectType::Script(ScriptKind::Powershell)),
            o.mode_by_type.get(&ObjectType::Script(ScriptKind::Batch))
        ),
        (Some(Mode::Enforce), Some(&Mode::Enforce), None)
    );
    let disc = e.setting("mode_options.mode_disconnected").unwrap();
    assert_eq!(
        (disc.locked_at, &disc.steps[1].outcome),
        (
            Some(node_id(2)),
            &StepOutcome::BlockedByLock {
                locked_at: node_id(2)
            }
        )
    );
    let e10 = effective(&h, 10);
    let (d10, after) = (
        e10.setting("mode_options.mode_disconnected").unwrap(),
        e10.setting("mode_options.disconnected_after_secs").unwrap(),
    );
    assert_eq!(
        (d10.locked_at, &d10.value, after.locked_at, &after.value),
        (
            Some(node_id(2)),
            &json!("enforce"),
            Some(node_id(2)),
            &Value::Null
        )
    );
}

#[test]
fn the_nearest_time_box_applies_unless_a_floor_or_the_mode_forbids_it() {
    let boxed = |mode: &str, reason: &str| {
        p_ext(
            if mode == "audit" { 50 } else { 51 },
            json!({"mode_options": {"time_box": {"mode": mode, "from": "2026-11-29T00:00:00Z", "until": "2026-11-29T02:00:00Z", "reason": reason}}}),
        )
    };
    let build = |dev_mode: Option<&str>, grp_floor: Option<&str>| {
        let mut g10 = asgn(&[(50, 0)]);
        if let Some(m) = grp_floor {
            g10["mode"] = json!(m);
            g10["lock_mode"] = json!(true);
        }
        let mut d20 = asgn(&[(51, 0)]);
        if let Some(m) = dev_mode {
            d20["mode"] = json!(m);
        }
        eff20(
            nodes_with(&[(10, g10), (20, d20)]),
            vec![
                boxed("audit", "group pilot"),
                boxed("learning", "device pilot"),
            ],
        )
    };
    let e = build(None, None);
    assert_eq!(
        doc_of(&e)
            .policy
            .mode_options
            .time_box
            .clone()
            .map(|b| (b.mode, b.reason)),
        Some((Mode::Learning, "device pilot".to_owned()))
    );
    assert!(e.mode().unwrap().adjustments.is_empty());

    let e = build(None, Some("enforce"));
    assert_eq!(doc_of(&e).policy.mode_options.time_box, None);
    assert_eq!(
        e.mode()
            .unwrap()
            .adjustments
            .iter()
            .map(|a| a.path.as_str())
            .collect::<Vec<_>>(),
        ["/policy/mode_options/time_box"]
    );

    assert_eq!(
        doc_of(&build(Some("audit"), None))
            .policy
            .mode_options
            .time_box
            .as_ref()
            .map(|b| b.mode),
        Some(Mode::Learning)
    );
    assert_eq!(
        doc_of(&build(Some("monitor"), None))
            .policy
            .mode_options
            .time_box,
        None
    );
}

// --- Precedence & bands --------------------------------------------------

#[test]
fn precedence_model_options_and_bands() {
    let mut nodes = nodes_with(&[(2, json!({"precedence": {"model": "first_match"}}))]);
    let e = eff20(nodes.clone(), vec![]);
    assert_eq!(
        (doc_of(&e).policy.precedence_model, e.precedence()),
        (
            PrecedenceModel::FirstMatch,
            Some(PrecedenceSource::Node(node_id(2)))
        )
    );
    set_node(
        &mut nodes,
        10,
        json!({"precedence": {"model": "specificity"}}),
    );
    assert_eq!(
        errors(&snap_p(nodes.clone(), vec![])),
        [(
            "precedence_not_allowed".to_owned(),
            "/nodes/3/precedence".to_owned()
        )]
    );
    set_node(
        &mut nodes,
        2,
        json!({"tenant_options": {"allow_group_precedence": true}}),
    );
    assert_eq!(
        doc_of(&eff20(nodes, vec![])).policy.precedence_model,
        PrecedenceModel::Specificity
    );

    // Mismatched model or options rejected.
    assert_err_code(
        &snap_p(
            nodes_with(&[(1, asgn(&[(50, 0)])), (10, asgn(&[(51, 0)]))]),
            vec![
                p_enf(50, vec![]),
                p_ext(51, json!({"precedence_model": "allow_wins"})),
            ],
        ),
        "precedence_conflict",
        |_| true,
    );
    assert_has_err(
        &snap_p(
            nodes_with(&[
                (2, json!({"precedence": {"model": "allow_wins"}})),
                (10, asgn(&[(50, 0)])),
            ]),
            vec![p_ext(
                50,
                json!({"precedence_model": "allow_wins", "precedence_options": {"granularity_tiebreak": true}}),
            )],
        ),
        "precedence_conflict",
        "/nodes/3/assignments",
    );

    // First-match bands: top_down, bottom_up, flat, and authored band replacement.
    let (allow, deny, fm) = (
        with_field(rule(71, "allow", 'a'), "order", json!(100_001)),
        with_field(rule(70, "deny", 'a'), "order", json!(900_000)),
        json!({"precedence_model": "first_match"}),
    );
    let build = |level: &str| {
        eff20(
            nodes_with(&[
                (1, asgn(&[(50, 0)])),
                (2, json!({"tenant_options": {"level_order": level}})),
                (20, asgn(&[(51, 0)])),
            ]),
            vec![
                p_set_ext(
                    50,
                    vec![set(60, "blocklist", false, vec![deny.clone()])],
                    fm.clone(),
                ),
                p_set_ext(
                    51,
                    vec![set(61, "allowlist", false, vec![allow.clone()])],
                    fm.clone(),
                ),
            ],
        )
    };
    for (level, want) in [
        ("top_down", Outcome::Blocked),
        ("bottom_up", Outcome::Allowed),
        ("flat", Outcome::Allowed),
    ] {
        assert_eq!(decide(&build(level), 'a'), want, "{level}");
    }
    assert_eq!(
        doc_of(&build("top_down"))
            .rule_sets
            .iter()
            .map(|s| s.band)
            .collect::<Vec<_>>(),
        [0, 11]
    );
}

#[test]
fn a_band_written_in_a_policy_is_replaced() {
    assert_eq!(
        doc_of(&eff20(
            nodes_with(&[(20, asgn(&[(50, 0)]))]),
            vec![p_enf(
                50,
                vec![with_field(allow_set(60, 70, 'b'), "band", json!(0))]
            )]
        ))
        .rule_sets[0]
            .band,
        11
    );
}

// --- Structure, dynamic groups, templates, libraries, placement ----------

#[test]
fn structure_cycles_depth_and_staging() {
    // Parent cycle reports exact path.
    let cyc = raw_errors(&snap_p(
        vec![
            node(1, "global", None, json!({})),
            node(2, "tenant", Some(1), json!({})),
            node(3, "group", Some(2), json!({"builtin": "unassigned"})),
            node(10, "group", Some(12), json!({})),
            node(11, "group", Some(10), json!({})),
            node(12, "group", Some(11), json!({})),
        ],
        vec![],
    ));
    let cycles: Vec<&HierarchyError> = cyc
        .iter()
        .filter(|e| e.code == HierarchyCode::NodeCycle)
        .collect();
    assert_eq!(
        (cycles.len(), cycles[0].message.as_str()),
        (
            1,
            "parents form a cycle: `Node 10` -> `Node 12` -> `Node 11` -> `Node 10`"
        )
    );

    // Groups nest at most 8 deep.
    let mut nodes = vec![
        node(1, "global", None, json!({})),
        node(2, "tenant", Some(1), json!({})),
        node(3, "group", Some(2), json!({"builtin": "unassigned"})),
    ];
    for i in 0..8 {
        nodes.push(node(
            10 + i,
            "group",
            Some(if i == 0 { 2 } else { 9 + i }),
            json!({}),
        ));
    }
    assert!(errors(&snap_p(nodes.clone(), vec![])).is_empty());
    nodes.push(node(18, "group", Some(17), json!({})));
    assert_eq!(
        errors(&snap_p(nodes, vec![])),
        [("group_too_deep".to_owned(), "/nodes/11/parent".to_owned())]
    );

    // Structure errors.
    let bad = snap_p(
        vec![
            node(1, "global", None, json!({})),
            node(2, "tenant", Some(1), json!({})),
            node(10, "group", Some(2), json!({"rank": 1})),
            node(20, "device", Some(2), json!({})),
            node(21, "device", Some(99), json!({})),
        ],
        vec![],
    );
    for (code, path) in [
        ("invalid_builtin", "/nodes/1"),
        ("field_not_allowed", "/nodes/2/rank"),
        ("invalid_parent", "/nodes/3/parent"),
        ("unknown_node", "/nodes/4/parent"),
    ] {
        assert_has_err(&bad, code, path);
    }

    // Staging can be dry-run but holds no devices.
    let mut ns = nodes_plus(vec![node(
        4,
        "group",
        Some(2),
        json!({"builtin": "staging", "mode": "enforce"}),
    )]);
    assert_eq!(
        effective(&validated(&snap_p(ns.clone(), vec![])), 4)
            .mode()
            .unwrap()
            .mode,
        Mode::Enforce
    );
    ns.push(node(22, "device", Some(4), json!({})));
    assert_err_code(&snap_p(ns, vec![]), "invalid_parent", |_| true);
}

#[test]
fn dynamic_groups_and_templates() {
    let h = validated(&snap_p(
        nodes_plus(vec![
            node(
                30,
                "dynamic_group",
                Some(2),
                json!({"rank": 1, "settings": {"poll_interval_secs": 300}}),
            ),
            node(
                31,
                "dynamic_group",
                Some(2),
                json!({"rank": 2, "settings": {"poll_interval_secs": 600}, "assignments": assign(&[(50, 0)])}),
            ),
        ]),
        vec![p_enf(50, vec![allow_set(60, 70, 'b')])],
    ));
    let (m1, m2) = (
        Membership {
            dynamic_groups: vec![node_id(31), node_id(30)],
        },
        Membership {
            dynamic_groups: vec![node_id(30), node_id(31)],
        },
    );
    let e = h.effective_policy(node_id(20), &m1).unwrap();
    assert_eq!(
        (
            doc_of(&e).policy.settings.poll_interval_secs,
            decide(&e, 'b')
        ),
        (300, Outcome::Allowed)
    );
    assert_eq!(
        h.effective_policy(node_id(20), &m2).unwrap().content_hash(),
        e.content_hash()
    );
    assert_eq!(
        h.effective_policy(
            node_id(20),
            &Membership {
                dynamic_groups: vec![node_id(10)]
            }
        )
        .unwrap_err()[0]
            .code,
        HierarchyCode::InvalidMembership
    );

    // Linked template applies before its node; copy_from_template does not link; invalid links rejected.
    let mut ns = nodes_with(&[(
        11,
        json!({"template": id(40), "settings": {"poll_interval_secs": 600}}),
    )]);
    ns.push(node(
        40,
        "template",
        Some(2),
        json!({"assignments": assign(&[(50, 0)]), "settings": {"poll_interval_secs": 300}}),
    ));
    let h = validated(&snap_p(ns, vec![p_enf(50, vec![allow_set(60, 70, 'b')])]));
    let e = effective(&h, 20);
    let c = &e.rule(rule_id(70)).unwrap().contributions[0];
    assert_eq!(
        (
            doc_of(&e).policy.settings.poll_interval_secs,
            c.node,
            c.template_for
        ),
        (600, node_id(40), Some(node_id(11)))
    );
    let copy = h
        .copy_from_template(
            node_id(40),
            node_id(12),
            "Copy".to_owned(),
            NodeKind::Group,
            node_id(10),
        )
        .unwrap();
    assert_eq!(
        (
            copy.template,
            copy.assignments.len(),
            copy.settings.get("poll_interval_secs")
        ),
        (None, 1, Some(&json!(300)))
    );

    let mut bad = nodes_with(&[(11, json!({"template": id(10)}))]);
    bad.extend([
        node(40, "template", Some(2), json!({"template": id(41)})),
        node(41, "template", Some(2), json!({})),
    ]);
    let snap = snap_p(bad, vec![]);
    assert_has_err(&snap, "invalid_template", "/nodes/4/template");
    assert_has_err(&snap, "invalid_template", "/nodes/6/template");
}

#[test]
fn rule_set_libraries_version_pins_and_categories() {
    let mut v2 = blocklist_library(2, false, json!("global"));
    v2["content"]["rule_set"]["category_path"] = json!("Security/Blocklists");
    let libs = vec![blocklist_library(1, false, json!("global")), v2];

    let mut nodes = nodes_with(&[(1, json!({"rule_sets": [{"id": id(100), "pin": 1}]}))]);
    let e = effective(
        &validated(&snapshot(nodes.clone(), vec![], libs.clone())),
        20,
    );
    assert!(e.rule(rule_id(501)).is_some() && e.libraries().contains(&(lib_id(100), 1)));
    set_node(&mut nodes, 1, json!({"rule_sets": [{"id": id(100)}]}));
    assert!(
        effective(
            &validated(&snapshot(nodes.clone(), vec![], libs.clone())),
            20
        )
        .rule(rule_id(502))
        .is_some()
    );
    set_node(
        &mut nodes,
        1,
        json!({"rule_sets": [], "categories": ["Security"]}),
    );
    let e = effective(
        &validated(&snapshot(nodes.clone(), vec![], libs.clone())),
        20,
    );
    assert!(
        matches!(&e.rule(rule_id(502)).unwrap().contributions[0].via, Via::Category { category, .. } if category == "Security")
    );
    set_node(
        &mut nodes,
        11,
        json!({"rule_sets": [{"id": id(100), "pin": 1}]}),
    );
    assert_err_code(
        &snapshot(nodes, vec![], libs),
        "library_version_conflict",
        |_| true,
    );
}

#[test]
fn tenant_libraries_are_invisible_to_other_tenants() {
    let other_t = nodes_plus(vec![
        node(5, "tenant", Some(1), json!({})),
        node(
            6,
            "group",
            Some(5),
            json!({"builtin": "unassigned", "rule_sets": [{"id": id(100)}]}),
        ),
    ]);
    assert_has_err(
        &snapshot(
            other_t,
            vec![],
            vec![blocklist_library(1, false, json!({"tenant": id(2)}))],
        ),
        "library_not_visible",
        "/nodes/7/rule_sets/0",
    );
}

#[test]
fn libraries_fragments_and_delete() {
    // Match fragments inline and report cycles by name.
    let frag = |n: u32, tree: Value| {
        set_lib(
            n,
            1,
            &format!("Fragment {n}"),
            json!("global"),
            json!({"kind": "match_fragment", "tree": tree}),
        )
    };
    let r = with_field(
        rule(70, "allow", 'b'),
        "match",
        json!({"ref": {"id": id(200)}}),
    );
    let n10 = nodes_with(&[(10, asgn(&[(50, 0)]))]);
    let e = effective(
        &validated(&snapshot(
            n10.clone(),
            vec![p_enf(50, vec![set(60, "allowlist", false, vec![r])])],
            vec![
                frag(
                    200,
                    json!({"all": [{"ref": {"id": id(201)}}, {"criterion": {"field": "path.directory", "operator": "starts_with", "values": ["C:\\Tools"]}}]}),
                ),
                frag(201, hash_crit('b')),
            ],
        )),
        20,
    );
    assert_eq!(
        (decide(&e, 'b'), e.libraries().len()),
        (Outcome::Allowed, 2)
    );

    let cyc = raw_errors(&snapshot(
        n10,
        vec![],
        vec![
            frag(
                200,
                json!({"all": [{"ref": {"id": id(201)}}, hash_crit('b')]}),
            ),
            frag(
                201,
                json!({"any": [{"ref": {"id": id(202)}}, hash_crit('b')]}),
            ),
            frag(202, json!({"not": {"ref": {"id": id(200)}}})),
        ],
    ));
    let cycles: Vec<&HierarchyError> = cyc
        .iter()
        .filter(|e| e.code == HierarchyCode::Library(LibraryCode::LibraryCycle))
        .collect();
    assert_eq!(
        (cycles.len(), cycles[0].message.as_str()),
        (
            1,
            "references form a cycle: `Fragment 200` v1 -> `Fragment 201` v1 -> `Fragment 202` v1 -> `Fragment 200` v1"
        )
    );

    // In-use library cannot be deleted.
    let h = validated(&snapshot(
        nodes_with(&[(10, json!({"rule_sets": [{"id": id(100)}]}))]),
        vec![],
        vec![blocklist_library(1, false, json!("global"))],
    ));
    let e = h.check_delete(lib_id(100)).unwrap_err();
    assert!(
        e.code == HierarchyCode::InUse
            && e.message.contains("node `Node 10`")
            && h.check_delete(lib_id(101)).is_ok()
    );

    // Library rule set over per-policy regex cap is rejected, not dropped.
    let rules: Vec<Value> = (0..81)
        .map(|i| json!({
            "id": id(3000 + i), "name": format!("Regex {i}"), "object_types": ["executable"],
            "match": {"all": [hash_crit('a'), {"criterion": {"field": "path.file_name", "operator": "regex", "values": (0..25).map(|j| format!("^t{i}x{j}\\.exe$")).collect::<Vec<_>>()}}]},
            "action": {"type": "deny"},
        }))
        .collect();
    let mut big = blocklist_library(1, true, json!("global"));
    big["content"]["rule_set"]["rules"] = json!(rules);
    assert_has_err(
        &snapshot(
            nodes_with(&[(1, json!({"rule_sets": [{"id": id(100)}]}))]),
            vec![],
            vec![big],
        ),
        "invalid_rule_set",
        "/libraries/0/content/rule_set",
    );
}

#[test]
fn placement_and_serialization() {
    let mut snap = snap_p(
        nodes_plus(vec![node(
            12,
            "group",
            Some(2),
            json!({"allow_auto_assignment": false}),
        )]),
        vec![],
    );
    snap["placement"] = json!([
        {"id": id(80), "tenant": id(2), "order": 2, "target": id(10), "conditions": {"hostname": ["ws-*"]}},
        {"id": id(81), "tenant": id(2), "order": 1, "target": id(11), "conditions": {"hostname": ["ws-1*"]}},
    ]);
    let h = validated(&snap);
    let place = |host: &str, cur: Option<u32>| {
        h.place(
            node_id(2),
            cur.map(node_id),
            &PlacementFacts {
                hostname: Some(host.to_owned()),
                ..Default::default()
            },
            PlacementTrigger::FirstContact,
        )
        .unwrap()
    };
    assert_eq!(
        place("ws-100", None),
        PlacementOutcome::Place {
            group: node_id(11),
            rule: Some(id(81).parse().unwrap())
        }
    );
    assert_eq!(
        place("ws-200", None),
        PlacementOutcome::Place {
            group: node_id(10),
            rule: Some(id(80).parse().unwrap())
        }
    );
    assert_eq!(
        place("srv-1", None),
        PlacementOutcome::Place {
            group: node_id(3),
            rule: None
        }
    );
    assert_eq!(place("ws-100", Some(12)), PlacementOutcome::Kept);
    assert_eq!(
        h.place(
            node_id(2),
            None,
            &PlacementFacts::default(),
            PlacementTrigger::UserChange
        )
        .unwrap(),
        PlacementOutcome::NotEvaluated
    );
    snap["placement"][0]["target"] = json!(id(12));
    snap["placement"][1]["target"] = json!(id(3));
    assert_has_err(&snap, "invalid_placement", "/placement/0/target");
    assert_has_err(&snap, "invalid_placement", "/placement/1/target");

    // Duplicate JSON keys at any depth and YAML parsing/duplicates.
    let text = snap_p(
        nodes_with(&[(10, json!({"settings": {"dll_control": "audit"}}))]),
        vec![],
    )
    .to_string()
    .replace(
        "\"dll_control\":\"audit\"",
        "\"script_control_by_kind\":{\"powershell\":\"enforce\",\"powershell\":\"off\"}",
    );
    let e = HierarchyDocument::from_json(&text).unwrap_err();
    assert!(
        text.contains("\"powershell\":\"off\"")
            && (e.contains("duplicate") || e.contains("repeated")),
        "{e}"
    );
    let yaml = "schema_version: 1.0.0\nrevision: 1\nnodes:\n  - {id: 01936b2e-0001-7b3d-9f21-0a1b2c3d4e5f, name: Global, kind: global}\n";
    assert_eq!(HierarchyDocument::from_yaml(yaml).unwrap().nodes.len(), 1);
    assert!(HierarchyDocument::from_yaml("revision: 1\nrevision: 2\n").is_err());
}

#[test]
fn large_hierarchies_validate_quickly() {
    let mut chain = base_nodes();
    for i in 0..20_000u32 {
        assert!(30_000 + i < 0x1_0000);
        chain.push(node(
            30_000 + i,
            "group",
            Some(if i == 0 { 10 } else { 30_000 + i - 1 }),
            json!({}),
        ));
    }
    within_secs(60, || {
        assert_err_code(&snap_p(chain, vec![]), "group_too_deep", |_| true)
    });

    let mut flat = vec![
        node(0xfff0, "global", None, asgn(&[(50, 0)])),
        node(2, "tenant", Some(0xfff0), json!({})),
        node(3, "group", Some(2), json!({"builtin": "unassigned"})),
    ];
    for i in 0..20_000u32 {
        flat.push(node(
            10 + i,
            "group",
            Some(2),
            if i % 1000 == 0 {
                json!({"mode": "enforce"})
            } else {
                json!({})
            },
        ));
    }
    let snap = snap_p(flat, vec![p_enf(50, vec![deny_set(60, true, 70, 'a')])]);
    let h = within_secs(60, || validated(&snap));
    assert_eq!(decide(&effective(&h, 12_000), 'a'), Outcome::Blocked);
}

// --- Scopes (#38) --------------------------------------------------------

fn profiled_by_set(n: u32, pin: Value) -> Value {
    let r = with_field(
        rule(70 + n, "allow", 'b'),
        "scope",
        json!({"network": {"include": [{"location_profile": "corporate"}]}}),
    );
    p_set_ext(
        n,
        vec![set(60 + n, "allowlist", false, vec![r])],
        json!({"location_profiles": [{"name": "corporate", "all": [{"network_set": {"id": id(100), "pin": pin}}]}]}),
    )
}

#[test]
fn scopes_and_location_profiles() {
    let admins = json!({"principals": {"include": [{"well_known": "administrators"}]}});
    let console = json!({"sessions": {"types": ["console"]}});
    let n11 = nodes_with(&[(11, asgn(&[(50, 0)]))]);
    let two = nodes_with(&[(1, asgn(&[(50, 0)])), (11, asgn(&[(51, 0)]))]);

    // Policy & assignment scopes move onto rule_set_scopes (including 8 + 1 = 9).
    let e = eff20(
        n11.clone(),
        vec![p_set_ext(
            50,
            vec![allow_set(60, 70, 'b')],
            json!({
                "scope": admins, "rule_set_scopes": [{"rule_set": id(60), "scopes": [console.clone()]}],
                "location_profiles": [{"name": "corporate", "all": [{"server_reachable": true}]}],
            }),
        )],
    );
    let p = &doc_of(&e).policy;
    assert!(
        p.scope.is_none()
            && p.rule_set_scopes[0].scopes[0].principals.is_some()
            && p.rule_set_scopes[0].scopes[1].sessions.is_some()
    );
    assert_eq!(
        (
            p.rule_set_scopes.len(),
            p.rule_set_scopes[0].rule_set.0.to_string(),
            p.rule_set_scopes[0].scopes.len(),
            p.location_profiles.len()
        ),
        (1, id(60), 2, 1)
    );

    let eight: Vec<Value> = (0..8).map(|_| console.clone()).collect();
    let e = eff20(
        n11.clone(),
        vec![p_set_ext(
            50,
            vec![allow_set(60, 70, 'b')],
            json!({"scope": console.clone(), "rule_set_scopes": [{"rule_set": id(60), "scopes": eight}]}),
        )],
    );
    assert_eq!(doc_of(&e).policy.rule_set_scopes[0].scopes.len(), 9);

    // Conflicting scopes & location profiles.
    let shared = allow_set(60, 70, 'b');
    assert_err_code(
        &snap_p(
            two.clone(),
            vec![
                p_set_ext(50, vec![shared.clone()], json!({"scope": console})),
                p_enf(51, vec![shared]),
            ],
        ),
        "conflicting_scope",
        |_| true,
    );
    let prof = |ok: bool| json!({"location_profiles": [{"name": "corporate", "all": [{"server_reachable": ok}]}]});
    assert_err_code(
        &snap_p(
            two.clone(),
            vec![
                p_set_ext(50, vec![allow_set(60, 70, 'b')], prof(true)),
                p_set_ext(51, vec![allow_set(61, 71, 'c')], prof(false)),
            ],
        ),
        "conflicting_scope",
        |p| p.contains("location_profiles"),
    );

    // CatalogueLibrary resolution & entry validation.
    let sched =
        json!({"windows": [{"days": ["mon"], "start": "09:00", "end": "17:00"}]}).to_string();
    let h = validated(&snapshot(
        base_nodes(),
        vec![],
        vec![
            set_lib(
                100,
                1,
                "Set 100",
                json!("global"),
                json!({"kind": "principal_set", "principals": ["S-1-5-32-544"]}),
            ),
            set_lib(
                101,
                1,
                "Set 101",
                json!("global"),
                json!({"kind": "network_set", "entries": ["10.0.0.0/8", "corp.example.org"]}),
            ),
            set_lib(
                102,
                1,
                "Set 102",
                json!("global"),
                json!({"kind": "schedule_set", "entries": [sched]}),
            ),
        ],
    ));
    let cat = CatalogueLibrary {
        catalogue: &h.catalogue,
        from: Visibility::Global,
    };
    let r = |n: u32| SetRef {
        id: lib_id(n),
        pin: Pin::Latest,
    };
    assert_eq!(
        cat.principal_set(&r(100)),
        Some(vec!["S-1-5-32-544".to_owned()])
    );
    assert_eq!(
        (
            cat.network_set(&r(101)).map(|v| v.len()),
            cat.schedule_set(&r(102)).map(|s| s.windows.len())
        ),
        (Some(2), Some(1))
    );
    assert_eq!(
        (cat.network_set(&r(100)), cat.principal_set(&r(103))),
        (None, None)
    );
    for bad in [
        json!({"kind": "network_set", "entries": ["10.0.0.1/8"]}),
        json!({"kind": "network_set", "entries": ["not a network"]}),
        json!({"kind": "schedule_set", "entries": ["{}x"]}),
        json!({"kind": "schedule_set", "entries": [json!({"windows": [{"days": [], "start": "09:00", "end": "17:00"}]}).to_string()]}),
        json!({"kind": "schedule_set", "entries": [json!({"on_window_close": "warn"}).to_string()]}),
        json!({"kind": "schedule_set", "entries": ["{}", "{}"]}),
    ] {
        assert_err_code(
            &snapshot(
                base_nodes(),
                vec![],
                vec![set_lib(100, 1, "Set", json!("global"), bad)],
            ),
            "invalid_entry",
            |_| true,
        );
    }

    // Lifecycle check for both rule-scope sets and location-profile sets.
    let assert_lifecycle = |pol: Value,
                            at: &str,
                            wrong_lib: Value,
                            v1: Value,
                            v2: Value,
                            read_pin: fn(&EffectivePolicy) -> Value| {
        assert_err_code(
            &snapshot(n11.clone(), vec![pol.clone()], vec![]),
            "unknown_library",
            |p| p.ends_with(at),
        );
        assert_err_code(
            &snapshot(n11.clone(), vec![pol.clone()], vec![wrong_lib]),
            "ref_kind_not_allowed",
            |p| p.ends_with(at),
        );
        let h1 = validated(&snapshot(n11.clone(), vec![pol.clone()], vec![v1.clone()]));
        let e1 = effective(&h1, 20);
        assert_eq!(read_pin(&e1), json!(1));
        assert!(e1.libraries().contains(&(lib_id(100), 1)));
        let e2 = effective(
            &validated(&snapshot(n11.clone(), vec![pol], vec![v1, v2])),
            20,
        );
        assert!(
            e2.libraries().contains(&(lib_id(100), 2)) && e2.content_hash() != e1.content_hash()
        );
        assert_eq!(
            h1.check_delete(lib_id(100)).unwrap_err().code.as_str(),
            "in_use"
        );
    };
    let scoped_set = |n: u32, rid: u32, pin: Value| {
        set(
            n,
            "allowlist",
            false,
            vec![with_field(
                rule(rid, "allow", 'b'),
                "scope",
                json!({"principals": {"include": [{"principal_set": {"id": id(100), "pin": pin}}]}}),
            )],
        )
    };
    assert_lifecycle(
        p_enf(50, vec![scoped_set(60, 70, json!("latest"))]),
        "/scope/principals/include/0/principal_set",
        network_set_library(1, "10.0.0.0/8"),
        principal_set_library(1, "S-1-5-32-544"),
        principal_set_library(2, "S-1-5-32-545"),
        |e| {
            serde_json::to_value(doc_of(e).rule_sets[0].rules[0].scope.as_ref().unwrap()).unwrap()["principals"]["include"][0]["principal_set"]["pin"].clone()
        },
    );
    assert_lifecycle(
        profiled_by_set(50, json!("latest")),
        "/policy/location_profiles/0/all/0/network_set",
        principal_set_library(1, "S-1-5-32-544"),
        network_set_library(1, "10.0.0.0/8"),
        network_set_library(2, "172.16.0.0/12"),
        |e| {
            serde_json::to_value(&doc_of(e).policy.location_profiles[0]).unwrap()["all"][0]["network_set"]["pin"].clone()
        },
    );

    // Pin conflicts for both rule-scope sets and location-profile sets.
    assert_err_code(
        &snapshot(
            two.clone(),
            vec![
                p_enf(50, vec![scoped_set(60, 70, json!(1))]),
                p_enf(51, vec![scoped_set(61, 71, json!(2))]),
            ],
            vec![
                principal_set_library(1, "S-1-5-32-544"),
                principal_set_library(2, "S-1-5-32-545"),
            ],
        ),
        "library_version_conflict",
        |_| true,
    );
    let mut second = profiled_by_set(51, json!(2));
    second["document"]["policy"]["location_profiles"][0]["name"] = json!("office");
    second["document"]["rule_sets"][0]["rules"][0]["scope"] =
        json!({"network": {"include": [{"location_profile": "office"}]}});
    assert_err_code(
        &snapshot(
            two,
            vec![profiled_by_set(50, json!(1)), second],
            vec![
                network_set_library(1, "10.0.0.0/8"),
                network_set_library(2, "172.16.0.0/12"),
            ],
        ),
        "library_version_conflict",
        |p| p.contains("location_profiles"),
    );
}

// --- Unknown policy, limits & governance ---------------------------------

fn stage_six_reason(
    v: &crate::validate::ValidatedPolicy,
    session: Option<SessionType>,
    groups: Option<Vec<String>>,
) -> (ReasonCode, Option<crate::unknown::FallbackReason>) {
    let mut ctx = EvaluationContext::new();
    ctx.session.session_type = session;
    ctx.user.groups = groups;
    let (facts, vars) = (ObjectFacts::new().with_origin([]), PathVariables::new());
    let d = Evaluator::new(v).unwrap().evaluate(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &facts,
            variables: &vars,
            context: &ctx,
        },
        TraceId([1; 16]),
    );
    (d.reason_code(), d.unknown().and_then(|u| u.fallback))
}

fn single_policy_effective(extra: Value) -> Option<EffectivePolicy> {
    let snap = snap_p(
        nodes_with(&[(11, asgn(&[(50, 0)]))]),
        vec![p_ext(50, extra)],
    );
    HierarchyDocument::from_json(&snap.to_string())
        .ok()?
        .validate()
        .ok()?
        .effective_policy_as(node_id(20), &Membership::default())
        .ok()
}

#[test]
fn unknown_policy_merging_and_scopes() {
    let e = eff20(
        nodes_with(&[(1, asgn(&[(50, 0)])), (20, asgn(&[(52, 0)]))]),
        vec![
            p_ext(
                50,
                json!({"unknown": {"default": "detect", "by_location": {"temp": "block"}}}),
            ),
            p_ext(
                52,
                json!({"unknown": {"default": "detect", "by_location": {"temp": "allow", "network": "block"}}}),
            ),
        ],
    );
    let u = &doc_of(&e).policy.unknown;
    assert_eq!(
        (
            u.default,
            u.by_location.get(&LocationClass::Temp),
            u.by_location.get(&LocationClass::Network)
        ),
        (Level::Detect, Some(&Level::Block), Some(&Level::Block))
    );
    assert!(
        doc_of(&eff20(base_nodes(), vec![]))
            .policy
            .unknown
            .is_default()
    );

    let prof = |n: u32| {
        p_ext(
            n,
            json!({"unknown": {"default": "detect", "restrict_profile": id(n + 30)}}),
        )
    };
    assert_eq!(
        doc_of(&eff20(
            nodes_with(&[(20, asgn(&[(50, 0), (51, 1)]))]),
            vec![prof(50), prof(51)]
        ))
        .policy
        .unknown
        .restrict_profile
        .unwrap()
        .to_string(),
        id(80)
    );

    let console = json!({"sessions": {"types": ["console"]}});
    let e = single_policy_effective(
        json!({"scope": console.clone(), "unknown": {"default": "detect"}}),
    )
    .unwrap();
    let v = e.policy().unwrap();
    let u = &v.document().policy.unknown;
    assert!(
        u.scopes.is_empty()
            && u.scope_limits.len() == 1
            && u.scope_limits[0].all_of[0].sessions.is_some()
            && u.scope_limits[0].any_of.is_empty()
    );
    assert_eq!(
        (
            stage_six_reason(v, Some(SessionType::Console), None).0,
            stage_six_reason(v, Some(SessionType::Batch), None).0
        ),
        (ReasonCode::UnknownDetected, ReasonCode::ImplicitDenyUnknown)
    );

    let e = eff20(
        nodes_with(&[(11, asgn(&[(50, 0)])), (20, asgn(&[(51, 0)]))]),
        vec![
            p_ext(
                50,
                json!({"scope": console.clone(), "unknown": {"default": "detect"}}),
            ),
            p_ext(51, json!({"unknown": {"default": "detect"}})),
        ],
    );
    assert!(
        doc_of(&e).policy.unknown.scopes.is_empty()
            && doc_of(&e).policy.unknown.scope_limits.is_empty()
    );

    let e = single_policy_effective(
        json!({"unknown": {"default": "allow", "scopes": [console.clone()]}}),
    )
    .unwrap();
    assert_eq!(
        (
            stage_six_reason(e.policy().unwrap(), Some(SessionType::Console), None).0,
            stage_six_reason(e.policy().unwrap(), Some(SessionType::Batch), None).0
        ),
        (ReasonCode::UnknownAllowed, ReasonCode::ImplicitDenyUnknown)
    );
    let e = single_policy_effective(json!({"scope": {"sessions": {"types": ["console", "rdp"]}}, "unknown": {"default": "allow", "scopes": [console]}})).unwrap();
    assert_eq!(
        (
            stage_six_reason(e.policy().unwrap(), Some(SessionType::Console), None).0,
            stage_six_reason(e.policy().unwrap(), Some(SessionType::Rdp), None).0
        ),
        (ReasonCode::UnknownAllowed, ReasonCode::ImplicitDenyUnknown)
    );
}

fn limited_policy(n: u32, per: usize) -> Value {
    let scopes: Vec<Value> = (0..per).map(|k| json!({"devices": {"include": [{"device_id": format!("01936b2e-0000-7b3d-9f21-{:012x}", (n as usize) * 100_000 + k)}]}})).collect();
    p_ext(
        n,
        json!({"scope": {"sessions": {"types": ["console"]}}, "unknown": {"default": "detect", "scopes": scopes}}),
    )
}

fn capped_snapshot(policies: u32, per: usize, dynamic: u32) -> Value {
    let slots = |base: u32, count: u32| (0..count).map(|k| (base + k, k)).collect::<Vec<_>>();
    let mut nodes = nodes_with(&[(11, asgn(&slots(1000, policies)))]);
    let mut docs: Vec<Value> = (0..policies)
        .map(|k| limited_policy(1000 + k, per))
        .collect();
    if dynamic > 0 {
        nodes.push(node(
            30,
            "dynamic_group",
            Some(2),
            asgn(&slots(5000, dynamic)),
        ));
        docs.extend((0..dynamic).map(|k| limited_policy(5000 + k, per)));
    }
    snap_p(nodes, docs)
}

fn push_extra_scope(snap: &mut Value, dev_id: &str) {
    snap["policies"].as_array_mut().unwrap().last_mut().unwrap()["document"]["policy"]["unknown"]["scopes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"devices": {"include": [{"device_id": dev_id}]}}));
}

#[test]
fn unknown_scope_value_limits_and_governance() {
    use crate::hierarchy::limits::{MAX_ASSIGNMENTS_PER_NODE, MAX_UNKNOWN_SCOPE_VALUES};
    use crate::scope::limits::MAX_SCOPE_ENTRIES;

    let per = 999;
    let policies = u32::try_from(MAX_UNKNOWN_SCOPE_VALUES / (per + 1)).unwrap();
    assert_eq!((policies as usize) * (per + 1), MAX_UNKNOWN_SCOPE_VALUES);
    let e = within_secs(60, || {
        effective(&validated(&capped_snapshot(policies, per, 0)), 20)
    });
    let u = &doc_of(&e).policy.unknown;
    assert_eq!(
        (
            u.scope_limits.len(),
            u.scope_limits.iter().map(ScopeLimit::size).sum::<usize>()
        ),
        (policies as usize, MAX_UNKNOWN_SCOPE_VALUES)
    );

    let mut over = capped_snapshot(policies, per, 0);
    push_extra_scope(&mut over, "01936b2e-0000-7b3d-9f21-ffffffffffff");
    assert_has_err(&over, "too_many", "/nodes/4/assignments");
    let msg = raw_errors(&over)
        .into_iter()
        .find(|e| e.code == HierarchyCode::TooMany)
        .unwrap()
        .message;
    assert!(
        msg.contains(&format!("up to {}", MAX_UNKNOWN_SCOPE_VALUES + 1))
            && msg.contains("upper bound")
            && msg.contains(&MAX_UNKNOWN_SCOPE_VALUES.to_string()),
        "{msg}"
    );
    assert!(
        msg.contains("Largest: policy `Policy 1019` on `Node 11` (1001)"),
        "{msg}"
    );

    let half = u32::try_from(MAX_UNKNOWN_SCOPE_VALUES / (per + 1) / 2).unwrap();
    validated(&capped_snapshot(half, per, half));
    let mut dyn_over = capped_snapshot(half, per, half);
    push_extra_scope(&mut dyn_over, "01936b2e-0000-7b3d-9f21-fffffffffffe");
    let msg = raw_errors(&dyn_over)
        .into_iter()
        .find(|e| e.code == HierarchyCode::TooMany)
        .unwrap()
        .message;
    assert!(msg.contains("dynamic group: policy"), "{msg}");

    let max_p = u32::try_from(MAX_ASSIGNMENTS_PER_NODE).unwrap();
    assert!((max_p as usize) * 2 * (MAX_SCOPE_ENTRIES + 1) > MAX_UNKNOWN_SCOPE_VALUES);
    within_secs(60, || {
        assert_err_code(
            &capped_snapshot(max_p, MAX_SCOPE_ENTRIES, max_p),
            "too_many",
            |_| true,
        )
    });

    // Governance merging & F4/F5 preset floor.
    let two = nodes_with(&[(1, asgn(&[(50, 0)])), (20, asgn(&[(52, 0)]))]);
    let e = eff20(
        two.clone(),
        vec![
            p_ext(50, json!({"unknown": {"preset": "e8_ml2"}})),
            p_ext(
                52,
                json!({"governance": {"require_justification": false, "severity": {"weak_identity": "error"}}}),
            ),
        ],
    );
    let doc = doc_of(&e);
    assert!(crate::validate::governance_mode(doc));
    assert_eq!(
        (
            doc.policy.governance.require_justification,
            doc.policy.governance.severity.get("weak_identity")
        ),
        (Some(true), Some(&FindingSeverity::Error))
    );

    let e = eff20(
        two,
        vec![
            p_ext(
                50,
                json!({"governance": {"require_justification": true, "stale_after_days": 60, "severity": {"weak_identity": "error"}}}),
            ),
            p_ext(
                52,
                json!({"governance": {"require_justification": false, "stale_after_days": 120, "severity": {"weak_identity": "warning"}}}),
            ),
        ],
    );
    let g = &doc_of(&e).policy.governance;
    assert_eq!(
        (
            g.require_justification,
            g.stale_after_days,
            g.severity.get("weak_identity")
        ),
        (Some(true), 60, Some(&FindingSeverity::Error))
    );
}

// --- Properties ----------------------------------------------------------

#[derive(Clone, Debug)]
struct Random {
    parents: Vec<usize>,
    assignments: Vec<(usize, u8, u8)>,
    modes: Vec<Option<u8>>,
    locks: Vec<bool>,
    suppress: Vec<(usize, u8)>,
    device_group: usize,
    seed: u64,
}

const MODES: [&str; 4] = ["monitor", "audit", "learning", "enforce"];
const SUPPRESSIBLE: [u32; 4] = [2000, 2001, 2002, 2005];

fn random() -> impl Strategy<Value = Random> {
    (1usize..7).prop_flat_map(|groups| {
        (
            proptest::collection::vec(any::<prop::sample::Index>(), groups),
            proptest::collection::vec((0..groups, 0u8..4, 0u8..4), 1..10),
            proptest::collection::vec(proptest::option::of(0u8..4), groups),
            proptest::collection::vec(any::<bool>(), groups),
            proptest::collection::vec((0..groups, 0u8..4), 1..8),
            0..groups,
            any::<u64>(),
        )
            .prop_map(
                move |(p, assignments, modes, locks, suppress, device_group, seed)| Random {
                    parents: p
                        .iter()
                        .enumerate()
                        .map(|(i, ix)| ix.index(i + 1))
                        .collect(),
                    assignments,
                    modes,
                    locks,
                    suppress,
                    device_group,
                    seed,
                },
            )
    })
}

fn policy_of(kind: u8, n: u32, mode: u8) -> Value {
    let m = MODES[usize::from(mode)];
    match kind {
        0 => policy(n, m, vec![deny_set(1000, true, 2000, 'a')]),
        1 => policy(n, m, vec![deny_set(1001, false, 2001, 'b')]),
        2 => policy(
            n,
            m,
            vec![set(
                1002,
                "allowlist",
                false,
                vec![
                    rule(2002, "allow", 'a'),
                    rule(2003, "allow", 'b'),
                    rule(2004, "allow", 'c'),
                ],
            )],
        ),
        _ => policy(
            n,
            m,
            vec![with_field(
                deny_set(1003, false, 2005, 'c'),
                "allow_child_suppress",
                json!(true),
            )],
        ),
    }
}

fn build(r: &Random, shuffle: bool) -> Value {
    let mut nodes = vec![
        node(1, "global", None, json!({})),
        node(2, "tenant", Some(1), json!({})),
        node(3, "group", Some(2), json!({"builtin": "unassigned"})),
    ];
    let group = |i: usize| 10 + u32::try_from(i).unwrap();
    let mut assignments: Vec<Vec<(u32, u32)>> = vec![Vec::new(); r.parents.len()];
    let mut policies = Vec::new();
    for (k, (g, kind, mode)) in r.assignments.iter().enumerate() {
        let n = 500 + u32::try_from(k).unwrap();
        assignments[*g].push((n, u32::try_from(k).unwrap()));
        policies.push(policy_of(*kind, n, *mode));
    }
    for (i, parent) in r.parents.iter().enumerate() {
        let mut extra = asgn(&assignments[i]);
        if let Some(m) = r.modes[i] {
            extra["mode"] = json!(MODES[usize::from(m)]);
        }
        if r.locks[i] {
            extra["lock_mode"] = json!(true);
        }
        nodes.push(node(
            group(i),
            "group",
            Some(if *parent == 0 { 2 } else { group(parent - 1) }),
            extra,
        ));
    }
    nodes.push(node(9000, "device", Some(group(r.device_group)), json!({})));
    let mut snap = snap_p(nodes, policies);
    if shuffle {
        let mut seed = r.seed;
        for key in ["nodes", "policies"] {
            let list = snap[key].as_array_mut().unwrap();
            for i in (1..list.len()).rev() {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let j = usize::try_from((seed >> 33) % (i as u64 + 1)).unwrap();
                list.swap(i, j);
            }
        }
    }
    snap
}

fn with_suppressions(mut snap: Value, r: &Random) -> Value {
    for (g, which) in &r.suppress {
        let target = json!(id(10 + u32::try_from(*g).unwrap()));
        for n in snap["nodes"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|n| n["id"] == target)
        {
            let list = n
                .as_object_mut()
                .unwrap()
                .entry("suppress_inherited")
                .or_insert(json!([]))
                .as_array_mut()
                .unwrap();
            let rid = json!(id(SUPPRESSIBLE[usize::from(*which)]));
            if !list.contains(&rid) {
                list.push(rid);
            }
        }
    }
    snap
}

fn prune(mut snap: Value) -> (Value, Vec<(String, String)>) {
    let mut refused = Vec::new();
    for _ in 0..64 {
        let Err(found) = HierarchyDocument::from_json(&snap.to_string())
            .unwrap()
            .validate()
        else {
            break;
        };
        let mut removed = false;
        for wanted in ["suppress_unknown_rule", "suppress_not_allowed"] {
            for e in found.iter().filter(|e| e.code.to_string() == wanted) {
                let Some(at) = e.path.strip_prefix("/nodes/") else {
                    continue;
                };
                let parts: Vec<&str> = at.split('/').collect();
                let [n, "suppress_inherited", k] = parts.as_slice() else {
                    continue;
                };
                let (n, k): (usize, usize) = (n.parse().unwrap(), k.parse().unwrap());
                let list = snap["nodes"][n]["suppress_inherited"]
                    .as_array_mut()
                    .unwrap();
                if k < list.len() && !list[k].is_null() {
                    if wanted == "suppress_not_allowed" {
                        refused.push((wanted.to_owned(), list[k].as_str().unwrap().to_owned()));
                    }
                    list[k] = Value::Null;
                    removed = true;
                }
            }
            if removed {
                break;
            }
        }
        for n in snap["nodes"].as_array_mut().unwrap() {
            if let Some(list) = n
                .get_mut("suppress_inherited")
                .and_then(Value::as_array_mut)
            {
                list.retain(|v| !v.is_null());
            }
        }
        if !removed {
            break;
        }
    }
    (snap, refused)
}

fn floor_of(h: &ValidatedHierarchy) -> Option<Mode> {
    h.effective_policy_as(node_id(9000), &Membership::default())
        .ok()?
        .mode()?
        .floor
        .map(|(m, _)| m)
}

fn arb_unknown_scope() -> impl Strategy<Value = Value> {
    (prop::option::of(prop::sample::subsequence(SessionType::ALL.to_vec(), 1..3)), prop::option::of(any::<bool>()), any::<bool>(), any::<bool>())
        .prop_filter_map("an empty scope", |(sessions, admins, negate, any_of)| {
            let mut s = json!({});
            if let Some(types) = &sessions { s["sessions"] = json!({"types": types}); }
            if let Some(inc) = admins { s["principals"] = json!({ if inc { "include" } else { "exclude" }: [{"well_known": "administrators"}] }); }
            if s.as_object().unwrap().is_empty() { return None; }
            if negate { s["negate"] = json!(true); }
            if any_of { s["combine"] = json!("any"); }
            Some(s)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn the_content_hash_is_independent_of_input_order(r in random()) {
        let a = HierarchyDocument::from_json(&build(&r, false).to_string()).unwrap().validate();
        let b = HierarchyDocument::from_json(&build(&r, true).to_string()).unwrap().validate();
        match (a, b) {
            (Ok(a), Ok(b)) => match (a.effective_policy_as(node_id(9000), &Membership::default()), b.effective_policy_as(node_id(9000), &Membership::default())) {
                (Ok(ea), Ok(eb)) => { prop_assert_eq!(ea.content_hash(), eb.content_hash()); prop_assert_eq!(ea.canonical_json(), eb.canonical_json()); }
                (Err(x), Err(y)) => prop_assert_eq!(x.len(), y.len()),
                _ => prop_assert!(false, "one order failed and the other did not"),
            },
            (Err(x), Err(y)) => prop_assert_eq!(x.len(), y.len()),
            _ => prop_assert!(false, "one order failed and the other did not"),
        }
    }

    #[test]
    fn a_child_can_never_remove_an_inherited_mandatory_deny(r in random()) {
        let (snap, refused) = prune(with_suppressions(build(&r, false), &r));
        for (code, rule) in &refused {
            prop_assert_eq!(code.as_str(), "suppress_not_allowed");
            prop_assert!(*rule == id(2000) || *rule == id(2001), "unexpected refusal: {}", rule);
        }
        let h = HierarchyDocument::from_json(&snap.to_string()).unwrap().validate();
        prop_assert!(h.is_ok(), "{:#?}", h.as_ref().err());
        let e = h.unwrap().effective_policy_as(node_id(9000), &Membership::default()).unwrap();
        for p in e.rules().values() {
            if let RuleStatus::Suppressed { .. } = p.status { prop_assert!(p.rule_id == rule_id(2002) || p.rule_id == rule_id(2005)); }
        }
        if let Some(p) = e.rule(rule_id(2000)) { prop_assert_eq!(p.status, RuleStatus::Active); prop_assert_eq!(decide(&e, 'a'), Outcome::Blocked); }
        if let Some(p) = e.rule(rule_id(2001)) { let ok = !matches!(p.status, RuleStatus::Suppressed { .. }); prop_assert!(ok); }
    }

    #[test]
    fn a_child_can_never_lower_a_locked_mode(r in random()) {
        let Ok(h) = HierarchyDocument::from_json(&build(&r, false).to_string()).unwrap().validate() else { return Ok(()); };
        let Some(floor) = floor_of(&h) else { return Ok(()); };
        let e = h.effective_policy_as(node_id(9000), &Membership::default()).unwrap();
        let doc = doc_of(&e);
        prop_assert!(strictness(doc.policy.mode) >= strictness(floor));
        for m in doc.policy.mode_options.mode_by_type.values() { prop_assert!(strictness(*m) >= strictness(floor)); }
        for s in &doc.rule_sets { if let Some(m) = s.mode_override { prop_assert!(strictness(m) >= strictness(floor)); } }
        let (mut chain, mut at) = (Vec::new(), Some(node_id(9000)));
        while let Some(n) = at { chain.push(n); at = h.node(n).and_then(|x| x.parent); }
        for n in chain.iter().filter(|n| h.node(**n).is_some_and(|x| x.lock_mode)) {
            prop_assert!(strictness(doc.policy.mode) >= strictness(h.effective_policy_as(*n, &Membership::default()).unwrap().mode().unwrap().mode));
        }
    }

    #[test]
    fn computing_twice_gives_the_same_policy(r in random()) {
        let Ok(h) = HierarchyDocument::from_json(&build(&r, false).to_string()).unwrap().validate() else { return Ok(()); };
        let a = h.effective_policy_as(node_id(9000), &Membership::default()).unwrap();
        let b = h.effective_policy_as(node_id(9000), &Membership::default()).unwrap();
        prop_assert_eq!(a.content_hash(), b.content_hash());
        prop_assert_eq!(doc_of(&a), doc_of(&b));
    }

    #[test]
    fn the_effective_policy_applies_unknown_settings_exactly_where_the_policy_does(
        scope in prop::option::of(arb_unknown_scope()),
        scopes in prop::collection::vec(arb_unknown_scope(), 0..3),
        default in prop::sample::select(vec!["allow", "detect", "block"]),
        contexts in prop::collection::vec((prop::option::of(prop::sample::select(SessionType::ALL.to_vec())), prop::option::of(any::<bool>())), 1..8),
    ) {
        let mut extra = json!({"unknown": {"default": default}});
        if let Some(s) = &scope { extra["scope"] = s.clone(); }
        if !scopes.is_empty() { extra["unknown"]["scopes"] = json!(scopes); }
        let mut doc = json!({"schema_version": "1.0.0", "policy": {"id": id(50), "name": "Policy 50", "revision": 1, "mode": "enforce"}});
        for (k, v) in extra.as_object().unwrap() { doc["policy"][k] = v.clone(); }
        let Ok(direct) = PolicyDocument::from_json(&doc.to_string()).unwrap().validate() else { return Ok(()); };
        let Some(e) = single_policy_effective(extra) else { return Ok(()); };
        let eff = e.policy().unwrap();
        for (session, admin) in contexts {
            let groups = admin.map(|a| if a { vec!["S-1-5-21-1-2-3-513".to_owned(), "S-1-5-32-544".to_owned()] } else { vec!["S-1-5-21-1-2-3-513".to_owned()] });
            prop_assert_eq!(stage_six_reason(eff, session, groups.clone()), stage_six_reason(&direct, session, groups), "session {:?} admin {:?}", session, admin);
        }
    }
}
