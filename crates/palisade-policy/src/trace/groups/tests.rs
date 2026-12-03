//! Group provenance in traces and the effective view (#41, #37).
//! Snapshots live in `tests/snapshots/trace/` (`PALISADE_BLESS=1 cargo test -p palisade-policy trace::`).

use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::decision::TraceId;
use crate::evaluate::Subject;
use crate::facts::{ObjectFacts, PathVariables};
use crate::hierarchy::tests::{base_nodes, id, node, policy, rule, set, snapshot, validated};
use crate::hierarchy::{Membership, ValidatedHierarchy};
use crate::mode::DeviceState;
use crate::model::{Field, ObjectType};
use crate::trace::effective::{effective_view, effective_view_with_groups};
use crate::trace::{ObjectExtras, Redactor, Trace, TraceLevel, TraceOptions, Tracer};

const TRACE: TraceId = TraceId([0x37; 16]);

fn node_id(n: u32) -> NodeId {
    NodeId(id(n).parse().unwrap())
}
fn assign(p: u32) -> Value {
    json!([{"policy": id(p), "slot_order": 0}])
}
fn kinds(steps: &[InheritanceStep]) -> Vec<(&'static str, Option<&'static str>)> {
    steps.iter().map(|s| (s.node, s.outcome)).collect()
}

fn set_node(nodes: &mut [Value], n: u32, extra: Value) {
    let target = json!(id(n));
    for v in nodes.iter_mut().filter(|v| v["id"] == target) {
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
    }
}

fn hierarchy() -> ValidatedHierarchy {
    let mut nodes = base_nodes();
    set_node(
        &mut nodes,
        1,
        json!({"name": "Global", "assignments": assign(50)}),
    );
    set_node(
        &mut nodes,
        10,
        json!({"name": "Finance", "assignments": assign(51), "suppress_inherited": [id(71)]}),
    );
    set_node(
        &mut nodes,
        11,
        json!({"name": "Finance kiosks", "template": id(40)}),
    );
    set_node(&mut nodes, 20, json!({"name": "KIOSK-07"}));
    nodes.push(node(
        40,
        "template",
        Some(2),
        json!({"name": "Kiosk baseline", "assignments": assign(52)}),
    ));
    validated(&snapshot(
        nodes,
        vec![
            policy(
                50,
                "enforce",
                vec![set(
                    60,
                    "allowlist",
                    false,
                    vec![rule(70, "allow", 'a'), rule(71, "allow", 'b')],
                )],
            ),
            policy(
                51,
                "enforce",
                vec![set(61, "blocklist", false, vec![rule(72, "deny", 'c')])],
            ),
            policy(
                52,
                "enforce",
                vec![set(62, "allowlist", false, vec![rule(73, "allow", 'e')])],
            ),
        ],
        vec![],
    ))
}

fn device(h: &ValidatedHierarchy) -> EffectivePolicy {
    h.effective_policy_as(node_id(20), &Membership::default())
        .unwrap_or_else(|e| panic!("{e:#?}"))
}

fn run_trace(
    e: &EffectivePolicy,
    h: &ValidatedHierarchy,
    hash: char,
    options: &TraceOptions,
    with_groups: bool,
) -> Trace {
    let policy = e.policy().unwrap();
    let facts = ObjectFacts::new().with(
        Field::HashSha256,
        std::iter::repeat_n(hash, 64).collect::<String>(),
    );
    let (vars, context) = (
        PathVariables::new(),
        crate::context::EvaluationContext::default(),
    );
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: &facts,
        variables: &vars,
        context: &context,
    };
    let mut tracer = Tracer::new(policy).unwrap();
    if with_groups {
        tracer = tracer.with_groups(GroupProvenance::new(e, h));
    }
    tracer.trace(
        &subject,
        &ObjectExtras::default(),
        &DeviceState::of(&policy.document().policy),
        TRACE,
        options,
    )
}

fn snapshot_json(name: &str, value: &impl serde::Serialize) {
    let text = format!("{}\n", serde_json::to_string_pretty(value).unwrap());
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/trace")
        .join(format!("{name}.json"));
    if std::env::var_os("PALISADE_BLESS").is_some() {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == text,
        "{} differs:\n{text}\nRegenerate with PALISADE_BLESS=1 cargo test -p palisade-policy trace::",
        path.display()
    );
}

#[test]
fn trace_provenance_effective_view_and_via() {
    let h = hierarchy();
    let e = device(&h);
    let std_opts = TraceOptions::at(TraceLevel::Standard);

    let t = run_trace(&e, &h, 'c', &std_opts, true);
    assert_eq!(
        t.decision.as_ref().unwrap().outcome(),
        crate::decision::Outcome::Blocked
    );
    assert_eq!(
        kinds(&t.inheritance),
        [
            ("group", Some("contributed")),
            ("policy", None),
            ("rule_set", None),
            ("rule", None)
        ]
    );
    let fin = &t.inheritance[0];
    assert_eq!(
        (fin.id.as_str(), fin.name.as_str(), fin.via.as_deref()),
        (
            id(10).as_str(),
            "Finance",
            Some(format!("policy {} (slot 0)", id(51)).as_str())
        )
    );
    snapshot_json("inheritance-groups", &t.inheritance);

    let tpl = &run_trace(&e, &h, 'e', &std_opts, true).inheritance[0];
    assert_eq!(
        (tpl.node, tpl.name.as_str(), tpl.template_for.as_deref()),
        ("template", "Kiosk baseline", Some(id(11).as_str()))
    );

    let g = GroupProvenance::new(&e, &h);
    let p71 = e
        .rule(crate::model::RuleId(id(71).parse().unwrap()))
        .unwrap();
    let steps = g.steps(p71.rule_set_id, p71.rule_id, &Privacy::DEFAULT);
    assert_eq!(
        (kinds(&steps), steps[1].name.as_str()),
        (
            vec![
                ("global", Some("contributed")),
                ("group", Some("suppressed"))
            ],
            "Finance"
        )
    );

    for (pat, want) in [("Finance", "[redacted]"), ("ance$", "Fin[redacted]")] {
        let opts = TraceOptions {
            privacy: Privacy {
                redactor: Redactor::new(&[pat]).unwrap(),
                ..Privacy::DEFAULT
            },
            ..TraceOptions::at(TraceLevel::Standard)
        };
        let tr = run_trace(&e, &h, 'c', &opts, true);
        assert_eq!(
            (
                tr.inheritance[0].name.as_str(),
                tr.inheritance[0].id.as_str()
            ),
            (want, id(10).as_str())
        );
    }
    assert!(
        run_trace(&e, &h, 'c', &TraceOptions::at(TraceLevel::Minimal), true)
            .inheritance
            .is_empty()
    );
    assert_eq!(
        kinds(&run_trace(&e, &h, 'c', &std_opts, false).inheritance),
        [("policy", None), ("rule_set", None), ("rule", None)]
    );

    let s = set(60, "allowlist", false, vec![rule(70, "allow", 'a')]);
    let mut nodes = base_nodes();
    set_node(&mut nodes, 1, json!({"assignments": assign(50)}));
    set_node(&mut nodes, 10, json!({"suppress_inherited": [id(70)]}));
    set_node(&mut nodes, 20, json!({"assignments": assign(51)}));
    let h2 = validated(&snapshot(
        nodes,
        vec![
            policy(50, "enforce", vec![s.clone()]),
            policy(51, "enforce", vec![s]),
        ],
        vec![],
    ));
    let e2 = device(&h2);
    assert_eq!(
        kinds(&run_trace(&e2, &h2, 'a', &std_opts, true).inheritance)[..3],
        [
            ("global", Some("contributed")),
            ("device", Some("contributed")),
            ("group", Some("suppression_overridden"))
        ]
    );

    // Effective view with and without groups, unknown nodes/rules, and `via` descriptions.
    let policy = e.policy().unwrap();
    let state = DeviceState::of(&policy.document().policy);
    let v = effective_view_with_groups(policy, &state, None, &g, &Privacy::DEFAULT);
    let by_rule = |n| {
        v.rules
            .iter()
            .find(|r| r.rule.rule_id.to_string() == id(n))
            .unwrap()
    };
    assert_eq!(
        (
            by_rule(70).provenance[0].node,
            by_rule(72).provenance[0].name.as_str(),
            by_rule(73).provenance[0].node
        ),
        ("global", "Finance", "template")
    );
    let sup = by_rule(71);
    assert!(
        !sup.active
            && sup.inactive_reason == Some("suppressed")
            && sup
                .provenance
                .iter()
                .any(|s| s.outcome == Some("suppressed") && s.name == "Finance")
    );
    for r in &v.rules {
        assert_eq!(
            r.provenance
                .iter()
                .rev()
                .take(2)
                .map(|s| s.node)
                .collect::<Vec<_>>(),
            ["rule_set", "policy"]
        );
    }
    let plain = effective_view(policy, &state, None);
    assert!(
        plain.rules.iter().all(|r| r.provenance.len() == 2)
            && plain
                .rules
                .iter()
                .any(|r| r.inactive_reason == Some("disabled"))
            && plain.rules.len() == v.rules.len()
    );
    snapshot_json("effective-view-groups", &v);

    let empty = validated(&snapshot(base_nodes(), vec![], vec![]));
    let g_empty = GroupProvenance::new(&e, &empty);
    let p73 = e
        .rule(crate::model::RuleId(id(73).parse().unwrap()))
        .unwrap();
    let steps = g_empty.steps(p73.rule_set_id, p73.rule_id, &Privacy::DEFAULT);
    assert_eq!(
        (steps[0].node, steps[0].name.as_str()),
        ("node", id(40).as_str())
    );
    assert!(
        g_empty
            .steps(
                crate::model::RuleSetId(id(999).parse().unwrap()),
                crate::model::RuleId(id(998).parse().unwrap()),
                &Privacy::DEFAULT
            )
            .is_empty()
    );

    let lib = crate::library::LibraryId(id(5).parse().unwrap());
    let c = |via| Contribution {
        node: node_id(1),
        template_for: None,
        via,
    };
    assert_eq!(
        super::via(&c(Via::Library {
            library: lib,
            version: 3
        })),
        format!("library {} v3", id(5))
    );
    assert_eq!(
        super::via(&c(Via::Category {
            category: "Security".to_owned(),
            library: lib,
            version: 2
        })),
        format!("category Security: library {} v2", id(5))
    );
    assert_eq!(super::via(&c(Via::Node)), "node settings");
}
