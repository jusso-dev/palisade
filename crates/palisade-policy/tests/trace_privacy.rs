//! Trace redactor covers the policy's own expected values as well as facts (#41, #18).

#![allow(clippy::unwrap_used)]

use palisade_core::path::VolumeMap;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::{Outcome, TraceId};
use palisade_policy::evaluate::Subject;
use palisade_policy::facts::{ObjectFacts, PathFact, PathVariables};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{Field, ObjectType, PolicyDocument};
use palisade_policy::trace::{
    Catalog, ObjectExtras, Redactor, Trace, TraceLevel, TraceOptions, Tracer, Verbosity, explain,
    render_markdown, render_text,
};
use palisade_policy::unknown::VolumeKind;
use palisade_policy::validate::ValidatedPolicy;

const SENSITIVE: &str = "alice";

fn policy() -> ValidatedPolicy {
    let rule = |n: u32, name: &str, tree: serde_json::Value, action: &str| {
        serde_json::json!({
            "id": format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61"), "display_id": format!("R-{n:06}"),
            "name": name, "object_types": ["executable"], "match": tree, "action": {"type": action},
        })
    };
    let path = |p: &str| serde_json::json!({"criterion": {"field": "path.full", "operator": "equals", "values": [p]}});
    let hash = serde_json::json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}});
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Privacy", "revision": 1, "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Set", "kind": "mixed",
            "rules": [
                rule(1, "Block a user's copy", path(&format!("C:\\Users\\{SENSITIVE}\\tool.exe")), "deny"),
                rule(2, "Pinned build in a profile", serde_json::json!({"all": [hash, path(&format!("C:\\Users\\{SENSITIVE}\\other.exe"))]}), "allow"),
            ],
        }],
    });
    PolicyDocument::from_json(&json.to_string())
        .unwrap()
        .validate()
        .unwrap()
}

fn run_trace(p: &ValidatedPolicy, facts: &ObjectFacts, id: u8, options: &TraceOptions) -> Trace {
    let (vars, context) = (PathVariables::new(), EvaluationContext::default());
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts,
        variables: &vars,
        context: &context,
    };
    Tracer::new(p).unwrap().trace(
        &subject,
        &ObjectExtras::default(),
        &DeviceState::of(&p.document().policy),
        TraceId([id; 16]),
        options,
    )
}

#[test]
fn policy_values_in_a_trace_pass_the_redactor_and_truncate() {
    let p = policy();
    let mut path = PathFact::new(
        &format!("C:\\Users\\{SENSITIVE}\\tool.exe"),
        &VolumeMap::new(),
    );
    (path.user_writable, path.volume) = (Some(false), Some(VolumeKind::Fixed));
    let facts = ObjectFacts::new()
        .with(Field::HashSha256, "a".repeat(64))
        .with_path(path);
    let mut options = TraceOptions::at(TraceLevel::Full);

    let plain = run_trace(&p, &facts, 1, &options);
    assert!(serde_json::to_string(&plain).unwrap().contains(SENSITIVE));

    options.privacy.redactor = Redactor::new(&[r"\\Users\\[^\\]+"]).unwrap();
    let t = run_trace(&p, &facts, 1, &options);
    assert_eq!(t.decision, plain.decision);
    assert_eq!(t.decision.as_ref().unwrap().outcome(), Outcome::Blocked);
    let decisive = &t.decisive.as_ref().unwrap().criteria[0];
    assert_eq!(
        (decisive.expected.as_slice(), decisive.expected_truncated),
        (&["C:[redacted]\\tool.exe".to_owned()][..], false)
    );
    let near = t
        .near_misses
        .iter()
        .find(|n| n.name == "Pinned build in a profile")
        .unwrap();
    assert_eq!(near.failing[0].expected, ["C:[redacted]\\other.exe"]);
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains(SENSITIVE), "{json}");
    let (doc, c) = (explain(&t, Verbosity::Detailed), Catalog::english());
    for out in [render_text(&doc, &c), render_markdown(&doc, &c)] {
        assert!(!out.contains(SENSITIVE), "{out}");
    }

    // Long criterion value is cut after redaction and flagged.
    let mut doc = p.into_document();
    let long = format!("C:\\Users\\{SENSITIVE}\\{}.exe", "x".repeat(300));
    doc.rule_sets[0].rules[0].match_ = serde_json::from_value(serde_json::json!({
        "criterion": {"field": "path.full", "operator": "equals", "values": [long]},
    }))
    .unwrap();
    let p = doc.validate().unwrap();
    let mut std_opts = TraceOptions::at(TraceLevel::Standard);
    std_opts.privacy.redactor = Redactor::new(&[r"\\Users\\[^\\]+"]).unwrap();
    let t = run_trace(
        &p,
        &ObjectFacts::new().with_path(PathFact::new(&long, &VolumeMap::new())),
        2,
        &std_opts,
    );
    let c = &t.decisive.as_ref().unwrap().criteria[0];
    assert!(
        c.expected_truncated
            && c.expected[0].starts_with("C:[redacted]\\xxx")
            && !c.expected[0].contains(SENSITIVE),
        "{:?}",
        c.expected
    );
}
