//! Validation of the precedence model's inputs (#35).

use serde_json::{Value, json};

use crate::model::PolicyDocument;
use crate::validate::{ErrorCode, Severity, ValidationError};

fn doc(model: &str, options: Value, custom: &[Value], curated: &[Value]) -> PolicyDocument {
    let rules = |rs: &[Value], base: usize| -> Vec<Value> {
        rs.iter().enumerate().map(|(i, extra)| {
            let mut r = json!({
                "id": format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d{:04x}", base + i), "name": "Rule",
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                "action": {"type": "allow"}
            });
            for (k, v) in extra.as_object().unwrap() { r[k] = v.clone(); }
            r
        }).collect()
    };
    PolicyDocument::from_json(&json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Precedence", "revision": 1, "mode": "enforce",
            "precedence_model": model, "precedence_options": options,
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70"]
        },
        "rule_sets": [
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "name": "Custom", "kind": "mixed", "rules": rules(custom, 0x1000)},
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70", "name": "Curated", "kind": "mixed", "read_only": true, "rules": rules(curated, 0x2000)}
        ]
    }).to_string()).unwrap()
}

fn findings(d: PolicyDocument) -> Vec<(ErrorCode, String)> {
    let all: Vec<ValidationError> = match d.validate() {
        Ok(v) => v.warnings().to_vec(),
        Err(e) => e,
    };
    all.into_iter()
        .filter(|e| e.code != ErrorCode::CatchAllMissing)
        .map(|e| (e.code, e.path))
        .collect()
}

fn at(code: ErrorCode, path: &str) -> (ErrorCode, String) {
    (code, path.to_owned())
}

#[test]
fn order_priority_and_precedence_option_validation() {
    assert_eq!(
        findings(doc(
            "first_match",
            json!({}),
            &[
                json!({}),
                json!({"order": 100_001}),
                json!({"action": {"type": "audit"}}),
                json!({"action": {"type": "defer"}})
            ],
            &[]
        )),
        [at(ErrorCode::OrderRequired, "/rule_sets/0/rules/0/action")]
    );
    let custom =
        [0, 99, 100, 100_000, 100_001, 999_989, 999_990, 1_000_000].map(|o| json!({"order": o}));
    assert_eq!(
        findings(doc("first_match", json!({}), &custom, &[])),
        [0, 1, 2, 3, 6, 7].map(|i| at(
            ErrorCode::OrderReserved,
            &format!("/rule_sets/0/rules/{i}/order")
        ))
    );
    assert_eq!(
        findings(doc(
            "first_match",
            json!({}),
            &[
                json!({"action": {"type": "defer"}, "order": 50}),
                json!({"action": {"type": "audit"}, "order": 999_995}),
                json!({"action": {"type": "defer"}, "order": 100_002})
            ],
            &[]
        )),
        [
            at(ErrorCode::OrderReserved, "/rule_sets/0/rules/0/order"),
            at(ErrorCode::OrderReserved, "/rule_sets/0/rules/1/order")
        ]
    );
    assert!(
        findings(doc("first_match", json!({}), &[], &custom)).is_empty()
            && findings(doc("deny_wins", json!({}), &custom, &[])).is_empty()
    );

    assert_eq!(
        crate::schema::generate()["$defs"]["Rule"]["properties"]["order"]["maximum"],
        1_000_000
    );
    for model in ["deny_wins", "first_match"] {
        assert_eq!(
            findings(doc(
                model,
                json!({}),
                &[json!({"order": 1_000_001})],
                &[json!({"order": 1_000_001})]
            )),
            [
                at(ErrorCode::OrderOutOfRange, "/rule_sets/0/rules/0/order"),
                at(ErrorCode::OrderOutOfRange, "/rule_sets/1/rules/0/order")
            ]
        );
    }
    let mut unref = doc("first_match", json!({}), &[json!({})], &[]);
    unref.policy.rule_sets.remove(0);
    assert!(findings(unref).is_empty());

    // Priority required, duplicate warning, and mandatory exemption.
    assert_eq!(
        findings(doc(
            "priority",
            json!({}),
            &[
                json!({}),
                json!({"priority": 5}),
                json!({"priority": 5}),
                json!({"priority": 5, "action": {"type": "deny"}}),
                json!({"priority": 6, "action": {"type": "deny"}})
            ],
            &[]
        )),
        [
            at(ErrorCode::PriorityRequired, "/rule_sets/0/rules/0/action"),
            at(
                ErrorCode::DuplicatePriority,
                "/rule_sets/0/rules/3/priority"
            )
        ]
    );
    assert_eq!(ErrorCode::DuplicatePriority.severity(), Severity::Warning);
    let mut warn_only = doc(
        "priority",
        json!({}),
        &[
            json!({"priority": 5}),
            json!({"priority": 5, "action": {"type": "deny"}}),
        ],
        &[],
    );
    let v = warn_only.clone().validate().unwrap();
    assert!(v.warnings().len() == 1 && v.warnings()[0].message.contains("/rule_sets/0/rules/0"));
    warn_only.rule_sets[0].kind = crate::model::RuleSetKind::Blocklist;
    warn_only.rule_sets[0].mandatory = true;
    warn_only.rule_sets[0].rules[0].action = crate::model::Action::deny();
    warn_only.rule_sets[0].rules[0].priority = None;
    assert!(findings(warn_only).is_empty());

    // Unused options warn; defaults never warn; valid per-model options pass; strict JSON round-trip.
    assert_eq!(
        findings(doc(
            "deny_wins",
            json!({"allow_tiebreak": "most_permissive", "granularity_tiebreak": true, "curated_first": false, "same_tier_tiebreak": "allow", "priority_direction": "higher_wins"}),
            &[],
            &[]
        )),
        [
            "granularity_tiebreak",
            "curated_first",
            "same_tier_tiebreak",
            "priority_direction"
        ]
        .map(|k| at(
            ErrorCode::PrecedenceOptionUnused,
            &format!("/policy/precedence_options/{k}")
        ))
    );
    assert!(
        findings(doc(
            "priority",
            json!({"curated_first": true, "allow_tiebreak": "most_restrictive"}),
            &[],
            &[]
        ))
        .is_empty()
    );
    for (m, opt) in [
        ("allow_wins", json!({"granularity_tiebreak": true})),
        ("first_match", json!({"curated_first": false})),
        ("specificity", json!({"same_tier_tiebreak": "allow"})),
        ("priority", json!({"priority_direction": "higher_wins"})),
        ("specificity", json!({"allow_tiebreak": "most_permissive"})),
    ] {
        assert!(
            !findings(doc(m, opt, &[], &[]))
                .iter()
                .any(|(c, _)| *c == ErrorCode::PrecedenceOptionUnused)
        );
    }
    let mut v = serde_json::to_value(doc("deny_wins", json!({}), &[], &[])).unwrap();
    v["policy"]["precedence_options"] = json!({"surprise": 1});
    assert!(PolicyDocument::from_json(&v.to_string()).is_err());
    assert!(serde_json::to_value(doc("deny_wins", json!({"curated_first": true}), &[], &[])).unwrap()["policy"].get("precedence_options").is_none());
    assert_eq!(
        serde_json::to_value(doc(
            "first_match",
            json!({"curated_first": false}),
            &[],
            &[]
        ))
        .unwrap()["policy"]["precedence_options"],
        json!({"curated_first": false})
    );
}
