use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::model::arbitrary;

const EVERY_ACTION: &str = include_str!("../../tests/fixtures/valid/actions-and-effects.json");

fn fixture() -> Value {
    serde_json::from_str(EVERY_ACTION).unwrap()
}
fn rule(doc: &mut Value, s: usize, r: usize) -> &mut Value {
    &mut doc["rule_sets"][s]["rules"][r]
}
fn unknown_criterion(doc: &mut Value, s: usize, r: usize) {
    rule(doc, s, r)["match"] =
        json!({"criterion": {"field": "future.field", "operator": "equals", "values": ["x"]}});
}

#[test]
fn lenient_reading_governance_rules_and_errors() {
    let read = read_json(EVERY_ACTION).unwrap();
    assert_eq!(
        (&read.document, read.ignored.is_empty(), read.from),
        (
            &PolicyDocument::from_json(EVERY_ACTION).unwrap(),
            true,
            crate::schema::CURRENT
        )
    );

    let mut doc = fixture();
    doc["schema_version"] = "1.7.0".into();
    doc["policy"]["metadata"] = json!({"owner": "it", "cost_centre": "42"});
    doc["policy"]["governance"] = json!({"stale_after_days": 30, "auto_close": true});
    doc["rule_sets"][0]["metadata"] = json!({"steward": {"name": "x"}});
    rule(&mut doc, 0, 0)["metadata"] = json!({"risk_rating": "extreme", "ticket_ref": "T-1"});
    let read = read_json(&doc.to_string()).unwrap();
    assert_eq!(
        read.ignored
            .iter()
            .map(|i| {
                assert!(i.kind == IgnoredKind::GovernanceField && !i.reason.is_empty());
                (i.pointer.as_str(), &i.value)
            })
            .collect::<Vec<_>>(),
        [
            ("/policy/metadata/cost_centre", &json!("42")),
            ("/policy/governance/auto_close", &json!(true)),
            ("/rule_sets/0/metadata/steward", &json!({"name": "x"})),
            (
                "/rule_sets/0/rules/0/metadata/risk_rating",
                &json!("extreme")
            )
        ]
    );
    let d = &read.document;
    assert_eq!(
        (
            d.policy.metadata.owner.as_deref(),
            d.policy.governance.stale_after_days,
            d.rule_sets[0].rules[0].metadata.ticket_ref.as_deref(),
            read.from
        ),
        (Some("it"), 30, Some("T-1"), SchemaVersion::new(1, 7, 0))
    );
    let mut orig = PolicyDocument::from_json(EVERY_ACTION).unwrap();
    orig.schema_version = SchemaVersion::new(1, 7, 0);
    assert_eq!(d.decision_relevant(), orig.decision_relevant());

    let mut esc = fixture();
    esc["policy"]["metadata"] = json!({"a/b~c": 1});
    assert_eq!(
        read_json(&esc.to_string()).unwrap().ignored[0].pointer,
        "/policy/metadata/a~1b~0c"
    );
    let v0 = include_str!("../../tests/fixtures/migrate/v0/flags.json");
    let mig = read_json(v0).unwrap();
    assert_eq!(
        (mig.from.major, mig.document),
        (0, crate::migrate::read_json(v0).unwrap().document)
    );

    // Non-deciding unreadable rules are set aside; deciding ones refuse the document.
    let mut doc = fixture();
    for (s, r) in [(1, 1), (4, 0), (5, 0), (5, 1)] {
        unknown_criterion(&mut doc, s, r);
    }
    let read = read_json(&doc.to_string()).unwrap();
    assert_eq!(
        read.ignored
            .iter()
            .map(|i| (i.pointer.as_str(), i.kind))
            .collect::<Vec<_>>(),
        [
            ("/rule_sets/1/rules/1", IgnoredKind::Rule(ActionKind::Audit)),
            (
                "/rule_sets/4/rules/0",
                IgnoredKind::Rule(ActionKind::TrustSource)
            ),
            (
                "/rule_sets/5/rules/0",
                IgnoredKind::Rule(ActionKind::Ignore)
            ),
            ("/rule_sets/5/rules/1", IgnoredKind::Rule(ActionKind::Defer))
        ]
    );
    assert!(
        read.ignored[0].value == *rule(&mut doc, 1, 1)
            && read.ignored[0].reason.contains("future.field")
    );
    assert_eq!(
        read.document
            .rule_sets
            .iter()
            .map(|s| s.rules.len())
            .collect::<Vec<_>>(),
        [1, 1, 1, 1, 0, 0]
    );

    for (s, r, kind) in [
        (0, 0, ActionKind::Deny),
        (1, 0, ActionKind::Allow),
        (2, 0, ActionKind::AllowContained),
        (3, 0, ActionKind::AllowElevated),
    ] {
        let mut d = fixture();
        unknown_criterion(&mut d, s, r);
        let e = read_json(&d.to_string()).unwrap_err();
        let LenientError::UnreadableRule {
            pointer, action, ..
        } = &e
        else {
            panic!("{e}")
        };
        assert_eq!(
            (pointer.as_str(), *action),
            (format!("/rule_sets/{s}/rules/{r}").as_str(), Some(kind))
        );
        assert!(
            e.to_string().starts_with(&format!(
                "/rule_sets/{s}/rules/{r}: an unreadable `{}` rule could relax a decision",
                kind.as_str()
            )) && std::error::Error::source(&e).is_none()
        );
    }

    for act in [
        json!({"type": "allow_sandboxed"}),
        json!({"type": 1}),
        json!({}),
        json!("allow"),
    ] {
        let mut d = fixture();
        rule(&mut d, 1, 1)["action"] = act;
        let e = read_json(&d.to_string()).unwrap_err();
        assert!(
            matches!(&e, LenientError::UnreadableRule { action: None, .. })
                && e.to_string().contains("unknown action")
        );
    }
    let mut no_act = fixture();
    rule(&mut no_act, 1, 1)
        .as_object_mut()
        .unwrap()
        .remove("action");
    assert!(matches!(
        read_json(&no_act.to_string()),
        Err(LenientError::UnreadableRule { action: None, .. })
    ));
    let mut new_opt = fixture();
    rule(&mut new_opt, 0, 0)["action"]["block_children"] = true.into();
    assert!(matches!(
        read_json(&new_opt.to_string()),
        Err(LenientError::UnreadableRule {
            action: Some(ActionKind::Deny),
            ..
        })
    ));

    let edits: [fn(&mut Value); 5] = [
        |d| d["unknown"] = 1.into(),
        |d| d["policy"]["settings"] = json!({"new_control": "enforce"}),
        |d| d["policy"]["unknown"] = json!({"default": "block", "new_level": 1}),
        |d| d["rule_sets"][0]["new_flag"] = true.into(),
        |d| d["policy"]["scope"] = json!({"future_dimension": []}),
    ];
    for edit in edits {
        let mut d = fixture();
        edit(&mut d);
        let e = read_json(&d.to_string()).unwrap_err();
        assert!(
            matches!(&e, LenientError::Read(MigrateError::Json(_)))
                && std::error::Error::source(&e).is_some()
        );
    }
    for shape in [
        json!({"schema_version": "1.0.0", "policy": 1}),
        json!({"schema_version": "1.0.0", "policy": {"metadata": 1}}),
        json!({"schema_version": "1.0.0", "policy": {}, "rule_sets": 1}),
        json!({"schema_version": "1.0.0", "policy": {}, "rule_sets": [{"rules": 1}]}),
    ] {
        assert!(matches!(
            read_json(&shape.to_string()),
            Err(LenientError::Read(_))
        ));
    }
    for (text, msg) in [
        ("{", "invalid policy document"),
        (r#"{"a": 1, "a": 2}"#, "duplicate key"),
        (
            r#"{"schema_version": "2.0.0"}"#,
            "unsupported schema version",
        ),
        (r#"{"policy": {}}"#, "missing or invalid"),
    ] {
        assert!(read_json(text).unwrap_err().to_string().contains(msg));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_current_document_reads_unchanged(doc in arbitrary::document_with_lifecycle()) {
        let read = read_json(&doc.to_json_pretty().unwrap()).unwrap();
        prop_assert_eq!(&read.document, &doc);
        prop_assert!(read.ignored.is_empty());
    }

    #[test]
    fn nothing_that_allows_or_denies_is_ever_dropped(
        doc in arbitrary::document_with_lifecycle(),
        picks in proptest::collection::vec((any::<prop::sample::Index>(), any::<prop::sample::Index>()), 1..4),
    ) {
        let mut value = serde_json::to_value(&doc).unwrap();
        for (s, r) in &picks {
            let Some(Value::Array(sets)) = value.get_mut("rule_sets") else { break };
            if sets.is_empty() { break; }
            let i = s.index(sets.len());
            let Some(Value::Array(rules)) = sets[i].get_mut("rules") else { continue };
            if rules.is_empty() { continue; }
            let len = rules.len();
            rules[r.index(len)]["match"] = json!({"criterion": {"field": "future.field", "operator": "equals", "values": ["x"]}});
        }
        let Ok(read) = read_json(&value.to_string()) else { return Ok(()) };
        let deciding = |d: &PolicyDocument| -> Vec<crate::model::Rule> {
            d.rule_sets.iter().flat_map(|s| s.rules.iter()).filter(|r| matches!(
                r.action.kind(),
                ActionKind::Allow | ActionKind::Deny | ActionKind::AllowContained | ActionKind::AllowElevated
            )).cloned().collect()
        };
        prop_assert_eq!(deciding(&read.document), deciding(&doc));
        for i in &read.ignored {
            let is_rule = matches!(i.kind, IgnoredKind::Rule(_));
            prop_assert!(is_rule);
        }
    }

    #[test]
    fn read_json_never_panics(text in "\\PC{0,200}") {
        let _ = read_json(&text);
    }
}
