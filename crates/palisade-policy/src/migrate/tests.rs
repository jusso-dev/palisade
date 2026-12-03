use std::error::Error;

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::model::arbitrary;

fn object(v: Value) -> Object {
    match v {
        Value::Object(o) => o,
        _ => panic!("not an object"),
    }
}

fn to_v0(doc: &PolicyDocument, version: &str) -> Value {
    let mut v = serde_json::to_value(doc).unwrap();
    let o = v.as_object_mut().unwrap();
    o.remove("schema_version");
    o["policy"]
        .as_object_mut()
        .unwrap()
        .insert("schema_version".to_owned(), version.into());
    if let Some(Value::Array(sets)) = o.get_mut("rule_sets") {
        for set in sets {
            if let Some(Value::Array(rules)) = set.get_mut("rules") {
                for rule in rules {
                    let rule = rule.as_object_mut().unwrap();
                    if let Some(effects) = rule.remove("effects") {
                        rule.insert("flags".to_owned(), effects);
                    }
                }
            }
        }
    }
    v
}

#[test]
fn v0_to_v1_versions_errors_and_strict_read() {
    assert_eq!(
        STEPS.iter().map(|s| s.from).collect::<Vec<_>>(),
        (0..CURRENT.major).collect::<Vec<_>>()
    );
    let v0 = object(json!({
        "policy": {"schema_version": "0.2.0", "name": "p"},
        "rule_sets": [{"rules": [{"flags": {"log": "always"}}, {"name": "no flags"}]}, {"name": "no rules"}],
    }));
    assert_eq!(
        Value::Object(v0_to_v1(v0).unwrap()),
        json!({
            "schema_version": "1.0.0", "policy": {"name": "p"},
            "rule_sets": [{"rules": [{"effects": {"log": "always"}}, {"name": "no flags"}]}, {"name": "no rules"}],
        })
    );
    for doc in [
        json!({"policy": 1, "rule_sets": 2}),
        json!({"rule_sets": [1, {"rules": 3}, {"rules": [4]}]}),
    ] {
        let mut expected = doc.clone();
        expected["schema_version"] = "1.0.0".into();
        assert_eq!(Value::Object(v0_to_v1(object(doc)).unwrap()), expected);
    }
    let e = v0_to_v1(object(
        json!({"rule_sets": [{}, {"rules": [{}, {"flags": {}, "effects": {}}]}]}),
    ))
    .unwrap_err();
    assert_eq!(
        (e.pointer.as_str(), e.to_string().as_str()),
        (
            "/rule_sets/1/rules/1/flags",
            "/rule_sets/1/rules/1/flags: a rule has `flags` (v0) and `effects` (v1); keep one"
        )
    );

    let v = |doc: Value| schema_version(&doc).map(|v| v.to_string());
    assert_eq!(v(json!({"schema_version": "1.2.3"})).unwrap(), "1.2.3");
    assert_eq!(
        v(json!({"policy": {"schema_version": "0.4.0"}})).unwrap(),
        "0.4.0"
    );
    assert_eq!(
        v(json!({"schema_version": "1.0.0", "policy": {"schema_version": "0.1.0"}})).unwrap(),
        "1.0.0"
    );
    for bad in [
        json!({"schema_version": "1.0"}),
        json!({"schema_version": 1}),
        json!({"schema_version": "x", "policy": {"schema_version": "0.1.0"}}),
        json!({"policy": {"schema_version": "1.0.0"}}),
        json!({"policy": {"schema_version": 0}}),
        json!({"policy": 1}),
        json!({}),
        json!([]),
        json!("0.1.0"),
    ] {
        assert!(
            matches!(
                schema_version(&bad),
                Err(MigrateError::MissingSchemaVersion)
            ),
            "{bad}"
        );
    }
    assert!(
        matches!(migrate(json!({"schema_version": "2.0.0"})).unwrap_err(), MigrateError::UnsupportedSchemaVersion(v) if v.major == 2)
    );
    let step = migrate(json!({"policy": {"schema_version": "0.1.0"}, "rule_sets": [{"rules": [{"flags": {}, "effects": {}}]}]})).unwrap_err();
    assert!(matches!(&step, MigrateError::Step { from: 0, .. }) && step.source().is_some());
    assert_eq!(
        step.to_string(),
        "cannot migrate from version 0: /rule_sets/0/rules/0/flags: a rule has `flags` (v0) and `effects` (v1); keep one"
    );
    assert_eq!(
        MigrateError::MissingSchemaVersion.to_string(),
        "invalid policy document: missing or invalid `schema_version`"
    );
    assert_eq!(
        MigrateError::UnsupportedSchemaVersion(SchemaVersion::new(3, 1, 0)).to_string(),
        "unsupported schema version 3.1.0: this reader migrates versions up to 1.0.0"
    );
    assert!(MigrateError::MissingSchemaVersion.source().is_none());

    for text in [
        r#"{"schema_version": "1.0.0", "schema_version": "1.0.0"}"#,
        r#"{"policy": {"schema_version": "0.1.0", "a": [{"b": 1, "b": 2}]}}"#,
    ] {
        let e = read_json(text).unwrap_err();
        assert!(
            matches!(&e, MigrateError::Json(_))
                && e.to_string().contains("duplicate key")
                && e.source().is_some(),
            "{text}: {e}"
        );
    }
    let e = read_json(
        r#"{"policy": {"schema_version": "0.1.0", "x": [true, null, -1, 1, 0.5, "s", []]}}"#,
    )
    .unwrap_err();
    assert!(e.to_string().contains("unknown field `x`"), "{e}");
    assert!(matches!(read_json("[1"), Err(MigrateError::Json(_))));

    let text = include_str!("../../tests/fixtures/valid/minimal.json");
    let read = read_json(text).unwrap();
    assert!(!read.was_migrated() && read.document == PolicyDocument::from_json(text).unwrap());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn migrating_a_current_document_changes_nothing(doc in arbitrary::document_with_lifecycle()) {
        let v = serde_json::to_value(&doc).unwrap();
        let once = migrate(v.clone()).unwrap();
        prop_assert_eq!(&once, &v);
        prop_assert_eq!(migrate(once).unwrap(), v);
    }
    #[test]
    fn a_v0_document_migrates_to_the_v1_document_it_was_written_from(doc in arbitrary::document_with_lifecycle(), minor in 0u64..20) {
        let v0 = to_v0(&doc, &format!("0.{minor}.0"));
        let read = read_json(&v0.to_string()).unwrap();
        prop_assert!(read.was_migrated());
        prop_assert_eq!((&read.from, &read.document), (&SchemaVersion::new(0, minor, 0), &doc));
        let migrated = migrate(v0).unwrap();
        prop_assert_eq!(migrate(migrated.clone()).unwrap(), migrated);
    }
    #[test]
    fn read_json_never_panics(text in "\\PC{0,200}") { let _ = read_json(&text); }
}
