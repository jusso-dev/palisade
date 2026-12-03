//! Validation of catch-all and attribute rules (#329).

use serde_json::{Value, json};

use crate::model::PolicyDocument;
use crate::validate::{ErrorCode, Severity, ValidationError};

const SET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60";
const MANDATORY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70";

/// A rule with ID `n`: a hash deny unless `extra` changes it.
pub(super) fn rule(n: u32, extra: Value) -> Value {
    let mut r = json!({
        "id": format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d{n:04x}"), "name": format!("Rule {n}"),
        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
        "action": {"type": "deny"}, "order": 100_001 + n
    });
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

fn catch_all(n: u32, name: &str, action: Value) -> Value {
    rule(
        n,
        json!({"name": name, "catch_all": true, "match": {"all": []}, "action": action, "order": 999_990}),
    )
}

/// A policy with `policy` fields merged in, one mixed rule set and one mandatory blocklist.
pub(super) fn doc(policy: Value, rules: Vec<Value>, mandatory: Vec<Value>) -> PolicyDocument {
    let mut p = json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Catch-all", "revision": 1, "mode": "enforce", "rule_sets": [SET, MANDATORY]});
    for (k, v) in policy.as_object().unwrap() {
        p[k] = v.clone();
    }
    PolicyDocument::from_json(&json!({
        "schema_version": "1.0.0", "policy": p,
        "rule_sets": [
            {"id": SET, "name": "Rules", "kind": "mixed", "rules": rules},
            {"id": MANDATORY, "name": "Never", "kind": "blocklist", "mandatory": true, "rules": mandatory}
        ]
    }).to_string()).unwrap()
}

pub(super) fn findings(doc: PolicyDocument) -> Vec<(ErrorCode, Severity, String)> {
    let all: Vec<ValidationError> = match doc.validate() {
        Ok(v) => v.warnings().to_vec(),
        Err(e) => e,
    };
    all.into_iter()
        .map(|e| (e.code, e.severity, e.path))
        .collect()
}

pub(super) fn error(code: ErrorCode, path: &str) -> (ErrorCode, Severity, String) {
    (code, Severity::Error, path.to_owned())
}

#[test]
fn catch_all_permit_all_first_match_and_attribute_rules() {
    let ctx = json!({"criterion": {"field": "user.is_admin", "operator": "is_false"}});
    for name in ["Default deny", "Block the rest (Catch-all)"] {
        assert_eq!(
            findings(doc(
                json!({}),
                vec![
                    rule(1, json!({})),
                    catch_all(2, name, json!({"type": "deny"}))
                ],
                vec![]
            )),
            [],
            "{name}"
        );
    }
    assert_eq!(
        findings(doc(json!({}), vec![rule(1, json!({"match": ctx}))], vec![])),
        [error(
            ErrorCode::NoIdentityAnchor,
            "/rule_sets/0/rules/0/match"
        )]
    );
    assert_eq!(
        findings(doc(
            json!({}),
            vec![rule(
                1,
                json!({"match": ctx, "catch_all": true, "name": "Default deny for users"})
            )],
            vec![]
        )),
        []
    );

    // Empty `all` only at catch-all root; naming, deciding action, uniqueness, and mandatory rules.
    assert!(
        findings(doc(
            json!({}),
            vec![rule(1, json!({"match": {"all": []}}))],
            vec![]
        ))
        .contains(&error(
            ErrorCode::EmptyGroup,
            "/rule_sets/0/rules/0/match/all"
        ))
    );
    assert_eq!(
        findings(doc(
            json!({}),
            vec![rule(
                1,
                json!({"name": "Default deny", "catch_all": true, "match": {"not": {"all": []}}})
            )],
            vec![]
        )),
        [error(
            ErrorCode::EmptyGroup,
            "/rule_sets/0/rules/0/match/not/all"
        )]
    );
    assert_eq!(
        findings(doc(
            json!({}),
            vec![catch_all(1, "Everything else", json!({"type": "deny"}))],
            vec![]
        )),
        [error(
            ErrorCode::InvalidCatchAll,
            "/rule_sets/0/rules/0/name"
        )]
    );
    for act in [json!({"type": "audit"}), json!({"type": "defer"})] {
        assert_eq!(
            findings(doc(json!({}), vec![catch_all(1, "Default", act)], vec![])),
            [error(
                ErrorCode::InvalidCatchAll,
                "/rule_sets/0/rules/0/action"
            )]
        );
    }
    assert_eq!(
        findings(doc(
            json!({}),
            vec![
                catch_all(1, "Default deny", json!({"type": "deny"})),
                catch_all(2, "Default deny 2", json!({"type": "deny"}))
            ],
            vec![]
        )),
        [error(
            ErrorCode::InvalidCatchAll,
            "/rule_sets/0/rules/1/catch_all"
        )]
    );
    assert_eq!(
        findings(doc(
            json!({}),
            vec![],
            vec![catch_all(1, "Default deny", json!({"type": "deny"}))]
        )),
        [error(
            ErrorCode::InvalidCatchAll,
            "/rule_sets/1/rules/0/catch_all"
        )]
    );

    // Permit-all confirmation and E8 compliance preset.
    let permit = || vec![catch_all(1, "Default allow", json!({"type": "allow"}))];
    assert_eq!(
        findings(doc(json!({}), permit(), vec![])),
        [error(
            ErrorCode::PermitAllUnconfirmed,
            "/rule_sets/0/rules/0/action"
        )]
    );
    assert_eq!(
        findings(doc(json!({"confirm_permit_all": "yes"}), permit(), vec![])),
        [
            error(
                ErrorCode::PermitAllUnconfirmed,
                "/policy/confirm_permit_all"
            ),
            error(
                ErrorCode::PermitAllUnconfirmed,
                "/rule_sets/0/rules/0/action"
            )
        ]
    );
    assert_eq!(
        findings(doc(
            json!({"confirm_permit_all": "I UNDERSTAND"}),
            permit(),
            vec![]
        )),
        []
    );
    assert!(
        findings(doc(
            json!({"confirm_permit_all": "I UNDERSTAND", "unknown": {"preset": "e8_ml2"}}),
            permit(),
            vec![]
        ))
        .contains(&error(
            ErrorCode::UnknownAllowNotPermitted,
            "/rule_sets/0/rules/0/action"
        ))
    );

    // first_match warning and stable error code names.
    let warn = (
        ErrorCode::CatchAllMissing,
        Severity::Warning,
        "/policy/precedence_model".to_owned(),
    );
    let fm = json!({"precedence_model": "first_match"});
    assert_eq!(
        findings(doc(fm.clone(), vec![rule(1, json!({}))], vec![])),
        core::slice::from_ref(&warn)
    );
    let mut disabled = catch_all(2, "Default deny", json!({"type": "deny"}));
    disabled["enabled"] = false.into();
    assert_eq!(
        findings(doc(fm.clone(), vec![rule(1, json!({})), disabled], vec![])),
        [warn]
    );
    assert_eq!(
        findings(doc(
            fm.clone(),
            vec![
                rule(1, json!({})),
                catch_all(2, "Default deny", json!({"type": "deny"}))
            ],
            vec![]
        )),
        []
    );
    assert_eq!(
        findings(doc(json!({}), vec![rule(1, json!({}))], vec![])),
        []
    );
    assert_eq!(
        (
            ErrorCode::InvalidCatchAll.as_str(),
            ErrorCode::PermitAllUnconfirmed.as_str(),
            ErrorCode::CatchAllMissing.as_str(),
            ErrorCode::InvalidAttributeRule.as_str(),
            ErrorCode::CatchAllMissing.severity(),
            ErrorCode::InvalidCatchAll.severity()
        ),
        (
            "invalid_catch_all",
            "permit_all_unconfirmed",
            "catch_all_missing",
            "invalid_attribute_rule",
            Severity::Warning,
            Severity::Error
        )
    );

    // Attribute rules only narrow (deny/audit), need no order, and are forbidden on allow/mandatory/catch-all.
    for act in [json!({"type": "deny"}), json!({"type": "audit"})] {
        assert_eq!(
            findings(doc(
                json!({}),
                vec![rule(
                    1,
                    json!({"attribute": true, "match": ctx, "action": act})
                )],
                vec![]
            )),
            []
        );
    }
    let mut d = doc(
        fm,
        vec![
            rule(1, json!({"attribute": true, "match": ctx})),
            catch_all(2, "Default deny", json!({"type": "deny"})),
        ],
        vec![],
    );
    d.rule_sets[0].rules[0].order = None;
    assert_eq!(findings(d), []);
    assert_eq!(
        findings(doc(
            json!({}),
            vec![rule(
                1,
                json!({"attribute": true, "action": {"type": "allow"}})
            )],
            vec![]
        )),
        [error(
            ErrorCode::InvalidAttributeRule,
            "/rule_sets/0/rules/0/action"
        )]
    );
    assert_eq!(
        findings(doc(
            json!({}),
            vec![],
            vec![rule(1, json!({"attribute": true}))]
        )),
        [error(
            ErrorCode::InvalidAttributeRule,
            "/rule_sets/1/rules/0/attribute"
        )]
    );
    let mut both = catch_all(1, "Default deny", json!({"type": "deny"}));
    both["attribute"] = true.into();
    assert_eq!(
        findings(doc(json!({}), vec![both], vec![])),
        [error(
            ErrorCode::InvalidAttributeRule,
            "/rule_sets/0/rules/0/attribute"
        )]
    );
}
