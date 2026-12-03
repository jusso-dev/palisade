//! Validation of probed and user-controlled context (#329).

use serde_json::{Value, json};

use super::tests::{doc, error, findings, rule};
use crate::validate::{ErrorCode, Severity};

fn probe(field: &str, target: &str) -> Value {
    let mut c = json!({"field": field, "operator": "exists", "target": target});
    if field.starts_with("fs.") {
        c["evaluate"] = json!("once_per_session");
    }
    json!({ "criterion": c })
}
fn hash_and(other: Value) -> Value {
    json!({"all": [{"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}}, other]})
}
fn check(policy_extra: Value, rule_val: Value) -> Vec<(ErrorCode, Severity, String)> {
    findings(doc(policy_extra, vec![rule(1, rule_val)], vec![]))
}
fn warning(code: ErrorCode, path: &str) -> (ErrorCode, Severity, String) {
    (code, Severity::Warning, path.to_owned())
}

#[test]
fn user_controlled_context_and_probe_validation() {
    let allow = json!({"type": "allow"});
    let crit_warn = warning(
        ErrorCode::UserControlledContext,
        "/rule_sets/0/rules/0/match/all/1/criterion",
    );
    for (field, target) in [
        ("env.var", "BUILD"),
        ("fs.file", r"C:\flag"),
        ("fs.folder", r"C:\dir"),
        ("reg.key", r"HKCU\Software\X"),
        ("reg.value", r"HKEY_USERS\X"),
    ] {
        assert_eq!(
            check(
                json!({}),
                json!({"match": hash_and(probe(field, target)), "action": allow})
            ),
            core::slice::from_ref(&crit_warn),
            "{field}"
        );
    }
    assert_eq!(
        check(
            json!({}),
            json!({"match": hash_and(probe("reg.key", r"HKLM\Software\X")), "action": allow})
        ),
        []
    );
    let f = check(
        json!({}),
        json!({"match": probe("env.var", "X"), "action": allow}),
    );
    assert!(
        f.contains(&error(
            ErrorCode::NoIdentityAnchor,
            "/rule_sets/0/rules/0/match"
        )),
        "{f:?}"
    );
    assert_eq!(
        check(
            json!({}),
            json!({"match": hash_and(probe("fs.file", r"C:\x"))})
        ),
        [crit_warn]
    );
    assert_eq!(
        check(
            json!({"confirm_permit_all": "I UNDERSTAND"}),
            json!({"name": "Default allow", "catch_all": true, "match": probe("env.var", "X"), "action": allow})
        ),
        [error(
            ErrorCode::InvalidCatchAll,
            "/rule_sets/0/rules/0/match/criterion"
        )]
    );
    assert_eq!(
        check(
            json!({}),
            json!({"name": "Default deny", "catch_all": true, "match": probe("env.var", "X")})
        ),
        [warning(
            ErrorCode::UserControlledContext,
            "/rule_sets/0/rules/0/match/criterion"
        )]
    );

    let with_crit = |c: Value| {
        check(
            json!({}),
            json!({"match": hash_and(json!({"criterion": c}))}),
        )
    };
    assert_eq!(
        with_crit(json!({"field": "reg.key", "operator": "exists"})),
        [
            error(
                ErrorCode::InvalidValue,
                "/rule_sets/0/rules/0/match/all/1/criterion/target"
            ),
            warning(
                ErrorCode::UserControlledContext,
                "/rule_sets/0/rules/0/match/all/1/criterion"
            ),
        ]
    );
    for (c, want) in [
        (
            json!({"field": "fs.file", "operator": "exists", "target": "relative", "evaluate": "on_policy_change"}),
            error(
                ErrorCode::InvalidValue,
                "/rule_sets/0/rules/0/match/all/1/criterion/target",
            ),
        ),
        (
            json!({"field": "user.sid", "operator": "equals", "values": ["S-1-5-18"], "target": "x"}),
            error(
                ErrorCode::OptionNotApplicable,
                "/rule_sets/0/rules/0/match/all/1/criterion/target",
            ),
        ),
        (
            json!({"field": "fs.folder", "operator": "exists", "target": r"C:\x"}),
            error(
                ErrorCode::InvalidValue,
                "/rule_sets/0/rules/0/match/all/1/criterion/evaluate",
            ),
        ),
    ] {
        let f = with_crit(c);
        assert!(f.contains(&want), "{f:?}");
    }
    assert_eq!(
        ErrorCode::UserControlledContext.as_str(),
        "user_controlled_context"
    );
    assert_eq!(
        with_crit(
            json!({"field": "reg.key", "operator": "exists", "target": r"HKLM\X", "evaluate": "once_per_boot"})
        ),
        []
    );
    assert_eq!(
        with_crit(
            json!({"field": "user.sid", "operator": "equals", "values": ["S-1-5-18"], "evaluate": "once_per_boot"})
        ),
        [error(
            ErrorCode::OptionNotApplicable,
            "/rule_sets/0/rules/0/match/all/1/criterion/evaluate"
        )]
    );
    for (budget, ok) in [
        (0, false),
        (1, true),
        (50, true),
        (10_000, true),
        (10_001, false),
    ] {
        let f = check(
            json!({"settings": {"condition_budget_ms": budget}}),
            json!({}),
        );
        assert_eq!(f.is_empty(), ok, "{budget}: {f:?}");
    }
}
