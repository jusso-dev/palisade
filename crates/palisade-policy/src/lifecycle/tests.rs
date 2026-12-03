//! Tests of the rule lifecycle (#40), with a simulated clock.

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::context::EvaluationContext;
use crate::decision::{Decision, Outcome, ReasonCode, TraceId};
use crate::evaluate::{Evaluator, Subject};
use crate::facts::{ObjectFacts, PathVariables};
use crate::model::{Field, ObjectType};
use crate::validate::{ErrorCode, ValidatedPolicy};

const TRACE: TraceId = TraceId([5; 16]);
const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const SET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001";
/// 2026-11-25T00:00:00Z.
const NOW: Timestamp = Timestamp(1_795_564_800);
const DAY: i64 = 86_400;

fn t(days: i64) -> Timestamp {
    Timestamp(NOW.0 + days * DAY)
}
fn ts(t: Timestamp) -> Value {
    t.to_string().into()
}
fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn rule_id(n: u32) -> String {
    format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
}
fn clk(days: i64) -> Option<RuleClock> {
    Some(RuleClock::at(t(days)))
}
fn off(now: i64, floor: i64) -> Option<RuleClock> {
    Some(RuleClock::offline_started(t(now), t(floor)))
}

fn merge(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base.as_object_mut().unwrap().insert(k.clone(), v.clone());
    }
    base
}
fn rule(n: u32, action: &str, extra: Value) -> Value {
    merge(
        json!({
            "id": rule_id(n), "name": format!("R{n}"),
            "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha('a')]}},
            "action": {"type": action},
        }),
        extra,
    )
}
fn r0(n: u32, action: &str) -> Value {
    rule(n, action, json!({}))
}
fn parse_rule(n: u32, action: &str, extra: Value) -> Rule {
    serde_json::from_value(rule(n, action, extra)).unwrap()
}

fn doc_with(policy_extra: Value, rules: Vec<Value>) -> PolicyDocument {
    let policy = merge(
        json!({"id": POLICY, "name": "Lifecycle", "revision": 2, "mode": "enforce", "rule_sets": [SET]}),
        policy_extra,
    );
    let doc = json!({"schema_version": "1.0.0", "policy": policy, "rule_sets": [{"id": SET, "name": "Set", "kind": "mixed", "rules": rules}]});
    PolicyDocument::from_json(&doc.to_string()).unwrap()
}
fn plain(rules: Vec<Value>) -> PolicyDocument {
    doc_with(json!({}), rules)
}
fn valid(doc: PolicyDocument) -> ValidatedPolicy {
    doc.validate().unwrap_or_else(|e| panic!("{e:#?}"))
}
fn valid_rules(rules: Vec<Value>) -> ValidatedPolicy {
    valid(plain(rules))
}
fn governed(rules: Vec<Value>) -> PolicyDocument {
    doc_with(
        json!({"governance": {"require_justification": true}}),
        rules,
    )
}
fn exception_rule(n: u32, expires: Timestamp, metadata: Value) -> Value {
    let m = merge(
        json!({"exception": true, "justification": "vendor tool", "approved_by": "ciso", "risk_rating": "medium", "created_at": ts(NOW)}),
        metadata,
    );
    rule(
        n,
        "allow",
        json!({"expires_at": ts(expires), "metadata": m}),
    )
}

fn with_subject<R>(f: impl FnOnce(&Subject<'_>) -> R) -> R {
    let facts = ObjectFacts::new().with(Field::HashSha256, sha('a'));
    let (variables, context) = (PathVariables::new(), EvaluationContext::new());
    f(&Subject {
        object_type: ObjectType::Executable,
        facts: &facts,
        variables: &variables,
        context: &context,
    })
}
fn decide_at(v: &ValidatedPolicy, clock: Option<RuleClock>) -> Decision {
    let mut e = Evaluator::new(v).unwrap();
    if let Some(c) = clock {
        e.set_clock(c);
    }
    with_subject(|s| e.evaluate(s, TRACE))
}
fn locs_of(d: &PolicyDocument) -> Vec<RuleLocation> {
    let rule_set_id: RuleSetId = SET.parse().unwrap();
    d.rule_sets[0]
        .rules
        .iter()
        .map(|r| RuleLocation {
            rule_set_id,
            rule_id: r.id,
        })
        .collect()
}
fn codes(doc: PolicyDocument) -> Vec<(ErrorCode, String)> {
    match doc.validate() {
        Ok(v) => v
            .warnings()
            .iter()
            .map(|e| (e.code, e.path.clone()))
            .collect(),
        Err(e) => e.iter().map(|e| (e.code, e.path.clone())).collect(),
    }
}
fn error_codes(d: PolicyDocument) -> Vec<ErrorCode> {
    d.validate()
        .err()
        .unwrap_or_default()
        .iter()
        .map(|e| e.code)
        .collect()
}

// ------------------------------------------------------------- activity

#[test]
fn activity_windows_clocks_and_offline_start() {
    for extra in [
        json!({"enabled": false}),
        json!({"expires_at": ts(t(-1))}),
        json!({"activates_at": ts(t(1))}),
    ] {
        let d = decide_at(&valid_rules(vec![rule(1, "allow", extra.clone())]), clk(0));
        assert_eq!(
            (d.outcome(), d.reason_code(), d.matched_rule()),
            (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown, None),
            "{extra}"
        );
    }
    let active = valid_rules(vec![rule(
        1,
        "allow",
        json!({"activates_at": ts(t(-1)), "expires_at": ts(t(1))}),
    )]);
    assert_eq!(decide_at(&active, clk(0)).outcome(), Outcome::Allowed);

    // Activation inclusive, expiry exclusive.
    let r = parse_rule(
        1,
        "allow",
        json!({"activates_at": ts(NOW), "expires_at": ts(t(1))}),
    );
    for (at, want) in [
        (Timestamp(NOW.0 - 1), Activity::NotYetActive),
        (NOW, Activity::Active),
        (Timestamp(t(1).0 - 1), Activity::Active),
        (t(1), Activity::Expired),
    ] {
        assert_eq!(activity(&r, &RuleClock::at(at)), want);
    }

    // Clock rollback cannot revive expired allow; forward clock cannot start allow early or end deny early.
    let exp = valid_rules(vec![rule(1, "allow", json!({"expires_at": ts(t(0))}))]);
    for floor in [t(1), t(0)] {
        assert_eq!(
            decide_at(
                &exp,
                Some(RuleClock {
                    now: t(-30),
                    floor,
                    anchored: true
                })
            )
            .outcome(),
            Outcome::Blocked
        );
    }
    let allow = parse_rule(1, "allow", json!({"activates_at": ts(t(5))}));
    let deny = parse_rule(2, "deny", json!({"expires_at": ts(t(5))}));
    let deny_later = parse_rule(3, "deny", json!({"activates_at": ts(t(5))}));
    let jumped = RuleClock {
        now: t(10),
        floor: NOW,
        anchored: true,
    };
    assert_eq!(
        (
            activity(&allow, &jumped),
            activity(&deny, &jumped),
            activity(&deny_later, &jumped)
        ),
        (Activity::NotYetActive, Activity::Active, Activity::Active)
    );
    let caught_up = RuleClock::at(t(10));
    assert_eq!(
        (activity(&allow, &caught_up), activity(&deny, &caught_up)),
        (Activity::Active, Activity::Expired)
    );

    // No clock: time-bounded rules fail closed.
    assert_eq!(
        decide_at(
            &valid_rules(vec![rule(1, "allow", json!({"expires_at": ts(t(100))}))]),
            None
        )
        .outcome(),
        Outcome::Blocked
    );
    assert_eq!(
        decide_at(
            &valid_rules(vec![rule(2, "deny", json!({"expires_at": ts(t(-100))}))]),
            None
        )
        .reason_code(),
        ReasonCode::ExplicitDeny
    );

    // Offline-started agent keeps timed grants closed; untimed allow & timed deny unaffected (#301 F2).
    let offline = RuleClock::offline_started(t(-30), t(-1));
    assert_eq!(decide_at(&exp, Some(offline)).outcome(), Outcome::Blocked);
    let r_exp = &exp.document().rule_sets[0].rules[0];
    assert_eq!(
        (
            activity(r_exp, &offline),
            activity(r_exp, &RuleClock::offline_started(t(-30), t(1)))
        ),
        (Activity::NotYetActive, Activity::Expired)
    );
    let open = valid_rules(vec![rule(
        2,
        "allow",
        json!({"activates_at": ts(t(-10)), "expires_at": ts(t(10))}),
    )]);
    assert_eq!(
        (
            decide_at(&open, off(0, 0)).outcome(),
            decide_at(&open, clk(0)).outcome()
        ),
        (Outcome::Blocked, Outcome::Allowed)
    );
    assert_eq!(
        decide_at(&valid_rules(vec![r0(3, "allow")]), off(0, 0)).outcome(),
        Outcome::Allowed
    );
    assert_eq!(
        decide_at(
            &valid_rules(vec![
                rule(4, "deny", json!({"expires_at": ts(t(10))})),
                r0(5, "allow")
            ]),
            off(0, 0)
        )
        .reason_code(),
        ReasonCode::ExplicitDeny
    );
}

#[test]
fn convert_to_audit_and_inactive_matches() {
    let v = valid_rules(vec![
        rule(
            1,
            "deny",
            json!({"expires_at": ts(t(0)), "on_expire": "convert_to_audit"}),
        ),
        r0(2, "allow"),
    ]);
    let before = decide_at(&v, clk(-1));
    assert_eq!(before.reason_code(), ReasonCode::ExplicitDeny);
    assert!(before.annotations().is_empty());
    let after = decide_at(&v, clk(1));
    assert_eq!(
        (
            after.outcome(),
            after.annotations().len(),
            after.annotations()[0].rule_id.to_string()
        ),
        (Outcome::Allowed, 1, rule_id(1))
    );

    // Expired attribute deny annotates only an allowed object (#329).
    let expired = rule(
        1,
        "deny",
        json!({"attribute": true, "expires_at": ts(t(0)), "on_expire": "convert_to_audit"}),
    );
    let d = decide_at(&valid_rules(vec![expired.clone(), r0(2, "allow")]), clk(1));
    assert_eq!(
        (
            d.outcome(),
            d.annotations().len(),
            d.annotations()[0].rule_id.to_string()
        ),
        (Outcome::Allowed, 1, rule_id(1))
    );
    let d = decide_at(&valid_rules(vec![expired.clone(), r0(2, "deny")]), clk(1));
    assert_eq!(d.reason_code(), ReasonCode::ExplicitDeny);
    assert!(d.annotations().is_empty());
    let d = decide_at(&valid_rules(vec![expired]), clk(1));
    assert!(d.matched_rule().is_none() && d.annotations().is_empty());

    // Native audit with convert_to_audit annotates once before and after expiry (#301).
    let native = valid_rules(vec![
        rule(
            1,
            "audit",
            json!({"expires_at": ts(t(0)), "on_expire": "convert_to_audit"}),
        ),
        r0(2, "allow"),
    ]);
    for days in [-1, 1] {
        let d = decide_at(&native, clk(days));
        assert_eq!(
            (
                d.outcome(),
                d.annotations().len(),
                d.annotations()[0].rule_id.to_string()
            ),
            (Outcome::Allowed, 1, rule_id(1))
        );
    }

    // inactive_matches reports disabled/expired/future reasons, applies unknown_as, skips defer.
    let vi = valid_rules(vec![
        rule(1, "allow", json!({"enabled": false})),
        rule(2, "allow", json!({"expires_at": ts(t(-1))})),
        rule(3, "deny", json!({"activates_at": ts(t(1))})),
        r0(4, "allow"),
    ]);
    let got: Vec<(String, Activity)> = with_subject(|s| {
        inactive_matches(&vi, s, &RuleClock::at(NOW))
            .iter()
            .map(|(r, a)| (r.rule_id.to_string(), *a))
            .collect()
    });
    assert_eq!(
        got,
        vec![
            (rule_id(1), Activity::Disabled),
            (rule_id(2), Activity::Expired),
            (rule_id(3), Activity::NotYetActive)
        ]
    );
    let unknown_deny = json!({"id": rule_id(1), "name": "U", "enabled": false,
        "match": {"criterion": {"field": "meta.product_name", "operator": "equals", "values": ["X"]}},
        "action": {"type": "deny", "unknown_as": "match"}});
    let vu = valid_rules(vec![
        unknown_deny,
        rule(2, "defer", json!({"enabled": false})),
    ]);
    let ids: Vec<String> = with_subject(|s| {
        inactive_matches(&vu, s, &RuleClock::at(NOW))
            .iter()
            .map(|(r, _)| r.rule_id.to_string())
            .collect()
    });
    assert_eq!(ids, vec![rule_id(1)]);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn permissive_rules_are_active_only_inside_both_readings(
        start in proptest::option::of(-50i64..50),
        len in 1i64..50,
        now in -100i64..100,
        floor in -100i64..100,
        later_now in -200i64..200,
        bump in 0i64..100,
    ) {
        let start_t = start.map(t);
        let end = t(start.unwrap_or(0) + len);
        let mut r = parse_rule(1, "allow", json!({}));
        r.activates_at = start_t;
        r.expires_at = Some(end);
        let clock = RuleClock { now: t(now), floor: t(floor), anchored: true };
        let inside = |x: Timestamp| start_t.is_none_or(|s| s <= x) && x < end;
        prop_assert_eq!(activity(&r, &clock).is_active(), inside(clock.now) && inside(clock.floor));
        if activity(&r, &clock) == Activity::Expired && clock.floor >= end {
            let later = RuleClock { now: t(later_now), floor: t(floor + bump), anchored: true };
            prop_assert_eq!(activity(&r, &later), Activity::Expired);
        }
    }
}

proptest! {
    #[test]
    fn offline_started_permissive_rules_are_never_active(
        start in proptest::option::of(-50i64..50),
        len in 1i64..50,
        now in -100i64..100,
        floor in -100i64..100,
        action in prop::sample::select(vec!["allow", "ignore"]),
    ) {
        let mut r = parse_rule(1, action, json!({}));
        r.activates_at = start.map(t);
        r.expires_at = Some(t(start.unwrap_or(0) + len));
        let clock = RuleClock::offline_started(t(now), t(floor));
        prop_assert!(!activity(&r, &clock).is_active());
        prop_assert!(!activity_at(&r, Some(&clock)).is_active());
    }
}

// ------------------------------------------------------------ governance

#[test]
fn exceptions_governance_and_lifecycle_validation() {
    let path_allow = json!({"id": rule_id(1), "name": "Path",
        "match": {"criterion": {"field": "path.directory", "operator": "starts_with", "values": ["C:\\Tools"]}}, "action": {"type": "allow"}});
    let name_allow = json!({"id": rule_id(2), "name": "Name", "match": {"all": [
        {"criterion": {"field": "path.file_name", "operator": "equals", "values": ["a.exe"]}},
        {"criterion": {"field": "meta.product_name", "operator": "equals", "values": ["A"]}},
    ]}, "action": {"type": "allow"}});
    for (r, want) in [
        (path_allow, true),
        (name_allow, true),
        (r0(3, "allow"), false),
        (r0(4, "deny"), false),
        (
            rule(5, "allow", json!({"metadata": {"exception": true}})),
            true,
        ),
    ] {
        let r: Rule = serde_json::from_value(r).unwrap();
        assert_eq!(is_exception(&r), want, "{}", r.name);
    }

    let inc = rule(
        1,
        "allow",
        json!({"metadata": {"exception": true, "created_at": ts(NOW)}}),
    );
    assert_eq!(
        codes(governed(vec![inc])),
        vec![
            (
                ErrorCode::JustificationRequired,
                "/rule_sets/0/rules/0/metadata/justification".to_owned()
            ),
            (
                ErrorCode::ExceptionIncomplete,
                "/rule_sets/0/rules/0".to_owned()
            ),
        ]
    );
    assert_eq!(
        codes(governed(vec![exception_rule(
            1,
            t(400),
            json!({"approved_at": ts(NOW)})
        )])),
        vec![(
            ErrorCode::ExceptionIncomplete,
            "/rule_sets/0/rules/0".to_owned()
        )]
    );
    assert_eq!(
        codes(governed(vec![exception_rule(
            1,
            t(365),
            json!({"approved_at": ts(NOW)})
        )])),
        vec![]
    );
    assert_eq!(
        codes(governed(vec![rule(
            1,
            "allow",
            json!({"metadata": {"justification": "x"}})
        )])),
        vec![(
            ErrorCode::ReviewDateRequired,
            "/rule_sets/0/rules/0/metadata/review_by".to_owned()
        )]
    );
    assert_eq!(codes(governed(vec![r0(1, "deny")])), vec![]);
    assert_eq!(
        codes(plain(vec![rule(
            1,
            "allow",
            json!({"metadata": {"exception": true}})
        )])),
        vec![]
    );

    // Presets enable governance; explicit false disables it; read_only inline set stays governed.
    let found = codes(doc_with(
        json!({"unknown": {"preset": "e8_ml2"}}),
        vec![r0(1, "allow")],
    ));
    assert!(
        found
            .iter()
            .any(|(c, _)| *c == ErrorCode::JustificationRequired),
        "{found:?}"
    );
    assert_eq!(
        codes(doc_with(
            json!({"unknown": {"preset": "e8_ml2"}, "governance": {"require_justification": false}}),
            vec![r0(1, "allow")]
        )),
        vec![]
    );
    let mut ro = governed(vec![r0(1, "allow")]);
    ro.rule_sets[0].read_only = true;
    let ec = error_codes(ro.clone());
    assert!(
        ec.contains(&ErrorCode::JustificationRequired)
            && ec.contains(&ErrorCode::ReviewDateRequired)
    );
    assert_eq!(review_due(&ro, NOW.date()).len(), 1);

    // Invalid lifecycle/governance fields & decision relevance.
    let bad = vec![
        rule(
            1,
            "allow",
            json!({"activates_at": ts(NOW), "expires_at": ts(NOW)}),
        ),
        rule(2, "allow", json!({"on_expire": "convert_to_audit"})),
        rule(
            3,
            "allow",
            json!({"expires_at": ts(NOW), "on_expire": {"delete_after_days": 0}}),
        ),
    ];
    let fg = codes(doc_with(
        json!({"governance": {"stale_after_days": 0, "expiry_notice_days": [3, 3], "severity": {"no_such_check": "error"}}}),
        bad,
    ));
    for (code, path) in [
        (
            ErrorCode::InvalidActivityWindow,
            "/rule_sets/0/rules/0/expires_at",
        ),
        (
            ErrorCode::OnExpireNotApplicable,
            "/rule_sets/0/rules/1/on_expire",
        ),
        (
            ErrorCode::OnExpireNotApplicable,
            "/rule_sets/0/rules/2/on_expire/delete_after_days",
        ),
        (
            ErrorCode::InvalidGovernance,
            "/policy/governance/stale_after_days",
        ),
        (
            ErrorCode::InvalidGovernance,
            "/policy/governance/expiry_notice_days/1",
        ),
        (
            ErrorCode::InvalidGovernance,
            "/policy/governance/severity/no_such_check",
        ),
    ] {
        assert!(
            fg.contains(&(code, path.to_owned())),
            "{code} {path}: {fg:#?}"
        );
    }
    let a = plain(vec![rule(
        1,
        "allow",
        json!({"metadata": {"justification": "a", "owner": "x"}}),
    )]);
    let b = doc_with(
        json!({"governance": {"stale_after_days": 30}}),
        vec![rule(
            1,
            "allow",
            json!({"metadata": {"justification": "b", "review_by": "2027-01-01"}}),
        )],
    );
    let c = plain(vec![rule(1, "allow", json!({"expires_at": ts(NOW)}))]);
    assert_ne!(a, b);
    assert_eq!(a.decision_relevant(), b.decision_relevant());
    assert_ne!(a.decision_relevant(), c.decision_relevant());

    // Exception 365-day bound counts from approved_at only (#301 F3).
    assert!(
        error_codes(governed(vec![exception_rule(
            1,
            t(5 * 365),
            json!({"approved_at": ts(NOW), "created_at": ts(t(4 * 365))})
        )]))
        .contains(&ErrorCode::ExceptionIncomplete)
    );
    assert!(
        error_codes(governed(vec![exception_rule(
            1,
            t(700),
            json!({"approved_at": ts(NOW), "last_reviewed_at": ts(t(400))})
        )]))
        .contains(&ErrorCode::ExceptionIncomplete)
    );
    let errs = governed(vec![exception_rule(1, t(30), json!({}))])
        .validate()
        .unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.code == ErrorCode::ExceptionIncomplete && e.message.contains("approved_at")),
        "{errs:#?}"
    );
    governed(vec![exception_rule(
        1,
        t(365),
        json!({"approved_at": ts(NOW)}),
    )])
    .validate()
    .unwrap();
}

// --------------------------------------------------------------- reviews

#[test]
fn reviews_campaigns_and_governed_exceptions() {
    let m: Metadata = serde_json::from_value(json!({"created_at": ts(NOW)})).unwrap();
    assert_eq!(
        (
            review_by(&m, Some(ActionKind::Allow)),
            review_by(&m, Some(ActionKind::Deny))
        ),
        (Some(t(365).date()), None)
    );
    let m: Metadata =
        serde_json::from_value(json!({"created_at": ts(NOW), "review_by": "2027-01-01"})).unwrap();
    assert_eq!(
        review_by(&m, Some(ActionKind::Deny)),
        Date::parse("2027-01-01")
    );

    let mut d = plain(vec![
        rule(
            1,
            "allow",
            json!({"metadata": {"review_by": "2026-11-01", "owner": "alice"}}),
        ),
        rule(2, "allow", json!({"metadata": {"created_at": ts(t(-400))}})),
        rule(3, "allow", json!({"metadata": {"review_by": "2027-06-01"}})),
        rule(4, "deny", json!({"metadata": {"review_by": "2020-01-01"}})),
        r0(5, "allow"),
    ]);
    let due = review_due(&d, NOW.date());
    let ids: Vec<String> = due.iter().map(|i| i.rule.rule_id.to_string()).collect();
    assert_eq!(
        (ids, due[2].owner.as_deref()),
        (vec![rule_id(5), rule_id(2), rule_id(1)], Some("alice"))
    );
    let s = review_summary(&d, NOW.date());
    assert_eq!((s.reviewable, s.due, s.reviewed_last_year), (4, 3, 0));

    let rules = &mut d.rule_sets[0].rules;
    review(&mut rules[0], &ReviewAction::Attest, "bob", NOW).unwrap();
    review(
        &mut rules[1],
        &ReviewAction::Renew { expires_at: t(90) },
        "bob",
        NOW,
    )
    .unwrap();
    review(&mut rules[4], &ReviewAction::Retire, "bob", NOW).unwrap();
    assert_eq!(
        (
            rules[0].metadata.review_by,
            rules[0].metadata.last_reviewed_by.as_deref(),
            rules[1].expires_at,
            rules[4].enabled
        ),
        (Some(t(365).date()), Some("bob"), Some(t(90)), false)
    );
    assert!(review_due(&d, NOW.date()).is_empty());
    assert_eq!(review_summary(&d, NOW.date()).reviewed_last_year, 2);
    assert_eq!(
        serde_json::to_string(&review_summary(&d, t(400).date())).unwrap(),
        serde_json::to_string(&review_summary(&d, t(400).date())).unwrap()
    );

    // Undated rules & extreme dates.
    let u = plain(vec![r0(1, "allow")]);
    let udue = review_due(&u, NOW.date());
    let us = review_summary(&u, NOW.date());
    assert_eq!(
        (udue[0].review_by, us.undated, us.earliest_due),
        (None, 1, None)
    );
    assert!(serde_json::to_value(udue).unwrap()[0]["review_by"].is_null());
    let _ = (
        review_summary(&u, Date(i64::MIN)),
        review_summary(&u, Date(i64::MAX)),
    );

    // Renewing & bulk-extending governed exceptions (#301 F3).
    let mut g1 = governed(vec![exception_rule(
        1,
        t(300),
        json!({"approved_at": ts(NOW)}),
    )]);
    g1.clone().validate().unwrap();
    let loc1 = locs_of(&g1)[0];
    review(
        &mut g1.rule_sets[0].rules[0],
        &ReviewAction::Renew { expires_at: t(660) },
        "auditor",
        t(360),
    )
    .unwrap();
    assert_eq!(
        g1.rule_sets[0].rules[0].metadata.approved_by.as_deref(),
        Some("auditor")
    );
    g1.clone().validate().unwrap();
    assert_eq!(
        bulk(
            &mut g1,
            &[loc1],
            &BulkOp::Extend(t(800)),
            "bob",
            "x",
            t(360)
        ),
        Err(BulkError::ExceptionTooLong(loc1))
    );
    bulk(
        &mut g1,
        &[loc1],
        &BulkOp::Extend(t(700)),
        "bob",
        "x",
        t(360),
    )
    .unwrap();
    g1.validate().unwrap();

    let mut g2 = governed(vec![exception_rule(
        1,
        t(300),
        json!({"approved_at": ts(NOW)}),
    )]);
    let loc2 = locs_of(&g2)[0];
    review(
        &mut g2.rule_sets[0].rules[0],
        &ReviewAction::Attest,
        "bob",
        t(300),
    )
    .unwrap();
    assert_eq!(g2.rule_sets[0].rules[0].metadata.approved_at, Some(NOW));
    assert_eq!(
        bulk(
            &mut g2,
            &[loc2],
            &BulkOp::Extend(t(665)),
            "bob",
            "x",
            t(300)
        ),
        Err(BulkError::ExceptionTooLong(loc2))
    );
    bulk(
        &mut g2,
        &[loc2],
        &BulkOp::Extend(t(365)),
        "bob",
        "x",
        t(300),
    )
    .unwrap();
    g2.clone().validate().unwrap();
    let mut ahead = governed(vec![exception_rule(
        1,
        t(30),
        json!({"approved_at": ts(t(200))}),
    )]);
    assert_eq!(
        bulk(
            &mut ahead,
            &[loc2],
            &BulkOp::Extend(t(500)),
            "bob",
            "x",
            NOW
        ),
        Err(BulkError::ExceptionTooLong(loc2))
    );
    let r = &mut g2.rule_sets[0].rules[0];
    let before = r.clone();
    assert_eq!(
        review(
            r,
            &ReviewAction::Renew { expires_at: t(700) },
            "auditor",
            t(300)
        ),
        Err(ChangeError::ExceptionTooLong)
    );
    assert_eq!(*r, before);
    review(
        r,
        &ReviewAction::Renew { expires_at: t(665) },
        "auditor",
        t(300),
    )
    .unwrap();
    assert_eq!(r.metadata.approved_at, Some(t(300)));
    g2.validate().unwrap();
}

// ----------------------------------------------------- notices and bulk

#[test]
fn notices_retirement_and_bulk_operations() {
    let d = plain(vec![
        rule(
            1,
            "allow",
            json!({"expires_at": ts(t(14)), "metadata": {"owner": "alice"}}),
        ),
        rule(2, "allow", json!({"expires_at": ts(t(3))})),
        rule(
            3,
            "allow",
            json!({"expires_at": ts(t(3)), "enabled": false}),
        ),
    ]);
    let (mut all, mut since) = (Vec::new(), Timestamp(NOW.0 - 1));
    for step in 1..=40 {
        let until = Timestamp(NOW.0 + step * DAY / 2);
        all.extend(expiry_notices(&d, since, until));
        since = until;
    }
    let got: Vec<(String, u16)> = all
        .iter()
        .map(|n| (n.rule.rule_id.to_string(), n.days_before))
        .collect();
    assert_eq!(
        got,
        vec![
            (rule_id(1), 14),
            (rule_id(2), 3),
            (rule_id(2), 0),
            (rule_id(1), 3),
            (rule_id(1), 0)
        ]
    );
    assert_eq!(all[0].owner.as_deref(), Some("alice"));
    let d2 = doc_with(
        json!({"governance": {"expiry_notice_days": [7]}}),
        vec![rule(1, "allow", json!({"expires_at": ts(t(14))}))],
    );
    let n = expiry_notices(&d2, NOW, t(30));
    assert_eq!((n.len(), n[0].due_at), (1, t(7)));

    let ret = plain(vec![
        rule(
            1,
            "allow",
            json!({"expires_at": ts(t(-10)), "on_expire": {"delete_after_days": 7}}),
        ),
        rule(
            2,
            "allow",
            json!({"expires_at": ts(t(-3)), "on_expire": {"delete_after_days": 7}}),
        ),
        rule(3, "allow", json!({"expires_at": ts(t(-30))})),
    ]);
    assert_eq!(
        retire_due(&ret, NOW)
            .iter()
            .map(|r| r.rule_id.to_string())
            .collect::<Vec<_>>(),
        vec![rule_id(1)]
    );

    // Bulk ops: reason, extend, retire, unknown, read_only, invalid actor/expiry, comments, governance.
    let mut b = plain(vec![
        r0(1, "allow"),
        rule(2, "allow", json!({"expires_at": ts(t(1))})),
    ]);
    let locs = locs_of(&b);
    assert_eq!(
        bulk(&mut b, &locs, &BulkOp::Disable, "bob", "  ", NOW),
        Err(BulkError::ReasonRequired)
    );
    let cs = bulk(
        &mut b,
        &locs,
        &BulkOp::Extend(t(30)),
        "bob",
        "quarterly extension",
        NOW,
    )
    .unwrap();
    assert_eq!(
        (
            cs.changes.len(),
            cs.reason.as_str(),
            cs.changes[1].expires_at
        ),
        (2, "quarterly extension", (Some(t(1)), Some(t(30))))
    );
    assert!(
        b.rule_sets[0]
            .rules
            .iter()
            .all(|r| r.expires_at == Some(t(30)))
    );
    let cs = bulk(&mut b, &locs, &BulkOp::Retire, "bob", "app removed", NOW).unwrap();
    assert!(cs.changes.iter().all(|c| c.enabled == (true, false)));
    let missing = RuleLocation {
        rule_set_id: SET.parse().unwrap(),
        rule_id: rule_id(9).parse().unwrap(),
    };
    let b0 = b.clone();
    assert_eq!(
        bulk(
            &mut b,
            &[locs[0], missing],
            &BulkOp::Enable,
            "bob",
            "x",
            NOW
        ),
        Err(BulkError::UnknownRule(missing))
    );
    assert_eq!(b, b0);
    b.rule_sets[0].read_only = true;
    assert_eq!(
        bulk(&mut b, &locs, &BulkOp::Enable, "bob", "x", NOW),
        Err(BulkError::ReadOnly(locs[0]))
    );

    let mut r = parse_rule(1, "allow", json!({}));
    let r_orig = r.clone();
    assert_eq!(
        review(&mut r, &ReviewAction::Attest, " ", NOW),
        Err(ChangeError::InvalidActor)
    );
    assert_eq!(
        review(
            &mut r,
            &ReviewAction::Renew { expires_at: t(-1) },
            "bob",
            NOW
        ),
        Err(ChangeError::InvalidExpiry)
    );
    assert_eq!(r, r_orig);
    let mut dc = plain(vec![rule(
        1,
        "allow",
        json!({"metadata": {"comment": "keep me"}}),
    )]);
    let cloc = locs_of(&dc)[0];
    assert_eq!(
        bulk(&mut dc, &[cloc], &BulkOp::Disable, "", "x", NOW),
        Err(BulkError::Invalid(ChangeError::InvalidActor))
    );
    let cs = bulk(&mut dc, &[cloc], &BulkOp::Retire, "bob", "app removed", NOW).unwrap();
    assert_eq!(
        (
            cs.changes[0].comment.0.as_deref(),
            dc.rule_sets[0].rules[0].metadata.comment.as_deref()
        ),
        (Some("keep me"), Some("keep me\nretired: app removed"))
    );
    dc.validate().unwrap();

    let mut g = governed(vec![
        rule(1, "allow", json!({"enabled": false})),
        rule(
            2,
            "allow",
            json!({"enabled": false, "metadata": {"justification": "x", "created_at": ts(NOW)}}),
        ),
    ]);
    g.clone().validate().unwrap();
    let (glocs, g0) = (locs_of(&g), g.clone());
    let err = bulk(&mut g, &glocs, &BulkOp::Enable, "bob", "x", NOW).unwrap_err();
    assert_eq!(
        err,
        BulkError::Governance(
            glocs[0],
            vec![
                ErrorCode::JustificationRequired,
                ErrorCode::ReviewDateRequired
            ]
        )
    );
    assert!(err.to_string().contains("justification_required") && g == g0);
    bulk(&mut g, &glocs[1..], &BulkOp::Enable, "bob", "x", NOW).unwrap();
    g.validate().unwrap();
}

// -------------------------------------------------------------- counters

#[test]
fn evaluator_counters_twins_large_policies_and_restore() {
    let v = valid_rules(vec![
        r0(1, "allow"),
        r0(2, "audit"),
        rule(3, "deny", json!({"enabled": false})),
    ]);
    let e = Evaluator::new(&v).unwrap();
    let counters = e.counters();
    assert_eq!(counters.len(), 2);
    with_subject(|s| {
        for i in 0..3 {
            counters.record(&e.evaluate(s, TRACE), sha('a').as_bytes(), t(i));
        }
    });
    let rep = counters.report(t(5));
    let hits: Vec<(String, u64)> = rep
        .rules
        .iter()
        .map(|r| (r.rule_id.to_string(), r.hits_total))
        .collect();
    assert_eq!(
        (
            rep.revision,
            hits,
            rep.rules[0].last_matched_at,
            rep.rules[0].distinct_objects
        ),
        (2, vec![(rule_id(1), 3), (rule_id(2), 3)], Some(t(2)), 1)
    );

    let vt = valid_rules(vec![rule(
        1,
        "deny",
        json!({"expires_at": ts(NOW), "on_expire": "convert_to_audit"}),
    )]);
    let et = Evaluator::new(&vt).unwrap().at(RuleClock::at(t(1)));
    let ct = et.counters();
    assert_eq!(ct.len(), 1);
    with_subject(|s| ct.record(&et.evaluate(s, TRACE), b"x", t(1)));
    assert_eq!(ct.report(t(2)).rules[0].hits_total, 1);

    let many: Vec<Value> = (0..2000u32).map(|n| json!({
        "id": format!("01936b2e-{:04x}-7{:03x}-9f21-0a1b2c3d4e61", n >> 12, n & 0xfff), "name": "R",
        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [format!("{n:064x}")]}}, "action": {"type": "allow"},
    })).collect();
    let vm = valid_rules(many);
    assert_eq!(
        Evaluator::new(&vm)
            .unwrap()
            .counters()
            .ordinal(vm.document().rule_sets[0].rules[1999].id),
        Some(1999)
    );

    let vr = valid_rules(vec![r0(1, "allow")]);
    let er = Evaluator::new(&vr).unwrap();
    let (cr, d) = (er.counters(), decide_at(&vr, None));
    cr.record(&d, b"x", NOW);
    cr.record(&d, b"y", NOW);
    let sent = cr.report(t(1));
    assert_eq!((sent.rules[0].hits_since_report, sent.snapshot), (2, false));
    let after = er.counters();
    assert!(after.restore(&sent));
    let next = after.report(t(2));
    assert_eq!(
        (next.rules[0].hits_total, next.rules[0].hits_since_report),
        (2, 0)
    );

    let cs = er.counters();
    cs.record(&d, b"z", NOW);
    let snap = cs.snapshot(t(1));
    assert!(snap.snapshot);
    let snap: HitReport = serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
    let after = er.counters();
    assert!(after.restore(&snap));
    assert_eq!(after.report(t(2)).rules[0].hits_since_report, 1);
}
