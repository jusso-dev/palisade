//! Scopes in the pipeline (#38): how they combine with rules, precedence,
//! the instance limit and the window-close directive.

use super::*;
use crate::decision::WindowClose;
use crate::scope::{OnWindowClose, ScopeNote, Token, TrustedTime};

const ADMINS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
const USER: &str = "S-1-5-21-1000-2000-3000-1001";
/// 2026-09-21T10:00:00Z, a Monday.
const MONDAY_10: i64 = 1_789_948_800 + 10 * 3600;

fn policy(rules: Vec<Value>, extra: Value) -> ValidatedPolicy {
    let mut doc =
        serde_json::to_value(document("deny_wins", json!({}), vec![mixed(rules)])).unwrap();
    for (k, v) in extra.as_object().unwrap() {
        doc["policy"][k] = v.clone();
    }
    validated(PolicyDocument::from_json(&doc.to_string()).unwrap())
}
fn p1(rules: Vec<Value>) -> ValidatedPolicy {
    policy(rules, json!({}))
}
fn scoped(n: u32, action: Value, scope: Value) -> Value {
    with(rule(n, hash_a(), action), "scope", scope)
}
fn users_only() -> Value {
    json!({"principals": {"include": [{"sid": USERS}]}})
}

fn business_hours(on_close: &str) -> Value {
    let mut s = json!({"timezone_basis": "utc", "windows": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}]});
    if on_close != "none" {
        s["on_window_close"] = on_close.into();
    }
    if on_close == "warn_then_terminate" {
        s["grace_secs"] = 120.into();
    }
    json!({"schedule": s})
}

fn context(groups: &[(&str, bool)]) -> EvaluationContext {
    let mut c = EvaluationContext::new();
    c.scope.process_token = Some(
        Token::new()
            .with_user(Some(USER), None)
            .with_groups(groups.iter().copied()),
    );
    c.scope.time = Some(TrustedTime {
        unix_secs: MONDAY_10,
        trusted: true,
    });
    c.scope.device_time_zone = Some("UTC".to_owned());
    c
}
fn decide_in(p: &ValidatedPolicy, ctx: &EvaluationContext) -> Decision {
    decide_ctx(p, &facts(), ctx, ObjectType::Executable)
}
fn decide_g(p: &ValidatedPolicy, groups: &[(&str, bool)]) -> Decision {
    decide_in(p, &context(groups))
}

#[test]
fn scope_filtering_intersection_precedence_and_principals() {
    // Out-of-scope rule is absent and not listed as overridden.
    let p = p1(vec![
        scoped(1, deny(), users_only()),
        rule(2, hash_a(), allow()),
    ]);
    let (user, admin) = (
        decide_g(&p, &[(USERS, false)]),
        decide_g(&p, &[(ADMINS, false)]),
    );
    assert_eq!(
        (
            user.outcome(),
            numbers(user.overridden()),
            admin.outcome(),
            winner(&admin)
        ),
        (Outcome::Blocked, vec![2], Outcome::Allowed, Some(2))
    );
    assert!(admin.overridden().is_empty());

    // Scopes intersect down policy -> rule_set -> rule.
    let p = policy(
        vec![scoped(
            1,
            allow(),
            json!({"devices": {"include": [{"tag": "dept=finance"}]}}),
        )],
        json!({"scope": {"sessions": {"types": ["console"]}}, "rule_set_scopes": [{"rule_set": set_id(1), "scopes": [users_only()]}]}),
    );
    let mut c = context(&[(USERS, false)]);
    c.device.tags = Some(vec!["dept=finance".to_owned()]);
    c.session.session_type = Some(crate::context::SessionType::Console);
    assert_eq!(decide_in(&p, &c).outcome(), Outcome::Allowed);
    let mut rdp = c.clone();
    rdp.session.session_type = Some(crate::context::SessionType::Rdp);
    let admin = EvaluationContext {
        scope: context(&[(ADMINS, false)]).scope,
        ..c.clone()
    };
    let mut hr = c;
    hr.device.tags = Some(vec!["dept=hr".to_owned()]);
    for miss in [rdp, admin, hr] {
        assert_eq!(
            decide_in(&p, &miss).reason_code(),
            ReasonCode::ImplicitDenyUnknown
        );
    }

    // Scopes do not change specificity or precedence.
    let sp = validated(document(
        "specificity",
        json!({}),
        vec![mixed(vec![
            scoped(1, allow(), users_only()),
            rule(2, publisher(), deny()),
        ])],
    ));
    assert_eq!(
        (
            winner(&decide_g(&sp, &[(USERS, false)])),
            winner(&decide_g(&sp, &[]))
        ),
        (Some(1), Some(2))
    );

    // Complete token out-of-scope is NoMatch with empty notes.
    let p_u = p1(vec![scoped(1, allow(), users_only())]);
    let (admin_ctx, vars, f) = (context(&[(ADMINS, false)]), PathVariables::new(), facts());
    let ev = Evaluator::new(&p_u).unwrap();
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: &f,
        variables: &vars,
        context: &admin_ctx,
    };
    let s = ev
        .scope_of(crate::model::RuleId(rule_id(1).parse().unwrap()), &subject)
        .unwrap();
    assert_eq!(s.result, Tri::NoMatch);
    assert!(s.notes.is_empty(), "{:?}", s.notes);
    let d = decide_in(&p_u, &admin_ctx);
    assert_eq!(d.reason_code(), ReasonCode::ImplicitDenyUnknown);
    assert!(d.scope_notes().is_empty());

    // Unknown scopes fail allows closed, follow unknown_as for denies.
    let unknown = EvaluationContext::new();
    let d = decide_in(&p_u, &unknown);
    assert_eq!(
        (d.reason_code(), d.scope_notes()),
        (
            ReasonCode::ImplicitDenyUnknown,
            [ScopeNote::FactMissing].as_slice()
        )
    );
    assert_eq!(
        decide_in(
            &p1(vec![
                scoped(1, deny(), users_only()),
                rule(2, hash_a(), allow())
            ]),
            &unknown
        )
        .outcome(),
        Outcome::Allowed
    );
    assert_eq!(
        decide_in(
            &p1(vec![
                scoped(
                    1,
                    json!({"type": "deny", "unknown_as": "match"}),
                    users_only()
                ),
                rule(2, hash_a(), allow())
            ]),
            &unknown
        )
        .outcome(),
        Outcome::Blocked
    );

    // Stale cloud group cache reports ScopeStale; filtered admin tokens read restrictively.
    let (tid, oid) = (
        "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e",
    );
    let pc = p1(vec![scoped(
        1,
        allow(),
        json!({"principals": {"include": [{"cloud_group": {"tenant_id": tid, "object_id": oid}}]}}),
    )]);
    let mut cc = context(&[]);
    cc.scope.process_token =
        Some(Token::new().with_cloud_groups(MONDAY_10 - 2 * 86_400, [(tid, oid)]));
    let d = decide_in(&pc, &cc);
    assert_eq!(d.outcome(), Outcome::Blocked);
    assert!(d.scope_notes().contains(&ScopeNote::ScopeStale));

    let admins = json!({"principals": {"include": [{"well_known": "administrators"}]}});
    let allow_admins = p1(vec![scoped(1, allow(), admins.clone())]);
    let (filtered, elevated) = (
        context(&[(USERS, false), (ADMINS, true)]),
        context(&[(USERS, false), (ADMINS, false)]),
    );
    assert_eq!(
        (
            decide_in(&allow_admins, &filtered).outcome(),
            decide_in(&allow_admins, &elevated).outcome()
        ),
        (Outcome::Blocked, Outcome::Allowed)
    );
    assert_eq!(
        decide_in(
            &p1(vec![scoped(1, deny(), admins), rule(2, hash_a(), allow())]),
            &filtered
        )
        .outcome(),
        Outcome::Blocked
    );
}

#[test]
fn schedules_window_close_and_instance_limits() {
    let p = p1(vec![scoped(1, allow(), business_hours("none"))]);
    let mut c = context(&[]);
    assert_eq!(decide_in(&p, &c).outcome(), Outcome::Allowed);
    c.scope.time = Some(TrustedTime {
        unix_secs: MONDAY_10 + 8 * 3600,
        trusted: true,
    });
    assert_eq!(
        decide_in(&p, &c).reason_code(),
        ReasonCode::ImplicitDenyUnknown
    );
    assert_eq!(
        decide_in(
            &p1(vec![
                scoped(1, deny(), business_hours("none")),
                rule(2, hash_a(), allow())
            ]),
            &c
        )
        .outcome(),
        Outcome::Allowed
    );

    // Untrusted clock disables scheduled allows while scheduled denies stay active.
    let p_both = p1(vec![
        scoped(1, allow(), business_hours("none")),
        with(
            rule(2, publisher(), deny()),
            "scope",
            business_hours("none"),
        ),
    ]);
    c.scope.time = Some(TrustedTime {
        unix_secs: MONDAY_10 + 8 * 3600,
        trusted: false,
    });
    let d = decide_in(&p_both, &c);
    assert_eq!(
        (d.outcome(), winner(&d)),
        (Outcome::Blocked, Some(2)),
        "scheduled deny stays active"
    );
    assert!(d.scope_notes().contains(&ScopeNote::ClockUntrusted));

    // Window-close directive carries close time, including local time zones.
    let d = decide_g(
        &p1(vec![scoped(
            1,
            allow(),
            business_hours("warn_then_terminate"),
        )]),
        &[],
    );
    assert_eq!(
        (d.outcome(), d.directives().window_close),
        (
            Outcome::Allowed,
            Some(WindowClose {
                action: OnWindowClose::WarnThenTerminate,
                grace_secs: 120,
                closes_at: Some(MONDAY_10 + 7 * 3600),
            })
        )
    );
    let pl = p1(vec![scoped(
        1,
        allow(),
        json!({"schedule": {"windows": [{"days": ["mon"], "start": "00:00", "end": "00:00"}], "on_window_close": "warn"}}),
    )]);
    let mut cz = context(&[]);
    cz.scope.device_time_zone = None;
    assert_eq!(decide_in(&pl, &cz).outcome(), Outcome::Blocked);
    cz.scope.device_time_zone = Some("Australia/Sydney".to_owned());
    let close = decide_in(&pl, &cz).directives().window_close.unwrap();
    assert_eq!(
        (close.action, close.grace_secs, close.closes_at),
        (OnWindowClose::Warn, 300, Some(MONDAY_10 + 4 * 3600))
    );

    // Instance limits & audit relaxation keeping allow's directives.
    let pi = p1(vec![
        scoped(1, allow(), json!({"max_instances_per_session": 2})),
        with_types(rule(2, folder(), trust()), &["executable"]),
    ]);
    let mut ci = context(&[]);
    for (running, outcome) in [
        (0, Outcome::Allowed),
        (1, Outcome::Allowed),
        (2, Outcome::Blocked),
        (5, Outcome::Blocked),
    ] {
        ci.scope.instances_in_session = Some(running);
        let d = decide_in(&pi, &ci);
        assert_eq!(d.outcome(), outcome, "{running} running");
        if outcome == Outcome::Blocked {
            assert_eq!(
                (d.reason_code(), winner(&d), numbers(d.overridden())),
                (ReasonCode::InstanceLimit, Some(1), vec![2])
            );
            assert!(
                d.directives().trust_sources.is_empty()
                    && d.scope_notes().contains(&ScopeNote::InstanceLimit)
            );
        } else {
            assert_eq!(d.directives().trust_sources.len(), 1);
        }
    }
    ci.scope.instances_in_session = None;
    assert_eq!(decide_in(&pi, &ci).reason_code(), ReasonCode::InstanceLimit);

    let eval_audit = |p: &ValidatedPolicy, ctx: &EvaluationContext| {
        let (vars, f) = (PathVariables::new(), facts());
        let subject = Subject {
            object_type: ObjectType::Executable,
            facts: &f,
            variables: &vars,
            context: ctx,
        };
        let ev = Evaluator::new(p).unwrap();
        (
            ev.evaluate(&subject, TRACE),
            ev.evaluate_in(
                &subject,
                &crate::mode::DeviceState::of(&p.document().policy),
                TRACE,
            )
            .unwrap(),
        )
    };
    ci.scope.instances_in_session = Some(1);
    let (_, d) = eval_audit(
        &policy(
            vec![scoped(1, allow(), json!({"max_instances_per_session": 1}))],
            json!({"mode": "audit"}),
        ),
        &ci,
    );
    assert_eq!(
        (d.outcome(), d.would_have_been()),
        (Outcome::AllowedAudit, Outcome::Blocked)
    );

    let mut scope = business_hours("warn");
    scope["max_instances_per_session"] = 1.into();
    let contained = with(
        scoped(
            1,
            json!({"type": "allow_contained", "profile_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e90"}),
            scope,
        ),
        "effects",
        json!({"tags": ["licensed"]}),
    );
    let (blocked, d) = eval_audit(&policy(vec![contained], json!({"mode": "audit"})), &ci);
    assert_eq!(
        (
            blocked.reason_code(),
            blocked.directives().containment.is_none()
        ),
        (ReasonCode::InstanceLimit, true)
    );
    assert_eq!(blocked.effects().tags, vec!["licensed".to_owned()]);
    assert_eq!(
        (
            d.outcome(),
            d.directives().containment.is_some(),
            d.directives().window_close.map(|w| w.action)
        ),
        (Outcome::AllowedAudit, true, Some(OnWindowClose::Warn))
    );
}

fn scope_strategy() -> impl Strategy<Value = Value> {
    let principal = prop_oneof![
        Just(json!({"sid": USERS})),
        Just(json!({"sid": ADMINS})),
        Just(json!({"well_known": "everyone"})),
    ];
    let session = proptest::sample::select(vec!["console", "rdp", "service"]);
    (
        proptest::collection::vec(principal.clone(), 0..2),
        proptest::collection::vec(principal, 0..2),
        proptest::option::of(session),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(include, exclude, session, any, negate)| {
            let mut s = json!({});
            if !include.is_empty() || !exclude.is_empty() {
                s["principals"] = json!({"include": include, "exclude": exclude});
            }
            if let Some(t) = session {
                s["sessions"] = json!({"types": [t]});
            }
            if any {
                s["combine"] = "any".into();
            }
            if negate && (s.get("principals").is_some() || s.get("sessions").is_some()) {
                s["negate"] = true.into();
            }
            s
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_rule_scope_never_widens_a_rule(
        scope in scope_strategy(),
        groups in proptest::collection::vec(
            (proptest::sample::select(vec![USERS, ADMINS]), any::<bool>()), 0..3),
        session in proptest::option::of(proptest::sample::select(vec![
            crate::context::SessionType::Console,
            crate::context::SessionType::Rdp,
        ])),
        is_allow in any::<bool>(),
    ) {
        let action = if is_allow { allow() } else { deny() };
        let plain = p1(vec![rule(1, hash_a(), action.clone())]);
        let with_scope = p1(vec![scoped(1, action, scope)]);
        let mut c = context(&groups);
        c.session.session_type = session;
        let before = decide_in(&plain, &c);
        let after = decide_in(&with_scope, &c);
        if after.matched_rule().is_some() {
            prop_assert_eq!(before.matched_rule(), after.matched_rule());
        }
        if after.matched_rule().is_none() {
            prop_assert_eq!(after.reason_code(), ReasonCode::ImplicitDenyUnknown);
        }
    }
}
