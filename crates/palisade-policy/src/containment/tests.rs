//! Tests of the containment model, validation, evaluation, templates,
//! auto-population and event rate limiting.

use jiff::tz::TimeZone;
use proptest::prelude::*;
use serde_json::json;

use super::autopop::{AuditHit, is_user_writable_executable, propose};
use super::events::{DecisionEvent, RateLimiter};
use super::model::limits;
use super::templates::{RESTRICT_PROFILE_ID, SCRIPT_HOSTS_ID, restrict_profile, template_pack};
use super::*;
use crate::context::EvaluationContext;
use crate::model::{ContainmentProfileRef, RuleId};
use crate::scope::NoLibrary;

fn pid(n: u8) -> ContainmentProfileRef {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e{n:02x}")
        .parse()
        .map(ContainmentProfileRef)
        .unwrap()
}

fn profile(n: u8, body: serde_json::Value) -> ContainmentProfile {
    let mut v = json!({
        "id": pid(n).to_string(),
        "name": format!("profile {n}"),
        "version": 1,
        "mode": "enforce",
        "scope": {"attachment": "attached"},
    });
    v.as_object_mut()
        .unwrap()
        .extend(body.as_object().unwrap().clone());
    serde_json::from_value(v).unwrap()
}

fn set(profiles: &[ContainmentProfile], precedence: CombinePrecedence) -> ProfileSet {
    ProfileSet::compile(
        profiles,
        ContainmentSettings {
            precedence,
            ..ContainmentSettings::default()
        },
        &NoLibrary,
    )
    .unwrap()
}

const NOW: When<'static> = When {
    unix_secs: 1_800_000_000,
    endpoint_zone: None,
};

fn vars() -> PathVars {
    PathVars {
        app_dir: Some(r"C:\Apps\Tool".to_owned()),
        temp: Some(r"C:\Users\u\AppData\Local\Temp".to_owned()),
        user_profile: Some(r"C:\Users\u".to_owned()),
    }
}

fn file(
    op: Operation,
    path: &str,
    v: &PathVars,
    s: &ProfileSet,
    ids: &[ContainmentProfileRef],
) -> Outcome {
    s.decide(
        ids,
        &Request {
            kind: SectionKind::File,
            operation: op,
            resource: Resource::Path(path),
            vars: v,
        },
        NOW,
    )
    .outcome
}

fn connect<'a>(addr: &str, host: Option<&'a str>, port: u16, v: &'a PathVars) -> Request<'a> {
    Request {
        kind: SectionKind::NetworkApp,
        operation: Operation::Connect,
        resource: Resource::Network {
            addr: Some(addr.parse().unwrap()),
            host,
            port,
        },
        vars: v,
    }
}

fn launch<'a>(image: &'a str, v: &'a PathVars) -> Request<'a> {
    Request {
        kind: SectionKind::ChildProcess,
        operation: Operation::Launch,
        resource: Resource::Path(image),
        vars: v,
    }
}

// ---------------------------------------------------------------- model --

#[test]
fn a_full_profile_round_trips_through_json() {
    let p = profile(
        1,
        json!({
            "description": "d",
            "inherit": "children",
            "scope": {
                "attachment": "standalone",
                "target": {"kind": "process_tree_of", "images": ["**\\powershell.exe"]},
                "conditions": {"sessions": {"types": ["rdp"]}}
            },
            "sections": [{
                "kind": "network_app",
                "mode": "audit",
                "stance": "deny_all_except",
                "exceptions": [{
                    "resource": {"network": {"to": {"cidr": "10.0.0.0/8"}, "ports": [{"from": 443}]}},
                    "operations": ["connect"]
                }]
            }],
            "schedule": {"zone": {"fixed": "Australia/Sydney"}, "when": {"windows": [{"days": ["mon"], "start": "09:00", "end": "17:00"}]}},
            "expires_at": "2027-01-01T00:00:00Z",
            "notify": true,
            "owner": "secops",
            "justification": "j",
            "ticket_ref": "CHG-1",
            "review_by": "2026-12-31T00:00:00Z"
        }),
    );
    let text = serde_json::to_string(&p).unwrap();
    let back: ContainmentProfile = serde_json::from_str(&text).unwrap();
    assert_eq!(back, p);
    assert!(validate(&p).is_empty(), "{:?}", validate(&p));
}

#[test]
fn unknown_fields_are_rejected() {
    let bad = json!({
        "id": pid(1).to_string(), "name": "x", "version": 1, "mode": "enforce",
        "scope": {"attachment": "attached"}, "surprise": true
    });
    assert!(serde_json::from_value::<ContainmentProfile>(bad).is_err());
}

#[test]
fn defaults_inherit_to_descendants_and_log() {
    let p = profile(1, json!({}));
    assert_eq!(p.inherit, Inherit::Descendants);
    assert!(p.log);
    assert!(!p.notify);
    let s = ContainmentSettings::default();
    assert_eq!(s.precedence, CombinePrecedence::DenyWins);
    assert!(s.follow_brokered_launches);
    assert_eq!(s.event_rate_limit_secs, 60);
}

#[test]
fn every_section_kind_has_operations_and_a_name() {
    for k in SectionKind::ALL {
        assert!(!k.operations().is_empty());
        let json = serde_json::to_value(k).unwrap();
        assert_eq!(json, json!(k.as_str()));
    }
    assert!(!SectionKind::Clipboard.is_enforced());
}

// ----------------------------------------------------------- validation --

fn codes(p: &ContainmentProfile) -> Vec<&'static str> {
    validate(p).into_iter().map(|i| i.code).collect()
}

#[test]
fn validation_reports_each_problem() {
    let p = profile(
        1,
        json!({
            "name": "",
            "sections": [
                {"kind": "file", "stance": "allow_all_except", "section_mode_override": true,
                 "exceptions": [
                    {"resource": {"path": "C:\\a**b"}},
                    {"resource": {"network": {"to": {"domain": "x.org"}}}},
                    {"resource": {"path": "C:\\x"}, "operations": ["connect"]},
                    {"resource": {"path": "C:\\x"}, "operations": ["read", "read"]},
                    {"resource": {"path": "C:\\x"}, "break_inheritance": true}
                 ]},
                {"kind": "file", "stance": "deny_all_except"},
                {"kind": "registry", "stance": "allow_all_except",
                 "exceptions": [{"resource": {"path": "%TEMP%\\x"}}]},
                {"kind": "network_app", "stance": "allow_all_except",
                 "exceptions": [{"resource": {"network": {"to": {"cidr": "10.0.0.1/8"}, "ports": [{"from": 9, "to": 1}]}}}]},
                {"kind": "clipboard", "stance": "deny_all_except"}
            ],
            "schedule": {"zone": {"fixed": "Nowhere/Land"}, "when": {"timezone_basis": "utc"}},
            "scope": {"attachment": "standalone", "target": {"kind": "app_ref", "apps": []}}
        }),
    );
    let c = codes(&p);
    for expected in [
        "text_missing",
        "section_override_without_mode",
        "pattern_invalid",
        "resource_kind_mismatch",
        "operation_invalid",
        "operation_duplicate",
        "break_inheritance_invalid",
        "section_duplicate",
        "ports_invalid",
        "section_future",
        "schedule_basis_set",
        "schedule_zone_unknown",
        "target_empty",
    ] {
        assert!(c.contains(&expected), "missing {expected} in {c:?}");
    }
    assert!(has_errors(&validate(&p)));
}

#[test]
fn an_allowing_child_exception_may_break_inheritance_with_a_warning() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "child_process", "stance": "deny_all_except",
            "exceptions": [{"resource": {"path": "C:\\Program Files\\Updater\\up.exe"}, "break_inheritance": true}]}]}),
    );
    let issues = validate(&p);
    assert!(!has_errors(&issues));
    assert_eq!(codes(&p), ["break_inheritance_audited"]);
}

#[test]
fn compiling_an_invalid_profile_fails_and_names_it() {
    let p = profile(3, json!({"name": ""}));
    match ProfileSet::compile(&[p], ContainmentSettings::default(), &NoLibrary) {
        Err(ProfileSetError::Invalid { profile, .. }) => assert_eq!(profile, pid(3)),
        other => panic!("{other:?}"),
    }
    let a = profile(1, json!({}));
    assert_eq!(
        ProfileSet::compile(&[a.clone(), a], ContainmentSettings::default(), &NoLibrary)
            .unwrap_err(),
        ProfileSetError::Duplicate(pid(1))
    );
}

// ---------------------------------------------------------------- modes --

#[test]
fn the_stricter_of_profile_and_section_mode_applies_unless_overridden() {
    let deny_all = |mode: &str, section_mode: Option<&str>, ovr: bool| {
        let mut sec = json!({"kind": "file", "stance": "deny_all_except"});
        if let Some(m) = section_mode {
            sec["mode"] = json!(m);
        }
        if ovr {
            sec["section_mode_override"] = json!(true);
        }
        profile(1, json!({"mode": mode, "sections": [sec]}))
    };
    let v = vars();
    let run = |p: ContainmentProfile| {
        file(
            Operation::Read,
            r"C:\x",
            &v,
            &set(&[p], CombinePrecedence::DenyWins),
            &[pid(1)],
        )
    };
    assert_eq!(run(deny_all("audit", None, false)), Outcome::Audit);
    assert_eq!(
        run(deny_all("audit", Some("enforce"), false)),
        Outcome::Deny
    );
    assert_eq!(
        run(deny_all("enforce", Some("audit"), false)),
        Outcome::Deny
    );
    assert_eq!(
        run(deny_all("enforce", Some("audit"), true)),
        Outcome::Audit
    );
    assert_eq!(run(deny_all("enforce", Some("off"), true)), Outcome::Allow);
    assert_eq!(
        run(deny_all("off", Some("enforce"), false)),
        Outcome::Allow,
        "an off profile is inactive"
    );
}

// --------------------------------------------------- sections and order --

#[test]
fn exceptions_are_ordered_and_the_first_match_wins() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "file", "stance": "allow_all_except", "exceptions": [
            {"resource": {"path": "C:\\data\\public\\**"}, "effect": "allow"},
            {"resource": {"path": "C:\\data\\**"}, "operations": ["write", "create", "delete", "rename"]}
        ]}]}),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let v = vars();
    assert_eq!(
        file(Operation::Write, r"C:\data\public\a", &v, &s, &[pid(1)]),
        Outcome::Allow
    );
    assert_eq!(
        file(Operation::Write, r"C:\data\secret\a", &v, &s, &[pid(1)]),
        Outcome::Deny
    );
    assert_eq!(
        file(Operation::Read, r"C:\data\secret\a", &v, &s, &[pid(1)]),
        Outcome::Allow
    );
    let d = s.decide(
        &[pid(1)],
        &Request {
            kind: SectionKind::File,
            operation: Operation::Write,
            resource: Resource::Path(r"C:\data\x"),
            vars: &v,
        },
        NOW,
    );
    assert_eq!(d.decided_by.unwrap().exception, Some(1));
}

#[test]
fn a_profile_without_the_section_does_not_contribute() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "registry", "stance": "deny_all_except"}]}),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let d = s.decide(&[pid(1)], &connect("8.8.8.8", None, 443, &vars()), NOW);
    assert_eq!(d.outcome, Outcome::Allow);
    assert!(d.decided_by.is_none());
    assert!(d.verdicts.is_empty());
}

#[test]
fn unknown_profile_ids_are_ignored() {
    let s = set(&[], CombinePrecedence::DenyWins);
    assert_eq!(
        file(Operation::Read, r"C:\x", &vars(), &s, &[pid(9)]),
        Outcome::Allow
    );
}

// ----------------------------------------------------------- precedence --

fn net_profiles() -> Vec<ContainmentProfile> {
    vec![
        // Profile 1 denies the internet broadly.
        profile(
            1,
            json!({"sections": [{"kind": "network_app", "stance": "allow_all_except", "exceptions": [
                {"resource": {"network": {"to": {"class": "internet"}}}}
            ]}]}),
        ),
        // Profile 2 allows one /24 specifically.
        profile(
            2,
            json!({"sections": [{"kind": "network_app", "stance": "deny_all_except", "exceptions": [
                {"resource": {"network": {"to": {"cidr": "93.184.216.0/24"}}}}
            ]}]}),
        ),
    ]
}

#[test]
fn deny_wins_lets_any_deny_decide() {
    let s = set(&net_profiles(), CombinePrecedence::DenyWins);
    let v = vars();
    let d = s.decide(
        &[pid(1), pid(2)],
        &connect("93.184.216.34", None, 443, &v),
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.decided_by.unwrap().profile, pid(1));
    assert_eq!(d.verdicts.len(), 2, "the trace keeps every verdict");
}

#[test]
fn most_specific_wins_lets_the_narrower_exception_decide() {
    let s = set(&net_profiles(), CombinePrecedence::MostSpecificWins);
    let v = vars();
    let d = s.decide(
        &[pid(2), pid(1)],
        &connect("93.184.216.34", None, 443, &v),
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Allow);
    assert_eq!(d.decided_by.unwrap().profile, pid(2));
    // Elsewhere on the internet only profile 1's exception matches, and
    // profile 2's stance denies anyway.
    let d = s.decide(&[pid(1), pid(2)], &connect("8.8.8.8", None, 443, &v), NOW);
    assert_eq!(d.outcome, Outcome::Deny);
}

#[test]
fn most_specific_ties_go_to_the_deny() {
    let a = profile(
        1,
        json!({"sections": [{"kind": "file", "stance": "allow_all_except", "exceptions": [
        {"resource": {"path": "C:\\x\\*"}}]}]}),
    );
    let b = profile(
        2,
        json!({"sections": [{"kind": "file", "stance": "deny_all_except", "exceptions": [
        {"resource": {"path": "C:\\x\\*"}}]}]}),
    );
    let s = set(&[a, b], CombinePrecedence::MostSpecificWins);
    let d = s.decide(
        &[pid(2), pid(1)],
        &Request {
            kind: SectionKind::File,
            operation: Operation::Read,
            resource: Resource::Path(r"C:\x\y"),
            vars: &vars(),
        },
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.decided_by.unwrap().profile, pid(1));
}

#[test]
fn an_enforced_deny_outranks_an_audited_one() {
    let a = profile(
        1,
        json!({"mode": "audit", "sections": [{"kind": "file", "stance": "deny_all_except"}]}),
    );
    let b = profile(
        2,
        json!({"sections": [{"kind": "file", "stance": "deny_all_except"}]}),
    );
    let s = set(&[a, b], CombinePrecedence::DenyWins);
    let d = s.decide(
        &[pid(1), pid(2)],
        &Request {
            kind: SectionKind::File,
            operation: Operation::Read,
            resource: Resource::Path(r"C:\x"),
            vars: &vars(),
        },
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(d.decided_by.unwrap().profile, pid(2));
}

// --------------------------------------------------------- inheritance --

#[test]
fn break_inheritance_names_the_profile_the_child_drops() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "child_process", "stance": "deny_all_except", "exceptions": [
            {"resource": {"path": "C:\\Program Files\\Updater\\up.exe"}, "break_inheritance": true},
            {"resource": {"path": "**\\notepad.exe"}}
        ]}]}),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let v = vars();
    let d = s.decide(
        &[pid(1)],
        &launch(r"C:\Program Files\Updater\up.exe", &v),
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Allow);
    assert_eq!(d.uninherited, [pid(1)]);
    let d = s.decide(&[pid(1)], &launch(r"C:\Windows\notepad.exe", &v), NOW);
    assert!(d.uninherited.is_empty());
    let d = s.decide(&[pid(1)], &launch(r"C:\Windows\cmd.exe", &v), NOW);
    assert_eq!(d.outcome, Outcome::Deny);
}

// ------------------------------------------------ schedule and expiry --

#[test]
fn expired_profiles_stop_applying_and_are_reported() {
    let p = profile(
        1,
        json!({"expires_at": "2027-01-15T08:00:00Z", "sections": [{"kind": "file", "stance": "deny_all_except"}]}),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let exp = s.get(pid(1)).unwrap();
    let t: i64 = "2027-01-15T08:00:00Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_second();
    assert!(!exp.expired(t - 1));
    assert!(exp.expired(t));
    assert_eq!(s.expired(t), [pid(1)]);
    assert!(s.expired(t - 1).is_empty());
    let v = vars();
    let at = |unix_secs| {
        s.decide(
            &[pid(1)],
            &Request {
                kind: SectionKind::File,
                operation: Operation::Read,
                resource: Resource::Path(r"C:\x"),
                vars: &v,
            },
            When {
                unix_secs,
                endpoint_zone: None,
            },
        )
        .outcome
    };
    assert_eq!(at(t - 1), Outcome::Deny);
    assert_eq!(at(t), Outcome::Allow);
}

fn sydney(y: i16, m: i8, d: i8, h: i8, min: i8) -> i64 {
    let tz = TimeZone::get("Australia/Sydney").unwrap();
    jiff::civil::date(y, m, d)
        .at(h, min, 0, 0)
        .to_zoned_datetime(tz)
        .unwrap()
        .timestamp()
        .as_second()
}

#[test]
fn weekly_windows_follow_local_time_across_a_dst_change() {
    // Sydney moves from UTC+10 to UTC+11 on Sunday 4 October 2026.
    let p = profile(
        1,
        json!({
            "schedule": {"zone": {"fixed": "Australia/Sydney"},
                         "when": {"windows": [{"days": ["sun"], "start": "09:00", "end": "10:00"}]}},
            "sections": [{"kind": "file", "stance": "deny_all_except"}]
        }),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let c = s.get(pid(1)).unwrap();
    let active = |t| {
        c.is_active(When {
            unix_secs: t,
            endpoint_zone: None,
        })
    };
    for day in [(9, 27), (10, 4), (10, 11)] {
        assert!(active(sydney(2026, day.0, day.1, 9, 30)), "{day:?} 09:30");
        assert!(!active(sydney(2026, day.0, day.1, 10, 30)), "{day:?} 10:30");
        assert!(!active(sydney(2026, day.0, day.1, 8, 30)), "{day:?} 08:30");
    }
    // The same UTC instant as 09:30 the week before is 10:30 after the
    // change: outside the window.
    let before = sydney(2026, 9, 27, 9, 30);
    assert!(!active(before + 7 * 86_400));
}

#[test]
fn endpoint_local_schedules_use_the_endpoint_zone_and_fail_closed_without_one() {
    let p = profile(
        1,
        json!({
            "schedule": {"when": {"windows": [{"days": ["mon","tue","wed","thu","fri","sat","sun"], "start": "09:00", "end": "10:00"}]}},
            "sections": [{"kind": "file", "stance": "deny_all_except"}]
        }),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let c = s.get(pid(1)).unwrap();
    let tz = TimeZone::get("Australia/Sydney").unwrap();
    let t = sydney(2026, 12, 10, 12, 0);
    assert!(!c.is_active(When {
        unix_secs: t,
        endpoint_zone: Some(&tz)
    }));
    assert!(
        c.is_active(When {
            unix_secs: t,
            endpoint_zone: None
        }),
        "unknown zone reads as active"
    );
}

// ---------------------------------------------------------- targeting --

#[test]
fn standalone_targets_select_processes() {
    let rule: RuleId = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001".parse().unwrap();
    let mk = |n, target: serde_json::Value| {
        profile(
            n,
            json!({"scope": {"attachment": "standalone", "target": target}}),
        )
    };
    let profiles = vec![
        mk(1, json!({"kind": "app_ref", "apps": ["app.shell"]})),
        mk(2, json!({"kind": "rule_ref", "rules": [rule.to_string()]})),
        mk(3, json!({"kind": "any_permitted"})),
        mk(4, json!({"kind": "any_unpermitted"})),
        mk(
            5,
            json!({"kind": "process_tree_of", "images": ["**\\powershell.exe"]}),
        ),
        mk(6, json!({"kind": "file_origin", "origins": ["internet"]})),
        profile(7, json!({})),
    ];
    let s = set(&profiles, CombinePrecedence::DenyWins);
    let ctx = EvaluationContext::default();
    let apps = ["app.shell".to_owned()];
    let facts = TargetFacts {
        app_ids: &apps,
        rule: Some(rule),
        attached: Some(pid(7)),
        permitted: true,
        image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe",
        origin: Some(FileOrigin::Internet),
    };
    let got: Vec<_> = s
        .targets(&facts, &ctx, NOW)
        .into_iter()
        .map(|a| a.profile)
        .collect();
    assert_eq!(got, [pid(1), pid(2), pid(3), pid(5), pid(6), pid(7)]);
    let facts = TargetFacts {
        permitted: false,
        image_path: r"C:\x.exe",
        ..TargetFacts::default()
    };
    let got: Vec<_> = s
        .targets(&facts, &ctx, NOW)
        .into_iter()
        .map(|a| a.profile)
        .collect();
    assert_eq!(got, [pid(4)]);
}

#[test]
fn targeting_conditions_that_cannot_be_decided_still_contain() {
    let p = profile(
        1,
        json!({"scope": {"attachment": "standalone", "target": {"kind": "any_permitted"},
        "conditions": {"sessions": {"types": ["rdp"]}}}}),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let facts = TargetFacts {
        permitted: true,
        ..TargetFacts::default()
    };
    // No session facts: unknown, which contains.
    assert_eq!(
        s.targets(&facts, &EvaluationContext::default(), NOW).len(),
        1
    );
    let mut ctx = EvaluationContext::default();
    ctx.session.session_type = Some(crate::context::SessionType::Console);
    assert!(s.targets(&facts, &ctx, NOW).is_empty());
    ctx.session.session_type = Some(crate::context::SessionType::Rdp);
    assert_eq!(s.targets(&facts, &ctx, NOW).len(), 1);
}

#[test]
fn unknown_lineage_stance_defaults_to_contain_with_descendant_profiles() {
    let d = profile(1, json!({}));
    let c = profile(2, json!({"inherit": "children"}));
    let s = set(std::slice::from_ref(&c), CombinePrecedence::DenyWins);
    assert_eq!(s.unknown_lineage_stance(), UnknownLineageStance::Ignore);
    assert!(s.unknown_lineage_profiles().is_empty());
    let s = set(&[d, c], CombinePrecedence::DenyWins);
    assert_eq!(s.unknown_lineage_stance(), UnknownLineageStance::Contain);
    assert_eq!(s.unknown_lineage_profiles(), [pid(1)]);
    let s = ProfileSet::compile(
        &[profile(1, json!({}))],
        ContainmentSettings {
            unknown_lineage_stance: Some(UnknownLineageStance::Ignore),
            ..ContainmentSettings::default()
        },
        &NoLibrary,
    )
    .unwrap();
    assert!(s.unknown_lineage_profiles().is_empty());
}

// ------------------------------------------------------------ deltas --

#[test]
fn upsert_replaces_one_profile_and_refuses_stale_versions() {
    let mut s = set(&net_profiles(), CombinePrecedence::DenyWins);
    let v = vars();
    assert_eq!(
        s.decide(&[pid(1)], &connect("8.8.8.8", None, 443, &v), NOW)
            .outcome,
        Outcome::Deny
    );
    let mut edited = net_profiles().remove(0);
    edited.version = 2;
    edited.sections[0].exceptions.insert(
        0,
        Exception {
            resource: ResourcePattern::Network(NetworkPattern {
                to: NetworkDestination::Cidr("8.8.8.0/24".into()),
                ports: vec![],
            }),
            operations: vec![],
            effect: Some(Effect::Allow),
            break_inheritance: false,
            comment: None,
        },
    );
    s.upsert(&edited, &NoLibrary).unwrap();
    assert_eq!(
        s.decide(&[pid(1)], &connect("8.8.8.8", None, 443, &v), NOW)
            .outcome,
        Outcome::Allow
    );
    assert_eq!(s.get(pid(1)).unwrap().version(), 2);
    assert!(matches!(
        s.upsert(&edited, &NoLibrary),
        Err(ProfileSetError::Stale {
            held: 2,
            offered: 2,
            ..
        })
    ));
    assert!(s.remove(pid(1)));
    assert!(!s.remove(pid(1)));
}

// ---------------------------------------------------------- templates --

#[test]
fn built_in_profiles_validate_without_errors() {
    let mut all = template_pack();
    all.push(restrict_profile());
    for p in &all {
        let issues = validate(p);
        assert!(!has_errors(&issues), "{}: {issues:?}", p.name);
    }
    let ids: std::collections::BTreeSet<_> = all.iter().map(|p| p.id).collect();
    assert_eq!(ids.len(), all.len());
    for p in template_pack() {
        assert_eq!(p.mode, ContainmentMode::Audit, "{} ships in audit", p.name);
    }
}

#[test]
fn restrict_mode_blocks_network_shares_memory_and_writes_outside_its_folders() {
    let s = set(&[restrict_profile()], CombinePrecedence::DenyWins);
    let v = vars();
    let ids = [RESTRICT_PROFILE_ID];
    assert_eq!(
        s.decide(&ids, &connect("8.8.8.8", None, 443, &v), NOW)
            .outcome,
        Outcome::Deny
    );
    assert_eq!(
        s.decide(&ids, &connect("10.0.0.5", None, 445, &v), NOW)
            .outcome,
        Outcome::Deny
    );
    assert_eq!(
        s.decide(&ids, &connect("127.0.0.1", None, 8080, &v), NOW)
            .outcome,
        Outcome::Allow
    );
    let mem = Request {
        kind: SectionKind::ProcessAccess,
        operation: Operation::ReadMemory,
        resource: Resource::Path(r"C:\Windows\System32\lsass.exe"),
        vars: &v,
    };
    assert_eq!(s.decide(&ids, &mem, NOW).outcome, Outcome::Deny);
    assert_eq!(
        file(Operation::Write, r"C:\Apps\Tool\state.dat", &v, &s, &ids),
        Outcome::Allow
    );
    assert_eq!(
        file(
            Operation::Create,
            r"C:\Users\u\AppData\Local\Temp\x.tmp",
            &v,
            &s,
            &ids
        ),
        Outcome::Allow
    );
    assert_eq!(
        file(
            Operation::Write,
            r"C:\Users\u\Documents\x.docx",
            &v,
            &s,
            &ids
        ),
        Outcome::Deny
    );
    assert_eq!(
        file(
            Operation::Read,
            r"C:\Users\u\Documents\x.docx",
            &v,
            &s,
            &ids
        ),
        Outcome::Allow
    );
    assert_eq!(
        file(Operation::Read, r"\\server\share\x", &v, &s, &ids),
        Outcome::Deny
    );
}

#[test]
fn a_powershell_profile_with_descendants_blocks_internet_for_curl_two_levels_down() {
    // Acceptance: powershell -> cmd -> curl.exe. The lineage tracker gives
    // curl.exe the profile it inherited from powershell; the evaluator then
    // blocks its internet access.
    let mut p = template_pack()
        .into_iter()
        .find(|p| p.id == SCRIPT_HOSTS_ID)
        .unwrap();
    p.mode = ContainmentMode::Enforce;
    let s = set(&[p], CombinePrecedence::DenyWins);
    let applied = s.targets(
        &TargetFacts {
            image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            permitted: true,
            ..TargetFacts::default()
        },
        &EvaluationContext::default(),
        NOW,
    );
    assert_eq!(
        applied,
        [Applied {
            profile: SCRIPT_HOSTS_ID,
            inherit: Inherit::Descendants
        }]
    );
    let v = vars();
    let d = s.decide(
        &[SCRIPT_HOSTS_ID],
        &connect("93.184.216.34", Some("example.org"), 443, &v),
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Deny);
    assert_eq!(
        s.decide(
            &[SCRIPT_HOSTS_ID],
            &launch(r"C:\Windows\System32\cmd.exe", &v),
            NOW
        )
        .outcome,
        Outcome::Deny
    );
    let run_key = Request {
        kind: SectionKind::Registry,
        operation: Operation::Write,
        resource: Resource::Path(
            r"\REGISTRY\USER\S-1-5-21-1\SOFTWARE\Vendor\Windows\CurrentVersion\Run\x",
        ),
        vars: &v,
    };
    assert_eq!(
        s.decide(&[SCRIPT_HOSTS_ID], &run_key, NOW).outcome,
        Outcome::Deny
    );
}

// --------------------------------------------------------- autopopulate --

fn hit(section: SectionKind, op: Operation, path: &str, at: i64) -> AuditHit {
    AuditHit {
        profile: pid(1),
        section,
        operation: op,
        resource: ResourcePattern::Path(path.to_owned()),
        at,
        user_writable: None,
    }
}

#[test]
fn proposals_are_deduplicated_and_skip_user_writable_executables() {
    let day = 86_400;
    let from = 1_000 * day;
    let to = from + 7 * day;
    let hits = vec![
        hit(
            SectionKind::File,
            Operation::Read,
            r"C:\Data\a.txt",
            from + 1,
        ),
        hit(
            SectionKind::File,
            Operation::Write,
            r"c:\data\A.TXT",
            from + day,
        ),
        hit(
            SectionKind::File,
            Operation::Read,
            r"C:\Data\b.txt",
            from + 2 * day,
        ),
        hit(
            SectionKind::ChildProcess,
            Operation::Launch,
            r"C:\Users\u\Downloads\x.exe",
            from + 3,
        ),
        hit(
            SectionKind::ChildProcess,
            Operation::Launch,
            r"C:\ProgramData\x\y.exe",
            from + 3,
        ),
        hit(
            SectionKind::ChildProcess,
            Operation::Launch,
            r"\\srv\share\y.exe",
            from + 3,
        ),
        hit(
            SectionKind::ChildProcess,
            Operation::Launch,
            r"C:\Program Files\T\t.exe",
            from + 4,
        ),
        hit(SectionKind::File, Operation::Read, r"C:\Data\late.txt", to),
        AuditHit {
            profile: pid(2),
            ..hit(SectionKind::File, Operation::Read, r"C:\x", from)
        },
    ];
    let (proposals, excluded) = propose(pid(1), &hits, from, to);
    assert_eq!(excluded.user_writable, 3);
    assert_eq!(excluded.out_of_scope, 2);
    let summary: Vec<(SectionKind, String, Vec<Operation>, u32)> = proposals
        .iter()
        .map(|p| match &p.exception.resource {
            ResourcePattern::Path(s) => {
                (p.section, s.clone(), p.exception.operations.clone(), p.hits)
            }
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                SectionKind::File,
                r"C:\Data\a.txt".to_owned(),
                vec![Operation::Read, Operation::Write],
                2
            ),
            (
                SectionKind::File,
                r"C:\Data\b.txt".to_owned(),
                vec![Operation::Read],
                1
            ),
            (
                SectionKind::ChildProcess,
                r"C:\Program Files\T\t.exe".to_owned(),
                vec![Operation::Launch],
                1
            ),
        ]
    );
    for p in &proposals {
        assert_eq!(p.exception.effect, Some(Effect::Allow));
        if p.section == SectionKind::ChildProcess {
            assert!(p.generalised.is_none(), "executables are never generalised");
        } else {
            assert_eq!(
                p.generalised.as_ref().unwrap().resource,
                ResourcePattern::Path(r"C:\Data\*".to_owned())
            );
        }
    }
}

#[test]
fn user_writable_detection_uses_the_guardrail_folders() {
    assert!(is_user_writable_executable(r"C:\Users\x\a.exe", None));
    assert!(is_user_writable_executable(r"D:\Temp\a.exe", None));
    assert!(is_user_writable_executable(r"C:\Windows\Temp\a.exe", None));
    assert!(is_user_writable_executable(r"%APPDATA%\a.exe", None));
    assert!(is_user_writable_executable(
        r"C:\Program Files\a.exe",
        Some(true)
    ));
    assert!(!is_user_writable_executable(
        r"C:\Program Files\a.exe",
        None
    ));
    assert!(!is_user_writable_executable(
        r"C:\Windows\System32\a.exe",
        Some(false)
    ));
    assert!(!is_user_writable_executable(r"C:\Usersx\a.exe", None));
}

// -------------------------------------------------------------- events --

#[test]
fn decision_events_carry_the_trace_fields() {
    let s = set(&net_profiles(), CombinePrecedence::DenyWins);
    let v = vars();
    let d = s.decide(&[pid(1)], &connect("8.8.8.8", None, 443, &v), NOW);
    let e = DecisionEvent::new(
        &d,
        SectionKind::NetworkApp,
        Operation::Connect,
        "8.8.8.8:443".into(),
        "7-1".into(),
        "3-1".into(),
        2,
    );
    let j = serde_json::to_value(&e).unwrap();
    assert_eq!(j["type"], "containment.decision");
    assert_eq!(j["outcome"], "deny");
    assert_eq!(j["profile"], pid(1).to_string());
    assert_eq!(j["section"], "network_app");
    assert_eq!(j["exception_index"], 0);
    assert_eq!(j["lineage_depth"], 2);
    assert_eq!(j["root_process_key"], "3-1");
}

#[test]
fn rate_limiter_allows_one_event_per_key_per_interval() {
    let mut r: RateLimiter<(u32, u8, String)> = RateLimiter::new(60, 2);
    let k = |p, r: &str| (p, 1u8, r.to_owned());
    assert!(r.allow(&k(1, "a"), 0));
    assert!(!r.allow(&k(1, "a"), 59));
    assert!(r.allow(&k(1, "a"), 60));
    assert!(r.allow(&k(2, "a"), 61));
    // Full: the expired-or-oldest key is evicted.
    assert!(r.allow(&k(3, "a"), 62));
    assert_eq!(r.len(), 2);
    let c = r.counters();
    assert_eq!((c.emitted, c.suppressed, c.evicted), (4, 1, 1));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Under `deny_wins`, adding a profile never turns a deny into an
    /// allow: containment only narrows.
    #[test]
    fn deny_wins_is_monotonic_in_the_profiles(
        stances in proptest::collection::vec(any::<bool>(), 1..5),
        exc in proptest::collection::vec(proptest::option::of(0u8..3), 1..5),
        target in 0u8..3,
    ) {
        let dirs = [r"C:\a\**", r"C:\b\**", r"C:\**"];
        let profiles: Vec<ContainmentProfile> = stances
            .iter()
            .zip(exc.iter().chain(std::iter::repeat(&None)))
            .enumerate()
            .map(|(i, (deny_all, e))| {
                let stance = if *deny_all { "deny_all_except" } else { "allow_all_except" };
                let exceptions: Vec<serde_json::Value> = e
                    .iter()
                    .map(|d| json!({"resource": {"path": dirs[usize::from(*d)]}}))
                    .collect();
                profile(u8::try_from(i).unwrap() + 1, json!({"sections": [{"kind": "file", "stance": stance, "exceptions": exceptions}]}))
            })
            .collect();
        let s = set(&profiles, CombinePrecedence::DenyWins);
        let path = [r"C:\a\x", r"C:\b\x", r"C:\c\x"][usize::from(target)];
        let v = vars();
        let mut ids = Vec::new();
        let mut denied = false;
        for p in &profiles {
            ids.push(p.id);
            let now = file(Operation::Read, path, &v, &s, &ids) == Outcome::Deny;
            prop_assert!(!denied || now, "a deny was lifted by adding a profile");
            denied = now;
        }
    }
}

// ------------------------------------------------------- limits and edges --

#[test]
fn validation_enforces_the_size_and_text_limits() {
    let many_apps: Vec<String> = (0..=limits::MAX_TARGET_VALUES)
        .map(|i| format!("app{i}"))
        .collect();
    let many_exceptions: Vec<serde_json::Value> = (0..=limits::MAX_EXCEPTIONS_PER_SECTION)
        .map(|_| json!({"resource": {"path": "C:\\x"}}))
        .collect();
    let many_ports: Vec<serde_json::Value> = (0..=limits::MAX_PORT_RANGES)
        .map(|i| json!({"from": i + 1}))
        .collect();
    let long_pattern = format!("C:\\{}", "a".repeat(limits::MAX_PATTERN_BYTES));
    let p = profile(
        1,
        json!({
            "name": "n".repeat(limits::MAX_NAME_CHARS + 1),
            "description": "bell\u{7}",
            "scope": {"attachment": "standalone", "target": {"kind": "app_ref", "apps": many_apps}},
            "sections": [
                {"kind": "file", "stance": "allow_all_except", "exceptions": many_exceptions},
                {"kind": "registry", "stance": "allow_all_except", "exceptions": [
                    {"resource": {"path": "HKLM\\a**b"}},
                    {"resource": {"path": long_pattern}, "comment": "c".repeat(limits::MAX_TEXT_CHARS + 1)}
                ]},
                {"kind": "network_app", "stance": "allow_all_except", "exceptions": [
                    {"resource": {"network": {"to": {"class": "internet"}, "ports": many_ports}}}
                ]},
                {"kind": "device", "stance": "allow_all_except", "exceptions": [
                    {"resource": {"device": "  "}}
                ]}
            ],
            "schedule": {"zone": "endpoint_local", "when": {"windows": [{"days": ["mon", "mon"], "start": "09:00", "end": "17:00"}]}},
            "review_by": "2027-06-01T00:00:00Z",
            "expires_at": "2027-01-01T00:00:00Z"
        }),
    );
    let issues = validate(&p);
    let c: Vec<&str> = issues.iter().map(|i| i.code).collect();
    for expected in [
        "text_too_long",
        "text_control",
        "target_too_large",
        "section_too_many_exceptions",
        "pattern_invalid",
        "pattern_too_long",
        "ports_too_many",
        "schedule_invalid",
        "review_after_expiry",
    ] {
        assert!(c.contains(&expected), "missing {expected} in {c:?}");
    }
    let review = issues
        .iter()
        .find(|i| i.code == "review_after_expiry")
        .unwrap();
    assert_eq!(review.severity, Severity::Warning);
    assert!(
        issues
            .iter()
            .any(|i| i.code == "pattern_invalid" && i.at == "/sections/3/exceptions/0/resource")
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code == "text_too_long" && i.at == "/sections/1/exceptions/1/comment")
    );
}

#[test]
fn process_tree_targets_validate_their_images() {
    let p = profile(
        1,
        json!({"scope": {"attachment": "standalone",
            "target": {"kind": "process_tree_of", "images": ["**\\ok.exe", "C:\\a**b"]}}}),
    );
    let issues = validate(&p);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].code, "pattern_invalid");
    assert_eq!(issues[0].at, "/scope/target/images/1");
    let empty = profile(
        2,
        json!({"sections": [{"kind": "file", "stance": "deny_all_except",
            "exceptions": [{"resource": {"path": "\\"}}]}]}),
    );
    assert_eq!(codes(&empty), ["pattern_invalid"]);
}

#[test]
fn profile_set_errors_describe_themselves() {
    let invalid = ProfileSet::compile(
        &[profile(3, json!({"name": ""}))],
        ContainmentSettings::default(),
        &NoLibrary,
    )
    .unwrap_err();
    let text = invalid.to_string();
    assert!(text.contains(&pid(3).to_string()), "{text}");
    assert!(text.contains("text_missing at /name"), "{text}");
    assert_eq!(
        ProfileSetError::Duplicate(pid(1)).to_string(),
        format!("containment profile {} is listed twice", pid(1))
    );
    assert_eq!(
        ProfileSetError::Stale {
            profile: pid(1),
            held: 2,
            offered: 1
        }
        .to_string(),
        format!(
            "containment profile {} version 1 is not newer than 2",
            pid(1)
        )
    );
    assert_eq!(
        ProfileSetError::TooMany.to_string(),
        format!("more than {} containment profiles", limits::MAX_PROFILES)
    );
    let err: &dyn std::error::Error = &ProfileSetError::TooMany;
    assert!(err.source().is_none());
}

fn many_profiles(n: usize) -> Vec<ContainmentProfile> {
    let base = profile(1, json!({}));
    (0..n)
        .map(|i| {
            let mut p = base.clone();
            let mut bytes = *pid(0).0.as_bytes();
            bytes[12..16].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            p.id = ContainmentProfileRef(palisade_core::Uuid7::from_bytes(bytes).unwrap());
            p
        })
        .collect()
}

#[test]
fn profile_sets_are_bounded() {
    let too_many = many_profiles(limits::MAX_PROFILES + 1);
    assert_eq!(
        ProfileSet::compile(&too_many, ContainmentSettings::default(), &NoLibrary).unwrap_err(),
        ProfileSetError::TooMany
    );
    let mut s = ProfileSet::compile(
        &too_many[..limits::MAX_PROFILES],
        ContainmentSettings::default(),
        &NoLibrary,
    )
    .unwrap();
    assert_eq!(s.len(), limits::MAX_PROFILES);
    assert_eq!(
        s.upsert(&too_many[limits::MAX_PROFILES], &NoLibrary),
        Err(ProfileSetError::TooMany)
    );
}

#[test]
fn compiled_profiles_expose_their_settings() {
    let p = profile(
        1,
        json!({"version": 7, "inherit": "children", "log": false, "notify": true,
            "sections": [{"kind": "clipboard", "stance": "deny_all_except"}]}),
    );
    let settings = ContainmentSettings {
        precedence: CombinePrecedence::MostSpecificWins,
        ..ContainmentSettings::default()
    };
    let mut s = ProfileSet::compile(&[], settings, &NoLibrary).unwrap();
    assert!(s.is_empty());
    s.upsert(&p, &NoLibrary).unwrap();
    assert!(!s.is_empty());
    assert_eq!(s.settings().precedence, CombinePrecedence::MostSpecificWins);
    let c = s.get(pid(1)).unwrap();
    assert_eq!(c.id(), pid(1));
    assert_eq!(c.version(), 7);
    assert_eq!(c.inherit(), Inherit::Children);
    assert!(!c.logs());
    assert!(c.notifies());
    // The clipboard section is reserved: nothing is decided for it.
    let d = s.decide(
        &[pid(1)],
        &Request {
            kind: SectionKind::Clipboard,
            operation: Operation::Read,
            resource: Resource::None,
            vars: &vars(),
        },
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Allow);
    assert!(d.verdicts.is_empty());
}

#[test]
fn section_kinds_name_their_resources_and_operations_their_effect() {
    assert_eq!(SectionKind::Device.resource_kind(), ResourceKind::Device);
    assert_eq!(SectionKind::Clipboard.resource_kind(), ResourceKind::None);
    assert_eq!(
        SectionKind::Registry.resource_kind(),
        ResourceKind::RegistryPath
    );
    for op in [
        Operation::Write,
        Operation::Create,
        Operation::Delete,
        Operation::Rename,
        Operation::WriteMemory,
    ] {
        assert!(op.is_modifying(), "{op:?}");
    }
    for op in [Operation::Read, Operation::Launch, Operation::Connect] {
        assert!(!op.is_modifying(), "{op:?}");
    }
}

fn device<'a>(op: Operation, id: &'a str, v: &'a PathVars) -> Request<'a> {
    Request {
        kind: SectionKind::Device,
        operation: op,
        resource: Resource::Device(id),
        vars: v,
    }
}

#[test]
fn device_sections_match_instance_ids_without_case() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "device", "stance": "deny_all_except", "exceptions": [
            {"resource": {"device": "USB\\VID_1234&PID_*"}, "operations": ["read"]}
        ]}]}),
    );
    let s = set(&[p], CombinePrecedence::MostSpecificWins);
    let v = vars();
    let ok = s.decide(
        &[pid(1)],
        &device(Operation::Read, r"usb\vid_1234&pid_0001", &v),
        NOW,
    );
    assert_eq!(ok.outcome, Outcome::Allow);
    let spec = ok.decided_by.unwrap().specificity;
    assert_eq!(spec, u32::try_from("USB\\VID_1234&PID_".len()).unwrap());
    for r in [
        device(Operation::Write, r"USB\VID_1234&PID_0001", &v),
        device(Operation::Read, r"USB\VID_9999&PID_0001", &v),
        // A path is not a device: the stance decides.
        Request {
            resource: Resource::Path(r"C:\x"),
            ..device(Operation::Read, "", &v)
        },
    ] {
        assert_eq!(s.decide(&[pid(1)], &r, NOW).outcome, Outcome::Deny);
    }
}

#[test]
fn network_domains_and_host_addresses_are_matched() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "network_app", "stance": "deny_all_except", "exceptions": [
            {"resource": {"network": {"to": {"domain": "example.org"}, "ports": [{"from": 443}]}}},
            {"resource": {"network": {"to": {"cidr": "10.1.2.3/32"}}}}
        ]}]}),
    );
    let s = set(&[p], CombinePrecedence::MostSpecificWins);
    let v = vars();
    let d = s.decide(
        &[pid(1)],
        &connect("93.184.216.34", Some("api.example.org"), 443, &v),
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Allow);
    assert_eq!(d.decided_by.unwrap().specificity, 2 * 8 + 1);
    let d = s.decide(&[pid(1)], &connect("10.1.2.3", None, 22, &v), NOW);
    assert_eq!(d.outcome, Outcome::Allow);
    assert_eq!(d.decided_by.unwrap().specificity, 32);
    assert_eq!(
        s.decide(&[pid(1)], &connect("10.1.2.4", None, 22, &v), NOW)
            .outcome,
        Outcome::Deny
    );
}

#[test]
fn registry_hives_are_matched_in_every_spelling() {
    let p = profile(
        1,
        json!({"sections": [{"kind": "registry", "stance": "deny_all_except", "exceptions": [
            {"resource": {"path": "HKCU\\Software\\A\\**"}},
            {"resource": {"path": "HKU\\S-1\\**"}},
            {"resource": {"path": "HKCR\\.txt"}},
            {"resource": {"path": "HKLM\\Software\\B"}}
        ]}]}),
    );
    let s = set(&[p], CombinePrecedence::DenyWins);
    let v = vars();
    let reg = |path: &'static str| {
        s.decide(
            &[pid(1)],
            &Request {
                kind: SectionKind::Registry,
                operation: Operation::Read,
                resource: Resource::Path(path),
                vars: &v,
            },
            NOW,
        )
        .outcome
    };
    for allowed in [
        r"HKEY_CURRENT_USER\Software\A\x",
        r"HKEY_USERS\S-1\y",
        r"\REGISTRY\USER\S-1\z",
        r"HKEY_CLASSES_ROOT\.TXT",
        r"\REGISTRY\MACHINE\Software\B",
    ] {
        assert_eq!(reg(allowed), Outcome::Allow, "{allowed}");
    }
    for denied in [r"\REGISTRY\A\Software\B", r"REGISTRY", r"HKLM\Software\C"] {
        assert_eq!(reg(denied), Outcome::Deny, "{denied}");
    }
}

#[test]
fn most_specific_wins_falls_back_to_deny_wins_without_a_matching_exception() {
    let a = profile(
        1,
        json!({"sections": [{"kind": "file", "stance": "allow_all_except"}]}),
    );
    let b = profile(
        2,
        json!({"mode": "audit", "sections": [{"kind": "file", "stance": "deny_all_except"}]}),
    );
    let s = set(&[a, b], CombinePrecedence::MostSpecificWins);
    let v = vars();
    let d = file(Operation::Read, r"C:\x", &v, &s, &[pid(1), pid(2)]);
    assert_eq!(d, Outcome::Audit);
}

#[test]
fn most_specific_ties_prefer_an_audited_deny_to_an_allow() {
    let a = profile(
        1,
        json!({"sections": [{"kind": "file", "stance": "deny_all_except", "exceptions": [
            {"resource": {"path": "C:\\Data\\*"}}
        ]}]}),
    );
    let b = profile(
        2,
        json!({"mode": "audit", "sections": [{"kind": "file", "stance": "allow_all_except", "exceptions": [
            {"resource": {"path": "C:\\Data\\*"}}
        ]}]}),
    );
    let s = set(&[a, b], CombinePrecedence::MostSpecificWins);
    let v = vars();
    let d = s.decide(
        &[pid(1), pid(2)],
        &Request {
            kind: SectionKind::File,
            operation: Operation::Read,
            resource: Resource::Path(r"C:\Data\f"),
            vars: &v,
        },
        NOW,
    );
    assert_eq!(d.outcome, Outcome::Audit);
    assert_eq!(d.decided_by.unwrap().profile, pid(2));
}

#[test]
fn proposals_cover_device_and_network_hits_in_a_stable_order() {
    let net = |domain: &str| {
        ResourcePattern::Network(NetworkPattern {
            to: NetworkDestination::Domain(domain.to_owned()),
            ports: vec![PortRange {
                from: 443,
                to: Some(444),
            }],
        })
    };
    let at = 10;
    let hits = vec![
        AuditHit {
            resource: net("b.example.org"),
            ..hit(SectionKind::NetworkApp, Operation::Connect, "", at)
        },
        AuditHit {
            resource: net("a.example.org"),
            ..hit(SectionKind::NetworkApp, Operation::Connect, "", at)
        },
        AuditHit {
            resource: ResourcePattern::Device(r"usb\vid_1".to_owned()),
            ..hit(SectionKind::Device, Operation::Read, "", at)
        },
        AuditHit {
            resource: ResourcePattern::Device(r"USB\VID_1".to_owned()),
            ..hit(SectionKind::Device, Operation::Write, "", at)
        },
    ];
    let (proposals, excluded) = propose(pid(1), &hits, 0, 100);
    assert_eq!(excluded, super::autopop::Excluded::default());
    let got: Vec<(SectionKind, ResourcePattern, u32, bool)> = proposals
        .into_iter()
        .map(|p| {
            (
                p.section,
                p.exception.resource,
                p.hits,
                p.generalised.is_some(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (SectionKind::NetworkApp, net("a.example.org"), 1, false),
            (SectionKind::NetworkApp, net("b.example.org"), 1, false),
            (
                SectionKind::Device,
                ResourcePattern::Device(r"usb\vid_1".to_owned()),
                2,
                false
            ),
        ]
    );
}

#[test]
fn an_empty_rate_limiter_reports_it() {
    let mut r: RateLimiter<u8> = RateLimiter::new(60, 0);
    assert!(r.is_empty());
    assert!(r.allow(&1, 0));
    assert!(!r.is_empty());
    // Capacity is at least one, so the second key evicts the first.
    assert!(r.allow(&2, 1));
    assert_eq!(r.len(), 1);
    assert_eq!(r.counters().evicted, 1);
}
