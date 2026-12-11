//! Table-driven tests for the elevation rule engine (#151).

use super::lint::MAX_UTC_OFFSET_MINUTES;
use super::matcher::{DAY_MINUTES, local_day_minute};
use super::*;
use crate::elevation::{LintSeverity, ProfileSet};
use crate::model::{Date, Timestamp};

const PUBLISHER: &str = "Example Tools Ltd";
const PRODUCT: &str = "Example Updater";
const HASH: &str = "ab12cd34";

/// Monday 2026-12-07, 10:00 UTC.
fn now() -> Timestamp {
    Timestamp::parse("2026-12-07T10:00:00Z").unwrap()
}

fn at(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap()
}

fn rule(id: &str, action: ElevationAction) -> ElevationRule {
    ElevationRule {
        id: id.to_owned(),
        name: id.to_owned(),
        enabled: true,
        description: String::new(),
        owner: "it-ops".to_owned(),
        ticket_ref: Some("CHG-1".to_owned()),
        review_by: Date::parse("2027-06-01"),
        expires_at: None,
        priority: 100,
        matcher: FileMatcher {
            publishers: vec![PUBLISHER.to_owned()],
            products: vec![PRODUCT.to_owned()],
            ..FileMatcher::default()
        },
        scope: None,
        action,
        token_profile_id: None,
        prompt_id: None,
        children: None,
        hardening: None,
    }
}

fn container(id: &str, rules: Vec<ElevationRule>) -> RuleContainer {
    RuleContainer {
        id: id.to_owned(),
        scope: None,
        rules,
    }
}

fn policy(precedence: ElevationPrecedence, rules: Vec<ElevationRule>) -> ElevationPolicy {
    ElevationPolicy {
        precedence,
        coupling: ExecutionCoupling::Coupled,
        containers: vec![container("c", rules)],
    }
}

fn launch() -> LaunchFacts {
    LaunchFacts {
        path: r"C:\Program Files\Example\updater.exe".to_owned(),
        file_name: "updater.exe".to_owned(),
        publisher: Some(PUBLISHER.to_owned()),
        product: Some(PRODUCT.to_owned()),
        sha256: Some(HASH.to_owned()),
        command_line: r#""updater.exe" /quiet"#.to_owned(),
        execution_level: Some(ExecutionLevel::RequireAdministrator),
        installer_detected: false,
        launch_source: LaunchSource::Normal,
        parent_elevation_id: None,
        palisade_binary: false,
    }
}

fn scope() -> ScopeFacts {
    ScopeFacts {
        user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
        account_name: r"CORP\alice".to_owned(),
        groups: vec!["Developers".to_owned(), "S-1-5-21-1-2-3-2000".to_owned()],
        admin_user: false,
        computer_name: "WS-0042".to_owned(),
        computer_groups: vec!["Workstations".to_owned()],
        device_tags: vec!["finance".to_owned()],
        network: NetworkLocation::Corporate,
        posture: DevicePosture::Compliant,
        session_locked: false,
    }
}

fn run(p: &ElevationPolicy) -> ElevationDecision {
    evaluate(p, ExecutionVerdict::Allowed, &launch(), &scope(), now())
}

// ---- model ----------------------------------------------------------------

#[test]
fn action_rank_orders_restrictive_first() {
    use ElevationAction::*;
    let order = [
        BlockElevation,
        DropAdmin,
        Elevate,
        ElevateIfRequired,
        OnDemandElevate,
        Request,
        Passive,
    ];
    for pair in order.windows(2) {
        assert!(pair[0].rank() < pair[1].rank(), "{pair:?}");
    }
    assert_eq!(DropAdmin.rank(), EnforceDefault.rank());
    let elevating: Vec<_> = [
        Elevate,
        ElevateIfRequired,
        OnDemandElevate,
        Passive,
        EnforceDefault,
        DropAdmin,
        BlockElevation,
        Request,
    ]
    .into_iter()
    .filter(|a| a.elevates())
    .collect();
    assert_eq!(
        elevating,
        [Elevate, ElevateIfRequired, OnDemandElevate, Request]
    );
}

#[test]
fn strong_identity_is_hash_or_publisher_and_product() {
    let mut m = FileMatcher::default();
    assert!(!m.has_strong_identity());
    m.publishers = vec![PUBLISHER.to_owned()];
    assert!(!m.has_strong_identity());
    m.products = vec![PRODUCT.to_owned()];
    assert!(m.has_strong_identity());
    let h = FileMatcher {
        sha256: vec![HASH.to_owned()],
        ..FileMatcher::default()
    };
    assert!(h.has_strong_identity());
}

#[test]
fn policy_round_trips_through_json_with_defaults() {
    let json = r#"{
        "precedence": "priority_bands",
        "coupling": "out_of_band",
        "containers": [{
            "id": "devs",
            "scope": {"all": [{"groups": ["Developers"]}, {"not": {"admin_user": true}}]},
            "rules": [{
                "id": "r1",
                "name": "Updater",
                "match": {"publishers": ["Example Tools Ltd"], "launch_sources": ["on_demand", "child_of_elevated"]},
                "action": "elevate_if_required",
                "token_profile_id": "reduced_admin",
                "prompt_id": "confirm",
                "review_by": "2027-01-01",
                "expires_at": "2027-06-01T00:00:00Z"
            }]
        }]
    }"#;
    let p: ElevationPolicy = serde_json::from_str(json).unwrap();
    let r = &p.containers[0].rules[0];
    assert!(r.enabled, "enabled defaults to true");
    assert_eq!(r.priority, 0);
    assert_eq!(p.precedence, ElevationPrecedence::PriorityBands);
    let back = serde_json::to_string(&p).unwrap();
    assert!(!back.contains("\"enabled\""), "true is skipped: {back}");
    assert_eq!(serde_json::from_str::<ElevationPolicy>(&back).unwrap(), p);

    let mut off = p.clone();
    off.containers[0].rules[0].enabled = false;
    let back = serde_json::to_string(&off).unwrap();
    assert!(back.contains("\"enabled\":false"));

    let empty: ElevationPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, ElevationPolicy::default());
    assert_eq!(empty.coupling, ExecutionCoupling::Coupled);
    assert_eq!(empty.precedence, ElevationPrecedence::OrderedFirstMatch);
    assert!(
        serde_json::from_str::<ElevationRule>(
            r#"{"id":"x","name":"x","action":"elevate","bogus":1}"#
        )
        .is_err()
    );
}

#[test]
fn every_enum_round_trips() {
    let sources = [
        LaunchSource::Normal,
        LaunchSource::Uac,
        LaunchSource::OnDemand,
        LaunchSource::Cli,
        LaunchSource::ChildOfElevated,
        LaunchSource::Com,
        LaunchSource::Scheduled,
    ];
    let text = serde_json::to_string(&sources).unwrap();
    assert_eq!(
        text,
        r#"["normal","uac","on_demand","cli","child_of_elevated","com","scheduled"]"#
    );
    assert_eq!(
        serde_json::from_str::<Vec<LaunchSource>>(&text).unwrap(),
        sources
    );
    let filter = ScopeFilter::Any(vec![
        ScopeFilter::Accounts(vec!["a".into()]),
        ScopeFilter::Computers(vec!["WS-*".into()]),
        ScopeFilter::ComputerGroups(vec!["g".into()]),
        ScopeFilter::DeviceTags(vec!["t".into()]),
        ScopeFilter::NetworkLocations(vec![
            NetworkLocation::Unknown,
            NetworkLocation::Corporate,
            NetworkLocation::Vpn,
            NetworkLocation::Public,
            NetworkLocation::Offline,
        ]),
        ScopeFilter::DevicePostures(vec![
            DevicePosture::Unknown,
            DevicePosture::NonCompliant,
            DevicePosture::Compliant,
        ]),
        ScopeFilter::TimeWindow(TimeWindow {
            days: Weekday::ALL.to_vec(),
            start: 0,
            end: 60,
            utc_offset_minutes: 600,
        }),
    ]);
    let text = serde_json::to_string(&filter).unwrap();
    assert_eq!(serde_json::from_str::<ScopeFilter>(&text).unwrap(), filter);
    for level in [
        ExecutionLevel::AsInvoker,
        ExecutionLevel::HighestAvailable,
        ExecutionLevel::RequireAdministrator,
    ] {
        let t = serde_json::to_string(&level).unwrap();
        assert_eq!(serde_json::from_str::<ExecutionLevel>(&t).unwrap(), level);
    }
    let facts = launch();
    let t = serde_json::to_string(&facts).unwrap();
    assert_eq!(serde_json::from_str::<LaunchFacts>(&t).unwrap(), facts);
    let s = scope();
    let t = serde_json::to_string(&s).unwrap();
    assert_eq!(serde_json::from_str::<ScopeFacts>(&t).unwrap(), s);
}

// ---- requires_elevation ------------------------------------------------------

#[test]
fn requires_elevation_table() {
    use ExecutionLevel::*;
    let cases: &[(&str, Option<ExecutionLevel>, bool, bool)] = &[
        ("tool.exe", Some(RequireAdministrator), false, true),
        ("tool.exe", Some(HighestAvailable), false, true),
        ("tool.exe", Some(AsInvoker), false, false),
        ("setup.exe", Some(AsInvoker), true, false),
        ("package.MSI", Some(AsInvoker), false, true),
        ("fix.msp", None, false, true),
        ("kb.msu", None, false, true),
        ("tool.exe", None, false, false),
        ("tool.exe", None, true, true),
        ("MySetup.exe", None, false, true),
        ("installer64.exe", None, false, true),
        ("autoupdate.exe", None, false, true),
        ("patcher.exe", None, false, true),
        ("noextension", None, false, false),
    ];
    for (name, level, detected, want) in cases {
        let facts = LaunchFacts {
            file_name: (*name).to_owned(),
            execution_level: *level,
            installer_detected: *detected,
            ..LaunchFacts::default()
        };
        assert_eq!(
            facts.requires_elevation(),
            *want,
            "{name} {level:?} {detected}"
        );
    }
}

// ---- file matcher -------------------------------------------------------------

#[test]
fn file_matcher_misses_name_the_failing_part() {
    let base = launch();
    let cases: Vec<(FileMatcher, Result<(), MatcherMiss>)> = vec![
        (FileMatcher::default(), Ok(())),
        (
            FileMatcher {
                paths: vec![r"c:\program files\*\UPDATER.EXE".into()],
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                paths: vec![r"C:\Windows\*".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::Path),
        ),
        (
            FileMatcher {
                file_names: vec!["upd?ter.exe".into()],
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                file_names: vec!["cmd.exe".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::FileName),
        ),
        (
            FileMatcher {
                publishers: vec!["  example tools ltd ".into()],
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                publishers: vec!["Other".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::Publisher),
        ),
        (
            FileMatcher {
                products: vec!["Other".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::Product),
        ),
        (
            FileMatcher {
                sha256: vec!["AB12CD34".into()],
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                sha256: vec!["ffff".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::Sha256),
        ),
        (
            FileMatcher {
                command_lines: vec![r"/QUIET$".into()],
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                command_lines: vec![r"/uninstall".into(), "(".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::CommandLine),
        ),
        (
            FileMatcher {
                requires_elevation: Some(true),
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                requires_elevation: Some(false),
                ..FileMatcher::default()
            },
            Err(MatcherMiss::RequiresElevation),
        ),
        (
            FileMatcher {
                launch_sources: vec![LaunchSource::Normal, LaunchSource::Uac],
                ..FileMatcher::default()
            },
            Ok(()),
        ),
        (
            FileMatcher {
                launch_sources: vec![LaunchSource::Cli],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::LaunchSource),
        ),
        (
            FileMatcher {
                parent_elevation_ids: vec!["elev-1".into()],
                ..FileMatcher::default()
            },
            Err(MatcherMiss::ParentElevationId),
        ),
    ];
    for (m, want) in cases {
        assert_eq!(match_file(&m, &base), want, "{m:?}");
    }

    let child = LaunchFacts {
        parent_elevation_id: Some("elev-1".into()),
        launch_source: LaunchSource::ChildOfElevated,
        ..launch()
    };
    let m = FileMatcher {
        parent_elevation_ids: vec!["elev-1".into()],
        launch_sources: vec![LaunchSource::ChildOfElevated],
        ..FileMatcher::default()
    };
    assert_eq!(match_file(&m, &child), Ok(()));

    let unsigned = LaunchFacts {
        publisher: None,
        product: None,
        sha256: None,
        ..launch()
    };
    for m in [
        FileMatcher {
            publishers: vec![PUBLISHER.into()],
            ..FileMatcher::default()
        },
        FileMatcher {
            sha256: vec![HASH.into()],
            ..FileMatcher::default()
        },
    ] {
        assert!(match_file(&m, &unsigned).is_err());
    }
}

// ---- time windows ---------------------------------------------------------------

#[test]
fn local_day_minute_handles_offsets_and_epoch_weekday() {
    assert_eq!(local_day_minute(Timestamp(0), 0), (Weekday::Thu, 0));
    assert_eq!(local_day_minute(now(), 0), (Weekday::Mon, 600));
    assert_eq!(local_day_minute(now(), 600), (Weekday::Mon, 1200));
    assert_eq!(local_day_minute(now(), -660), (Weekday::Sun, 1380));
    assert_eq!(local_day_minute(Timestamp(-1), 0), (Weekday::Wed, 1439));
}

#[test]
fn time_window_table() {
    let w = |days: &[Weekday], start: u16, end: u16, off: i16| TimeWindow {
        days: days.to_vec(),
        start,
        end,
        utc_offset_minutes: off,
    };
    use Weekday::*;
    let cases = [
        // Business hours, Monday 10:00 UTC.
        (w(&[Mon, Tue], 540, 1020, 0), "2026-12-07T10:00:00Z", true),
        (w(&[Tue], 540, 1020, 0), "2026-12-07T10:00:00Z", false),
        (w(&[], 540, 1020, 0), "2026-12-07T10:00:00Z", true),
        // Start is inclusive, end exclusive.
        (w(&[], 540, 1020, 0), "2026-12-07T09:00:00Z", true),
        (w(&[], 540, 1020, 0), "2026-12-07T08:59:59Z", false),
        (w(&[], 540, 1020, 0), "2026-12-07T17:00:00Z", false),
        (w(&[], 540, 1020, 0), "2026-12-07T16:59:59Z", true),
        // Offset: 10:00 UTC is 20:00 at +10:00.
        (w(&[], 540, 1020, 600), "2026-12-07T10:00:00Z", false),
        (w(&[], 1140, 1260, 600), "2026-12-07T10:00:00Z", true),
        // Overnight window opening Monday 22:00 until 06:00.
        (w(&[Mon], 1320, 360, 0), "2026-12-07T23:00:00Z", true),
        (w(&[Mon], 1320, 360, 0), "2026-12-08T05:59:00Z", true),
        (w(&[Mon], 1320, 360, 0), "2026-12-08T06:00:00Z", false),
        (w(&[Mon], 1320, 360, 0), "2026-12-07T05:00:00Z", false),
        (w(&[Sun], 1320, 360, 0), "2026-12-07T05:00:00Z", true),
        // Empty window.
        (w(&[], 600, 600, 0), "2026-12-07T10:00:00Z", false),
    ];
    for (window, when, want) in cases {
        assert_eq!(in_window(&window, at(when)), want, "{window:?} at {when}");
    }
}

// ---- scope filters -----------------------------------------------------------------

#[test]
fn scope_filter_table() {
    use ScopeFilter::*;
    let s = scope();
    let business = super::TimeWindow {
        days: vec![],
        start: 540,
        end: 1020,
        utc_offset_minutes: 0,
    };
    let cases = [
        (All(vec![]), true),
        (Any(vec![]), false),
        (Accounts(vec!["s-1-5-21-1-2-3-1001".into()]), true),
        (Accounts(vec![r"corp\ALICE".into()]), true),
        (Accounts(vec!["bob".into()]), false),
        (Groups(vec!["developers".into()]), true),
        (Groups(vec!["S-1-5-21-1-2-3-2000".into()]), true),
        (Groups(vec!["Admins".into()]), false),
        (AdminUser(false), true),
        (AdminUser(true), false),
        (Computers(vec!["ws-*".into()]), true),
        (Computers(vec!["SRV-*".into()]), false),
        (ComputerGroups(vec!["workstations".into()]), true),
        (ComputerGroups(vec!["Servers".into()]), false),
        (DeviceTags(vec!["FINANCE".into()]), true),
        (DeviceTags(vec!["hr".into()]), false),
        (
            NetworkLocations(vec![NetworkLocation::Corporate, NetworkLocation::Vpn]),
            true,
        ),
        (NetworkLocations(vec![NetworkLocation::Public]), false),
        (DevicePostures(vec![DevicePosture::Compliant]), true),
        (DevicePostures(vec![DevicePosture::NonCompliant]), false),
        (TimeWindow(business.clone()), true),
        (Not(Box::new(AdminUser(true))), true),
        (Not(Box::new(Groups(vec!["Developers".into()]))), false),
        (
            All(vec![
                Groups(vec!["Developers".into()]),
                Not(Box::new(NetworkLocations(vec![NetworkLocation::Public]))),
            ]),
            true,
        ),
        (
            All(vec![Groups(vec!["Developers".into()]), AdminUser(true)]),
            false,
        ),
        (
            Any(vec![AdminUser(true), DeviceTags(vec!["finance".into()])]),
            true,
        ),
        (
            Any(vec![AdminUser(true), Not(Box::new(TimeWindow(business)))]),
            false,
        ),
    ];
    for (f, want) in cases {
        assert_eq!(scope_matches(&f, &s, now()), want, "{f:?}");
    }
}

// ---- evaluation: coupling and the execution invariant ------------------------------------

#[test]
fn execution_coupling_table() {
    use ElevationOutcome::*;
    use ExecutionVerdict::*;
    let elevate = vec![rule("r1", ElevationAction::Elevate)];
    let cases = [
        (ExecutionCoupling::Coupled, Allowed, Elevated, None),
        (
            ExecutionCoupling::Coupled,
            DefaultAllowed,
            NotAllowlisted,
            None,
        ),
        (ExecutionCoupling::Coupled, Denied, ExecutionDenied, None),
        (ExecutionCoupling::OutOfBand, Allowed, Elevated, None),
        (ExecutionCoupling::OutOfBand, DefaultAllowed, Elevated, None),
        (
            ExecutionCoupling::OutOfBand,
            Denied,
            ExecutionDenied,
            Some("r1"),
        ),
    ];
    for (coupling, verdict, want, suppressed) in cases {
        let mut p = policy(ElevationPrecedence::OrderedFirstMatch, elevate.clone());
        p.coupling = coupling;
        let d = evaluate(&p, verdict, &launch(), &scope(), now());
        assert_eq!(d.outcome, want, "{coupling:?} {verdict:?}");
        assert_eq!(d.trace.suppressed_by_execution.as_deref(), suppressed);
        assert_eq!(d.trace.execution, verdict);
        assert_eq!(d.trace.coupling, coupling);
        if want != Elevated {
            assert_eq!(d.token_profile_id, None, "never a token on a refusal");
            assert_eq!(d.rule_id, None);
        }
    }
}

#[test]
fn elevation_never_unblocks_execution_deny() {
    // Every action, both couplings, both precedence models.
    use ElevationAction::*;
    for action in [
        Elevate,
        ElevateIfRequired,
        OnDemandElevate,
        Passive,
        EnforceDefault,
        DropAdmin,
        BlockElevation,
        Request,
    ] {
        for coupling in [ExecutionCoupling::Coupled, ExecutionCoupling::OutOfBand] {
            for precedence in [
                ElevationPrecedence::OrderedFirstMatch,
                ElevationPrecedence::PriorityBands,
            ] {
                let mut p = policy(precedence, vec![rule("r", action)]);
                p.coupling = coupling;
                let l = LaunchFacts {
                    launch_source: LaunchSource::OnDemand,
                    ..launch()
                };
                let d = evaluate(&p, ExecutionVerdict::Denied, &l, &scope(), now());
                assert_eq!(d.outcome, ElevationOutcome::ExecutionDenied);
                assert_eq!(d.token_profile_id, None);
                assert!(!d.approval_required);
            }
        }
    }
}

#[test]
fn out_of_band_deny_without_any_match_is_still_denied() {
    let mut p = policy(ElevationPrecedence::OrderedFirstMatch, vec![]);
    p.coupling = ExecutionCoupling::OutOfBand;
    let d = evaluate(&p, ExecutionVerdict::Denied, &launch(), &scope(), now());
    assert_eq!(d.outcome, ElevationOutcome::ExecutionDenied);
    assert_eq!(d.trace.suppressed_by_execution, None);
}

// ---- evaluation: actions --------------------------------------------------------------

#[test]
fn action_outcome_table() {
    use ElevationAction as A;
    use ElevationOutcome as O;
    let cases = [
        (
            A::Elevate,
            LaunchSource::Normal,
            O::Elevated,
            Some("reduced_admin"),
        ),
        (
            A::OnDemandElevate,
            LaunchSource::OnDemand,
            O::Elevated,
            Some("reduced_admin"),
        ),
        (
            A::ElevateIfRequired,
            LaunchSource::Normal,
            O::Elevated,
            Some("reduced_admin"),
        ),
        (A::Passive, LaunchSource::Normal, O::NoChange, None),
        (
            A::Request,
            LaunchSource::Uac,
            O::PendingApproval,
            Some("reduced_admin"),
        ),
        (
            A::EnforceDefault,
            LaunchSource::Normal,
            O::Deelevated,
            Some("standard"),
        ),
        (
            A::DropAdmin,
            LaunchSource::Normal,
            O::Deelevated,
            Some("standard"),
        ),
        (
            A::BlockElevation,
            LaunchSource::Uac,
            O::ElevationBlocked,
            Some("standard"),
        ),
    ];
    for (action, source, want, profile) in cases {
        let mut r = rule("r", action);
        r.prompt_id = Some("confirm".into());
        r.children = Some("reevaluate".into());
        r.hardening = Some("no_shells".into());
        let p = policy(ElevationPrecedence::OrderedFirstMatch, vec![r]);
        let l = LaunchFacts {
            launch_source: source,
            ..launch()
        };
        let d = evaluate(&p, ExecutionVerdict::Allowed, &l, &scope(), now());
        assert_eq!(d.outcome, want, "{action:?}");
        assert_eq!(d.action, Some(action));
        assert_eq!(d.rule_id.as_deref(), Some("r"));
        assert_eq!(d.token_profile_id.as_deref(), profile, "{action:?}");
        let elevating = matches!(want, O::Elevated | O::PendingApproval);
        assert_eq!(d.prompt_id.is_some(), elevating, "{action:?}");
        assert_eq!(d.children.is_some(), elevating);
        assert_eq!(d.hardening.is_some(), elevating);
        assert_eq!(d.approval_required, want == O::PendingApproval);
    }
}

#[test]
fn elevate_if_required_follows_the_manifest() {
    let mut r = rule("updater", ElevationAction::ElevateIfRequired);
    r.token_profile_id = Some("full_admin".into());
    let p = policy(ElevationPrecedence::OrderedFirstMatch, vec![r]);
    let admin = launch();
    let d = evaluate(&p, ExecutionVerdict::Allowed, &admin, &scope(), now());
    assert_eq!(d.outcome, ElevationOutcome::Elevated);
    assert_eq!(d.token_profile_id.as_deref(), Some("full_admin"));

    let invoker = LaunchFacts {
        execution_level: Some(ExecutionLevel::AsInvoker),
        ..launch()
    };
    let d = evaluate(&p, ExecutionVerdict::Allowed, &invoker, &scope(), now());
    assert_eq!(d.outcome, ElevationOutcome::NoChange);
    assert_eq!(d.token_profile_id, None);
    assert_eq!(d.rule_id.as_deref(), Some("updater"));
}

#[test]
fn drop_admin_applies_to_admin_users() {
    let mut r = rule("deelevate-admins", ElevationAction::DropAdmin);
    r.scope = Some(ScopeFilter::AdminUser(true));
    let p = policy(ElevationPrecedence::OrderedFirstMatch, vec![r]);
    let admin = ScopeFacts {
        admin_user: true,
        ..scope()
    };
    let d = evaluate(&p, ExecutionVerdict::Allowed, &launch(), &admin, now());
    assert_eq!(d.outcome, ElevationOutcome::Deelevated);
    assert_eq!(d.token_profile_id.as_deref(), Some(STANDARD_TOKEN_PROFILE));
    let user = run(&p);
    assert_eq!(user.outcome, ElevationOutcome::NoChange);
    assert_eq!(user.trace.rules[0].verdict, RuleVerdict::OutOfScope);
}

#[test]
fn on_demand_needs_the_verb() {
    let p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![
            rule("verb", ElevationAction::OnDemandElevate),
            rule("fallback", ElevationAction::Passive),
        ],
    );
    let d = run(&p);
    assert_eq!(d.rule_id.as_deref(), Some("fallback"));
    assert_eq!(d.trace.rules[0].verdict, RuleVerdict::NeedsOnDemandVerb);
}

#[test]
fn protection_rule_refuses_palisade_binaries_and_locked_sessions() {
    for action in [ElevationAction::Elevate, ElevationAction::Request] {
        let p = policy(
            ElevationPrecedence::OrderedFirstMatch,
            vec![rule("r", action)],
        );
        let own = LaunchFacts {
            palisade_binary: true,
            ..launch()
        };
        let d = evaluate(&p, ExecutionVerdict::Allowed, &own, &scope(), now());
        assert_eq!(d.outcome, ElevationOutcome::Protected);
        assert_eq!(d.trace.protection, Some(Protection::PalisadeBinary));
        assert_eq!(d.token_profile_id.as_deref(), Some(STANDARD_TOKEN_PROFILE));
        assert!(!d.approval_required);
        assert_eq!(d.prompt_id, None);

        let locked = ScopeFacts {
            session_locked: true,
            ..scope()
        };
        let d = evaluate(&p, ExecutionVerdict::Allowed, &launch(), &locked, now());
        assert_eq!(d.outcome, ElevationOutcome::Protected);
        assert_eq!(d.trace.protection, Some(Protection::SessionLocked));
    }
    // De-elevation of a Palisade binary is not refused.
    let p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![rule("r", ElevationAction::DropAdmin)],
    );
    let own = LaunchFacts {
        palisade_binary: true,
        ..launch()
    };
    let d = evaluate(&p, ExecutionVerdict::Allowed, &own, &scope(), now());
    assert_eq!(d.outcome, ElevationOutcome::Deelevated);
    assert_eq!(d.trace.protection, None);
}

// ---- evaluation: rule verdicts and containers ---------------------------------------------

#[test]
fn rule_verdicts_explain_each_skip() {
    let mut disabled = rule("disabled", ElevationAction::Elevate);
    disabled.enabled = false;
    let mut expired = rule("expired", ElevationAction::Elevate);
    expired.expires_at = Some(now());
    let mut future = rule("future-expiry", ElevationAction::Passive);
    future.expires_at = Some(at("2026-12-07T10:00:01Z"));
    let mut out_of_scope = rule("scoped", ElevationAction::Elevate);
    out_of_scope.scope = Some(ScopeFilter::DeviceTags(vec!["hr".into()]));
    let mut miss = rule("miss", ElevationAction::Elevate);
    miss.matcher.file_names = vec!["other.exe".into()];
    let mut scoped_box = container("hr-box", vec![rule("in-hr-box", ElevationAction::Elevate)]);
    scoped_box.scope = Some(ScopeFilter::DeviceTags(vec!["hr".into()]));
    let p = ElevationPolicy {
        precedence: ElevationPrecedence::OrderedFirstMatch,
        coupling: ExecutionCoupling::Coupled,
        containers: vec![
            scoped_box,
            container(
                "main",
                vec![
                    disabled,
                    expired,
                    out_of_scope,
                    miss,
                    future,
                    rule("later", ElevationAction::Elevate),
                ],
            ),
        ],
    };
    let d = run(&p);
    let verdicts: Vec<_> = d
        .trace
        .rules
        .iter()
        .map(|t| {
            (
                t.container_id.as_str(),
                t.rule_id.as_str(),
                t.verdict.clone(),
            )
        })
        .collect();
    assert_eq!(
        verdicts,
        vec![
            ("hr-box", "in-hr-box", RuleVerdict::ContainerOutOfScope),
            ("main", "disabled", RuleVerdict::Disabled),
            ("main", "expired", RuleVerdict::Expired),
            ("main", "scoped", RuleVerdict::OutOfScope),
            ("main", "miss", RuleVerdict::NoMatch(MatcherMiss::FileName)),
            ("main", "future-expiry", RuleVerdict::Winner),
            (
                "main",
                "later",
                RuleVerdict::Overridden("future-expiry".into())
            ),
        ]
    );
    assert_eq!(d.outcome, ElevationOutcome::NoChange);
    assert_eq!(d.action, Some(ElevationAction::Passive));
}

#[test]
fn no_rule_matches_means_no_change() {
    let mut r = rule("r", ElevationAction::Elevate);
    r.matcher.sha256 = vec!["00".into()];
    let d = run(&policy(ElevationPrecedence::OrderedFirstMatch, vec![r]));
    assert_eq!(d.outcome, ElevationOutcome::NoChange);
    assert_eq!(d.action, None);
    assert_eq!(d.token_profile_id, None);
    assert_eq!(
        d.trace.rules[0].verdict,
        RuleVerdict::NoMatch(MatcherMiss::Sha256)
    );
    let d = run(&ElevationPolicy::default());
    assert_eq!(d.outcome, ElevationOutcome::NoChange);
    assert!(d.trace.rules.is_empty());
}

// ---- precedence -----------------------------------------------------------------------

#[test]
fn ordered_first_match_ignores_priority_and_action() {
    let mut elevate = rule("a-elevate", ElevationAction::Elevate);
    elevate.priority = 900;
    let mut block = rule("b-block", ElevationAction::BlockElevation);
    block.priority = 1;
    let p = policy(ElevationPrecedence::OrderedFirstMatch, vec![elevate, block]);
    let d = run(&p);
    assert_eq!(d.rule_id.as_deref(), Some("a-elevate"));
    assert_eq!(
        d.trace.rules[1].verdict,
        RuleVerdict::Overridden("a-elevate".into())
    );
    assert_eq!(d.trace.precedence, ElevationPrecedence::OrderedFirstMatch);
}

#[test]
fn ordered_first_match_walks_containers_in_order() {
    let p = ElevationPolicy {
        precedence: ElevationPrecedence::OrderedFirstMatch,
        coupling: ExecutionCoupling::Coupled,
        containers: vec![
            container("first", vec![rule("x", ElevationAction::Request)]),
            container("second", vec![rule("y", ElevationAction::Elevate)]),
        ],
    };
    assert_eq!(run(&p).rule_id.as_deref(), Some("x"));
}

#[test]
fn priority_bands_lowest_number_wins() {
    let mut low = rule("z-low", ElevationAction::Passive);
    low.priority = 10;
    let mut high = rule("a-high", ElevationAction::BlockElevation);
    high.priority = 20;
    let p = policy(ElevationPrecedence::PriorityBands, vec![high, low]);
    let d = run(&p);
    assert_eq!(d.rule_id.as_deref(), Some("z-low"));
    assert_eq!(
        d.trace.rules[0].verdict,
        RuleVerdict::Overridden("z-low".into())
    );
    assert_eq!(d.trace.rules[1].verdict, RuleVerdict::Winner);
}

#[test]
fn priority_band_ties_break_on_action_then_id() {
    use ElevationAction::*;
    // Within one band, list order must not matter.
    let cases: &[(&[ElevationAction], ElevationAction)] = &[
        (&[Elevate, BlockElevation], BlockElevation),
        (&[Passive, DropAdmin, Elevate], DropAdmin),
        (&[Passive, EnforceDefault], EnforceDefault),
        (&[ElevateIfRequired, Elevate], Elevate),
        (&[OnDemandElevate, ElevateIfRequired], ElevateIfRequired),
        (&[Request, OnDemandElevate], OnDemandElevate),
        (&[Passive, Request], Request),
    ];
    let on_demand = LaunchFacts {
        launch_source: LaunchSource::OnDemand,
        ..launch()
    };
    for (actions, want) in cases {
        let mut rules: Vec<_> = actions
            .iter()
            .enumerate()
            .map(|(i, a)| rule(&format!("r{i}"), *a))
            .collect();
        for _ in 0..2 {
            let p = policy(ElevationPrecedence::PriorityBands, rules.clone());
            let d = evaluate(&p, ExecutionVerdict::Allowed, &on_demand, &scope(), now());
            assert_eq!(d.action, Some(*want), "{actions:?}");
            rules.reverse();
        }
    }
    // Same band, same rank: the rule ID decides.
    let p = policy(
        ElevationPrecedence::PriorityBands,
        vec![rule("b-drop", DropAdmin), rule("a-enforce", EnforceDefault)],
    );
    assert_eq!(run(&p).rule_id.as_deref(), Some("a-enforce"));
    // Same band, rank and ID: policy order decides.
    let p = policy(
        ElevationPrecedence::PriorityBands,
        vec![rule("dup", DropAdmin), rule("dup", EnforceDefault)],
    );
    assert_eq!(run(&p).action, Some(DropAdmin));
}

#[test]
fn adding_a_later_rule_never_changes_an_ordered_decision() {
    use ElevationAction::*;
    let base = vec![rule("first", Elevate)];
    let before = run(&policy(
        ElevationPrecedence::OrderedFirstMatch,
        base.clone(),
    ));
    for extra in [BlockElevation, DropAdmin, Request, Passive] {
        let mut rules = base.clone();
        rules.push(rule("extra", extra));
        let after = run(&policy(ElevationPrecedence::OrderedFirstMatch, rules));
        assert_eq!(after.outcome, before.outcome);
        assert_eq!(after.rule_id, before.rule_id);
    }
}

#[test]
fn decision_trace_serialises_stably() {
    let mut a = rule("a", ElevationAction::Request);
    a.prompt_id = Some("reason".into());
    let p = policy(
        ElevationPrecedence::PriorityBands,
        vec![a, rule("b", ElevationAction::Passive)],
    );
    let d = run(&p);
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "outcome": "pending_approval",
            "action": "request",
            "rule_id": "a",
            "token_profile_id": "reduced_admin",
            "prompt_id": "reason",
            "approval_required": true,
            "children": null,
            "hardening": null,
            "trace": {
                "execution": "allowed",
                "precedence": "priority_bands",
                "coupling": "coupled",
                "rules": [
                    {"container_id": "c", "rule_id": "a", "verdict": {"verdict": "winner"}},
                    {"container_id": "c", "rule_id": "b", "verdict": {"verdict": "overridden", "detail": "a"}}
                ]
            }
        })
    );
    let mut p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![rule("r", ElevationAction::Elevate)],
    );
    p.coupling = ExecutionCoupling::OutOfBand;
    let d = evaluate(&p, ExecutionVerdict::Denied, &launch(), &scope(), now());
    let json = serde_json::to_value(&d.trace).unwrap();
    assert_eq!(json["suppressed_by_execution"], "r");
    let own = LaunchFacts {
        palisade_binary: true,
        ..launch()
    };
    let d = evaluate(&p, ExecutionVerdict::Allowed, &own, &scope(), now());
    assert_eq!(
        serde_json::to_value(&d.trace).unwrap()["protection"],
        "palisade_binary"
    );
}

// ---- lint -------------------------------------------------------------------------------

fn lint(p: &ElevationPolicy) -> Vec<RuleLintFinding> {
    lint_policy(p, &ProfileSet::builtin(), now())
}

fn codes(findings: &[RuleLintFinding]) -> Vec<(RuleLintCode, LintSeverity)> {
    findings
        .iter()
        .map(|f| (f.code.clone(), f.severity))
        .collect()
}

#[test]
fn clean_rule_has_no_findings() {
    let p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![rule("ok", ElevationAction::Elevate)],
    );
    assert_eq!(lint(&p), vec![]);
    assert!(is_publishable(&[]));
}

#[test]
fn weak_identity_with_strong_elevation_is_an_error() {
    let mut any_app = rule("any", ElevationAction::Elevate);
    any_app.matcher = FileMatcher {
        launch_sources: vec![LaunchSource::Uac],
        ..FileMatcher::default()
    };
    let f = lint(&policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![any_app.clone()],
    ));
    assert_eq!(
        codes(&f),
        vec![(
            RuleLintCode::WeakIdentityStrongElevation,
            LintSeverity::Error
        )]
    );
    assert_eq!(f[0].at, "any");
    assert!(!is_publishable(&f));

    let mut prompted = any_app.clone();
    prompted.prompt_id = Some("confirm".into());
    for r in [
        prompted,
        ElevationRule {
            action: ElevationAction::Request,
            ..any_app.clone()
        },
        ElevationRule {
            action: ElevationAction::OnDemandElevate,
            matcher: FileMatcher::default(),
            ..any_app.clone()
        },
    ] {
        let f = lint(&policy(ElevationPrecedence::OrderedFirstMatch, vec![r]));
        assert_eq!(
            codes(&f),
            vec![(
                RuleLintCode::WeakIdentityBehindPrompt,
                LintSeverity::Warning
            )]
        );
        assert!(is_publishable(&f));
    }
    // Path-only identity on a de-elevation rule is fine.
    let deny = ElevationRule {
        action: ElevationAction::BlockElevation,
        ..any_app
    };
    assert_eq!(
        lint(&policy(ElevationPrecedence::OrderedFirstMatch, vec![deny])),
        vec![]
    );
}

#[test]
fn governance_findings() {
    let mut r = rule("gov", ElevationAction::Passive);
    r.owner = "  ".into();
    r.review_by = None;
    r.expires_at = Some(at("2026-01-01T00:00:00Z"));
    let f = lint(&policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![r.clone()],
    ));
    assert_eq!(
        codes(&f),
        vec![
            (RuleLintCode::MissingOwner, LintSeverity::Warning),
            (RuleLintCode::MissingReviewBy, LintSeverity::Warning),
            (RuleLintCode::Expired, LintSeverity::Warning),
        ]
    );
    r.owner = "it".into();
    r.expires_at = None;
    r.review_by = Date::parse("2026-12-06");
    let f = lint(&policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![r.clone()],
    ));
    assert_eq!(
        codes(&f),
        vec![(RuleLintCode::ReviewOverdue, LintSeverity::Warning)]
    );
    r.review_by = Date::parse("2026-12-07");
    assert_eq!(
        lint(&policy(ElevationPrecedence::OrderedFirstMatch, vec![r])),
        vec![]
    );
}

#[test]
fn action_profile_combinations() {
    use ElevationAction::*;
    let with = |action, profile: Option<&str>| {
        let mut r = rule("r", action);
        r.token_profile_id = profile.map(str::to_owned);
        lint(&policy(ElevationPrecedence::OrderedFirstMatch, vec![r]))
    };
    assert_eq!(
        codes(&with(Elevate, Some("no_such_profile"))),
        vec![(
            RuleLintCode::UnknownProfile("no_such_profile".into()),
            LintSeverity::Error
        )]
    );
    assert_eq!(
        codes(&with(ElevateIfRequired, Some("standard"))),
        vec![(
            RuleLintCode::ProfileNotElevated("standard".into()),
            LintSeverity::Error
        )]
    );
    assert_eq!(with(Request, Some("full_admin")), vec![]);
    for action in [Passive, EnforceDefault, DropAdmin, BlockElevation] {
        assert_eq!(
            codes(&with(action, Some("full_admin"))),
            vec![(RuleLintCode::ProfileWithoutElevation, LintSeverity::Error)],
            "{action:?}"
        );
        assert_eq!(with(action, None), vec![]);
    }
    for gate in 0..3 {
        let mut r = rule("g", DropAdmin);
        match gate {
            0 => r.prompt_id = Some("p".into()),
            1 => r.children = Some("c".into()),
            _ => r.hardening = Some("h".into()),
        }
        assert_eq!(
            codes(&lint(&policy(
                ElevationPrecedence::OrderedFirstMatch,
                vec![r]
            ))),
            vec![(RuleLintCode::GateWithoutElevation, LintSeverity::Warning)]
        );
    }
    // Only custom profiles can be missing; the default resolves.
    let mut empty = ProfileSet::default();
    let f = lint_policy(
        &policy(
            ElevationPrecedence::OrderedFirstMatch,
            vec![rule("d", Elevate)],
        ),
        &empty,
        now(),
    );
    assert_eq!(
        codes(&f),
        vec![(
            RuleLintCode::UnknownProfile(DEFAULT_TOKEN_PROFILE.into()),
            LintSeverity::Error
        )]
    );
    empty = ProfileSet::builtin();
    assert!(empty.get(DEFAULT_TOKEN_PROFILE).is_some());
}

#[test]
fn on_demand_unreachable_and_bad_expressions() {
    let mut r = rule("od", ElevationAction::OnDemandElevate);
    r.matcher.launch_sources = vec![LaunchSource::Uac];
    r.matcher.command_lines = vec!["(".into(), "ok".into()];
    let f = lint(&policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![r.clone()],
    ));
    assert_eq!(
        codes(&f),
        vec![
            (
                RuleLintCode::InvalidCommandLine("(".into()),
                LintSeverity::Error
            ),
            (RuleLintCode::OnDemandUnreachable, LintSeverity::Error),
        ]
    );
    r.matcher.launch_sources.push(LaunchSource::OnDemand);
    r.matcher.command_lines.clear();
    assert_eq!(
        lint(&policy(ElevationPrecedence::OrderedFirstMatch, vec![r])),
        vec![]
    );
}

#[test]
fn scope_findings_in_rules_and_containers() {
    let bad = ScopeFilter::All(vec![
        ScopeFilter::Any(vec![ScopeFilter::TimeWindow(TimeWindow {
            days: vec![],
            start: DAY_MINUTES + 1,
            end: 0,
            utc_offset_minutes: 0,
        })]),
        ScopeFilter::Not(Box::new(ScopeFilter::TimeWindow(TimeWindow {
            days: vec![],
            start: 0,
            end: DAY_MINUTES,
            utc_offset_minutes: MAX_UTC_OFFSET_MINUTES + 1,
        }))),
        ScopeFilter::TimeWindow(TimeWindow {
            days: vec![],
            start: 0,
            end: DAY_MINUTES + 1,
            utc_offset_minutes: -MAX_UTC_OFFSET_MINUTES,
        }),
        ScopeFilter::AdminUser(true),
    ]);
    let mut r = rule("r", ElevationAction::Passive);
    r.scope = Some(bad.clone());
    let mut c = container("box", vec![r]);
    c.scope = Some(bad);
    let p = ElevationPolicy {
        containers: vec![c],
        ..ElevationPolicy::default()
    };
    let f = lint(&p);
    let at: Vec<_> = f.iter().map(|f| (f.at.as_str(), f.code.clone())).collect();
    assert_eq!(
        at,
        vec![
            ("box", RuleLintCode::InvalidTimeWindow),
            ("box", RuleLintCode::InvalidUtcOffset),
            ("box", RuleLintCode::InvalidTimeWindow),
            ("r", RuleLintCode::InvalidTimeWindow),
            ("r", RuleLintCode::InvalidUtcOffset),
            ("r", RuleLintCode::InvalidTimeWindow),
        ]
    );
}

#[test]
fn duplicate_ids_are_errors() {
    let mut second = rule("dup", ElevationAction::DropAdmin);
    second.matcher.file_names = vec!["x.exe".into()];
    let p = ElevationPolicy {
        containers: vec![
            container("a", vec![rule("dup", ElevationAction::Passive)]),
            container("b", vec![second]),
        ],
        ..ElevationPolicy::default()
    };
    let f = lint(&p);
    assert!(f.contains(&RuleLintFinding {
        code: RuleLintCode::DuplicateRuleId("dup".into()),
        severity: LintSeverity::Error,
        at: "dup".into(),
    }));
}

#[test]
fn shadowed_rules_ordered() {
    use ElevationAction::*;
    let broad = rule("broad", BlockElevation);
    let mut narrow = rule("narrow", Elevate);
    narrow.matcher.file_names = vec!["updater.exe".into()];
    let p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![broad.clone(), narrow.clone()],
    );
    assert_eq!(
        codes(&lint(&p)),
        vec![(
            RuleLintCode::Shadowed("broad".into()),
            LintSeverity::Warning
        )]
    );
    assert_eq!(lint(&p)[0].at, "narrow");
    // Narrow first: no shadowing.
    let p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![narrow.clone(), broad.clone()],
    );
    assert_eq!(lint(&p), vec![]);

    // A rule that cannot always win does not shadow.
    let blockers: Vec<ElevationRule> = vec![
        ElevationRule {
            enabled: false,
            ..broad.clone()
        },
        ElevationRule {
            expires_at: Some(at("2030-01-01T00:00:00Z")),
            ..broad.clone()
        },
        ElevationRule {
            action: OnDemandElevate,
            ..broad.clone()
        },
        ElevationRule {
            scope: Some(ScopeFilter::AdminUser(true)),
            ..broad.clone()
        },
        ElevationRule {
            matcher: FileMatcher {
                command_lines: vec!["x".into()],
                ..broad.matcher.clone()
            },
            ..broad.clone()
        },
        ElevationRule {
            matcher: FileMatcher {
                launch_sources: vec![LaunchSource::Uac],
                ..broad.matcher.clone()
            },
            ..broad.clone()
        },
        ElevationRule {
            matcher: FileMatcher {
                requires_elevation: Some(true),
                ..broad.matcher.clone()
            },
            ..broad.clone()
        },
    ];
    for b in blockers {
        let p = policy(
            ElevationPrecedence::OrderedFirstMatch,
            vec![b.clone(), narrow.clone()],
        );
        let shadowed = lint(&p)
            .iter()
            .any(|f| matches!(f.code, RuleLintCode::Shadowed(_)));
        assert!(!shadowed, "{b:?}");
    }

    // Identical constraints shadow; on-demand behind on-demand shadows too.
    let mut od_a = rule("od-a", OnDemandElevate);
    od_a.prompt_id = Some("p".into());
    let mut od_b = od_a.clone();
    od_b.id = "od-b".into();
    od_b.matcher.requires_elevation = Some(true);
    od_b.matcher.launch_sources = vec![LaunchSource::OnDemand];
    od_a.matcher.launch_sources = vec![LaunchSource::OnDemand];
    let p = policy(ElevationPrecedence::OrderedFirstMatch, vec![od_a, od_b]);
    assert!(
        lint(&p)
            .iter()
            .any(|f| f.code == RuleLintCode::Shadowed("od-a".into()))
    );

    // Same scope on both rules and containers still shadows.
    let scoped = |id: &str, action| ElevationRule {
        scope: Some(ScopeFilter::AdminUser(true)),
        ..rule(id, action)
    };
    let mut c = container(
        "box",
        vec![scoped("x", BlockElevation), scoped("y", Elevate)],
    );
    c.scope = Some(ScopeFilter::Groups(vec!["g".into()]));
    let p = ElevationPolicy {
        containers: vec![c],
        ..ElevationPolicy::default()
    };
    assert!(
        lint(&p)
            .iter()
            .any(|f| f.code == RuleLintCode::Shadowed("x".into()))
    );

    // A scoped container does not shadow an unscoped one.
    let mut scoped_box = container("scoped", vec![rule("x", BlockElevation)]);
    scoped_box.scope = Some(ScopeFilter::AdminUser(true));
    let p = ElevationPolicy {
        containers: vec![scoped_box, container("open", vec![rule("y", Elevate)])],
        ..ElevationPolicy::default()
    };
    assert!(
        !lint(&p)
            .iter()
            .any(|f| matches!(f.code, RuleLintCode::Shadowed(_)))
    );

    // Disabled rules are not reported as shadowed.
    let p = policy(
        ElevationPrecedence::OrderedFirstMatch,
        vec![
            broad.clone(),
            ElevationRule {
                enabled: false,
                ..narrow
            },
        ],
    );
    assert!(
        !lint(&p)
            .iter()
            .any(|f| matches!(f.code, RuleLintCode::Shadowed(_)))
    );
}

#[test]
fn shadowed_rules_priority_bands() {
    use ElevationAction::*;
    let mut broad = rule("broad", BlockElevation);
    broad.priority = 50;
    let mut narrow = rule("narrow", Elevate);
    narrow.priority = 50;
    narrow.matcher.sha256 = vec![HASH.into()];
    // List order is irrelevant in bands: the block wins the tie.
    let p = policy(
        ElevationPrecedence::PriorityBands,
        vec![narrow.clone(), broad.clone()],
    );
    let f = lint(&p);
    assert_eq!(
        codes(&f),
        vec![(
            RuleLintCode::Shadowed("broad".into()),
            LintSeverity::Warning
        )]
    );
    assert_eq!(f[0].at, "narrow");
    // A lower band for the narrow rule removes the shadow.
    narrow.priority = 10;
    let p = policy(ElevationPrecedence::PriorityBands, vec![broad, narrow]);
    assert_eq!(lint(&p), vec![]);
}

#[test]
fn finding_serialises_flat() {
    let f = RuleLintFinding {
        code: RuleLintCode::Shadowed("a".into()),
        severity: LintSeverity::Warning,
        at: "b".into(),
    };
    let json = serde_json::to_value(&f).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"code": "shadowed", "detail": "a", "severity": "warning", "at": "b"})
    );
    assert_eq!(serde_json::from_value::<RuleLintFinding>(json).unwrap(), f);
}
