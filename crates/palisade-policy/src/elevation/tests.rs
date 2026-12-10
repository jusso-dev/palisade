//! Unit and acceptance tests for developer privileges (#169).

use super::*;
use crate::context::IntegrityLevel;
use crate::exceptions::{ExceptionKind, ExceptionRegister, ExceptionStatus, RiskLevel};
use crate::model::{ElevationAuth, Timestamp};

const T0: Timestamp = Timestamp(1_800_000_000);
const HOUR: i64 = 3600;

fn at(secs: i64) -> Timestamp {
    Timestamp(T0.0 + secs)
}

// Fixture applications: a small "IDE", its debugger host and build engine,
// a shell, and stand-alone and kernel tools. Neutral, fictitious names.
fn ide_matcher() -> AppMatcher {
    AppMatcher::new("Example Tools Ltd", "Example IDE")
}
fn ide() -> AppIdentity {
    AppIdentity::signed("Example Tools Ltd", "Example IDE", "exide.exe")
}
fn debugger_host() -> AppIdentity {
    AppIdentity::signed(
        "Example Tools Ltd",
        "Example Debugger Host",
        "exdbghost.exe",
    )
}
fn build_engine() -> AppIdentity {
    AppIdentity::signed("Example Tools Ltd", "Example Build Engine", "exbuild.exe")
}
fn shell() -> AppIdentity {
    AppIdentity::signed("OS Publisher", "Operating System", "cmd.exe")
}
fn standalone_debugger() -> AppIdentity {
    AppIdentity::signed("Debugging Co", "Example User Debugger", "exdbg.exe")
}
fn kernel_tool_matcher() -> AppMatcher {
    AppMatcher::new("Driver Kit Ltd", "Example Driver Loader")
}
fn kernel_tool() -> AppIdentity {
    AppIdentity::signed("Driver Kit Ltd", "Example Driver Loader", "exdrvload.exe")
}

fn catalogues() -> Catalogues {
    let mut c = builtin_catalogues();
    let add = |c: &mut Catalogues, name: &str, family: &str, m: AppMatcher| {
        let cat = c.get_mut(name).unwrap();
        *cat = cat.clone().with_entry(family, m);
    };
    add(
        &mut c,
        templates::DEBUGGER_HOSTS,
        "ide_debugger_host",
        AppMatcher::new("Example Tools Ltd", "Example Debugger Host"),
    );
    add(
        &mut c,
        templates::BUILD_ENGINE,
        "build_engine",
        AppMatcher::new("Example Tools Ltd", "Example Build Engine"),
    );
    add(
        &mut c,
        templates::STANDALONE_DEBUGGERS,
        "user_mode_debugger",
        AppMatcher::new("Debugging Co", "Example User Debugger"),
    );
    c
}

fn profiles() -> ProfileSet {
    ProfileSet::builtin()
}

fn dev_grant() -> GrantContext {
    GrantContext {
        mfa_passed: true,
        reauthenticated: true,
        justification: Some("debugging the storage filter driver".to_owned()),
        dev_mode_session: true,
        device_groups: vec![DRIVER_DEV_GROUP.to_owned()],
    }
}

// ---------------------------------------------------------------------------
// Token profiles
// ---------------------------------------------------------------------------

#[test]
fn every_builtin_profile_is_present_once_and_in_order() {
    let names: Vec<String> = builtin_profiles().into_iter().map(|p| p.name).collect();
    assert_eq!(names, BUILTIN_PROFILE_NAMES);
    for name in BUILTIN_PROFILE_NAMES {
        assert!(profiles().get(name).is_some(), "{name}");
    }
}

#[test]
fn dev_debugger_is_standard_plus_debug_at_medium_without_admins() {
    let token = profiles().get("dev_debugger").unwrap().build(false);
    assert_eq!(token.integrity, IntegrityLevel::Medium);
    assert!(!token.administrators);
    assert!(token.has_enabled(Privilege::SeDebugPrivilege));
    assert!(!token.has(Privilege::SeLoadDriverPrivilege));
    assert!(!token.has(Privilege::SeTakeOwnershipPrivilege));
    assert!(token.added_groups.is_empty());
    // Exactly the standard token plus the debug privilege.
    let mut expected = TokenSpec::standard();
    expected
        .privileges
        .insert(Privilege::SeDebugPrivilege, PrivilegeState::Enabled);
    assert_eq!(token, expected);
}

#[test]
fn dev_debugger_high_is_reduced_admin_plus_debug_and_needs_mfa() {
    let p = profiles().get("dev_debugger_high").unwrap().clone();
    let token = p.build(false);
    assert_eq!(token.integrity, IntegrityLevel::High);
    assert!(token.administrators);
    assert!(token.has_enabled(Privilege::SeDebugPrivilege));
    assert!(!token.has(Privilege::SeLoadDriverPrivilege));
    assert!(p.requirements.mfa);

    // reduced_admin alone has no debug privilege.
    let reduced = profiles().get("reduced_admin").unwrap().build(false);
    assert!(!reduced.has(Privilege::SeDebugPrivilege));
    assert!(!reduced.has(Privilege::SeLoadDriverPrivilege));
    assert!(reduced.administrators);
}

#[test]
fn dev_profiler_adds_profiling_privileges_and_optional_perf_group() {
    let p = profiles().get("dev_profiler").unwrap().clone();
    let token = p.build(false);
    assert_eq!(token.integrity, IntegrityLevel::Medium);
    assert!(!token.administrators);
    assert!(token.has_enabled(Privilege::SeSystemProfilePrivilege));
    assert!(token.has_enabled(Privilege::SeProfileSingleProcessPrivilege));
    assert!(!token.has(Privilege::SeDebugPrivilege));
    assert!(token.added_groups.is_empty());
    let with_group = p.build(true);
    assert!(with_group.added_groups.contains(PERFORMANCE_LOG_USERS_SID));
}

#[test]
fn dev_symlink_adds_only_the_symlink_privilege() {
    let token = profiles().get("dev_symlink").unwrap().build(false);
    let mut expected = TokenSpec::standard();
    expected.privileges.insert(
        Privilege::SeCreateSymbolicLinkPrivilege,
        PrivilegeState::Enabled,
    );
    assert_eq!(token, expected);
}

#[test]
fn dev_kernel_tools_is_full_admin_with_driver_load_and_every_gate() {
    let p = profiles().get("dev_kernel_tools").unwrap().clone();
    let token = p.build(false);
    assert_eq!(token.integrity, IntegrityLevel::High);
    assert!(token.administrators);
    assert!(token.has_enabled(Privilege::SeLoadDriverPrivilege));
    assert!(token.has(Privilege::SeDebugPrivilege));
    let r = &p.requirements;
    assert!(r.mfa && r.justification && r.dev_mode_session && r.run_duration_limit);
    assert_eq!(r.device_groups, [DRIVER_DEV_GROUP]);
    assert_eq!(p.risk, RiskLevel::Critical);
}

#[test]
fn standard_profile_builds_the_standard_token() {
    assert!(
        profiles()
            .get("standard")
            .unwrap()
            .build(true)
            .is_standard()
    );
}

#[test]
fn custom_profiles_cannot_shadow_builtins() {
    let mut set = profiles();
    let mut fake = set.get("standard").unwrap().clone();
    fake.base = TokenBase::FullAdmin;
    assert!(!set.insert_custom(fake));
    assert!(!set.get("standard").unwrap().is_admin());
    let mut custom = set.get("dev_symlink").unwrap().clone();
    custom.name = "team_symlink".to_owned();
    assert!(set.insert_custom(custom));
    assert!(set.get("team_symlink").is_some());
}

#[test]
fn profiles_round_trip_through_json() {
    for p in builtin_profiles() {
        let json = serde_json::to_string(&p).unwrap();
        let back: TokenProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }
    assert!(
        serde_json::from_str::<TokenProfile>(
            &serde_json::to_string(&builtin_profiles()[0])
                .unwrap()
                .replace("\"medium\"", "\"bogus\"")
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Linter
// ---------------------------------------------------------------------------

#[test]
fn every_builtin_template_lints_clean() {
    let c = catalogues();
    for rule in builtin_rule_templates(&ide_matcher(), &kernel_tool_matcher()) {
        let findings = lint_rule(&rule, &profiles(), &c);
        assert!(findings.is_empty(), "{}: {findings:?}", rule.id);
    }
}

#[test]
fn run_duration_limits_above_24_hours_are_rejected() {
    let c = catalogues();
    let mut rule = elevated_ide_session(ide_matcher());
    rule.run_duration_limit_secs = Some(24 * 3600);
    assert!(lint_rule(&rule, &profiles(), &c).is_empty());
    rule.run_duration_limit_secs = Some(25 * 3600);
    let findings = lint_rule(&rule, &profiles(), &c);
    assert!(
        findings
            .iter()
            .any(|f| f.code == LintCode::RunDurationAboveCeiling
                && f.severity == LintSeverity::Error)
    );
    let grant = GrantContext {
        reauthenticated: true,
        justification: Some("long soak test".into()),
        ..GrantContext::default()
    };
    assert!(matches!(
        ElevatedSession::start(&rule, &ide(), &profiles(), &c, &grant, T0),
        Err(StartError::Lint(_))
    ));
    // A rule may still omit the limit where its profile allows.
    rule.run_duration_limit_secs = None;
    assert!(is_publishable(&lint_rule(&rule, &profiles(), &c)));
    // dev_kernel_tools keeps its own 8-hour maximum.
    let k = kernel_tools(kernel_tool_matcher(), 9 * 3600);
    assert!(
        lint_rule(&k, &profiles(), &c)
            .iter()
            .any(|f| f.code == LintCode::RunDurationLimitTooLong("dev_kernel_tools".into()))
    );
}

#[test]
fn app_matching_folds_non_ascii_case() {
    let m = AppMatcher::new("Outil Éditeur", "Studio Ångström");
    assert!(m.matches(&AppIdentity::signed(
        " outil éditeur ",
        "STUDIO ÅNGSTRÖM",
        "x.exe"
    )));
    // NFC: a decomposed é matches the precomposed one.
    assert!(m.matches(&AppIdentity::signed(
        "Outil E\u{301}diteur",
        "Studio Ångström",
        "x.exe"
    )));
    assert!(!m.matches(&AppIdentity::signed(
        "Outil Editeur",
        "Studio Ångström",
        "x.exe"
    )));
    assert!(!m.matches(&AppIdentity::unsigned("x.exe")));
    assert!(!AppMatcher::new(" ", "Studio").matches(&AppIdentity::signed(" ", "Studio", "x.exe")));
}

#[test]
fn rules_can_select_the_profiles_optional_groups() {
    let c = catalogues();
    let p = profiles();
    let mut rule = ide_debugging(ide_matcher());
    rule.id = "profiler".into();
    rule.token_profile = "dev_profiler".into();
    rule.children = ChildPolicy::inherit_matching(&[templates::DEBUGGER_HOSTS]);
    // Off by default.
    let s = ElevatedSession::start(&rule, &ide(), &p, &c, &GrantContext::default(), T0).unwrap();
    assert!(s.token().added_groups.is_empty());
    // Selected: the session and inheriting children get the group.
    rule.optional_groups = true;
    assert!(lint_rule(&rule, &p, &c).is_empty());
    let s = ElevatedSession::start(&rule, &ide(), &p, &c, &GrantContext::default(), T0).unwrap();
    assert!(s.token().added_groups.contains(PERFORMANCE_LOG_USERS_SID));
    assert!(
        s.child(&debugger_host(), &c, at(60))
            .token()
            .added_groups
            .contains(PERFORMANCE_LOG_USERS_SID)
    );
    // A profile without optional groups cannot be asked for them.
    rule.token_profile = "dev_symlink".into();
    let findings = lint_rule(&rule, &p, &c);
    assert!(findings.iter().any(
        |f| f.code == LintCode::NoOptionalGroups("dev_symlink".into())
            && f.severity == LintSeverity::Error
    ));
}

#[test]
fn administrators_sid_in_a_standard_profile_is_rejected_and_never_added() {
    let c = catalogues();
    let mut p = profiles();
    let mut custom = p.get("dev_symlink").unwrap().clone();
    custom.name = "team_admins".into();
    custom.add_groups.insert(ADMINISTRATORS_SID.into());
    custom.add_groups.insert(PERFORMANCE_LOG_USERS_SID.into());
    custom
        .optional_groups
        .insert(ADMINISTRATORS_SID.to_lowercase());
    assert!(custom.lists_administrators_group());
    assert!(!custom.is_admin());
    let token = custom.build(true);
    assert!(!token.administrators);
    assert!(
        !token
            .added_groups
            .iter()
            .any(|g| g.eq_ignore_ascii_case(ADMINISTRATORS_SID))
    );
    assert!(token.added_groups.contains(PERFORMANCE_LOG_USERS_SID));
    assert!(p.insert_custom(custom));

    let mut rule = ide_debugging(ide_matcher());
    rule.token_profile = "team_admins".into();
    assert!(lint_rule(&rule, &p, &c).iter().any(|f| f.code
        == LintCode::AdministratorsGroupInProfile("team_admins".into())
        && f.at == "rule"));
    let mut rule = ide_debugging(ide_matcher());
    rule.children.rules[0].profile = Some("team_admins".into());
    assert!(lint_rule(&rule, &p, &c).iter().any(|f| f.code
        == LintCode::AdministratorsGroupInProfile("team_admins".into())
        && f.at == "children/0"));
    // The built-ins never list it.
    assert!(
        builtin_profiles()
            .iter()
            .all(|p| !p.lists_administrators_group())
    );
}

#[test]
fn child_profiles_stay_bound_to_the_grant_at_start() {
    let c = catalogues();
    let mut p = profiles();
    let mut custom = p.get("dev_debugger").unwrap().clone();
    custom.name = "team_debugger".into();
    assert!(p.insert_custom(custom.clone()));
    let mut rule = ide_debugging(ide_matcher());
    rule.children.rules[0].profile = Some("team_debugger".into());
    let s = ElevatedSession::start(&rule, &ide(), &p, &c, &GrantContext::default(), T0).unwrap();
    // The profile set changes after start: the child profile now demands
    // MFA and the debug privilege is gone. The session keeps what it
    // checked at start, so the child cannot pick up the new definition.
    custom.requirements.mfa = true;
    custom.add_privileges.clear();
    p.insert_custom(custom);
    let ChildDecision::Profile { profile, .. } = s.child(&debugger_host(), &c, at(60)) else {
        panic!("expected a profile");
    };
    assert!(!profile.requirements.mfa);
    assert!(
        profile
            .add_privileges
            .contains(&Privilege::SeDebugPrivilege)
    );
}

#[test]
fn dev_kernel_tools_without_mfa_is_rejected_by_the_linter() {
    let mut rule = kernel_tools(kernel_tool_matcher(), 2 * 3600);
    rule.auth = ElevationAuth::Reauth;
    let findings = lint_rule(&rule, &profiles(), &catalogues());
    assert!(!is_publishable(&findings));
    assert!(
        findings
            .iter()
            .any(|f| f.code == LintCode::MfaRequired("dev_kernel_tools".to_owned()))
    );
}

#[test]
fn dev_kernel_tools_needs_every_gate() {
    let c = catalogues();
    let p = profiles();
    let base = kernel_tools(kernel_tool_matcher(), 3600);
    type Mutation = fn(&mut DevElevationRule);
    let cases: [(Mutation, LintCode); 5] = [
        (
            |r| r.justification_required = false,
            LintCode::JustificationRequired("dev_kernel_tools".into()),
        ),
        (
            |r| r.dev_mode_session_only = false,
            LintCode::DevModeSessionRequired("dev_kernel_tools".into()),
        ),
        (
            |r| r.run_duration_limit_secs = None,
            LintCode::RunDurationLimitRequired("dev_kernel_tools".into()),
        ),
        (
            |r| r.run_duration_limit_secs = Some(9 * 3600),
            LintCode::RunDurationLimitTooLong("dev_kernel_tools".into()),
        ),
        (
            |r| r.device_groups.clear(),
            LintCode::DeviceGroupRequired(DRIVER_DEV_GROUP.into()),
        ),
    ];
    for (mutate, code) in cases {
        let mut rule = base.clone();
        mutate(&mut rule);
        let findings = lint_rule(&rule, &p, &c);
        assert!(!is_publishable(&findings), "{code:?}");
        assert!(
            findings.iter().any(|f| f.code == code),
            "{code:?}: {findings:?}"
        );
    }
}

#[test]
fn dev_debugger_high_without_mfa_is_rejected() {
    let mut rule = standalone_debuggers();
    rule.auth = ElevationAuth::Reauth;
    let findings = lint_rule(&rule, &profiles(), &catalogues());
    assert!(
        findings
            .iter()
            .any(|f| f.code == LintCode::MfaRequired("dev_debugger_high".into()))
    );
}

#[test]
fn a_child_profile_cannot_bypass_the_parent_rule_gates() {
    // The IDE runs standard with no prompt; a child rule that hands
    // `dev_kernel_tools` to debugger hosts must fail lint.
    let mut rule = ide_debugging(ide_matcher());
    rule.children.rules[0].profile = Some("dev_kernel_tools".into());
    let findings = lint_rule(&rule, &profiles(), &catalogues());
    assert!(!is_publishable(&findings));
    assert!(findings.iter().any(
        |f| f.at == "children/0" && f.code == LintCode::MfaRequired("dev_kernel_tools".into())
    ));
    assert!(findings.iter().any(|f| f.code == LintCode::ShellGuardOff));
}

#[test]
fn unknown_profiles_and_catalogues_are_errors() {
    let mut rule = ide_debugging(ide_matcher());
    rule.token_profile = "nope".into();
    rule.children.rules[0].catalogue = "missing".into();
    let findings = lint_rule(&rule, &profiles(), &catalogues());
    assert!(findings.contains(&LintFinding {
        code: LintCode::UnknownProfile("nope".into()),
        severity: LintSeverity::Error,
        at: "rule".into(),
    }));
    assert!(
        findings
            .iter()
            .any(|f| f.code == LintCode::UnknownCatalogue("missing".into()))
    );
    let mut zero = elevated_ide_session(ide_matcher());
    zero.run_duration_limit_secs = Some(0);
    assert!(
        lint_rule(&zero, &profiles(), &catalogues())
            .iter()
            .any(|f| f.code == LintCode::ZeroRunDuration)
    );
}

#[test]
fn admin_profile_always_without_confirmation_warns() {
    let mut rule = elevated_ide_session(ide_matcher());
    rule.mode = ElevationMode::Always;
    rule.auth = ElevationAuth::None;
    let findings = lint_rule(&rule, &profiles(), &catalogues());
    assert!(is_publishable(&findings));
    assert!(findings.iter().any(|f| f.code
        == LintCode::AdminWithoutConfirmation("reduced_admin".into())
        && f.severity == LintSeverity::Warning));
}

// ---------------------------------------------------------------------------
// Acceptance: IDE debugging as a standard user
// ---------------------------------------------------------------------------

#[test]
fn acceptance_standard_user_debugs_in_ide_without_prompt() {
    let c = catalogues();
    let p = profiles();
    let rule = ide_debugging(ide_matcher());
    assert_eq!(rule.auth, ElevationAuth::None, "no UAC-style prompt");
    assert_eq!(rule.mode, ElevationMode::Always);

    // A standard user with no MFA, no justification, not in any group.
    let session = ElevatedSession::start(&rule, &ide(), &p, &c, &GrantContext::default(), T0)
        .expect("the IDE starts without any confirmation");
    assert!(
        session.token().is_standard(),
        "the IDE itself runs standard"
    );
    assert!(session.ends_at.is_none());

    // Debugger host: SeDebugPrivilege, medium integrity, no Administrators.
    let host = session.child(&debugger_host(), &c, at(60));
    let ChildDecision::Profile {
        profile: ref hp, ..
    } = host
    else {
        panic!("debugger host should get a profile, got {host:?}");
    };
    assert_eq!(hp.name, "dev_debugger");
    let token = host.token();
    assert!(token.has_enabled(Privilege::SeDebugPrivilege));
    assert_eq!(token.integrity, IntegrityLevel::Medium);
    assert!(!token.administrators);

    // cmd.exe from the IDE: re-evaluated from the standard token.
    let cmd = session.child(&shell(), &c, at(60));
    assert_eq!(cmd, ChildDecision::Reevaluate);
    assert!(cmd.token().is_standard());
    assert!(!cmd.token().has(Privilege::SeDebugPrivilege));
}

#[test]
fn an_unsigned_lookalike_debugger_host_gets_nothing() {
    let c = catalogues();
    let p = profiles();
    let session = ElevatedSession::start(
        &ide_debugging(ide_matcher()),
        &ide(),
        &p,
        &c,
        &GrantContext::default(),
        T0,
    )
    .unwrap();
    let fake = AppIdentity::unsigned("exdbghost.exe");
    assert_eq!(session.child(&fake, &c, T0), ChildDecision::Reevaluate);
}

#[test]
fn the_rule_does_not_apply_to_other_apps() {
    let err = ElevatedSession::start(
        &ide_debugging(ide_matcher()),
        &shell(),
        &profiles(),
        &catalogues(),
        &GrantContext::default(),
        T0,
    )
    .unwrap_err();
    assert_eq!(err, StartError::NotTarget);
}

// ---------------------------------------------------------------------------
// Elevated IDE session
// ---------------------------------------------------------------------------

#[test]
fn elevated_ide_session_template_shape() {
    let rule = elevated_ide_session(ide_matcher());
    assert_eq!(rule.token_profile, "reduced_admin");
    assert_eq!(rule.mode, ElevationMode::OnDemandElevate);
    assert!(rule.shell_guard);
    assert!(rule.justification_required);
    assert_eq!(rule.run_duration_limit_secs, Some(8 * 3600));
    assert_eq!(
        rule.children,
        ChildPolicy::inherit_matching(&["debugger_hosts", "build_engine"])
    );
}

#[test]
fn elevated_ide_session_children_inherit_matching_only_and_expire() {
    let c = catalogues();
    let p = profiles();
    let rule = elevated_ide_session(ide_matcher());
    let mut grant = GrantContext {
        reauthenticated: true,
        ..GrantContext::default()
    };
    assert_eq!(
        ElevatedSession::start(&rule, &ide(), &p, &c, &grant, T0).unwrap_err(),
        StartError::MissingJustification
    );
    grant.justification = Some("   ".into());
    assert_eq!(
        ElevatedSession::start(&rule, &ide(), &p, &c, &grant, T0).unwrap_err(),
        StartError::MissingJustification
    );
    grant.justification = Some("register COM server for integration tests".into());
    let s = ElevatedSession::start(&rule, &ide(), &p, &c, &grant, T0).unwrap();
    assert_eq!(s.ends_at, Some(at(8 * HOUR)));
    assert!(s.token().administrators);
    assert!(!s.token().has(Privilege::SeDebugPrivilege));

    for child in [debugger_host(), build_engine()] {
        match s.child(&child, &c, at(HOUR)) {
            ChildDecision::Profile { profile, .. } => assert_eq!(profile.name, "reduced_admin"),
            other => panic!("expected inherit, got {other:?}"),
        }
    }
    assert_eq!(s.child(&shell(), &c, at(HOUR)), ChildDecision::Reevaluate);

    assert!(s.is_active(at(8 * HOUR - 1)));
    assert!(!s.is_active(at(8 * HOUR)));
    assert_eq!(
        s.child(&debugger_host(), &c, at(8 * HOUR)),
        ChildDecision::SessionExpired
    );
    assert!(ChildDecision::SessionExpired.token().is_standard());
}

#[test]
fn reauth_rule_refuses_without_reauth_but_accepts_mfa() {
    let c = catalogues();
    let p = profiles();
    let rule = elevated_ide_session(ide_matcher());
    let mut grant = GrantContext {
        justification: Some("x".into()),
        ..GrantContext::default()
    };
    assert_eq!(
        ElevatedSession::start(&rule, &ide(), &p, &c, &grant, T0).unwrap_err(),
        StartError::ReauthNotPassed
    );
    grant.mfa_passed = true;
    assert!(ElevatedSession::start(&rule, &ide(), &p, &c, &grant, T0).is_ok());
}

// ---------------------------------------------------------------------------
// Stand-alone debuggers
// ---------------------------------------------------------------------------

#[test]
fn standalone_debuggers_need_mfa_and_carry_a_blocklist_exception_hook() {
    let c = catalogues();
    let p = profiles();
    let rule = standalone_debuggers();
    assert_eq!(rule.token_profile, "dev_debugger_high");
    assert_eq!(rule.mode, ElevationMode::OnDemandElevate);
    let hook = rule.blocklist_exception.as_ref().unwrap();
    assert_eq!(hook.catalogue, templates::STANDALONE_DEBUGGERS);
    assert!(hook.reason.contains("#172"));

    assert_eq!(
        ElevatedSession::start(
            &rule,
            &standalone_debugger(),
            &p,
            &c,
            &GrantContext::default(),
            T0
        )
        .unwrap_err(),
        StartError::MfaNotPassed
    );
    let s = ElevatedSession::start(
        &rule,
        &standalone_debugger(),
        &p,
        &c,
        &GrantContext {
            mfa_passed: true,
            ..GrantContext::default()
        },
        T0,
    )
    .unwrap();
    let t = s.token();
    assert_eq!(t.integrity, IntegrityLevel::High);
    assert!(t.has_enabled(Privilege::SeDebugPrivilege));
    assert!(!t.has(Privilege::SeLoadDriverPrivilege));
}

// ---------------------------------------------------------------------------
// Acceptance: dev_kernel_tools
// ---------------------------------------------------------------------------

#[test]
fn acceptance_kernel_tools_runs_with_mfa_for_at_most_the_limit() {
    let c = catalogues();
    let p = profiles();
    let rule = kernel_tools(kernel_tool_matcher(), 2 * 3600);
    let s = ElevatedSession::start(&rule, &kernel_tool(), &p, &c, &dev_grant(), T0).unwrap();
    assert!(s.token().has_enabled(Privilege::SeLoadDriverPrivilege));
    assert_eq!(s.ends_at, Some(at(2 * HOUR)));
    assert!(s.is_active(at(2 * HOUR - 1)));
    assert!(!s.is_active(at(2 * HOUR)));
}

#[test]
fn acceptance_kernel_tools_without_mfa_never_runs() {
    let c = catalogues();
    let p = profiles();
    // A rule without MFA is rejected by the linter, even when the user did
    // pass MFA.
    let mut no_mfa_rule = kernel_tools(kernel_tool_matcher(), 3600);
    no_mfa_rule.auth = ElevationAuth::None;
    assert!(matches!(
        ElevatedSession::start(&no_mfa_rule, &kernel_tool(), &p, &c, &dev_grant(), T0),
        Err(StartError::Lint(_))
    ));
    // A correct rule refuses a user who did not pass MFA.
    let rule = kernel_tools(kernel_tool_matcher(), 3600);
    let grant = GrantContext {
        mfa_passed: false,
        ..dev_grant()
    };
    assert_eq!(
        ElevatedSession::start(&rule, &kernel_tool(), &p, &c, &grant, T0).unwrap_err(),
        StartError::MfaNotPassed
    );
}

#[test]
fn kernel_tools_needs_dev_mode_session_and_driver_dev_group() {
    let c = catalogues();
    let p = profiles();
    let rule = kernel_tools(kernel_tool_matcher(), 3600);
    let grant = GrantContext {
        dev_mode_session: false,
        ..dev_grant()
    };
    assert_eq!(
        ElevatedSession::start(&rule, &kernel_tool(), &p, &c, &grant, T0).unwrap_err(),
        StartError::NotDevModeSession
    );
    let grant = GrantContext {
        device_groups: vec!["dev".into()],
        ..dev_grant()
    };
    assert_eq!(
        ElevatedSession::start(&rule, &kernel_tool(), &p, &c, &grant, T0).unwrap_err(),
        StartError::DeviceNotInGroup(DRIVER_DEV_GROUP.into())
    );
}

// ---------------------------------------------------------------------------
// Brokered developer tasks
// ---------------------------------------------------------------------------

#[test]
fn url_acl_reservations_are_local_only() {
    let ok = |u: &str| {
        DevTask::UrlAclReservation {
            url_prefix: u.into(),
        }
        .validate(None)
    };
    assert!(ok("http://localhost:80/").is_ok());
    assert!(ok("https://localhost:443/api/").is_ok());
    assert!(ok("https://+:8443/api/").is_ok());
    assert!(ok("http://*:1024/").is_ok());
    assert!(ok("http://app.localhost:8080/").is_ok());
    for not_local in [
        "http://example.org:80/",
        // A wildcard on a privileged port takes every host name there.
        "http://+:80/",
        "https://+:443/api/",
        "http://*:1023/",
    ] {
        assert!(
            matches!(ok(not_local), Err(DevTaskError::HostNotLocal(_))),
            "{not_local}"
        );
    }
    for bad in [
        "ftp://localhost:21/",
        "http://localhost/",
        "http://localhost:80",
        "http://localhost:0/",
        "http://localhost:00/",
        "http://localhost:080/",
        "http://localhost:+80/",
        "http://localhost:-80/",
        "http://localhost: 80/",
        "http://localhost:65536/",
        "http://localhost:/",
        "http://:80/",
    ] {
        assert!(
            matches!(ok(bad), Err(DevTaskError::BadUrlPrefix(_))),
            "{bad}"
        );
    }
    assert!(
        DevTask::UrlAclReservation {
            url_prefix: "http://localhost:80/".into()
        }
        .is_privileged_port()
    );
    assert!(
        !DevTask::UrlAclReservation {
            url_prefix: "http://localhost:8080/".into()
        }
        .is_privileged_port()
    );
}

#[test]
fn dev_certificates_user_store_needs_no_broker_machine_store_needs_justification() {
    let cert = |store| DevTask::InstallDevCertificate {
        store,
        thumbprint_sha256: "ab".repeat(32),
        dns_names: vec!["localhost".into()],
    };
    let user = cert(CertStore::User);
    assert!(user.validate(None).is_ok());
    assert!(!user.needs_broker());
    let machine = cert(CertStore::Machine);
    assert!(machine.needs_broker());
    assert_eq!(
        machine.validate(None),
        Err(DevTaskError::JustificationRequired)
    );
    assert_eq!(
        machine.validate(Some(" ")),
        Err(DevTaskError::JustificationRequired)
    );
    assert!(
        machine
            .validate(Some("service-to-service TLS tests"))
            .is_ok()
    );

    let bad = DevTask::InstallDevCertificate {
        store: CertStore::User,
        thumbprint_sha256: "AB".repeat(32),
        dns_names: vec!["localhost".into()],
    };
    assert_eq!(bad.validate(None), Err(DevTaskError::BadThumbprint));
    let public = DevTask::InstallDevCertificate {
        store: CertStore::User,
        thumbprint_sha256: "ab".repeat(32),
        dns_names: vec!["example.org".into()],
    };
    assert!(matches!(
        public.validate(None),
        Err(DevTaskError::CertificateNotLocal(_))
    ));
}

#[test]
fn service_control_requires_publisher_product_and_ops() {
    let t = |pubr: &str, name: &str, ops: Vec<ServiceOp>| DevTask::ServiceControl {
        binary: AppMatcher::new(pubr, "Svc"),
        service_name: name.into(),
        ops,
    };
    assert!(
        t("Dev", "MySvc", vec![ServiceOp::Start])
            .validate(None)
            .is_ok()
    );
    assert!(
        t("", "MySvc", vec![ServiceOp::Start])
            .validate(None)
            .is_err()
    );
    assert!(
        t("Dev", " ", vec![ServiceOp::Start])
            .validate(None)
            .is_err()
    );
    assert!(t("Dev", "MySvc", vec![]).validate(None).is_err());
}

#[test]
fn builtin_task_templates_are_valid() {
    let names: Vec<String> = builtin_task_templates()
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert!(names.iter().any(|n| n.contains("URL ACL")));
    assert!(names.iter().any(|n| n == "Install dev certificates"));
    assert!(names.iter().any(|n| n == "Service development"));
    for t in builtin_task_templates() {
        assert!(t.task.validate(Some("template check")).is_ok(), "{}", t.id);
    }
}

// ---------------------------------------------------------------------------
// OS developer-feature toggles
// ---------------------------------------------------------------------------

fn toggle_request(feature: DevFeature, groups: &[&str]) -> ToggleRequest {
    ToggleRequest {
        id: "req-1".into(),
        device_id: "dev-ws-01".into(),
        device_groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        device_is_server: false,
        requested_by: "alice".into(),
        feature,
        justification: "test the filter driver build".into(),
        duration_secs: 2 * 86_400,
        requested_at: T0,
        ticket_ref: Some("CHG-42".into()),
    }
}

#[test]
fn feature_risks_and_requirements() {
    for f in [
        DevFeature::TestSigning,
        DevFeature::KernelDebug,
        DevFeature::BootDebug,
    ] {
        let r = f.requirements();
        assert_eq!(f.risk(), RiskLevel::High);
        assert!(r.approval && r.mfa && r.justification);
        assert_eq!(r.device_group.as_deref(), Some(DRIVER_DEV_GROUP));
        assert_eq!(r.device_risk_while_on, Some(RiskLevel::Medium));
        assert!(f.is_boot_config());
    }
    let dm = DevFeature::DeveloperMode.requirements();
    assert!(dm.approval_or_mfa && !dm.approval && !dm.mfa);
    assert!(dm.device_group.is_none());
}

#[test]
fn test_signing_request_is_refused_outside_driver_dev() {
    let req = toggle_request(DevFeature::TestSigning, &["dev"]);
    assert_eq!(
        DevFeatureToggle::request(req, &TogglePolicy::default()).unwrap_err(),
        ToggleError::DeviceNotInGroup(DRIVER_DEV_GROUP.into())
    );
}

#[test]
fn toggle_request_validation() {
    let pol = TogglePolicy {
        allowed_optional_features: vec!["linux_subsystem".into()],
    };
    let mut r = toggle_request(DevFeature::DeveloperMode, &[]);
    r.justification = " ".into();
    assert_eq!(r.validate(&pol), Err(ToggleError::MissingJustification));
    let mut r = toggle_request(DevFeature::TestSigning, &[DRIVER_DEV_GROUP]);
    r.duration_secs = 8 * 86_400;
    assert!(matches!(
        r.validate(&pol),
        Err(ToggleError::BadDuration { .. })
    ));
    r.duration_secs = 0;
    assert!(matches!(
        r.validate(&pol),
        Err(ToggleError::BadDuration { .. })
    ));
    let r = toggle_request(DevFeature::OptionalFeature("hypervisor".into()), &[]);
    assert_eq!(
        r.validate(&pol),
        Err(ToggleError::OptionalFeatureNotAllowed("hypervisor".into()))
    );
    let r = toggle_request(DevFeature::OptionalFeature("Linux_Subsystem".into()), &[]);
    assert!(r.validate(&pol).is_ok());
}

#[test]
fn developer_mode_activates_with_mfa_or_approval() {
    let pol = TogglePolicy::default();
    let mut req = toggle_request(DevFeature::DeveloperMode, &[]);
    req.duration_secs = HOUR;
    let mut t = DevFeatureToggle::request(req, &pol).unwrap();
    assert_eq!(t.activate(T0), Err(ToggleError::ApprovalRequired));
    t.record_mfa();
    t.activate(T0).unwrap();
    assert_eq!(t.state, ToggleState::On);

    let mut t =
        DevFeatureToggle::request(toggle_request(DevFeature::DeveloperMode, &[]), &pol).unwrap();
    t.approve("bob", T0).unwrap();
    t.activate(T0).unwrap();
    // Not a boot setting: the revert is immediate.
    assert!(t.tick(at(2 * 86_400)));
    assert_eq!(t.state, ToggleState::Reverted);
    assert_eq!(t.reverted_at, Some(at(2 * 86_400)));
}

#[test]
fn mfa_only_developer_mode_is_a_lightweight_register_entry() {
    let pol = TogglePolicy::default();
    let mut req = toggle_request(DevFeature::DeveloperMode, &[]);
    req.duration_secs = HOUR;
    let mut t = DevFeatureToggle::request(req, &pol).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    let rec = t.exception_record().unwrap();
    assert!(rec.lightweight);
    assert!(rec.approved_by.is_empty());
    assert_eq!(rec.risk_before, RiskLevel::Medium);
    let mut register = ExceptionRegister::new();
    register.insert(rec).unwrap();

    // With an approver it is a full entry.
    let mut req = toggle_request(DevFeature::DeveloperMode, &[]);
    req.duration_secs = HOUR;
    let mut t = DevFeatureToggle::request(req, &pol).unwrap();
    t.approve("bob", T0).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    let rec = t.exception_record().unwrap();
    assert!(!rec.lightweight);
    register.insert(rec).unwrap();

    // Beyond 24 hours MFA alone is not enough: an approver is needed.
    let mut t =
        DevFeatureToggle::request(toggle_request(DevFeature::DeveloperMode, &[]), &pol).unwrap();
    t.record_mfa();
    assert_eq!(t.activate(T0), Err(ToggleError::ApprovalRequired));
    let mut req = toggle_request(DevFeature::DeveloperMode, &[]);
    req.duration_secs = MAX_MFA_ONLY_TOGGLE_SECS;
    let mut t = DevFeatureToggle::request(req, &pol).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    assert!(t.exception_record().unwrap().lightweight);

    // The register still refuses an unrelated medium-risk entry with no
    // approver that is not lightweight.
    let mut rec = t.exception_record().unwrap();
    rec.id = "other".into();
    rec.lightweight = false;
    assert!(register.insert(rec).is_err());
}

#[test]
fn server_toggles_are_recorded_as_affecting_servers() {
    let pol = TogglePolicy::default();
    let mut req = toggle_request(DevFeature::KernelDebug, &[DRIVER_DEV_GROUP]);
    req.device_is_server = true;
    let mut server = DevFeatureToggle::request(req, &pol).unwrap();
    server.approve("bob", T0).unwrap();
    server.record_mfa();
    server.activate(T0).unwrap();
    let mut ws_req = toggle_request(DevFeature::KernelDebug, &[DRIVER_DEV_GROUP]);
    ws_req.id = "req-2".into();
    let mut ws = DevFeatureToggle::request(ws_req, &pol).unwrap();
    ws.approve("bob", T0).unwrap();
    ws.record_mfa();
    ws.activate(T0).unwrap();
    let mut register = ExceptionRegister::new();
    register.insert(server.exception_record().unwrap()).unwrap();
    register.insert(ws.exception_record().unwrap()).unwrap();
    let ids: Vec<&str> = register
        .affecting_servers()
        .iter()
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(ids, ["devfeature-req-1"]);
}

#[test]
fn approvals_cannot_be_self_granted_or_repeated_after_activation() {
    let pol = TogglePolicy::default();
    let mut t = DevFeatureToggle::request(
        toggle_request(DevFeature::TestSigning, &[DRIVER_DEV_GROUP]),
        &pol,
    )
    .unwrap();
    assert_eq!(t.approve("ALICE", T0), Err(ToggleError::SelfApproval));
    assert_eq!(t.approve(" ", T0), Err(ToggleError::ApprovalRequired));
    t.approve("bob", T0).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    assert!(matches!(
        t.approve("carol", T0),
        Err(ToggleError::InvalidTransition(_))
    ));
    assert!(matches!(
        t.activate(T0),
        Err(ToggleError::InvalidTransition(_))
    ));
    assert!(matches!(t.deny(), Err(ToggleError::InvalidTransition(_))));
}

#[test]
fn denied_toggles_never_activate() {
    let mut t = DevFeatureToggle::request(
        toggle_request(DevFeature::KernelDebug, &[DRIVER_DEV_GROUP]),
        &TogglePolicy::default(),
    )
    .unwrap();
    t.deny().unwrap();
    assert!(t.activate(T0).is_err());
    assert!(t.exception_record().is_none());
    assert!(!t.weakening_in_effect());
}

#[test]
fn acceptance_test_signing_toggle_end_to_end() {
    let pol = TogglePolicy::default();
    let mut toggle = DevFeatureToggle::request(
        toggle_request(DevFeature::TestSigning, &[DRIVER_DEV_GROUP]),
        &pol,
    )
    .unwrap();

    // Needs approval (and MFA).
    toggle.record_mfa();
    assert_eq!(toggle.activate(T0), Err(ToggleError::ApprovalRequired));
    let mut no_mfa = toggle.clone();
    no_mfa.approval.mfa_passed = false;
    no_mfa.approve("bob", T0).unwrap();
    assert_eq!(no_mfa.activate(T0), Err(ToggleError::MfaRequired));
    toggle.approve("bob", T0).unwrap();
    toggle.activate(T0).unwrap();
    assert_eq!(toggle.state, ToggleState::On);
    assert_eq!(toggle.expires_at, Some(at(2 * 86_400)));

    // Raises the device risk to medium while on.
    let toggles = vec![toggle.clone()];
    assert_eq!(
        effective_device_risk(RiskLevel::Low, &toggles),
        RiskLevel::Medium
    );
    assert_eq!(
        effective_device_risk(RiskLevel::High, &toggles),
        RiskLevel::High
    );

    // Recorded as a developer exemption in the register.
    let rec = toggle.exception_record().unwrap();
    assert_eq!(rec.kind, ExceptionKind::DeveloperExemption);
    assert_eq!(rec.risk_before, RiskLevel::High);
    assert_eq!(rec.approved_by, ["bob"]);
    assert_eq!(rec.status, ExceptionStatus::Active);
    assert_eq!(rec.ticket_ref.as_deref(), Some("CHG-42"));
    let mut register = ExceptionRegister::new();
    register.insert(rec.clone()).unwrap();
    assert!(register.get(&rec.id).unwrap().is_active_at(at(HOUR)));

    // Appears in the E17 posture report, governed and not flagged.
    let running = DevFeaturePosture {
        test_signing: Some(true),
        ..DevFeaturePosture::default()
    };
    let report = assess_posture("dev-ws-01", true, RiskLevel::Low, &running, &toggles);
    let row = report
        .findings
        .iter()
        .find(|f| f.setting == PostureSetting::TestSigning)
        .unwrap();
    assert_eq!(row.on, Some(true));
    assert!(row.governed && !row.flagged);
    assert_eq!(row.exception_id.as_deref(), Some(rec.id.as_str()));
    assert!(row.ism_controls.iter().any(|c| c == "ISM-1896"));
    assert_eq!(report.device_risk, RiskLevel::Medium);

    // Auto-reverts at expiry: the broker turns it off ...
    assert!(!toggle.tick(at(2 * 86_400 - 1)));
    assert!(toggle.tick(at(2 * 86_400)));
    assert!(!toggle.tick(at(2 * 86_400 + 1)), "fires once");
    // ... but the running boot still has it until the next boot.
    assert_eq!(toggle.state, ToggleState::RevertPending);
    toggle.observe(&running, at(2 * 86_400 + 60));
    assert_eq!(toggle.state, ToggleState::RevertPending);
    assert_eq!(
        effective_device_risk(RiskLevel::Low, &[toggle.clone()]),
        RiskLevel::Medium
    );
    let expired = toggle.exception_record().unwrap();
    assert_eq!(expired.status, ExceptionStatus::Expired);

    // Next boot: off. Reverted, risk back to base.
    let rebooted = DevFeaturePosture {
        test_signing: Some(false),
        ..DevFeaturePosture::default()
    };
    toggle.observe(&rebooted, at(2 * 86_400 + 600));
    assert_eq!(toggle.state, ToggleState::Reverted);
    assert_eq!(toggle.reverted_at, Some(at(2 * 86_400 + 600)));
    assert_eq!(
        effective_device_risk(RiskLevel::Low, &[toggle.clone()]),
        RiskLevel::Low
    );
    let report = assess_posture("dev-ws-01", true, RiskLevel::Low, &rebooted, &[toggle]);
    assert_eq!(report.flagged().count(), 0);
    assert_eq!(report.device_risk, RiskLevel::Low);
}

#[test]
fn revoking_early_starts_the_revert() {
    let mut t = DevFeatureToggle::request(
        toggle_request(DevFeature::KernelDebug, &[DRIVER_DEV_GROUP]),
        &TogglePolicy::default(),
    )
    .unwrap();
    t.approve("bob", T0).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    t.revoke(at(HOUR)).unwrap();
    assert_eq!(t.state, ToggleState::RevertPending);
    assert_eq!(t.expires_at, Some(at(HOUR)));
    assert!(t.revoke(at(HOUR)).is_err());
    // The register still accepts the record with expiry == activation + 1h.
    ExceptionRegister::new()
        .insert(t.exception_record().unwrap())
        .unwrap();
}

// ---------------------------------------------------------------------------
// Detection / posture reporting
// ---------------------------------------------------------------------------

fn weakened() -> DevFeaturePosture {
    DevFeaturePosture {
        developer_mode: Some(true),
        test_signing: Some(true),
        kernel_debug: Some(true),
        boot_debug: Some(true),
        integrity_checks_disabled: Some(true),
        hvci_disabled: Some(true),
        driver_blocklist_disabled: Some(true),
    }
}

#[test]
fn every_weakening_is_flagged_on_a_non_dev_device() {
    let report = assess_posture("fin-ws-07", false, RiskLevel::Low, &weakened(), &[]);
    assert_eq!(report.findings.len(), PostureSetting::ALL.len());
    assert_eq!(report.flagged().count(), PostureSetting::ALL.len());
    assert_eq!(report.device_risk, RiskLevel::Medium);
}

#[test]
fn a_toggle_on_a_non_dev_device_still_flags() {
    let mut req = toggle_request(DevFeature::DeveloperMode, &[]);
    req.duration_secs = HOUR;
    let mut t = DevFeatureToggle::request(req, &TogglePolicy::default()).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    let posture = DevFeaturePosture {
        developer_mode: Some(true),
        ..DevFeaturePosture::default()
    };
    let flagged = |dev| {
        assess_posture("dev-ws-01", dev, RiskLevel::Low, &posture, &[t.clone()])
            .findings
            .into_iter()
            .find(|f| f.setting == PostureSetting::DeveloperMode)
            .unwrap()
            .flagged
    };
    assert!(flagged(false));
    assert!(!flagged(true));
}

#[test]
fn ungoverned_weakening_on_a_dev_device_is_flagged() {
    let report = assess_posture("dev-ws-01", true, RiskLevel::Low, &weakened(), &[]);
    assert_eq!(report.flagged().count(), PostureSetting::ALL.len());
}

#[test]
fn toggles_for_other_devices_do_not_cover() {
    let mut t = DevFeatureToggle::request(
        toggle_request(DevFeature::TestSigning, &[DRIVER_DEV_GROUP]),
        &TogglePolicy::default(),
    )
    .unwrap();
    t.approve("bob", T0).unwrap();
    t.record_mfa();
    t.activate(T0).unwrap();
    let posture = DevFeaturePosture {
        test_signing: Some(true),
        ..DevFeaturePosture::default()
    };
    let report = assess_posture("other-ws", true, RiskLevel::Low, &posture, &[t]);
    let row = report
        .findings
        .iter()
        .find(|f| f.setting == PostureSetting::TestSigning)
        .unwrap();
    assert!(!row.governed && row.flagged);
}

#[test]
fn unreadable_boot_settings_fail_closed_on_non_dev_devices() {
    let unknown = DevFeaturePosture::default();
    let report = assess_posture("fin-ws-07", false, RiskLevel::Low, &unknown, &[]);
    let flagged: Vec<PostureSetting> = report.flagged().map(|f| f.setting).collect();
    assert!(!flagged.contains(&PostureSetting::DeveloperMode));
    assert!(flagged.contains(&PostureSetting::TestSigning));
    assert_eq!(report.device_risk, RiskLevel::Low);
    let dev = assess_posture("dev-ws-01", true, RiskLevel::Low, &unknown, &[]);
    assert_eq!(dev.flagged().count(), 0);
}

#[test]
fn clean_posture_has_no_flags() {
    let clean = DevFeaturePosture {
        developer_mode: Some(false),
        test_signing: Some(false),
        kernel_debug: Some(false),
        boot_debug: Some(false),
        integrity_checks_disabled: Some(false),
        hvci_disabled: Some(false),
        driver_blocklist_disabled: Some(false),
    };
    for dev in [true, false] {
        let r = assess_posture("x", dev, RiskLevel::Low, &clean, &[]);
        assert_eq!(r.flagged().count(), 0);
        assert_eq!(r.device_risk, RiskLevel::Low);
    }
}

#[test]
fn dev_device_detection_is_case_insensitive() {
    assert!(is_dev_device(
        &["Driver_Dev".into()],
        &["driver_dev", "dev"]
    ));
    assert!(!is_dev_device(&["finance".into()], &["driver_dev", "dev"]));
}

#[test]
fn posture_report_serialises() {
    let r = assess_posture("x", false, RiskLevel::Low, &weakened(), &[]);
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["findings"][1]["setting"], "test_signing");
    assert_eq!(json["device_risk"], "medium");
    let back: PostureReport = serde_json::from_value(json).unwrap();
    assert_eq!(back, r);
}

#[test]
fn dev_features_have_stable_labels_and_detected_state() {
    let features = [
        (DevFeature::DeveloperMode, "developer_mode"),
        (DevFeature::TestSigning, "test_signing"),
        (DevFeature::KernelDebug, "kernel_debug"),
        (DevFeature::BootDebug, "boot_debug"),
        (
            DevFeature::OptionalFeature("Example-Hypervisor".into()),
            "optional_feature:Example-Hypervisor",
        ),
    ];
    for (feature, label) in &features {
        assert_eq!(feature.label(), *label);
        assert_eq!(feature.to_string(), *label);
    }
    let posture = DevFeaturePosture {
        developer_mode: Some(true),
        test_signing: Some(false),
        kernel_debug: None,
        boot_debug: Some(true),
        ..DevFeaturePosture::default()
    };
    assert_eq!(posture.is_on(&DevFeature::DeveloperMode), Some(true));
    assert_eq!(posture.is_on(&DevFeature::TestSigning), Some(false));
    assert_eq!(posture.is_on(&DevFeature::KernelDebug), None);
    assert_eq!(posture.is_on(&DevFeature::BootDebug), Some(true));
    assert_eq!(
        posture.is_on(&DevFeature::OptionalFeature("Example-Hypervisor".into())),
        None
    );
}

#[test]
fn builtin_profile_set_iterates_every_builtin() {
    let set = ProfileSet::builtin();
    let mut names: Vec<&str> = set.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    let mut expected = BUILTIN_PROFILE_NAMES.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected);
}

#[test]
fn errors_display_a_reason() {
    let toggle = [
        ToggleError::MissingJustification,
        ToggleError::BadDuration { max_secs: 3600 },
        ToggleError::DeviceNotInGroup("driver_dev".into()),
        ToggleError::OptionalFeatureNotAllowed("Example-Feature".into()),
        ToggleError::ApprovalRequired,
        ToggleError::SelfApproval,
        ToggleError::MfaRequired,
        ToggleError::InvalidTransition("already on"),
    ];
    let toggle: Vec<String> = toggle.iter().map(ToString::to_string).collect();
    assert!(toggle[1].contains("3600"));
    assert!(toggle[2].contains("`driver_dev`"));
    assert!(toggle[3].contains("`Example-Feature`"));
    assert!(toggle[7].ends_with("already on"));

    let task = [
        DevTaskError::BadUrlPrefix("ftp://x/".into()),
        DevTaskError::HostNotLocal("example.com".into()),
        DevTaskError::CertificateNotLocal("example.com".into()),
        DevTaskError::BadThumbprint,
        DevTaskError::JustificationRequired,
        DevTaskError::BadServiceControl("empty service name"),
    ];
    let task: Vec<String> = task.iter().map(ToString::to_string).collect();
    assert!(task[0].contains("`ftp://x/`"));
    assert!(task[1].contains("`example.com`"));
    assert!(task[2].contains("`example.com`"));
    assert!(task[5].ends_with("empty service name"));

    let finding = LintFinding {
        code: LintCode::ZeroRunDuration,
        severity: LintSeverity::Error,
        at: "children/0".into(),
    };
    assert_eq!(finding.to_string(), "Error at children/0: ZeroRunDuration");

    let start = [
        StartError::Lint(vec![finding]),
        StartError::NotTarget,
        StartError::MfaNotPassed,
        StartError::ReauthNotPassed,
        StartError::MissingJustification,
        StartError::NotDevModeSession,
        StartError::DeviceNotInGroup("driver_dev".into()),
    ];
    let start: Vec<String> = start.iter().map(ToString::to_string).collect();
    assert!(start[0].contains("(1 findings)"));
    assert!(start[6].contains("`driver_dev`"));

    // Every variant has its own message.
    for messages in [&toggle, &task, &start] {
        let unique: std::collections::BTreeSet<&String> = messages.iter().collect();
        assert_eq!(unique.len(), messages.len());
    }
}
