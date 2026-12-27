//! Unit tests for developer device profiles, linter, state machine, clock jumps,
//! audit windows, and discovery-to-toolchain proposals (#163).

#![forbid(unsafe_code)]

use crate::elevation::LintSeverity;
use crate::model::{Date, Timestamp};

use super::*;

fn sample_profile() -> DeveloperProfile {
    DeveloperProfile {
        id: "dev-profile-core".to_owned(),
        name: "Core Engineering Workstations".to_owned(),
        applies_to: ProfileAppliesTo {
            devices: DeviceTarget {
                device_groups: vec!["engineering-workstations".to_owned()],
                hostname_patterns: vec!["dev-ws-*".to_owned(), "build-?1".to_owned()],
            },
            users: UserTarget {
                directory_groups: vec!["CN=Engineering-Devs".to_owned()],
                local_groups: vec!["LocalDevelopers".to_owned()],
            },
        },
        requires_both: true,
        supplemental_rule_sets: vec![
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::DevFolders,
                rule_set_id: "rs-dev-folders".to_owned(),
                activation: ActivationMode::AlwaysOn,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::Toolchains,
                rule_set_id: "rs-toolchains".to_owned(),
                activation: ActivationMode::AlwaysOn,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::EphemeralBuildTrust,
                rule_set_id: "rs-ephemeral-build".to_owned(),
                activation: ActivationMode::DevModeOnly,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::DevPrivileges,
                rule_set_id: "rs-dev-privs".to_owned(),
                activation: ActivationMode::DevModeOnly,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::Containers,
                rule_set_id: "rs-containers".to_owned(),
                activation: ActivationMode::DevModeOnly,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::Templates,
                rule_set_id: "rs-templates".to_owned(),
                activation: ActivationMode::AlwaysOn,
            },
        ],
        dev_mode: DevModePolicySettings::default(),
        audit_window: DeveloperAuditWindowConfig::default(),
        review_by: Date::parse("2027-06-01"),
        rules: vec![
            DevProfileRule {
                id: "r-hash".to_owned(),
                action: DevRuleAction::Allow,
                matcher: DevRuleMatcher::PinnedHash {
                    sha256: "a".repeat(64),
                },
                overrides_baseline_deny: false,
                exception_record_id: None,
            },
            DevProfileRule {
                id: "r-pub".to_owned(),
                action: DevRuleAction::Allow,
                matcher: DevRuleMatcher::PublisherProduct {
                    publisher: "CN=Example Toolchain Org".to_owned(),
                    product: "Compiler Suite".to_owned(),
                    min_version: Some("1.0.0".to_owned()),
                },
                overrides_baseline_deny: false,
                exception_record_id: None,
            },
            DevProfileRule {
                id: "r-scoped".to_owned(),
                action: DevRuleAction::Allow,
                matcher: DevRuleMatcher::ScopedPath {
                    path_prefix: r"C:\Dev\Workspace\".to_owned(),
                    publisher: None,
                    requires_owner_match: true,
                },
                overrides_baseline_deny: true,
                exception_record_id: Some("EXC-2026-001".to_owned()),
            },
        ],
    }
}

fn dev_device() -> DeviceContext {
    DeviceContext {
        device_id: "device-dev-01".to_owned(),
        hostname: "DEV-WS-042".to_owned(),
        device_groups: vec!["Engineering-Workstations".to_owned()],
        device_tags: vec!["developer".to_owned()],
    }
}

fn dev_user() -> UserContext {
    UserContext {
        user_sid: "S-1-5-21-100-200-300-1001".to_owned(),
        username: "alice".to_owned(),
        directory_groups: vec!["cn=engineering-devs".to_owned()],
        local_groups: vec![],
    }
}

fn clk(utc: i64, mono: u64) -> ClockSample {
    ClockSample {
        utc_secs: utc,
        mono_secs: mono,
    }
}

#[test]
fn hard_device_guard_rejects_server_paw_and_kiosk() {
    let profile = sample_profile();
    let user = dev_user();

    for (raw, expected) in [
        ("server", ForbiddenDeviceTag::Server),
        ("SERVER", ForbiddenDeviceTag::Server),
        (
            "privileged_access_workstation",
            ForbiddenDeviceTag::PrivilegedAccessWorkstation,
        ),
        (
            "Privileged-Access Workstation",
            ForbiddenDeviceTag::PrivilegedAccessWorkstation,
        ),
        ("kiosk", ForbiddenDeviceTag::Kiosk),
    ] {
        let mut device = dev_device();
        device.device_tags.push(raw.to_owned());
        let err = profile.evaluate_eligibility(&device, &user).unwrap_err();
        assert_eq!(err, DevModeError::ForbiddenDeviceTag(expected));
        assert_eq!(expected.to_string(), expected.as_tag());
        assert!(err.to_string().contains(expected.as_tag()));
    }

    assert!(check_device_guard(&["developer".to_owned(), "laptop".to_owned()]).is_ok());
    assert_eq!(FORBIDDEN_DEVICE_TAGS.len(), 3);
}

#[test]
fn profile_matching_honors_requires_both_groups_and_globs() {
    let mut profile = sample_profile();

    // Matches by group + directory group.
    let res = profile
        .evaluate_eligibility(&dev_device(), &dev_user())
        .unwrap();
    assert!(res.matched && res.device_matched && res.user_matched);

    // Matches by hostname glob + local group.
    let host_device = DeviceContext {
        device_id: "d2".to_owned(),
        hostname: "BUILD-A1".to_owned(),
        device_groups: vec![],
        device_tags: vec![],
    };
    let local_user = UserContext {
        user_sid: "S-1-5-21-1-2-3-1002".to_owned(),
        username: "bob".to_owned(),
        directory_groups: vec![],
        local_groups: vec!["localdevelopers".to_owned()],
    };
    let res2 = profile
        .evaluate_eligibility(&host_device, &local_user)
        .unwrap();
    assert!(res2.matched && res2.device_matched && res2.user_matched);

    // Developer on non-dev device fails when requires_both = true.
    let non_dev_device = DeviceContext {
        device_id: "d3".to_owned(),
        hostname: "FIN-LAPTOP-09".to_owned(),
        device_groups: vec!["finance".to_owned()],
        device_tags: vec![],
    };
    let res3 = profile
        .evaluate_eligibility(&non_dev_device, &dev_user())
        .unwrap();
    assert!(!res3.matched);
    assert!(!res3.device_matched);
    assert!(res3.user_matched);

    // When requires_both = false, user match alone suffices (linter warns separately).
    profile.requires_both = false;
    let res4 = profile
        .evaluate_eligibility(&non_dev_device, &dev_user())
        .unwrap();
    assert!(res4.matched);

    // Glob edge cases: trailing stars, backtracking, single-char wildcard, mismatch.
    assert!(glob_matches_ci("dev-*-*01**", "DEV-ws-01"));
    assert!(glob_matches_ci("a*b*c", "axxbxxbxxc"));
    assert!(!glob_matches_ci("dev-?1", "dev-100"));
    assert!(!glob_matches_ci("dev-ws", "prod-ws"));
}

#[test]
fn supplemental_rule_sets_filter_by_activation_mode() {
    let profile = sample_profile();
    let always = profile.active_rule_sets(false);
    assert_eq!(always.len(), 3);
    assert!(
        always
            .iter()
            .all(|rs| rs.activation == ActivationMode::AlwaysOn)
    );

    let all = profile.active_rule_sets(true);
    assert_eq!(all.len(), 6);

    let dev_only = profile.dev_mode_only_rule_set_ids();
    assert_eq!(
        dev_only,
        vec![
            "rs-ephemeral-build".to_owned(),
            "rs-dev-privs".to_owned(),
            "rs-containers".to_owned()
        ]
    );
    assert!(!profile.is_standing_exception());
}

#[test]
fn linter_enforces_forbidden_shapes_standing_exceptions_and_review_dates() {
    let today = Date::parse("2026-12-11").unwrap();
    let clean = sample_profile();
    let report = lint_developer_profile(&clean, today);
    assert!(report.is_publishable());
    assert!(!report.has_errors());
    assert!(!report.standing_exception);
    assert_eq!(report.errors().count(), 0);
    assert_eq!(report.warnings().count(), 0);

    // Forbidden rule shapes + duplicate ID + baseline deny override without exception
    // + invalid duration + always standing exception + overdue review + requires_both=false.
    let mut bad = sample_profile();
    bad.requires_both = false;
    bad.review_by = Date::parse("2026-01-01");
    bad.dev_mode.entry = EntryMethod::Always {
        standing_exception_id: None,
    };
    bad.dev_mode.default_duration_secs = MAX_TENANT_DURATION_SECS + 1;
    bad.dev_mode.max_duration_secs = MAX_TENANT_DURATION_SECS + 10;
    bad.rules.push(DevProfileRule {
        id: "r-bare".to_owned(),
        action: DevRuleAction::Allow,
        matcher: DevRuleMatcher::BareFileName {
            file_name: "cargo.exe".to_owned(),
        },
        overrides_baseline_deny: false,
        exception_record_id: None,
    });
    bad.rules.push(DevProfileRule {
        id: "r-any".to_owned(),
        action: DevRuleAction::Allow,
        matcher: DevRuleMatcher::AnyApplication,
        overrides_baseline_deny: false,
        exception_record_id: None,
    });
    bad.rules.push(DevProfileRule {
        id: "r-any".to_owned(),
        action: DevRuleAction::Deny,
        matcher: DevRuleMatcher::AnyApplication,
        overrides_baseline_deny: true,
        exception_record_id: Some("   ".to_owned()),
    });

    assert!(bad.is_standing_exception());
    let bad_report = lint_developer_profile(&bad, today);
    assert!(!bad_report.is_publishable());
    assert!(bad_report.has_errors());
    assert!(bad_report.standing_exception);
    assert!(
        bad_report
            .errors()
            .any(|f| matches!(f.code, DevProfileLintCode::BareFilenameAllowRule { .. }))
    );
    assert!(
        bad_report
            .errors()
            .any(|f| matches!(f.code, DevProfileLintCode::AnyApplicationAllowRule { .. }))
    );
    assert!(
        bad_report
            .errors()
            .any(|f| matches!(f.code, DevProfileLintCode::DuplicateRuleId { .. }))
    );
    assert!(bad_report.errors().any(|f| matches!(
        f.code,
        DevProfileLintCode::BaselineDenyOverrideWithoutException { .. }
    )));
    assert!(
        bad_report
            .errors()
            .any(|f| matches!(f.code, DevProfileLintCode::InvalidDurationBounds { .. }))
    );
    assert!(bad_report.warnings().any(|f| matches!(
        f.code,
        DevProfileLintCode::EntryAlwaysStandingException
    ) && f.standing_exception));
    assert!(
        bad_report
            .warnings()
            .any(|f| matches!(f.code, DevProfileLintCode::ReviewOverdue { .. }))
    );
    assert!(
        bad_report
            .warnings()
            .any(|f| matches!(f.code, DevProfileLintCode::RequiresBothDisabled))
    );
    assert!(
        bad_report
            .findings
            .iter()
            .all(|f| f.severity == LintSeverity::Error || f.severity == LintSeverity::Warning)
    );

    // Missing review_by + invalid scheduled window.
    let mut missing = sample_profile();
    missing.review_by = None;
    missing.dev_mode.entry = EntryMethod::Scheduled {
        window: WorkingHoursWindow {
            days_of_week: vec![1, 8],
            start_minute: 540,
            end_minute: 500,
            utc_offset_minutes: 0,
        },
    };
    let missing_report = lint_developer_profile(&missing, today);
    assert!(
        missing_report
            .errors()
            .any(|f| matches!(f.code, DevProfileLintCode::InvalidWorkingHoursWindow))
    );
    assert!(
        missing_report
            .warnings()
            .any(|f| matches!(f.code, DevProfileLintCode::MissingReviewBy))
    );

    // Valid scheduled window lints cleanly.
    let mut valid_sched = sample_profile();
    valid_sched.dev_mode.entry = EntryMethod::Scheduled {
        window: WorkingHoursWindow {
            days_of_week: vec![1, 2, 3, 4, 5],
            start_minute: 9 * 60,
            end_minute: 17 * 60,
            utc_offset_minutes: 600,
        },
    };
    assert!(lint_developer_profile(&valid_sched, today).is_publishable());
}

#[test]
fn state_machine_self_service_lifecycle_renewal_suspension_and_expiry() {
    let mut profile = sample_profile();
    profile.dev_mode.entry = EntryMethod::SelfService {
        require_mfa: true,
        require_ticket: true,
    };
    let device = dev_device();
    let user = dev_user();
    let t0 = clk(1_800_000_000, 1_000);

    let mut session = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x100".into(), t0);
    assert_eq!(session.state, DevModeState::Off);
    assert!(!session.is_allowing());
    assert_eq!(session.remaining_secs(t0), 0);

    // Record match while off does nothing.
    session.record_dev_match();
    assert_eq!(session.match_count, 0);

    // Validation errors.
    assert_eq!(
        session
            .request(
                &profile,
                &device,
                &user,
                DeviceRiskLevel::Low,
                ActivationRequest {
                    session_id: "s1".into(),
                    justification: "   ".into(),
                    mfa_verified: true,
                    ticket_ref: Some("DEV-1".into()),
                    requested_duration_secs: None,
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::EmptyJustification
    );
    assert_eq!(
        session
            .request(
                &profile,
                &device,
                &user,
                DeviceRiskLevel::Low,
                ActivationRequest {
                    session_id: "s1".into(),
                    justification: "Debug compiler".into(),
                    mfa_verified: false,
                    ticket_ref: Some("DEV-1".into()),
                    requested_duration_secs: None,
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::MfaRequired
    );
    assert_eq!(
        session
            .request(
                &profile,
                &device,
                &user,
                DeviceRiskLevel::Low,
                ActivationRequest {
                    session_id: "s1".into(),
                    justification: "Debug compiler".into(),
                    mfa_verified: true,
                    ticket_ref: Some("   ".into()),
                    requested_duration_secs: None,
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::TicketRequired
    );
    assert_eq!(
        session
            .request(
                &profile,
                &device,
                &user,
                DeviceRiskLevel::Low,
                ActivationRequest {
                    session_id: "s1".into(),
                    justification: "Debug compiler".into(),
                    mfa_verified: true,
                    ticket_ref: Some("DEV-1".into()),
                    requested_duration_secs: Some(MAX_TENANT_DURATION_SECS + 1),
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::DurationOutOfRange {
            requested_secs: MAX_TENANT_DURATION_SECS + 1,
            min_secs: MIN_SESSION_DURATION_SECS,
            max_secs: MAX_TENANT_DURATION_SECS,
        }
    );
    assert_eq!(
        session
            .request(
                &profile,
                &device,
                &user,
                DeviceRiskLevel::High,
                ActivationRequest {
                    session_id: "s1".into(),
                    justification: "Debug compiler".into(),
                    mfa_verified: true,
                    ticket_ref: Some("DEV-1".into()),
                    requested_duration_secs: None,
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::DeviceRiskTooHigh(DeviceRiskLevel::High)
    );

    // Non-eligible device fails.
    let other_dev = DeviceContext {
        device_id: "d-other".into(),
        hostname: "HR-01".into(),
        device_groups: vec![],
        device_tags: vec![],
    };
    assert_eq!(
        session
            .request(
                &profile,
                &other_dev,
                &user,
                DeviceRiskLevel::Low,
                ActivationRequest {
                    session_id: "s1".into(),
                    justification: "Debug".into(),
                    mfa_verified: true,
                    ticket_ref: Some("DEV-1".into()),
                    requested_duration_secs: None,
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::ProfileNotEligible {
            device_matched: false,
            user_matched: true,
        }
    );

    // Valid self-service activation (default 8h).
    let events = session
        .request(
            &profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "s1".into(),
                justification: "Build and test local service".into(),
                mfa_verified: true,
                ticket_ref: Some("DEV-101".into()),
                requested_duration_secs: None,
            },
            t0,
        )
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind.as_event_name(), "devmode.requested");
    assert_eq!(events[1].kind.as_event_name(), "devmode.activated");
    assert_eq!(session.state, DevModeState::Active);
    assert_eq!(session.duration_secs, DEFAULT_SESSION_DURATION_SECS);
    assert!(session.is_allowing());

    // Cannot request again while active.
    assert!(
        session
            .request(
                &profile,
                &device,
                &user,
                DeviceRiskLevel::Low,
                ActivationRequest {
                    session_id: "s2".into(),
                    justification: "Dup".into(),
                    mfa_verified: true,
                    ticket_ref: Some("DEV-102".into()),
                    requested_duration_secs: None,
                },
                t0,
            )
            .is_err()
    );

    // Record matches while active.
    session.record_dev_match();
    session.record_dev_match();
    assert_eq!(session.match_count, 2);

    // Tick while still Active with plenty of time remaining stays Active.
    let t_mid = clk(t0.utc_secs + 3600, t0.mono_secs + 3600);
    assert!(session.tick(t_mid).is_none());
    assert_eq!(session.state, DevModeState::Active);

    // Advance into Expiring window (10 min left).
    let t_expiring = clk(t0.utc_secs + 8 * 3600 - 600, t0.mono_secs + 8 * 3600 - 600);
    assert!(session.tick(t_expiring).is_none());
    assert_eq!(session.state, DevModeState::Expiring);
    assert!(session.is_allowing());
    assert_eq!(session.remaining_secs(t_expiring), 600);

    // Renewal validation errors: empty, duplicate justification, missing MFA, missing ticket, high risk.
    let saved_ticket = session.ticket_ref.take();
    assert_eq!(
        session
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "Need ticketed extension".into(),
                    mfa_verified: true,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t_expiring,
            )
            .unwrap_err(),
        DevModeError::TicketRequired
    );
    session.ticket_ref = saved_ticket;
    assert_eq!(
        session
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "  ".into(),
                    mfa_verified: true,
                    ticket_ref: None,
                    requested_duration_secs: None,
                },
                t_expiring,
            )
            .unwrap_err(),
        DevModeError::EmptyJustification
    );
    assert_eq!(
        session
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "build and test local service".into(),
                    mfa_verified: true,
                    ticket_ref: None,
                    requested_duration_secs: None,
                },
                t_expiring,
            )
            .unwrap_err(),
        DevModeError::JustificationNotFresh
    );
    assert_eq!(
        session
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "Need extra hour for integration suite".into(),
                    mfa_verified: false,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t_expiring,
            )
            .unwrap_err(),
        DevModeError::MfaRequired
    );
    assert_eq!(
        session
            .renew(
                &profile,
                DeviceRiskLevel::Critical,
                RenewalRequest {
                    justification: "Need extra hour for integration suite".into(),
                    mfa_verified: true,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t_expiring,
            )
            .unwrap_err(),
        DevModeError::DeviceRiskTooHigh(DeviceRiskLevel::Critical)
    );

    // Valid renewal with fresh justification -> Active again.
    let renewed = session
        .renew(
            &profile,
            DeviceRiskLevel::Medium,
            RenewalRequest {
                justification: "Finish integration suite debugging".into(),
                mfa_verified: true,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t_expiring,
        )
        .unwrap();
    assert_eq!(renewed.kind.as_event_name(), "devmode.renewed");
    assert_eq!(session.state, DevModeState::Active);
    assert_eq!(session.renewal_count, 1);

    // Low/medium risk does not suspend; high risk suspends.
    assert!(
        session
            .suspend_for_risk(DeviceRiskLevel::Medium, t_expiring)
            .is_none()
    );
    let susp = session
        .suspend_for_risk(DeviceRiskLevel::High, t_expiring)
        .unwrap();
    assert_eq!(susp.kind.as_event_name(), "devmode.suspended");
    assert_eq!(session.state, DevModeState::Suspended);
    assert!(!session.is_allowing());

    // Cannot renew while suspended, cannot resume while still High risk.
    assert!(
        session
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "Another reason".into(),
                    mfa_verified: true,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t_expiring,
            )
            .is_err()
    );
    assert_eq!(
        session
            .resume_from_suspension(DeviceRiskLevel::High, t_expiring)
            .unwrap_err(),
        DevModeError::DeviceRiskTooHigh(DeviceRiskLevel::High)
    );

    // Resume when risk drops back to Low.
    let t_resume = clk(t_expiring.utc_secs + 300, t_expiring.mono_secs + 300);
    let resumed = session
        .resume_from_suspension(DeviceRiskLevel::Low, t_resume)
        .unwrap();
    assert_eq!(resumed.kind, DevModeEventKind::Activated);
    assert_eq!(session.state, DevModeState::Active);

    // Resume while already active is invalid transition.
    assert!(
        session
            .resume_from_suspension(DeviceRiskLevel::Low, t_resume)
            .is_err()
    );

    // Suspend again and resume inside expiring lead window.
    let t_near_end = clk(t_expiring.utc_secs + 3300, t_expiring.mono_secs + 3300);
    assert!(
        session
            .suspend_for_risk(DeviceRiskLevel::Critical, t_near_end)
            .is_some()
    );
    let resumed_exp = session
        .resume_from_suspension(DeviceRiskLevel::Low, t_near_end)
        .unwrap();
    assert_eq!(resumed_exp.kind, DevModeEventKind::Activated);
    assert_eq!(session.state, DevModeState::Expiring);

    // Auto-expire at 3600s emits devmode.expired with match_count.
    let t_expired = clk(t_expiring.utc_secs + 3600, t_expiring.mono_secs + 3600);
    let exp_ev = session.tick(t_expired).unwrap();
    assert_eq!(exp_ev.kind.as_event_name(), "devmode.expired");
    assert_eq!(exp_ev.match_count, Some(2));
    assert_eq!(exp_ev.end_reason, Some(DevModeEndReason::Expired));
    assert_eq!(session.state, DevModeState::Off);

    // Tick while Off returns None; End while Off returns InvalidTransition.
    assert!(session.tick(t_expired).is_none());
    assert!(
        session
            .end(DevModeEndReason::UserEnded, None, t_expired)
            .is_err()
    );
}

#[test]
fn clock_jump_resilience_prevents_session_extension() {
    let profile = sample_profile();
    let device = dev_device();
    let user = dev_user();
    let t0 = clk(1_800_000_000, 10_000);

    // 1. Large backward wall-clock jump expires fail-closed.
    let mut s1 = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x1".into(), t0);
    s1.request(
        &profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "s-back".into(),
            justification: "Local build".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        t0,
    )
    .unwrap();
    let jumped_back = clk(
        t0.utc_secs - MAX_CLOCK_JUMP_DRIFT_SECS - 1,
        t0.mono_secs + 5,
    );
    let ev = s1.tick(jumped_back).unwrap();
    assert_eq!(ev.kind, DevModeEventKind::Expired);
    assert_eq!(ev.end_reason, Some(DevModeEndReason::ClockJumpExpired));
    assert_eq!(s1.state, DevModeState::Off);

    // 2. Small backward wall-clock drift (< 300s) cannot extend past monotonic deadline.
    let mut s2 = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x2".into(), t0);
    s2.request(
        &profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "s-mono".into(),
            justification: "Local build".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        t0,
    )
    .unwrap();
    let small_back = clk(t0.utc_secs - 120, t0.mono_secs + 3600);
    let ev2 = s2.tick(small_back).unwrap();
    assert_eq!(ev2.kind, DevModeEventKind::Expired);
    assert_eq!(ev2.end_reason, Some(DevModeEndReason::Expired));

    // 3. Monotonic clock regression expires fail-closed and remaining_secs returns 0.
    let mut s3 = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x3".into(), t0);
    s3.request(
        &profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "s-mreg".into(),
            justification: "Local build".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        t0,
    )
    .unwrap();
    let mono_back = clk(t0.utc_secs + 10, t0.mono_secs - 1);
    assert_eq!(s3.remaining_secs(mono_back), 0);
    let ev3 = s3.tick(mono_back).unwrap();
    assert_eq!(ev3.end_reason, Some(DevModeEndReason::ClockJumpExpired));

    // 4. Forward wall-clock jump expires immediately even if monotonic has not elapsed.
    let mut s4 = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x4".into(), t0);
    s4.request(
        &profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "s-fwd".into(),
            justification: "Local build".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        t0,
    )
    .unwrap();
    let jumped_fwd = clk(t0.utc_secs + 4000, t0.mono_secs + 10);
    let ev4 = s4.tick(jumped_fwd).unwrap();
    assert_eq!(ev4.end_reason, Some(DevModeEndReason::Expired));
}

#[test]
fn approval_scheduled_always_and_logoff_behaviors() {
    let device = dev_device();
    let user = dev_user();
    let t0 = clk(1_800_000_000, 1_000);

    // Approval flow: request -> Requested -> approve -> Active -> end.
    let mut approval_profile = sample_profile();
    approval_profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: Some("sec-ops".into()),
        require_ticket: true,
    };
    let mut s =
        DevModeSession::new_off(&approval_profile, user.user_sid.clone(), "0x10".into(), t0);
    // Missing justification / ticket fail.
    assert_eq!(
        s.request(
            &approval_profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "sa".into(),
                justification: "".into(),
                mfa_verified: false,
                ticket_ref: Some("CHG-1".into()),
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err(),
        DevModeError::EmptyJustification
    );
    assert_eq!(
        s.request(
            &approval_profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "sa".into(),
                justification: "Kernel driver debug".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err(),
        DevModeError::TicketRequired
    );
    // Approve/deny while Off fail.
    assert!(s.approve("admin".into(), None, 3600, t0).is_err());
    assert!(s.deny_request("admin".into(), t0).is_err());

    let req_evs = s
        .request(
            &approval_profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "sa".into(),
                justification: "Kernel driver debug".into(),
                mfa_verified: false,
                ticket_ref: Some("CHG-1".into()),
                requested_duration_secs: Some(600),
            },
            t0,
        )
        .unwrap();
    assert_eq!(req_evs.len(), 1);
    assert_eq!(s.state, DevModeState::Requested);

    // Deny flow.
    let denied = s.deny_request("approver-1".into(), t0).unwrap();
    assert_eq!(denied.end_reason, Some(DevModeEndReason::RequestDenied));
    assert_eq!(s.state, DevModeState::Off);

    // Request again and approve with short duration (enters Expiring immediately since <= 15m).
    s.request(
        &approval_profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "sa2".into(),
            justification: "Kernel driver debug".into(),
            mfa_verified: false,
            ticket_ref: Some("CHG-2".into()),
            requested_duration_secs: Some(600),
        },
        t0,
    )
    .unwrap();
    let approved = s
        .approve("approver-1".into(), Some(600), MAX_TENANT_DURATION_SECS, t0)
        .unwrap();
    assert_eq!(approved.kind, DevModeEventKind::Activated);
    assert_eq!(s.state, DevModeState::Expiring);

    // Renewal on Approval profile without approver fails closed with ReapprovalRequired.
    assert_eq!(
        s.renew(
            &approval_profile,
            DeviceRiskLevel::Low,
            RenewalRequest {
                justification: "Self-renew attempt".into(),
                mfa_verified: false,
                ticket_ref: Some("CHG-3".into()),
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err(),
        DevModeError::ReapprovalRequired
    );
    // Renewal with approver requiring ticket with cleared ticket_ref fails; with ticket succeeds.
    s.ticket_ref = None;
    assert_eq!(
        s.renew_with_approver(
            &approval_profile,
            DeviceRiskLevel::Low,
            "approver-2".into(),
            RenewalRequest {
                justification: "More debugging".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err(),
        DevModeError::TicketRequired
    );
    let _ = s
        .renew_with_approver(
            &approval_profile,
            DeviceRiskLevel::Low,
            "approver-2".into(),
            RenewalRequest {
                justification: "More debugging".into(),
                mfa_verified: false,
                ticket_ref: Some("CHG-3".into()),
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    assert_eq!(s.approver.as_deref(), Some("approver-2"));

    // Suspend, then let expiry pass before resuming -> resume returns Expired.
    assert!(s.suspend_for_risk(DeviceRiskLevel::High, t0).is_some());
    let t_after = clk(t0.utc_secs + 4000, t0.mono_secs + 4000);
    let expired_on_resume = s
        .resume_from_suspension(DeviceRiskLevel::Low, t_after)
        .unwrap();
    assert_eq!(expired_on_resume.kind, DevModeEventKind::Expired);
    assert_eq!(s.state, DevModeState::Off);

    // Scheduled window: 1970-01-01 (day 0) was Thursday (ISO day 4).
    let mut sched_profile = sample_profile();
    sched_profile.dev_mode.entry = EntryMethod::Scheduled {
        window: WorkingHoursWindow {
            days_of_week: vec![4], // Thursday
            start_minute: 9 * 60,
            end_minute: 17 * 60,
            utc_offset_minutes: 0,
        },
    };
    let thu_08_00 = clk(8 * 3600, 100);
    let thu_10_00 = clk(10 * 3600, 200);
    let fri_10_00 = clk(86_400 + 10 * 3600, 300);
    let mut ss = DevModeSession::new_off(
        &sched_profile,
        user.user_sid.clone(),
        "0x20".into(),
        thu_08_00,
    );
    assert_eq!(
        ss.request(
            &sched_profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "sched-1".into(),
                justification: "Workday build".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            thu_08_00,
        )
        .unwrap_err(),
        DevModeError::OutsideScheduledWindow
    );
    assert!(
        !WorkingHoursWindow {
            days_of_week: vec![],
            start_minute: 0,
            end_minute: 60,
            utc_offset_minutes: 0,
        }
        .contains(thu_10_00.utc_secs)
    );
    assert!(
        !WorkingHoursWindow {
            days_of_week: vec![4],
            start_minute: 9 * 60,
            end_minute: 17 * 60,
            utc_offset_minutes: 0,
        }
        .contains(fri_10_00.utc_secs)
    );
    // Activate late in the Thursday window (16:30 for 1h -> expires 17:30).
    let thu_16_30 = clk(16 * 3600 + 30 * 60, 100);
    let thu_16_45 = clk(16 * 3600 + 45 * 60, 1000);
    let thu_17_05 = clk(17 * 3600 + 5 * 60, 2200);
    ss.request(
        &sched_profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "sched-1".into(),
            justification: "Workday build".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        thu_16_30,
    )
    .unwrap();
    // Renewal inside scheduled window succeeds; renewal while still active but
    // outside scheduled window fails with OutsideScheduledWindow.
    let _ = ss
        .renew(
            &sched_profile,
            DeviceRiskLevel::Low,
            RenewalRequest {
                justification: "In-hours scheduled renewal".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            thu_16_45,
        )
        .unwrap();
    assert_eq!(
        ss.renew(
            &sched_profile,
            DeviceRiskLevel::Low,
            RenewalRequest {
                justification: "After-hours work".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            thu_17_05,
        )
        .unwrap_err(),
        DevModeError::OutsideScheduledWindow
    );
    // Explicit user end with actor = None.
    let user_ended = ss
        .end(DevModeEndReason::UserEnded, None, thu_17_05)
        .unwrap();
    assert_eq!(user_ended.end_reason, Some(DevModeEndReason::UserEnded));
    // Re-activate to test logoff termination.
    ss.request(
        &sched_profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "sched-2".into(),
            justification: "Workday build 2".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        thu_10_00,
    )
    .unwrap();
    // Logoff ends session when persist_across_logoff is false.
    let logoff_ev = ss.on_logoff(thu_10_00).unwrap();
    assert_eq!(logoff_ev.end_reason, Some(DevModeEndReason::Logoff));
    assert_eq!(ss.state, DevModeState::Off);
    assert!(ss.on_logoff(thu_10_00).is_none());

    // Always entry + persist_across_logoff = true + explicit admin end.
    let mut always_profile = sample_profile();
    always_profile.dev_mode.entry = EntryMethod::Always {
        standing_exception_id: Some("SE-01".into()),
    };
    always_profile.dev_mode.persist_across_logoff = true;
    let mut sa = DevModeSession::new_off(&always_profile, user.user_sid.clone(), "0x30".into(), t0);
    sa.request(
        &always_profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "s-always".into(),
            justification: "Standing profile".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        t0,
    )
    .unwrap();
    assert!(sa.on_logoff(t0).is_none());
    let _ = sa
        .renew(
            &always_profile,
            DeviceRiskLevel::Low,
            RenewalRequest {
                justification: "Fresh standing renewal".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    let ended = sa
        .end(DevModeEndReason::AdminEnded, Some("sec-admin".into()), t0)
        .unwrap();
    assert_eq!(ended.kind.as_event_name(), "devmode.ended");
    assert_eq!(ended.approver.as_deref(), Some("sec-admin"));
    assert_eq!(ended.end_reason, Some(DevModeEndReason::AdminEnded));
}

#[test]
fn audit_window_and_discovery_toolchain_proposals() {
    let start = Timestamp(1_800_000_000);
    let mut cfg = DeveloperAuditWindowConfig::default();
    assert_eq!(cfg.duration_days, DEFAULT_AUDIT_WINDOW_DAYS);
    assert!(!cfg.is_active(start));
    assert!(cfg.ends_at().is_none());

    cfg.enabled = false;
    cfg.started_at = Some(start);
    assert!(!cfg.is_active(start));
    assert!(cfg.ends_at().is_none());

    cfg.enabled = true;
    cfg.started_at = None;
    assert!(!cfg.is_active(start));
    cfg.started_at = Some(start);
    let end = cfg.ends_at().unwrap();
    assert_eq!(end.0, start.0 + 14 * 86_400);
    assert!(cfg.is_active(start));
    assert!(cfg.is_active(Timestamp(end.0 - 1)));
    assert!(!cfg.is_active(end));
    assert!(!cfg.is_active(Timestamp(start.0 - 1)));

    let observations = vec![
        DiscoveredExecution {
            binary_path: r"C:\Toolchains\rustc.exe".into(),
            sha256: "1".repeat(64),
            publisher: Some("CN=Rust Foundation".into()),
            product: Some("Rust Compiler".into()),
            signer_verified: true,
            observed_count: 15,
            distinct_users: 4,
        },
        DiscoveredExecution {
            binary_path: r"C:\Toolchains\rustc-alt.exe".into(),
            sha256: "2".repeat(64),
            publisher: Some("CN=Rust Foundation".into()),
            product: Some("Rust Compiler".into()),
            signer_verified: true,
            observed_count: 10,
            distinct_users: 6,
        },
        DiscoveredExecution {
            binary_path: r"C:\Dev\bin\custom-gen.exe".into(),
            sha256: "ABCDEF".to_owned() + &"0".repeat(58),
            publisher: None,
            product: None,
            signer_verified: false,
            observed_count: 8,
            distinct_users: 2,
        },
        DiscoveredExecution {
            binary_path: r"C:\Dev\bin\custom-gen-b.exe".into(),
            sha256: "BBBBBB".to_owned() + &"0".repeat(58),
            publisher: None,
            product: None,
            signer_verified: false,
            observed_count: 8,
            distinct_users: 2,
        },
        DiscoveredExecution {
            binary_path: r"C:\Dev\bin\once.exe".into(),
            sha256: "9".repeat(64),
            publisher: None,
            product: None,
            signer_verified: false,
            observed_count: 1,
            distinct_users: 1,
        },
        DiscoveredExecution {
            binary_path: r"C:\Dev\bin\zero.exe".into(),
            sha256: "8".repeat(64),
            publisher: None,
            product: None,
            signer_verified: false,
            observed_count: 0,
            distinct_users: 0,
        },
    ];

    let proposals = propose_toolchain_rules("dev-profile-core", &observations, 2);
    assert_eq!(proposals.len(), 3);
    assert_eq!(proposals[0].observed_count, 25);
    assert_eq!(proposals[0].distinct_users, 6);
    assert!(matches!(
        proposals[0].matcher,
        ProposalMatcher::PublisherProduct { .. }
    ));
    assert!(proposals[0].rationale.contains("Rust Compiler"));
    assert_eq!(proposals[1].observed_count, 8);
    assert!(matches!(
        proposals[1].matcher,
        ProposalMatcher::PinnedHash { ref sha256, .. } if sha256.starts_with("abcdef")
    ));
    assert!(proposals[1].rationale.contains("pinning SHA-256"));
    assert_eq!(proposals[2].observed_count, 8);
}

#[test]
fn error_display_and_serde_roundtrip() {
    let errors = [
        DevModeError::ForbiddenDeviceTag(ForbiddenDeviceTag::Kiosk),
        DevModeError::ProfileNotEligible {
            device_matched: false,
            user_matched: true,
        },
        DevModeError::InvalidTransition {
            from: DevModeState::Off,
            action: "end",
        },
        DevModeError::EmptyJustification,
        DevModeError::JustificationNotFresh,
        DevModeError::MfaRequired,
        DevModeError::TicketRequired,
        DevModeError::DurationOutOfRange {
            requested_secs: 10,
            min_secs: 60,
            max_secs: 3600,
        },
        DevModeError::OutsideScheduledWindow,
        DevModeError::DeviceRiskTooHigh(DeviceRiskLevel::Critical),
        DevModeError::SessionExpired,
        DevModeError::RenewalLimitExceeded {
            renewal_count: 3,
            max_renewals: 3,
        },
        DevModeError::CumulativeDurationExceeded {
            total_secs: 90_000,
            max_secs: MAX_TENANT_DURATION_SECS,
        },
        DevModeError::ReapprovalRequired,
    ];
    for e in &errors {
        assert!(!e.to_string().is_empty());
    }

    // Serde round-trip for DeveloperProfile with default fields (including nested empty objects).
    let minimal_json = r#"{
        "id": "p1",
        "name": "Devs",
        "applies_to": {},
        "dev_mode": {},
        "audit_window": {}
    }"#;
    let parsed: DeveloperProfile = serde_json::from_str(minimal_json).unwrap();
    assert!(parsed.requires_both);
    assert_eq!(
        parsed.dev_mode.default_duration_secs,
        DEFAULT_SESSION_DURATION_SECS
    );
    assert_eq!(parsed.dev_mode.max_duration_secs, MAX_TENANT_DURATION_SECS);
    assert_eq!(
        parsed.dev_mode.expiring_lead_secs,
        DEFAULT_EXPIRING_LEAD_SECS
    );
    assert!(!parsed.dev_mode.persist_across_logoff);
    assert!(parsed.dev_mode.suspend_on_high_risk);
    assert!(parsed.dev_mode.allow_offline_self_service);
    assert_eq!(parsed.audit_window.duration_days, DEFAULT_AUDIT_WINDOW_DAYS);
    assert!(parsed.audit_window.propose_toolchain_rules);
}

#[test]
fn renew_enforces_expiry_renewal_count_cumulative_cap_and_approval_gate() {
    use super::state::{MAX_CUMULATIVE_SESSION_DURATION_SECS, MAX_SESSION_RENEWALS};

    let mut profile = sample_profile();
    profile.dev_mode.entry = EntryMethod::SelfService {
        require_mfa: false,
        require_ticket: false,
    };
    let device = dev_device();
    let user = dev_user();
    let t0 = clk(1_800_000_000, 10_000);

    // 1. Expired session cannot be renewed even if tick() has not run yet.
    let mut expired = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x1".into(), t0);
    expired
        .request(
            &profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "s-exp".into(),
                justification: "Initial work".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    let t_after = clk(t0.utc_secs + 3600, t0.mono_secs + 3600);
    assert_eq!(
        expired
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "Late renew".into(),
                    mfa_verified: false,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t_after,
            )
            .unwrap_err(),
        DevModeError::SessionExpired
    );
    assert_eq!(expired.state, DevModeState::Off);

    // 2. Clock regression on renew fails closed with SessionExpired.
    let mut regressed = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x2".into(), t0);
    regressed
        .request(
            &profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "s-reg".into(),
                justification: "Initial work".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    let t_back = clk(t0.utc_secs, t0.mono_secs - 1);
    assert_eq!(
        regressed
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "Clock rollback renew".into(),
                    mfa_verified: false,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t_back,
            )
            .unwrap_err(),
        DevModeError::SessionExpired
    );
    assert_eq!(regressed.state, DevModeState::Off);

    // 3. Renewal count is capped at MAX_SESSION_RENEWALS.
    let mut capped = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x3".into(), t0);
    capped
        .request(
            &profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "s-cnt".into(),
                justification: "Start".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    for i in 0..MAX_SESSION_RENEWALS {
        let ts = clk(
            t0.utc_secs + i64::from(i + 1) * 600,
            t0.mono_secs + u64::from(i + 1) * 600,
        );
        capped
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: format!("Renewal #{i}"),
                    mfa_verified: false,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                ts,
            )
            .unwrap();
    }
    assert_eq!(capped.renewal_count, MAX_SESSION_RENEWALS);
    let ts_over = clk(t0.utc_secs + 3000, t0.mono_secs + 3000);
    assert_eq!(
        capped
            .renew(
                &profile,
                DeviceRiskLevel::Low,
                RenewalRequest {
                    justification: "One too many".into(),
                    mfa_verified: false,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                ts_over,
            )
            .unwrap_err(),
        DevModeError::RenewalLimitExceeded {
            renewal_count: MAX_SESSION_RENEWALS,
            max_renewals: MAX_SESSION_RENEWALS,
        }
    );

    // 4. Cumulative duration cannot exceed MAX_CUMULATIVE_SESSION_DURATION_SECS.
    let mut cum = DevModeSession::new_off(&profile, user.user_sid.clone(), "0x4".into(), t0);
    cum.request(
        &profile,
        &device,
        &user,
        DeviceRiskLevel::Low,
        ActivationRequest {
            session_id: "s-cum".into(),
            justification: "Initial 12h".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(12 * 3600),
        },
        t0,
    )
    .unwrap();
    let t_11h = clk(t0.utc_secs + 11 * 3600, t0.mono_secs + 11 * 3600);
    assert_eq!(
        cum.renew(
            &profile,
            DeviceRiskLevel::Low,
            RenewalRequest {
                justification: "Exceed 24h cumulative".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(14 * 3600),
            },
            t_11h,
        )
        .unwrap_err(),
        DevModeError::CumulativeDurationExceeded {
            total_secs: 25 * 3600,
            max_secs: MAX_CUMULATIVE_SESSION_DURATION_SECS,
        }
    );
    // Renewing for 12h at t+11h -> 23h total <= 24h succeeds.
    cum.renew(
        &profile,
        DeviceRiskLevel::Low,
        RenewalRequest {
            justification: "Within 24h cumulative".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(12 * 3600),
        },
        t_11h,
    )
    .unwrap();

    // 5. Approval profile rejects blank approver even via renew_with_approver.
    let mut approval_profile = sample_profile();
    approval_profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: Some("sec-ops".into()),
        require_ticket: false,
    };
    let mut app_sess =
        DevModeSession::new_off(&approval_profile, user.user_sid.clone(), "0x5".into(), t0);
    app_sess
        .request(
            &approval_profile,
            &device,
            &user,
            DeviceRiskLevel::Low,
            ActivationRequest {
                session_id: "s-app".into(),
                justification: "Needs approval".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    app_sess
        .approve(
            "approver-1".into(),
            Some(3600),
            MAX_TENANT_DURATION_SECS,
            t0,
        )
        .unwrap();
    assert_eq!(
        app_sess
            .renew_with_approver(
                &approval_profile,
                DeviceRiskLevel::Low,
                "   ".into(),
                RenewalRequest {
                    justification: "Blank approver".into(),
                    mfa_verified: false,
                    ticket_ref: None,
                    requested_duration_secs: Some(3600),
                },
                t0,
            )
            .unwrap_err(),
        DevModeError::ReapprovalRequired
    );
}
