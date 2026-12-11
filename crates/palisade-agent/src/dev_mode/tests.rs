//! Integration and unit tests for the agent-side session-scoped developer mode
//! policy overlay, multi-user isolation, offline activation queue, unsampled
//! allow events, and tray badge snapshots (#163).

#![forbid(unsafe_code)]

use palisade_policy::dev_mode::{
    ActivationMode, ActivationRequest, ClockSample, DevModeEndReason, DevModeError,
    DevModeEventKind, DevModePolicySettings, DevModeState, DeveloperAuditWindowConfig,
    DeveloperProfile, DeviceContext, DeviceRiskLevel, DeviceTarget, EntryMethod,
    ForbiddenDeviceTag, ProfileAppliesTo, RenewalRequest, SupplementalRuleSetKind,
    SupplementalRuleSetRef, UserContext, UserTarget,
};
use palisade_policy::model::Timestamp;

use super::*;

fn sample_profile() -> DeveloperProfile {
    DeveloperProfile {
        id: "dev-core".to_owned(),
        name: "Core Devs".to_owned(),
        applies_to: ProfileAppliesTo {
            devices: DeviceTarget {
                device_groups: vec!["dev-workstations".to_owned()],
                hostname_patterns: vec!["dev-*".to_owned()],
            },
            users: UserTarget {
                directory_groups: vec!["Engineering".to_owned()],
                local_groups: vec![],
            },
        },
        requires_both: true,
        supplemental_rule_sets: vec![
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::Toolchains,
                rule_set_id: "rs-toolchains".to_owned(),
                activation: ActivationMode::AlwaysOn,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::EphemeralBuildTrust,
                rule_set_id: "rs-ephemeral".to_owned(),
                activation: ActivationMode::DevModeOnly,
            },
        ],
        dev_mode: DevModePolicySettings {
            entry: EntryMethod::SelfService {
                require_mfa: true,
                require_ticket: false,
            },
            ..DevModePolicySettings::default()
        },
        audit_window: DeveloperAuditWindowConfig::default(),
        review_by: None,
        rules: vec![],
    }
}

fn dev_device() -> DeviceContext {
    DeviceContext {
        device_id: "ws-dev-01".to_owned(),
        hostname: "DEV-LAPTOP-01".to_owned(),
        device_groups: vec!["dev-workstations".to_owned()],
        device_tags: vec!["developer".to_owned()],
    }
}

fn dev_user() -> UserContext {
    UserContext {
        user_sid: "S-1-5-21-100-200-300-1001".to_owned(),
        username: "alice".to_owned(),
        directory_groups: vec!["Engineering".to_owned()],
        local_groups: vec![],
    }
}

fn non_dev_user() -> UserContext {
    UserContext {
        user_sid: "S-1-5-21-100-200-300-2002".to_owned(),
        username: "bob".to_owned(),
        directory_groups: vec!["Finance".to_owned()],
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
fn multi_user_session_isolation_grants_zero_dev_allowances_to_second_user() {
    let t0 = clk(1_800_000_000, 1_000);
    let mut mgr = DevModeOverlayManager::new(dev_device(), vec![sample_profile()]);

    let alice_sess1 = SessionKey::new("s-1-5-21-100-200-300-1001", "0xAA11");
    let alice_sess2 = SessionKey::new("S-1-5-21-100-200-300-1001", "0xBB22");
    let bob_sess = SessionKey::new("S-1-5-21-100-200-300-2002", "0xCC33");

    // Activate dev mode for Alice's session 1.
    mgr.request_activation(
        "dev-core",
        alice_sess1.clone(),
        &dev_user(),
        ActivationRequest {
            session_id: "dm-1".into(),
            justification: "Compile and run local test binary".into(),
            mfa_verified: true,
            ticket_ref: None,
            requested_duration_secs: Some(8 * 3600),
        },
        t0,
    )
    .unwrap();

    // Application control & tamper protection remain active unconditionally.
    assert!(mgr.application_control_enforced());
    assert!(mgr.tamper_protection_enabled());

    // Alice session 1 gets both AlwaysOn and DevModeOnly sets and allowance matches.
    let alice_sets = mgr.active_rule_sets_for_session(&alice_sess1, &dev_user());
    assert_eq!(alice_sets.len(), 2);

    let eval_alice = mgr.evaluate_dev_allowance(
        &alice_sess1,
        r"C:\Dev\target\debug\app.exe",
        &"a".repeat(64),
        "rs-ephemeral",
        "rule-local-build",
        t0,
    );
    assert!(eval_alice.allowed_by_dev_overlay);
    assert!(eval_alice.application_control_enforced);
    assert!(eval_alice.tamper_protection_enabled);
    let allow_ev = eval_alice.allow_event.unwrap();
    assert!(!allow_ev.sampled);
    assert!(!allow_ev.audit_only);

    // Bob (non-developer on the same device) gets ZERO rule sets and ZERO dev allowances.
    let bob_sets = mgr.active_rule_sets_for_session(&bob_sess, &non_dev_user());
    assert!(bob_sets.is_empty());
    let eval_bob = mgr.evaluate_dev_allowance(
        &bob_sess,
        r"C:\Dev\target\debug\app.exe",
        &"a".repeat(64),
        "rs-ephemeral",
        "rule-local-build",
        t0,
    );
    assert!(!eval_bob.allowed_by_dev_overlay);
    assert!(eval_bob.allow_event.is_none());

    // Alice's second logon session gets only AlwaysOn sets, not DevModeOnly!
    let alice2_sets = mgr.active_rule_sets_for_session(&alice_sess2, &dev_user());
    assert_eq!(alice2_sets.len(), 1);
    assert_eq!(alice2_sets[0].activation, ActivationMode::AlwaysOn);
    let eval_alice2 = mgr.evaluate_dev_allowance(
        &alice_sess2,
        r"C:\Dev\target\debug\app.exe",
        &"a".repeat(64),
        "rs-ephemeral",
        "rule-local-build",
        t0,
    );
    assert!(!eval_alice2.allowed_by_dev_overlay);

    // After 8h expiry, Alice session 1 is automatically blocked and emits devmode.expired with match_count = 1.
    let t_after_8h = clk(t0.utc_secs + 8 * 3600, t0.mono_secs + 8 * 3600);
    let eval_expired = mgr.evaluate_dev_allowance(
        &alice_sess1,
        r"C:\Dev\target\debug\app.exe",
        &"a".repeat(64),
        "rs-ephemeral",
        "rule-local-build",
        t_after_8h,
    );
    assert!(!eval_expired.allowed_by_dev_overlay);
    assert_eq!(mgr.session(&alice_sess1).unwrap().state, DevModeState::Off);

    let events = mgr.drain_events();
    let names: Vec<&str> = events.iter().map(DevModeAgentEvent::event_name).collect();
    assert_eq!(
        names,
        vec![
            "devmode.requested",
            "devmode.activated",
            "devmode.allow_matched",
            "devmode.expired",
        ]
    );
    let DevModeAgentEvent::Lifecycle(exp) = &events[3] else {
        panic!("expected lifecycle event");
    };
    assert_eq!(exp.match_count, Some(1));
}

#[test]
fn offline_self_service_validation_and_upload_queue() {
    let t0 = clk(1_800_000_000, 500);
    let mut mgr =
        DevModeOverlayManager::new(dev_device(), vec![sample_profile()]).with_max_upload_queue(2);

    let key = SessionKey::new("S-1-5-21-100-200-300-1001", "0x10");

    // Missing MFA fails locally and enqueues nothing.
    let err = mgr
        .activate_offline_self_service(
            "dev-core",
            key.clone(),
            &dev_user(),
            ActivationRequest {
                session_id: "off-1".into(),
                justification: "Offline build on flight".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err();
    assert_eq!(err, DevModeOverlayError::Policy(DevModeError::MfaRequired));
    assert_eq!(mgr.pending_upload_count(), 0);

    // Valid offline activation succeeds and enqueues upload record.
    let rec = mgr
        .activate_offline_self_service(
            "dev-core",
            key.clone(),
            &dev_user(),
            ActivationRequest {
                session_id: "off-1".into(),
                justification: "Offline build on flight".into(),
                mfa_verified: true,
                ticket_ref: Some("DEV-99".into()),
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap();
    assert_eq!(rec.session_id, "off-1");
    assert_eq!(rec.expires_at_utc, t0.utc_secs + 3600);
    assert_eq!(mgr.pending_upload_count(), 1);

    let drained = mgr.drain_upload_queue();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].justification, "Offline build on flight");
    assert_eq!(mgr.pending_upload_count(), 0);

    // Profile with offline self-service disabled is rejected.
    let mut no_offline = sample_profile();
    no_offline.id = "no-offline".into();
    no_offline.dev_mode.allow_offline_self_service = false;
    let mut mgr2 = DevModeOverlayManager::new(dev_device(), vec![no_offline]);
    let err2 = mgr2
        .activate_offline_self_service(
            "no-offline",
            key,
            &dev_user(),
            ActivationRequest {
                session_id: "off-2".into(),
                justification: "Offline".into(),
                mfa_verified: true,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err();
    assert_eq!(err2, DevModeOverlayError::OfflineSelfServiceNotAllowed);
}

#[test]
fn tray_badge_formatting_risk_suspension_renewal_and_end_now() {
    // 2026-12-11T00:00:00Z = exact midnight UTC -> +8h = 08:00 UTC, +10h offset (+600m) = 18:00.
    let midnight_utc = 1_796_947_200_i64;
    assert_eq!(format_expiry_hh_mm(midnight_utc + 8 * 3600, 0), "08:00");
    assert_eq!(format_expiry_hh_mm(midnight_utc + 8 * 3600, 600), "18:00");

    let t0 = clk(midnight_utc, 100);
    let mut profile = sample_profile();
    profile.audit_window = DeveloperAuditWindowConfig {
        enabled: true,
        duration_days: 14,
        started_at: Some(Timestamp(midnight_utc)),
        propose_toolchain_rules: true,
    };
    let mut mgr = DevModeOverlayManager::new(dev_device(), vec![profile]);
    let key = SessionKey::new("S-1-5-21-100-200-300-1001", "0x55");

    assert!(mgr.tray_badge(&key, 0, t0).is_none());

    mgr.request_activation(
        "dev-core",
        key.clone(),
        &dev_user(),
        ActivationRequest {
            session_id: "dm-tray".into(),
            justification: "Local build".into(),
            mfa_verified: true,
            ticket_ref: None,
            requested_duration_secs: Some(8 * 3600),
        },
        t0,
    )
    .unwrap();

    let badge = mgr.tray_badge(&key, 0, t0).unwrap();
    assert_eq!(badge.label, "Developer mode \u{2013} expires 08:00");
    assert_eq!(badge.action_label, "End now");
    assert_eq!(badge.state, DevModeState::Active);

    // Match inside active 14-day audit window sets audit_only = true.
    let eval = mgr.evaluate_dev_allowance(
        &key,
        r"C:\Dev\out.exe",
        &"b".repeat(64),
        "rs-ephemeral",
        "r1",
        t0,
    );
    assert!(eval.allowed_by_dev_overlay);
    assert!(eval.audit_only);

    // Renew with fresh justification.
    let t1 = clk(midnight_utc + 3600, 3700);
    let renewed = mgr
        .renew_session(
            &key,
            RenewalRequest {
                justification: "Still debugging local service".into(),
                mfa_verified: true,
                ticket_ref: None,
                requested_duration_secs: Some(4 * 3600),
            },
            t1,
        )
        .unwrap();
    assert_eq!(renewed.kind, DevModeEventKind::Renewed);

    // High device risk suspends active session and hides tray badge.
    let suspended = mgr.on_device_risk_change(DeviceRiskLevel::High, t1);
    assert_eq!(suspended.len(), 1);
    assert_eq!(suspended[0].kind, DevModeEventKind::Suspended);
    assert_eq!(mgr.device_risk(), DeviceRiskLevel::High);
    assert!(mgr.tray_badge(&key, 0, t1).is_none());

    // End now emits devmode.ended with match count.
    let ended = mgr
        .end_session(&key, DevModeEndReason::UserEnded, None, t1)
        .unwrap();
    assert_eq!(ended.kind, DevModeEventKind::Ended);
    assert_eq!(ended.match_count, Some(1));
    assert_eq!(mgr.buffered_lifecycle_count(DevModeEventKind::Ended), 1);
}

#[test]
fn hard_device_guard_and_logoff_enforced_in_agent_overlay() {
    let t0 = clk(1_800_000_000, 100);
    let mut server_dev = dev_device();
    server_dev.device_tags.push("server".into());
    let mut mgr = DevModeOverlayManager::new(server_dev, vec![sample_profile()]);
    let key = SessionKey::new("S-1-5-21-100-200-300-1001", "0x77");

    let err = mgr
        .request_activation(
            "dev-core",
            key.clone(),
            &dev_user(),
            ActivationRequest {
                session_id: "dm-srv".into(),
                justification: "Attempt on server".into(),
                mfa_verified: true,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            t0,
        )
        .unwrap_err();
    assert_eq!(
        err,
        DevModeOverlayError::Policy(DevModeError::ForbiddenDeviceTag(ForbiddenDeviceTag::Server))
    );

    // Logoff ends session on normal dev workstation.
    let mut approval_profile = sample_profile();
    approval_profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: None,
        require_ticket: false,
    };
    let mut mgr2 = DevModeOverlayManager::new(dev_device(), vec![approval_profile]);
    mgr2.request_activation(
        "dev-core",
        key.clone(),
        &dev_user(),
        ActivationRequest {
            session_id: "dm-app".into(),
            justification: "Needs approval".into(),
            mfa_verified: false,
            ticket_ref: None,
            requested_duration_secs: Some(3600),
        },
        t0,
    )
    .unwrap();
    mgr2.approve_session(&key, "sec-lead".into(), None, t0)
        .unwrap();
    let logoff = mgr2.on_session_logoff(&key, t0).unwrap();
    assert_eq!(logoff.end_reason, Some(DevModeEndReason::Logoff));
    assert!(mgr2.tick(t0).is_empty());
}
