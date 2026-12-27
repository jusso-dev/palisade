//! Tests for server-side JIT elevation grants, threshold auto-approval,
//! opt-in compatibility modes, and REST endpoints (#158).

#![forbid(unsafe_code)]

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::auto_approve::{
    ApprovedTemplate, AutoApprovalCandidate, AutoApprovalDecision, AutoApprovalDenial,
    AutoApprovalKey, AutoApprovalPolicy, AutoApprovalTracker, is_denied_lolbin,
};
use super::grants::{
    ChildProcessPolicy, DeviceRiskLevel, GrantDuration, GrantError, GrantScopeDevice, GrantSource,
    GrantStatus, GrantTarget, GrantUses, TenantElevationSettings, TokenProfile,
};
use super::session_admin::{
    CompatError, CompatPolicies, CreateEphemeralAdminInput, CreateSessionAdminInput,
    EphemeralAdminPolicy, EphemeralAdminStatus, SessionAdminPolicy, SessionAdminStatus,
};
use super::{ApproveGrantInput, ArmRequest, AutoApprovalMeta, CreateGrantInput, ElevationJitStore};
use crate::config::{BindTarget, ListenerKind, ListenerSettings};
use crate::http::{AppState, apply_stack};
use crate::mgmt::MgmtState;
use crate::mgmt::routes::router;
use crate::token::CreateTokenRequest;
use palisade_proto::events::TenantId;

const SAMPLE_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_HASH: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn sample_request_input() -> CreateGrantInput {
    CreateGrantInput {
        scope_user: "S-1-5-21-100-200-300-1001".to_owned(),
        scope_device: GrantScopeDevice::Device {
            device_id: "dev-1".to_owned(),
        },
        target: GrantTarget::Hash {
            sha256: SAMPLE_HASH.to_owned(),
            file_name: Some("installer.exe".to_owned()),
        },
        token_profile: TokenProfile::ReducedAdmin,
        children: ChildProcessPolicy::Reevaluate,
        duration: Some(GrantDuration::Once),
        uses: None,
        execution_duration_secs: None,
        run_duration_limit_secs: None,
        source: GrantSource::Approval,
        request_id: Some("req-1".to_owned()),
        justification: "Install signed driver update".to_owned(),
        ticket_ref: Some("INC-1042".to_owned()),
        approver_note: None,
        approver_note_visible_to_user: false,
        kill_on_revoke: true,
        arm_mode: None,
        delayed_start_window_secs: None,
        auto_approval_meta: None,
    }
}

#[test]
fn path_only_target_is_rejected() {
    let store = ElevationJitStore::default();
    let mut input = sample_request_input();
    input.target = GrantTarget::PathOnly {
        path: r"C:\Tools\app.exe".to_owned(),
    };
    let err = store
        .create_grant("t1", "g1".to_owned(), "alice", input, 1_000)
        .unwrap_err();
    assert_eq!(err, GrantError::PathOnlyTargetDisallowed);
}

#[test]
fn grant_request_approve_once_consume_and_signature_forgery_rejected() {
    let store = ElevationJitStore::default();
    let created = store
        .create_grant(
            "t1",
            "g1".to_owned(),
            "alice",
            sample_request_input(),
            1_000,
        )
        .unwrap();
    assert_eq!(created.status, GrantStatus::Pending);
    assert!(created.signature.is_none());
    assert!(created.e8_compliant);

    let approved = store
        .approve_grant(
            "t1",
            "g1",
            "admin-1",
            ApproveGrantInput {
                duration: Some(GrantDuration::Once),
                approver_note: Some("Approved for ticket INC-1042".to_owned()),
                approver_note_visible_to_user: true,
                ..ApproveGrantInput::default()
            },
            1_100,
        )
        .unwrap();
    assert_eq!(approved.status, GrantStatus::Active);
    assert_eq!(approved.uses, GrantUses::Once);
    assert_eq!(approved.expiry.launch_window_not_after, 1_100 + 3_600);
    assert!(store.verify_grant_signature(&approved));

    // Signature-forgery check: tampering with any field invalidates signature.
    let mut tampered = approved.clone();
    tampered.token_profile = TokenProfile::FullAdmin;
    assert!(!store.verify_grant_signature(&tampered));

    let mut tampered_exp = approved.clone();
    tampered_exp.expiry.launch_window_not_after += 86_400;
    assert!(!store.verify_grant_signature(&tampered_exp));

    // First use consumes `Once` grant; second use is rejected.
    let consumed = store.record_use("t1", "g1", 1, 1_200).unwrap();
    assert_eq!(consumed.status, GrantStatus::Consumed);
    assert_eq!(consumed.use_count, 1);

    let second = store.record_use("t1", "g1", 1, 1_250).unwrap_err();
    assert!(matches!(second, GrantError::InvalidTransition { .. }));
}

#[test]
fn unused_active_grant_becomes_expired_unused() {
    let store = ElevationJitStore::default();
    let mut input = sample_request_input();
    input.source = GrantSource::AdminProactive;
    input.duration = Some(GrantDuration::Hours(1));
    let grant = store
        .create_grant("t1", "g-unused".to_owned(), "admin", input, 10_000)
        .unwrap();
    assert_eq!(grant.status, GrantStatus::Active);

    let swept = store.sweep_expired(10_000 + 3_601);
    assert_eq!(swept, vec!["g-unused".to_owned()]);
    let updated = store.get_grant("t1", "g-unused").unwrap();
    assert_eq!(updated.status, GrantStatus::ExpiredUnused);
}

#[test]
fn arm_and_trigger_hash_pinned_lifecycle_and_expiry() {
    let store = ElevationJitStore::default();
    store
        .create_grant(
            "t1",
            "g-arm".to_owned(),
            "alice",
            sample_request_input(),
            1_000,
        )
        .unwrap();

    // Default arm window 7d, active duration 1h.
    let armed = store
        .approve_grant(
            "t1",
            "g-arm",
            "admin-1",
            ApproveGrantInput {
                arm_mode: Some(ArmRequest {
                    arm_window_secs: None,
                    active_duration_secs: None,
                }),
                ..ApproveGrantInput::default()
            },
            2_000,
        )
        .unwrap();
    assert_eq!(armed.status, GrantStatus::Armed);
    let arm_cfg = armed.arm.as_ref().unwrap();
    assert_eq!(arm_cfg.arm_window_secs, 7 * 86_400);
    assert_eq!(arm_cfg.active_duration_secs, 3_600);
    assert_eq!(arm_cfg.pinned_sha256, SAMPLE_HASH);
    assert!(store.verify_grant_signature(&armed));

    // Wrong hash cannot trigger.
    let mismatch = store
        .trigger_armed_grant("t1", "g-arm", OTHER_HASH, 5_000)
        .unwrap_err();
    assert_eq!(mismatch, GrantError::ArmedHashMismatch);

    // Matching hash fires the armed grant for 1h.
    let active = store
        .trigger_armed_grant("t1", "g-arm", SAMPLE_HASH, 5_000)
        .unwrap();
    assert_eq!(active.status, GrantStatus::Active);
    assert_eq!(active.expiry.launch_window_not_before, 5_000);
    assert_eq!(active.expiry.launch_window_not_after, 5_000 + 3_600);
    assert!(store.verify_grant_signature(&active));

    // Separate armed grant that expires unused after arm window.
    let mut input2 = sample_request_input();
    input2.source = GrantSource::AdminProactive;
    input2.arm_mode = Some(ArmRequest {
        arm_window_secs: Some(3_600),
        active_duration_secs: Some(1_800),
    });
    store
        .create_grant("t1", "g-arm-exp".to_owned(), "admin", input2, 10_000)
        .unwrap();
    let err = store
        .trigger_armed_grant("t1", "g-arm-exp", SAMPLE_HASH, 10_000 + 3_601)
        .unwrap_err();
    assert_eq!(err, GrantError::WindowExpired);
    assert_eq!(
        store.get_grant("t1", "g-arm-exp").unwrap().status,
        GrantStatus::ExpiredUnused
    );
}

#[test]
fn delayed_start_countdown_start_now_and_unused_expiry() {
    let store = ElevationJitStore::default();
    store
        .create_grant(
            "t1",
            "g-delay".to_owned(),
            "alice",
            sample_request_input(),
            1_000,
        )
        .unwrap();
    let approved = store
        .approve_grant(
            "t1",
            "g-delay",
            "admin-1",
            ApproveGrantInput {
                duration: Some(GrantDuration::Hours(2)),
                delayed_start_window_secs: Some(24 * 3_600),
                execution_duration_secs: Some(12 * 3_600),
                ..ApproveGrantInput::default()
            },
            2_000,
        )
        .unwrap();
    assert_eq!(approved.status, GrantStatus::Approved);
    let ds = approved.delayed_start.as_ref().unwrap();
    assert_eq!(ds.countdown_secs(2_000 + 600), 24 * 3_600 - 600);
    // Separate execution permit expiry is preserved independently.
    assert_eq!(
        approved.expiry.execution_not_after,
        Some(2_000 + 12 * 3_600)
    );

    let started = store.start_now("t1", "g-delay", 4_000).unwrap();
    assert_eq!(started.status, GrantStatus::Active);
    assert_eq!(started.expiry.launch_window_not_before, 4_000);
    assert_eq!(started.expiry.launch_window_not_after, 4_000 + 2 * 3_600);
    assert!(store.verify_grant_signature(&started));

    // Unstarted delayed grant transitions to ExpiredUnused after 24h.
    let mut input2 = sample_request_input();
    input2.source = GrantSource::AdminProactive;
    input2.delayed_start_window_secs = Some(3_600);
    store
        .create_grant("t1", "g-delay-exp".to_owned(), "admin", input2, 10_000)
        .unwrap();
    store.sweep_expired(10_000 + 3_601);
    assert_eq!(
        store.get_grant("t1", "g-delay-exp").unwrap().status,
        GrantStatus::ExpiredUnused
    );
}

#[test]
fn duration_choices_bulk_grant_and_self_elevation() {
    let store = ElevationJitStore::default();
    // Allow up to 12 months on tenant settings for testing month preset.
    store.set_tenant_settings(
        "t1",
        TenantElevationSettings {
            max_grant_duration_secs: 12 * 30 * 86_400,
            ..TenantElevationSettings::default()
        },
    );
    assert_eq!(
        GrantDuration::Hours(24).resolve_secs(30 * 86_400).unwrap(),
        24 * 3_600
    );
    assert_eq!(
        GrantDuration::Days(30).resolve_secs(30 * 86_400).unwrap(),
        30 * 86_400
    );
    assert_eq!(
        GrantDuration::Months(12)
            .resolve_secs(12 * 30 * 86_400)
            .unwrap(),
        12 * 30 * 86_400
    );
    assert!(GrantDuration::Days(31).resolve_secs(365 * 86_400).is_err());

    // Bulk grant with concrete matchers succeeds.
    let mut bulk = sample_request_input();
    bulk.source = GrantSource::BulkGrant;
    bulk.target = GrantTarget::Bulk {
        matchers: vec![
            GrantTarget::Hash {
                sha256: SAMPLE_HASH.to_owned(),
                file_name: None,
            },
            GrantTarget::PublisherProduct {
                publisher: "CN=Example Corp".to_owned(),
                product: "Network Utility".to_owned(),
                min_version: Some("2.0.0".to_owned()),
                max_version: None,
            },
        ],
    };
    let bulk_grant = store
        .create_grant("t1", "g-bulk".to_owned(), "admin", bulk, 1_000)
        .unwrap();
    assert_eq!(bulk_grant.status, GrantStatus::Active);
    assert!(bulk_grant.e8_compliant);

    // Self-elevation succeeds with reason and sets retrospective review flag.
    let mut self_req = sample_request_input();
    self_req.source = GrantSource::SelfServiceRule;
    self_req.duration = Some(GrantDuration::Minutes(30));
    let self_grant = store
        .create_grant("t1", "g-self".to_owned(), "alice", self_req, 1_000)
        .unwrap();
    assert_eq!(self_grant.status, GrantStatus::Active);
    assert!(self_grant.self_approved_review_pending);
    assert_eq!(self_grant.uses, GrantUses::Once);

    // Self-elevation cannot request FullAdmin.
    let mut bad_self = sample_request_input();
    bad_self.source = GrantSource::SelfServiceRule;
    bad_self.token_profile = TokenProfile::FullAdmin;
    let err = store
        .create_grant("t1", "g-self-bad".to_owned(), "alice", bad_self, 1_000)
        .unwrap_err();
    assert!(matches!(err, GrantError::SelfElevationDenied(_)));
}

#[test]
fn high_risk_device_revokes_all_device_grants_immediately() {
    let store = ElevationJitStore::default();
    let mut input = sample_request_input();
    input.source = GrantSource::AdminProactive;
    input.kill_on_revoke = true;
    store
        .create_grant("t1", "g-dev1".to_owned(), "admin", input, 1_000)
        .unwrap();

    let mut other_dev = sample_request_input();
    other_dev.source = GrantSource::AdminProactive;
    other_dev.scope_device = GrantScopeDevice::Device {
        device_id: "dev-2".to_owned(),
    };
    store
        .create_grant("t1", "g-dev2".to_owned(), "admin", other_dev, 1_000)
        .unwrap();

    // Enable session admin and activate one on dev-1 as well.
    let mut policies = CompatPolicies::default();
    policies.session_admin.enabled = true;
    store.set_compat_policies("t1", policies).unwrap();
    store
        .create_session_admin(
            "t1",
            "sa-1".to_owned(),
            "admin",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                duration_secs: Some(900),
                justification: "Emergency repair".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: true,
            },
            1_000,
        )
        .unwrap();

    let report = store.on_device_risk_changed("t1", "dev-1", DeviceRiskLevel::High, 1_500);
    assert_eq!(report.revoked_grant_ids, vec!["g-dev1".to_owned()]);
    assert_eq!(report.kill_tree_grant_ids, vec!["g-dev1".to_owned()]);
    assert_eq!(report.revoked_session_admin_ids, vec!["sa-1".to_owned()]);

    assert_eq!(
        store.get_grant("t1", "g-dev1").unwrap().status,
        GrantStatus::Revoked
    );
    assert_eq!(
        store.get_grant("t1", "g-dev2").unwrap().status,
        GrantStatus::Active
    );
    assert_eq!(
        store.get_session_admin("t1", "sa-1").unwrap().status,
        SessionAdminStatus::Revoked
    );
}

#[test]
fn auto_approval_threshold_and_guardrails() {
    let mut tracker = AutoApprovalTracker::default();
    let key = AutoApprovalKey::file_hash(SAMPLE_HASH);
    let tpl = ApprovedTemplate {
        duration_secs: 3_600,
        token_profile: TokenProfile::ReducedAdmin,
        children: ChildProcessPolicy::Reevaluate,
    };

    // Disabled by default.
    let base_candidate = AutoApprovalCandidate {
        key: key.clone(),
        file_name: "signed-tool.exe".to_owned(),
        is_signed: true,
        is_lolbin: false,
        device_risk: DeviceRiskLevel::Low,
        risk_check_failed: false,
        requested_token_profile: TokenProfile::ReducedAdmin,
    };
    assert_eq!(
        tracker.evaluate("t1", &base_candidate),
        AutoApprovalDecision::Denied {
            reason: AutoApprovalDenial::PolicyDisabled
        }
    );

    // Enable with threshold 3.
    tracker
        .set_policy(
            "t1",
            AutoApprovalPolicy {
                enabled: true,
                threshold: 3,
                max_duration_secs: 7_200,
            },
        )
        .unwrap();

    // Same admin approving twice only counts once.
    tracker.record_approval("t1", key.clone(), "admin-a", tpl.clone());
    tracker.record_approval("t1", key.clone(), "admin-a", tpl.clone());
    tracker.record_approval("t1", key.clone(), "admin-b", tpl.clone());
    assert_eq!(
        tracker.evaluate("t1", &base_candidate),
        AutoApprovalDecision::BelowThreshold {
            current: 2,
            required: 3
        }
    );

    // Third distinct admin meets threshold -> AutoApprove.
    tracker.record_approval("t1", key.clone(), "admin-c", tpl);
    assert!(matches!(
        tracker.evaluate("t1", &base_candidate),
        AutoApprovalDecision::AutoApprove {
            distinct_approvers: 3,
            ..
        }
    ));

    // Guardrail: NEVER for cmd.exe or other LOLBins.
    assert!(is_denied_lolbin(r"C:\Windows\System32\CMD.EXE"));
    let mut lolbin_cand = base_candidate.clone();
    lolbin_cand.file_name = "cmd.exe".to_owned();
    assert_eq!(
        tracker.evaluate("t1", &lolbin_cand),
        AutoApprovalDecision::Denied {
            reason: AutoApprovalDenial::LolbinOrShell
        }
    );

    // Guardrail: NEVER for unsigned binaries.
    let mut unsigned_cand = base_candidate.clone();
    unsigned_cand.is_signed = false;
    assert_eq!(
        tracker.evaluate("t1", &unsigned_cand),
        AutoApprovalDecision::Denied {
            reason: AutoApprovalDenial::UnsignedBinary
        }
    );

    // Guardrail: NEVER for high-risk devices.
    let mut high_risk = base_candidate.clone();
    high_risk.device_risk = DeviceRiskLevel::High;
    assert_eq!(
        tracker.evaluate("t1", &high_risk),
        AutoApprovalDecision::Denied {
            reason: AutoApprovalDenial::HighRiskDevice
        }
    );

    // Guardrail: NEVER for FullAdmin.
    let mut full_admin = base_candidate.clone();
    full_admin.requested_token_profile = TokenProfile::FullAdmin;
    assert_eq!(
        tracker.evaluate("t1", &full_admin),
        AutoApprovalDecision::Denied {
            reason: AutoApprovalDenial::FullAdminDisallowed
        }
    );

    // Guardrail: Prior rejection permanently blocks auto-approval.
    tracker.record_rejection("t1", key);
    assert_eq!(
        tracker.evaluate("t1", &base_candidate),
        AutoApprovalDecision::Denied {
            reason: AutoApprovalDenial::PriorRejectionExists
        }
    );
}

#[test]
fn end_to_end_store_auto_approves_after_n_distinct_admins() {
    let store = ElevationJitStore::default();
    store
        .set_auto_approval_policy(
            "t1",
            AutoApprovalPolicy {
                enabled: true,
                threshold: 3,
                max_duration_secs: 7_200,
            },
        )
        .unwrap();

    for (idx, admin) in ["admin-1", "admin-2", "admin-3"].iter().enumerate() {
        let id = format!("seed-{idx}");
        store
            .create_grant("t1", id.clone(), "bob", sample_request_input(), 1_000)
            .unwrap();
        store
            .approve_grant("t1", &id, admin, ApproveGrantInput::default(), 1_100)
            .unwrap();
    }

    let mut req = sample_request_input();
    req.auto_approval_meta = Some(AutoApprovalMeta {
        file_name: "signed-installer.exe".to_owned(),
        is_signed: true,
        is_lolbin: false,
        device_risk: DeviceRiskLevel::Low,
        risk_check_failed: false,
    });
    let auto_grant = store
        .create_grant("t1", "g-auto".to_owned(), "charlie", req, 2_000)
        .unwrap();
    assert_eq!(auto_grant.status, GrantStatus::Active);
    assert_eq!(auto_grant.source, GrantSource::AutoApproval);
    assert!(store.verify_grant_signature(&auto_grant));

    // Same hash with cmd.exe stays Pending (never auto-approved).
    let mut cmd_req = sample_request_input();
    cmd_req.auto_approval_meta = Some(AutoApprovalMeta {
        file_name: "cmd.exe".to_owned(),
        is_signed: true,
        is_lolbin: false,
        device_risk: DeviceRiskLevel::Low,
        risk_check_failed: false,
    });
    let cmd_grant = store
        .create_grant("t1", "g-cmd".to_owned(), "charlie", cmd_req, 2_100)
        .unwrap();
    assert_eq!(cmd_grant.status, GrantStatus::Pending);
    assert_eq!(cmd_grant.source, GrantSource::Approval);
}

#[test]
fn compatibility_modes_opt_in_invariants_and_non_compliant_stamping() {
    let store = ElevationJitStore::default();

    // Both modes are off by default.
    let err_sa = store
        .create_session_admin(
            "t1",
            "sa-off".to_owned(),
            "alice",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                duration_secs: Some(600),
                justification: "Install legacy printer".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: false,
            },
            1_000,
        )
        .unwrap_err();
    assert_eq!(err_sa, CompatError::ModeDisabled("session_admin"));

    let err_eph = store
        .create_ephemeral_admin(
            "t1",
            "eph-off".to_owned(),
            "admin",
            CreateEphemeralAdminInput {
                requesting_user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                target: GrantTarget::Hash {
                    sha256: SAMPLE_HASH.to_owned(),
                    file_name: None,
                },
                duration_secs: Some(1_800),
                justification: "Run signed setup".to_owned(),
            },
            1_000,
        )
        .unwrap_err();
    assert_eq!(err_eph, CompatError::ModeDisabled("ephemeral_admin"));

    // Attempting to disable privileged-group protection or tamper-guard fails.
    let mut bad_pol = CompatPolicies::default();
    bad_pol.session_admin.enabled = true;
    bad_pol.session_admin.privileged_group_protection_enforced = false;
    assert!(matches!(
        store.set_compat_policies("t1", bad_pol),
        Err(CompatError::InvalidPolicy(_))
    ));

    let mut bad_tamper = CompatPolicies::default();
    bad_tamper.session_admin.enabled = true;
    bad_tamper.session_admin.tamper_guard_enforced = false;
    assert!(matches!(
        store.set_compat_policies("t1", bad_tamper),
        Err(CompatError::InvalidPolicy(_))
    ));

    // Enable both opt-in compatibility modes.
    store
        .set_compat_policies(
            "t1",
            CompatPolicies {
                session_admin: SessionAdminPolicy {
                    enabled: true,
                    extensions_max: 2,
                    ..SessionAdminPolicy::default()
                },
                ephemeral_admin: EphemeralAdminPolicy {
                    enabled: true,
                    ..EphemeralAdminPolicy::default()
                },
            },
        )
        .unwrap();

    // Create & approve session-admin grant; enforce one-open-per-user-device.
    let sa = store
        .create_session_admin(
            "t1",
            "sa-1".to_owned(),
            "alice",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                duration_secs: Some(1_800),
                justification: "Legacy app migration".to_owned(),
                ticket_ref: Some("CHG-55".to_owned()),
                preserve_during_screen_lock: Some(true),
                approve_immediately: false,
            },
            1_000,
        )
        .unwrap();
    assert!(!sa.e8_compliant);
    assert!(sa.privileged_group_protection_enforced);
    assert!(sa.tamper_guard_enforced);
    assert_eq!(sa.status, SessionAdminStatus::Pending);

    // Second open request for same user+device rejected.
    let dup = store
        .create_session_admin(
            "t1",
            "sa-2".to_owned(),
            "alice",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                duration_secs: Some(600),
                justification: "Duplicate".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: false,
            },
            1_050,
        )
        .unwrap_err();
    assert_eq!(dup, CompatError::AlreadyOpenForUserDevice);

    let active = store
        .approve_session_admin("t1", "sa-1", "admin-1", None, 1_100)
        .unwrap();
    assert_eq!(active.status, SessionAdminStatus::Active);
    assert!(!active.e8_compliant);

    // Extend up to extensions_max = 2; third extension fails.
    let ext1 = store
        .extend_session_admin("t1", "sa-1", "admin-1", 1_800, 1_500)
        .unwrap();
    assert_eq!(ext1.extensions_used, 1);
    let ext2 = store
        .extend_session_admin("t1", "sa-1", "admin-1", 1_800, 1_600)
        .unwrap();
    assert_eq!(ext2.extensions_used, 2);
    let ext3 = store
        .extend_session_admin("t1", "sa-1", "admin-1", 1_800, 1_700)
        .unwrap_err();
    assert_eq!(ext3, CompatError::ExtensionLimitReached);

    // Record cleanup failure alert.
    let failed = store
        .record_session_cleanup_failure("t1", "sa-1", "NetLocalGroupDelMembers error 5", 5_000)
        .unwrap();
    assert_eq!(failed.status, SessionAdminStatus::CleanupFailed);
    assert!(!failed.cleanup_verified);
    assert!(!failed.e8_compliant);

    // Ephemeral admin rejects Bulk targets (per-file only).
    let bad_eph = store
        .create_ephemeral_admin(
            "t1",
            "eph-bad".to_owned(),
            "admin",
            CreateEphemeralAdminInput {
                requesting_user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                target: GrantTarget::Bulk {
                    matchers: vec![GrantTarget::Hash {
                        sha256: SAMPLE_HASH.to_owned(),
                        file_name: None,
                    }],
                },
                duration_secs: Some(900),
                justification: "Attempt bulk".to_owned(),
            },
            2_000,
        )
        .unwrap_err();
    assert_eq!(bad_eph, CompatError::PerFileTargetRequired);

    // Ephemeral admin with per-file hash succeeds and stamps e8_compliant = false.
    let eph = store
        .create_ephemeral_admin(
            "t1",
            "01950000-0000-7000-8000-aabbccddeeff".to_owned(),
            "admin",
            CreateEphemeralAdminInput {
                requesting_user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                target: GrantTarget::Hash {
                    sha256: SAMPLE_HASH.to_owned(),
                    file_name: Some("setup.exe".to_owned()),
                },
                duration_secs: Some(900),
                justification: "One-time installer".to_owned(),
            },
            2_000,
        )
        .unwrap();
    assert!(!eph.e8_compliant);
    assert_eq!(eph.status, EphemeralAdminStatus::Active);
    assert!(eph.account_name.starts_with("palisade-elev-"));
    assert!(eph.min_password_len >= 32);

    // Every emitted compatibility event is hard-stamped e8_compliant = false.
    let events = store.compat_events("t1");
    assert!(!events.is_empty());
    assert!(events.iter().all(|e| !e.e8_compliant));
}

fn issue_bearer_as(state: &MgmtState, created_by: &str, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "test-token".to_owned(),
                created_by: created_by.to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

fn issue_bearer(state: &MgmtState, scopes: Vec<&str>) -> String {
    issue_bearer_as(state, "tester", scopes)
}

fn test_app(state: MgmtState) -> axum::Router {
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: std::time::Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    let health = std::sync::Arc::new(crate::health::Health::new([ListenerKind::Admin]));
    let base = crate::http::routes(AppState {
        health,
        detailed_health: false,
    });
    apply_stack(base.merge(router(state)), &settings)
}

async fn send_json(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn rest_api_grant_lifecycle_rbac_and_compat_modes() {
    let state = MgmtState::for_tests();
    let view_tok = issue_bearer(&state, vec!["elevation.view"]);
    let requester_tok = issue_bearer_as(
        &state,
        "requester",
        vec!["elevation.view", "elevation.approve"],
    );
    let approve_tok = issue_bearer_as(
        &state,
        "approver",
        vec!["elevation.view", "elevation.approve"],
    );
    let policy_tok = issue_bearer(
        &state,
        vec![
            "elevation.view",
            "elevation.approve",
            "elevation.manage_policy",
            "jit_admin.approve",
        ],
    );
    let app = test_app(state);

    // 1. RBAC: viewer cannot create a grant (403 naming elevation.approve).
    let (st_forbid, body_forbid) = send_json(
        &app,
        Request::post("/api/v1/elevation/grants")
            .header(header::AUTHORIZATION, &view_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "scope_user": "S-1-5-21-1-1001",
                    "scope_device": { "kind": "device", "device_id": "dev-1" },
                    "target": { "kind": "hash", "sha256": SAMPLE_HASH },
                    "justification": "Test"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_forbid, StatusCode::FORBIDDEN, "{body_forbid}");
    assert_eq!(
        body_forbid["missing_permission"], "elevation.approve",
        "got body: {body_forbid}"
    );

    // 2. Path-only target rejected with 422.
    let (st_path, body_path) = send_json(
        &app,
        Request::post("/api/v1/elevation/grants")
            .header(header::AUTHORIZATION, &approve_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "scope_user": "S-1-5-21-1-1001",
                    "scope_device": { "kind": "device", "device_id": "dev-1" },
                    "target": { "kind": "path_only", "path": "C:\\Tools\\foo.exe" },
                    "justification": "Should fail"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_path, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_path["detail"].as_str().unwrap().contains("path-only"));

    // 3. Create pending grant -> arm (by distinct approver) -> trigger -> revoke.
    let (st_create, created) = send_json(
        &app,
        Request::post("/api/v1/elevation/grants")
            .header(header::AUTHORIZATION, &requester_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "scope_user": "S-1-5-21-1-1001",
                    "scope_device": { "kind": "device", "device_id": "dev-1" },
                    "target": { "kind": "hash", "sha256": SAMPLE_HASH, "file_name": "app.exe" },
                    "duration": { "unit": "hours", "value": 2 },
                    "justification": "Install signed patch"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "{created}");
    let grant_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["status"], "pending");

    let (st_self_arm, self_arm_body) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{grant_id}/arm"))
            .header(header::AUTHORIZATION, &requester_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "arm_window_secs": 7200 }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_self_arm, StatusCode::FORBIDDEN, "{self_arm_body}");

    let (st_arm, armed) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{grant_id}/arm"))
            .header(header::AUTHORIZATION, &approve_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "arm_window_secs": 7200 }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_arm, StatusCode::OK, "{armed}");
    assert_eq!(armed["status"], "armed");
    assert!(armed["signature"]["signature_hex"].is_string());

    let (st_trig, triggered) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{grant_id}/trigger"))
            .header(header::AUTHORIZATION, &approve_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "sha256": SAMPLE_HASH }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_trig, StatusCode::OK, "{triggered}");
    assert_eq!(triggered["status"], "active");

    let (st_rev, revoked) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{grant_id}/revoke"))
            .header(header::AUTHORIZATION, &approve_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "reason": "Task finished early", "kill_on_revoke": true }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["status"], "revoked");
    assert_eq!(revoked["kill_on_revoke"], true);

    // 4. Session-admin fails when opt-in is disabled (403).
    let (st_sa_off, _) = send_json(
        &app,
        Request::post("/api/v1/elevation/session-admin")
            .header(header::AUTHORIZATION, &policy_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "user_sid": "S-1-5-21-1-1001",
                    "device_id": "dev-1",
                    "duration_secs": 900,
                    "justification": "Need session admin"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_off, StatusCode::FORBIDDEN);

    // 5. Enable session-admin via policy endpoint, then create, approve, extend, end.
    let mut pol = CompatPolicies::default();
    pol.session_admin.enabled = true;
    pol.ephemeral_admin.enabled = true;
    let (st_pol, _) = send_json(
        &app,
        Request::put("/api/v1/elevation/session-admin/policy")
            .header(header::AUTHORIZATION, &policy_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&pol).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_pol, StatusCode::OK);

    let (st_sa, sa) = send_json(
        &app,
        Request::post("/api/v1/elevation/session-admin")
            .header(header::AUTHORIZATION, &policy_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "user_sid": "S-1-5-21-1-1001",
                    "device_id": "dev-1",
                    "duration_secs": 900,
                    "justification": "Emergency maintenance",
                    "approve_immediately": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa, StatusCode::CREATED, "{sa}");
    assert_eq!(sa["e8_compliant"], false);
    let sa_id = sa["id"].as_str().unwrap().to_owned();

    let (st_ext, ext) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa_id}/extend"))
            .header(header::AUTHORIZATION, &policy_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "additional_secs": 600 }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ext, StatusCode::OK, "{ext}");
    assert_eq!(ext["extensions_used"], 1);

    let (st_end, ended) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa_id}/end"))
            .header(header::AUTHORIZATION, &policy_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "is_self_end": true }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_end, StatusCode::OK, "{ended}");
    assert_eq!(ended["status"], "ended_by_user");
    assert_eq!(ended["e8_compliant"], false);

    // 6. Ephemeral admin create + revoke.
    let (st_eph, eph) = send_json(
        &app,
        Request::post("/api/v1/elevation/session-admin/ephemeral")
            .header(header::AUTHORIZATION, &policy_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "requesting_user_sid": "S-1-5-21-1-1001",
                    "device_id": "dev-1",
                    "target": { "kind": "hash", "sha256": SAMPLE_HASH },
                    "duration_secs": 1800,
                    "justification": "One-time signed setup"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_eph, StatusCode::CREATED, "{eph}");
    assert_eq!(eph["e8_compliant"], false);
}

#[test]
fn self_approval_rejected_for_grant_and_session_admin() {
    let store = ElevationJitStore::default();
    store
        .create_grant(
            "t1",
            "g-self".to_owned(),
            "alice",
            sample_request_input(),
            1_000,
        )
        .unwrap();

    assert_eq!(
        store
            .approve_grant("t1", "g-self", "alice", ApproveGrantInput::default(), 1_010)
            .unwrap_err(),
        GrantError::SelfApprovalNotAllowed
    );
    assert_eq!(
        store
            .approve_grant(
                "t1",
                "g-self",
                " ALICE ",
                ApproveGrantInput::default(),
                1_011,
            )
            .unwrap_err(),
        GrantError::SelfApprovalNotAllowed
    );
    assert!(matches!(
        store.approve_grant("t1", "g-self", "   ", ApproveGrantInput::default(), 1_012),
        Err(GrantError::InvalidField(_))
    ));
    let approved = store
        .approve_grant(
            "t1",
            "g-self",
            "admin-1",
            ApproveGrantInput::default(),
            1_020,
        )
        .unwrap();
    assert_eq!(approved.status, GrantStatus::Active);
    assert!(store.verify_grant_signature(&approved));

    let mut policies = CompatPolicies::default();
    policies.session_admin.enabled = true;
    store.set_compat_policies("t1", policies).unwrap();
    store
        .create_session_admin(
            "t1",
            "sa-self".to_owned(),
            "alice",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                duration_secs: Some(900),
                justification: "Need temporary admin".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: false,
            },
            1_000,
        )
        .unwrap();

    assert_eq!(
        store
            .approve_session_admin("t1", "sa-self", "alice", None, 1_010)
            .unwrap_err(),
        CompatError::SelfApprovalNotAllowed
    );
    assert_eq!(
        store
            .approve_session_admin("t1", "sa-self", " ALICE ", None, 1_011)
            .unwrap_err(),
        CompatError::SelfApprovalNotAllowed
    );
    assert!(matches!(
        store.approve_session_admin("t1", "sa-self", "   ", None, 1_012),
        Err(CompatError::InvalidRequest(_))
    ));
    let active = store
        .approve_session_admin("t1", "sa-self", "admin-1", None, 1_020)
        .unwrap();
    assert_eq!(active.status, SessionAdminStatus::Active);

    // Self-arming a Pending grant is also rejected (and blank actor_id is rejected).
    store
        .create_grant(
            "t1",
            "g-self-arm".to_owned(),
            "alice",
            sample_request_input(),
            1_000,
        )
        .unwrap();
    let arm_req = ArmRequest {
        arm_window_secs: Some(7_200),
        active_duration_secs: Some(1_800),
    };
    assert_eq!(
        store
            .arm_grant("t1", "g-self-arm", "alice", arm_req, None, 1_010)
            .unwrap_err(),
        GrantError::SelfApprovalNotAllowed
    );
    assert_eq!(
        store
            .arm_grant("t1", "g-self-arm", " ALICE ", arm_req, None, 1_011)
            .unwrap_err(),
        GrantError::SelfApprovalNotAllowed
    );
    assert!(matches!(
        store.arm_grant("t1", "g-self-arm", "   ", arm_req, None, 1_012),
        Err(GrantError::InvalidField(_))
    ));
    let armed = store
        .arm_grant("t1", "g-self-arm", "admin-1", arm_req, None, 1_020)
        .unwrap();
    assert_eq!(armed.status, GrantStatus::Armed);
    assert_eq!(armed.approver_id.as_deref(), Some("admin-1"));
    assert!(store.verify_grant_signature(&armed));
}

#[test]
fn policy_tightening_enforced_when_approving_pending_grants_and_sessions() {
    let store = ElevationJitStore::default();

    // 1. Session-admin pending grant cannot bypass tightened max_duration_secs when override is None.
    let mut policies = CompatPolicies::default();
    policies.session_admin.enabled = true;
    policies.session_admin.max_duration_secs = 7_200;
    policies.session_admin.default_duration_secs = 1_800;
    store.set_compat_policies("t1", policies.clone()).unwrap();

    store
        .create_session_admin(
            "t1",
            "sa-tighten".to_owned(),
            "alice",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-tight-1".to_owned(),
                duration_secs: Some(3_600),
                justification: "Requested before tightening".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: false,
            },
            1_000,
        )
        .unwrap();

    // Tighten max_duration_secs to 1_800s.
    policies.session_admin.max_duration_secs = 1_800;
    store.set_compat_policies("t1", policies).unwrap();

    assert!(matches!(
        store.approve_session_admin("t1", "sa-tighten", "admin-1", None, 1_050),
        Err(CompatError::InvalidRequest(_))
    ));
    let approved_sa = store
        .approve_session_admin("t1", "sa-tighten", "admin-1", Some(1_800), 1_060)
        .unwrap();
    assert_eq!(approved_sa.status, SessionAdminStatus::Active);
    assert_eq!(approved_sa.duration_secs, 1_800);

    // 2. Per-process JIT pending grant cannot bypass tightened max_grant_duration_secs when duration is None.
    let mut input = sample_request_input();
    input.duration = Some(GrantDuration::Hours(4));
    store
        .create_grant("t1", "g-tighten".to_owned(), "alice", input, 1_000)
        .unwrap();

    let mut settings = store.tenant_settings("t1");
    settings.max_grant_duration_secs = 3_600;
    store.set_tenant_settings("t1", settings);

    assert!(matches!(
        store.approve_grant(
            "t1",
            "g-tighten",
            "admin-1",
            ApproveGrantInput::default(),
            1_050
        ),
        Err(GrantError::DurationOutOfRange(_))
    ));
    let approved_jit = store
        .approve_grant(
            "t1",
            "g-tighten",
            "admin-1",
            ApproveGrantInput {
                duration: Some(GrantDuration::Hours(1)),
                ..ApproveGrantInput::default()
            },
            1_060,
        )
        .unwrap();
    assert_eq!(approved_jit.status, GrantStatus::Active);
}

#[test]
fn compat_events_history_cap_is_isolated_per_tenant() {
    use super::session_admin::{MAX_COMPAT_EVENTS_HISTORY, SessionAdminStore};

    let mut compat = SessionAdminStore::default();
    let mut policies = CompatPolicies::default();
    policies.session_admin.enabled = true;
    compat.set_policies("tenant-a", policies.clone()).unwrap();
    compat.set_policies("tenant-b", policies).unwrap();

    // Seed Tenant A with 3 compatibility events.
    for i in 0..3usize {
        compat
            .create_session_admin(
                "tenant-a",
                format!("sa-a-{i}"),
                "admin-a",
                CreateSessionAdminInput {
                    user_sid: format!("S-1-5-21-1-100{i}"),
                    device_id: format!("dev-a-{i}"),
                    duration_secs: Some(600),
                    justification: "Tenant A session".to_owned(),
                    ticket_ref: None,
                    preserve_during_screen_lock: None,
                    approve_immediately: true,
                },
                1_000,
            )
            .unwrap();
    }
    assert_eq!(compat.events("tenant-a").len(), 3);

    // Tenant B exceeds MAX_COMPAT_EVENTS_HISTORY (create + revoke = 2 events per loop).
    let iterations = (MAX_COMPAT_EVENTS_HISTORY / 2) + 15;
    for i in 0..iterations {
        let id = format!("sa-b-{i}");
        compat
            .create_session_admin(
                "tenant-b",
                id.clone(),
                "admin-b",
                CreateSessionAdminInput {
                    user_sid: "S-1-5-21-2-2001".to_owned(),
                    device_id: "dev-b-1".to_owned(),
                    duration_secs: Some(600),
                    justification: "Tenant B noisy traffic".to_owned(),
                    ticket_ref: None,
                    preserve_during_screen_lock: None,
                    approve_immediately: true,
                },
                2_000 + i64::try_from(i).unwrap(),
            )
            .unwrap();
        compat
            .revoke_session_admin(
                "tenant-b",
                &id,
                "admin-b",
                "done",
                2_000 + i64::try_from(i).unwrap(),
            )
            .unwrap();
    }

    // Tenant B is capped to MAX_COMPAT_EVENTS_HISTORY while Tenant A is untouched.
    assert_eq!(compat.events("tenant-b").len(), MAX_COMPAT_EVENTS_HISTORY);
    let tenant_a_events = compat.events("tenant-a");
    assert_eq!(tenant_a_events.len(), 3);
    assert_eq!(tenant_a_events[0].grant_id, "sa-a-0");
    assert_eq!(tenant_a_events[2].grant_id, "sa-a-2");
}

#[test]
fn approve_and_extend_session_admin_enforces_policy_enabled() {
    let store = ElevationJitStore::default();
    let mut policies = CompatPolicies::default();
    policies.session_admin.enabled = true;
    store.set_compat_policies("t1", policies.clone()).unwrap();

    store
        .create_session_admin(
            "t1",
            "sa-pending".to_owned(),
            "alice",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                device_id: "dev-1".to_owned(),
                duration_secs: Some(900),
                justification: "Pending request before disable".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: false,
            },
            1_000,
        )
        .unwrap();
    store
        .create_session_admin(
            "t1",
            "sa-active".to_owned(),
            "admin-1",
            CreateSessionAdminInput {
                user_sid: "S-1-5-21-1-1002".to_owned(),
                device_id: "dev-2".to_owned(),
                duration_secs: Some(900),
                justification: "Active session before disable".to_owned(),
                ticket_ref: None,
                preserve_during_screen_lock: None,
                approve_immediately: true,
            },
            1_000,
        )
        .unwrap();

    // Disable session_admin compatibility mode.
    policies.session_admin.enabled = false;
    store.set_compat_policies("t1", policies).unwrap();

    assert_eq!(
        store
            .approve_session_admin("t1", "sa-pending", "admin-2", None, 1_050)
            .unwrap_err(),
        CompatError::ModeDisabled("session_admin")
    );
    assert_eq!(
        store
            .extend_session_admin("t1", "sa-active", "admin-2", 600, 1_050)
            .unwrap_err(),
        CompatError::ModeDisabled("session_admin")
    );
    // Existing sessions can still be ended/revoked while mode is disabled.
    let revoked = store
        .revoke_session_admin("t1", "sa-active", "admin-2", "policy disabled", 1_060)
        .unwrap();
    assert_eq!(revoked.status, SessionAdminStatus::Revoked);
}

#[test]
fn grant_signer_persists_across_restart_and_handles_legacy_empty_part() {
    let store1 = ElevationJitStore::new().unwrap();
    let pub1 = store1.signing_public_key();
    store1
        .create_grant(
            "t1",
            "g-persist".to_owned(),
            "alice",
            sample_request_input(),
            1_000,
        )
        .unwrap();
    let signed = store1
        .approve_grant(
            "t1",
            "g-persist",
            "admin-1",
            ApproveGrantInput::default(),
            1_010,
        )
        .unwrap();
    assert!(store1.verify_grant_signature(&signed));

    // Export all Tracked parts and restore into a brand-new store instance.
    let store2 = ElevationJitStore::new().unwrap();
    assert_ne!(store2.signing_public_key(), pub1);
    for part in store1.parts() {
        let rows = part.objects.export().unwrap().1;
        let rows = rows.into_iter().map(|r| (r.key, Some(r.body))).collect();
        let target = store2
            .parts()
            .into_iter()
            .find(|p| p.kind == part.kind)
            .unwrap();
        target.objects.replace(rows).unwrap();
    }

    assert_eq!(store2.signing_public_key(), pub1);
    assert!(store2.verify_grant_signature(&signed));
    let reloaded = store2.get_grant("t1", "g-persist").unwrap();
    assert!(store2.verify_grant_signature(&reloaded));
    assert_eq!(store2.auto_approval_evidence("t1").len(), 1);

    // Legacy empty-map encoding for `AutoApprovalTracker` remains deserializable.
    let legacy_tracker: AutoApprovalTracker =
        serde_json::from_str(r#"{"policies":{},"evidence":{}}"#).unwrap();
    assert!(legacy_tracker.list_evidence("t1").is_empty());

    // Legacy DB upgrade: no "elevation_grant_signer" row present on reload.
    let store3 = ElevationJitStore::new().unwrap();
    let signer_part = store3
        .parts()
        .into_iter()
        .find(|p| p.kind == "elevation_grant_signer")
        .unwrap();
    signer_part.objects.replace(Vec::new()).unwrap();

    // Read-only verify returns false cleanly when no signer row exists yet.
    assert!(!store3.verify_grant_signature(&signed));

    // Next sign lazily initializes and persists a fresh Ed25519 signer.
    store3
        .create_grant(
            "t1",
            "g-after-upgrade".to_owned(),
            "alice",
            sample_request_input(),
            2_000,
        )
        .unwrap();
    let upgraded_grant = store3
        .approve_grant(
            "t1",
            "g-after-upgrade",
            "admin-1",
            ApproveGrantInput::default(),
            2_010,
        )
        .unwrap();
    assert!(store3.verify_grant_signature(&upgraded_grant));
    let upgraded_pub = store3.signing_public_key();

    // Subsequent restart preserves the lazily initialized signer.
    let store4 = ElevationJitStore::new().unwrap();
    let exported = store3
        .parts()
        .into_iter()
        .find(|p| p.kind == "elevation_grant_signer")
        .unwrap()
        .objects
        .export()
        .unwrap()
        .1;
    let rows = exported
        .into_iter()
        .map(|r| (r.key, Some(r.body)))
        .collect();
    store4
        .parts()
        .into_iter()
        .find(|p| p.kind == "elevation_grant_signer")
        .unwrap()
        .objects
        .replace(rows)
        .unwrap();
    assert_eq!(store4.signing_public_key(), upgraded_pub);
    assert!(store4.verify_grant_signature(&upgraded_grant));
}

#[tokio::test]
async fn rest_api_audits_all_mutations_and_enforces_approval_guards() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let scopes = vec![
        "elevation.view",
        "elevation.approve",
        "elevation.manage_policy",
        "jit_admin.approve",
    ];
    let requester_tok = issue_bearer_as(&state, "requester-alice", scopes.clone());
    let approver_tok = issue_bearer_as(&state, "approver-bob", scopes);
    let app = test_app(state.clone());

    // 1. Grant self-approval rejected (403); distinct approver succeeds with delayed start -> start-now.
    let (st_c1, g1) = send_json(
        &app,
        Request::post("/api/v1/elevation/grants")
            .header(header::AUTHORIZATION, &requester_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "scope_user": "S-1-5-21-1-1001",
                    "scope_device": { "kind": "device", "device_id": "dev-audit-1" },
                    "target": { "kind": "hash", "sha256": SAMPLE_HASH },
                    "justification": "Delayed start audit test"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_c1, StatusCode::CREATED, "{g1}");
    let g1_id = g1["id"].as_str().unwrap().to_owned();

    let (st_self_g, body_self_g) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{g1_id}/approve"))
            .header(header::AUTHORIZATION, &requester_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_self_g, StatusCode::FORBIDDEN, "{body_self_g}");

    let (st_app_g, app_g) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{g1_id}/approve"))
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "delayed_start_window_secs": 7200 }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_app_g, StatusCode::OK, "{app_g}");
    assert_eq!(app_g["status"], "approved");

    let (st_start, started) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{g1_id}/start-now"))
            .header(header::AUTHORIZATION, &approver_tok)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_start, StatusCode::OK, "{started}");
    assert_eq!(started["status"], "active");

    // 2. Armed grant -> trigger -> device-risk high revokes active grants.
    let (st_c2, g2) = send_json(
        &app,
        Request::post("/api/v1/elevation/grants")
            .header(header::AUTHORIZATION, &requester_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "scope_user": "S-1-5-21-1-1001",
                    "scope_device": { "kind": "device", "device_id": "dev-audit-1" },
                    "target": { "kind": "hash", "sha256": SAMPLE_HASH },
                    "justification": "Trigger and risk audit test"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_c2, StatusCode::CREATED, "{g2}");
    let g2_id = g2["id"].as_str().unwrap().to_owned();

    let (st_arm, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{g2_id}/arm"))
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "arm_window_secs": 7200 }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_arm, StatusCode::OK);

    let (st_trig, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/grants/{g2_id}/trigger"))
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "sha256": SAMPLE_HASH }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_trig, StatusCode::OK);

    let (st_risk, risk_report) = send_json(
        &app,
        Request::post("/api/v1/elevation/grants/device-risk")
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "device_id": "dev-audit-1", "risk": "high" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_risk, StatusCode::OK, "{risk_report}");
    assert_eq!(
        risk_report["revoked_grant_ids"].as_array().unwrap().len(),
        2
    );

    // 3. Session-admin self-approval, policy-disabled check, approve, extend, end, revoke.
    let mut pol = CompatPolicies::default();
    pol.session_admin.enabled = true;
    pol.ephemeral_admin.enabled = true;
    let (st_pol_on, _) = send_json(
        &app,
        Request::put("/api/v1/elevation/session-admin/policy")
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&pol).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_pol_on, StatusCode::OK);

    let (st_sa1, sa1) = send_json(
        &app,
        Request::post("/api/v1/elevation/session-admin")
            .header(header::AUTHORIZATION, &requester_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "user_sid": "S-1-5-21-1-1001",
                    "device_id": "dev-audit-2",
                    "duration_secs": 900,
                    "justification": "Pending session admin",
                    "approve_immediately": false
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa1, StatusCode::CREATED, "{sa1}");
    let sa1_id = sa1["id"].as_str().unwrap().to_owned();

    // Self-approval rejected with 403.
    let (st_sa_self, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa1_id}/approve"))
            .header(header::AUTHORIZATION, &requester_tok)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_self, StatusCode::FORBIDDEN);

    // Disabling session_admin blocks approval of the already-pending grant (403).
    pol.session_admin.enabled = false;
    let (st_pol_off, _) = send_json(
        &app,
        Request::put("/api/v1/elevation/session-admin/policy")
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&pol).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_pol_off, StatusCode::OK);

    let (st_sa_dis, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa1_id}/approve"))
            .header(header::AUTHORIZATION, &approver_tok)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_dis, StatusCode::FORBIDDEN);

    // Re-enable and complete approve -> extend -> end.
    pol.session_admin.enabled = true;
    let (st_pol_re, _) = send_json(
        &app,
        Request::put("/api/v1/elevation/session-admin/policy")
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_string(&pol).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_pol_re, StatusCode::OK);

    let (st_sa_app, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa1_id}/approve"))
            .header(header::AUTHORIZATION, &approver_tok)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_app, StatusCode::OK);

    let (st_sa_ext, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa1_id}/extend"))
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "additional_secs": 300 }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_ext, StatusCode::OK);

    let (st_sa_end, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa1_id}/end"))
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "is_self_end": false }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_end, StatusCode::OK);

    // Create second session-admin grant and revoke it.
    let (st_sa2, sa2) = send_json(
        &app,
        Request::post("/api/v1/elevation/session-admin")
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "user_sid": "S-1-5-21-1-1001",
                    "device_id": "dev-audit-3",
                    "duration_secs": 900,
                    "justification": "Revoke audit test",
                    "approve_immediately": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa2, StatusCode::CREATED, "{sa2}");
    let sa2_id = sa2["id"].as_str().unwrap().to_owned();

    let (st_sa_rev, _) = send_json(
        &app,
        Request::post(format!("/api/v1/elevation/session-admin/{sa2_id}/revoke"))
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "reason": "Revoking session admin" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sa_rev, StatusCode::OK);

    // 4. Ephemeral admin create + revoke.
    let (st_eph, eph) = send_json(
        &app,
        Request::post("/api/v1/elevation/session-admin/ephemeral")
            .header(header::AUTHORIZATION, &approver_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "requesting_user_sid": "S-1-5-21-1-1001",
                    "device_id": "dev-audit-4",
                    "target": { "kind": "hash", "sha256": SAMPLE_HASH },
                    "duration_secs": 900,
                    "justification": "Ephemeral revoke audit test"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_eph, StatusCode::CREATED, "{eph}");
    let eph_id = eph["id"].as_str().unwrap().to_owned();

    let (st_eph_rev, _) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/elevation/session-admin/ephemeral/{eph_id}/revoke"
        ))
        .header(header::AUTHORIZATION, &approver_tok)
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(st_eph_rev, StatusCode::OK);

    // 5. Verify every mutating handler wrote an admin_audit record.
    let actions: Vec<String> = state
        .audit
        .all_for_tenant(&tenant)
        .into_iter()
        .map(|e| e.action)
        .collect();
    for expected in [
        "elevation_grant.created",
        "elevation_grant.approved",
        "elevation_grant.started",
        "elevation_grant.armed",
        "elevation_grant.triggered",
        "elevation_grant.device_risk_changed",
        "session_admin_policy.updated",
        "session_admin.created",
        "session_admin.approved",
        "session_admin.extended",
        "session_admin.ended",
        "session_admin.revoked",
        "ephemeral_admin.created",
        "ephemeral_admin.revoked",
    ] {
        assert!(
            actions.iter().any(|a| a == expected),
            "missing audit record `{expected}` in {actions:?}"
        );
    }
}
