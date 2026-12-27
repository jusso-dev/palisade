//! Comprehensive unit tests for `palisade_policy::exceptions` (#125, #124, #122).

use palisade_core::path::VolumeMap;

use super::*;
use crate::context::EvaluationContext;
use crate::decision::{Decision, Outcome, TraceId};
use crate::evaluate::{Evaluator, Subject};
use crate::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use crate::mode::{Connectivity, DeviceState, SessionKind};
use crate::model::{Field, Mode, ObjectType, PolicyDocument, RuleId, RuleSetId, Timestamp};
use crate::scope::Weekday;

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse(iso).unwrap()
}

fn rule_id(n: u16) -> RuleId {
    format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
        .parse()
        .unwrap()
}

fn set_id(n: u16) -> RuleSetId {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d{n:04x}")
        .parse()
        .unwrap()
}

fn sample_facts() -> ObjectFacts {
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    signer.publisher = Some("Trusted Vendor".to_owned());
    ObjectFacts::new()
        .with(Field::HashSha256, "a".repeat(64))
        .with(Field::MetaFileVersion, "2.3.4.0")
        .with_path(PathFact::new(
            r"C:\Tools\builder.exe",
            &VolumeMap::default(),
        ))
        .with_signers(vec![signer])
}

fn sample_context() -> EvaluationContext {
    let mut ctx = EvaluationContext::new();
    ctx.device.hostname = Some("WKSTN-01".to_owned());
    ctx.device.groups = Some(vec!["GRP-DEV".to_owned()]);
    ctx.user.sid = Some("S-1-5-21-1-2-3-500".to_owned());
    ctx.user.account_name = Some("CORP\\alice".to_owned());
    ctx.user.groups = Some(vec!["S-1-5-32-544".to_owned()]);
    ctx.process.parent.path = Some(r"C:\IDE\studio.exe".to_owned());
    ctx.process.parent.file_name = Some("studio.exe".to_owned());
    ctx.process.parent.publisher = Some("IDE Vendor".to_owned());
    ctx
}

fn sample_record(
    id: &str,
    created: Timestamp,
    review: Timestamp,
    expires: Timestamp,
) -> ExceptionRecord {
    ExceptionRecord {
        id: id.to_owned(),
        kind: ExceptionKind::PathExclusion,
        object_ref: format!("obj-{id}"),
        scope_summary: "group:eng (12 endpoints)".to_owned(),
        affects_servers: false,
        justification: "Build toolchain compatibility".to_owned(),
        compensating_controls: vec!["EDR active".to_owned()],
        risk_before: RiskLevel::High,
        risk_after: RiskLevel::Medium,
        caveats: Some("Workstations only".to_owned()),
        owner: "alice@example.org".to_owned(),
        approved_by: vec!["sec-lead@example.org".to_owned()],
        approved_at: Some(created),
        created_at: created,
        expires_at: expires,
        next_review_at: review,
        ticket_ref: Some("CHG-1001".to_owned()),
        status: ExceptionStatus::Active,
        last_used_at: Some(created),
        lightweight: false,
    }
}

struct DummyRelaxation {
    kind: RelaxationKind,
    id: String,
    active: bool,
    detail: Option<String>,
}

impl Relaxation for DummyRelaxation {
    fn relaxation_kind(&self) -> RelaxationKind {
        self.kind
    }
    fn relaxation_id(&self) -> &str {
        &self.id
    }
    fn would_relax(&self, _subject: &Subject<'_>, _now: Timestamp) -> bool {
        self.active
    }
    fn relaxation_detail(&self) -> Option<String> {
        self.detail.clone()
    }
}

#[test]
fn blocklist_kinds_suppressed_relaxations_scopes_narrowing_and_screened_typestate() {
    for &k in RelaxationKind::ALL {
        assert!(!k.as_str().is_empty());
        assert_eq!(format!("{k}"), k.as_str());
    }
    let sr = SuppressedRelaxation::new(RelaxationKind::OtpSession, "s1").with_detail("audit");
    assert_eq!(sr.canonical_ref(), "otp_session/s1");
    assert_eq!(format!("{sr}"), "otp_session/s1");

    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subj = Subject {
        object_type: ObjectType::Executable,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };

    // ExemptionScope branches:
    assert!(!ExemptionScope::TenantWide.matches(&subj));
    assert!(
        !ExemptionScope::Targeted {
            endpoints: Vec::new(),
            device_groups: Vec::new(),
            users: Vec::new(),
        }
        .matches(&subj)
    );
    assert!(
        ExemptionScope::Targeted {
            endpoints: vec!["wkstn-01".to_owned()],
            device_groups: Vec::new(),
            users: Vec::new(),
        }
        .matches(&subj)
    );
    assert!(
        ExemptionScope::Targeted {
            endpoints: Vec::new(),
            device_groups: vec!["grp-dev".to_owned()],
            users: Vec::new(),
        }
        .matches(&subj)
    );
    assert!(
        ExemptionScope::Targeted {
            endpoints: Vec::new(),
            device_groups: Vec::new(),
            users: vec!["s-1-5-21-1-2-3-500".to_owned()],
        }
        .matches(&subj)
    );
    assert!(
        !ExemptionScope::Targeted {
            endpoints: vec!["other".to_owned()],
            device_groups: vec!["other-grp".to_owned()],
            users: vec!["S-1-5-21-9-9-9-9".to_owned()],
        }
        .matches(&subj)
    );

    // IdentityNarrowing branches:
    let empty_facts = ObjectFacts::new();
    let empty_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &empty_facts,
        variables: &vars,
        context: &ctx,
    };
    assert!(IdentityNarrowing::default().matches(&subj));
    let full_narrow = IdentityNarrowing {
        sha256: Some("A".repeat(64)),
        file_version: Some("2.3.4.0".to_owned()),
        path_prefix: Some(r"c:\tools\".to_owned()),
    };
    assert!(full_narrow.matches(&subj));
    assert!(!full_narrow.matches(&empty_subj));
    assert!(
        !IdentityNarrowing {
            sha256: Some("b".repeat(64)),
            ..IdentityNarrowing::default()
        }
        .matches(&subj)
    );
    assert!(
        !IdentityNarrowing {
            file_version: Some("9.9.9.9".to_owned()),
            ..IdentityNarrowing::default()
        }
        .matches(&subj)
    );
    assert!(
        !IdentityNarrowing {
            file_version: Some("2.3.4.0".to_owned()),
            ..IdentityNarrowing::default()
        }
        .matches(&empty_subj)
    );
    assert!(
        !IdentityNarrowing {
            path_prefix: Some(r"C:\Windows\".to_owned()),
            ..IdentityNarrowing::default()
        }
        .matches(&subj)
    );
    assert!(
        !IdentityNarrowing {
            path_prefix: Some(r"C:\Tools\".to_owned()),
            ..IdentityNarrowing::default()
        }
        .matches(&empty_subj)
    );

    // BlocklistExemptionError Display for all variants:
    for err in [
        BlocklistExemptionError::EmptyId,
        BlocklistExemptionError::MissingRegisterId,
        BlocklistExemptionError::MissingJustification,
        BlocklistExemptionError::TenantWideScopeForbidden,
        BlocklistExemptionError::EmptyScope,
        BlocklistExemptionError::InvalidTwoPersonApproval,
        BlocklistExemptionError::ExpiryNotAfterApproval,
        BlocklistExemptionError::ExpiryExceeds365Days,
        BlocklistExemptionError::InvalidSha256Narrowing,
        BlocklistExemptionError::InvalidPathPrefixNarrowing,
    ] {
        assert!(!format!("{err}").is_empty());
    }

    // BlocklistExemption validation & matches_mandatory branches:
    let t0 = ts("2026-01-01T00:00:00Z");
    let valid_blx = BlocklistExemption {
        id: "blx-1".to_owned(),
        entry_ref: BlocklistEntryRef {
            rule_set_id: set_id(1),
            rule_id: rule_id(1),
        },
        scope: ExemptionScope::Targeted {
            endpoints: vec!["WKSTN-01".to_owned()],
            device_groups: Vec::new(),
            users: Vec::new(),
        },
        identity_narrowing: Some(full_narrow),
        register_id: "reg-blx-1".to_owned(),
        justification: "Legacy diagnostics dependency".to_owned(),
        approval: TwoPersonApproval {
            first_approver: "alice".to_owned(),
            second_approver: "bob".to_owned(),
            approved_at: t0,
        },
        created_at: t0,
        expires_at: t0.plus_days(90).unwrap(),
    };
    assert!(valid_blx.validate().is_ok());
    assert!(valid_blx.matches_mandatory(set_id(1), rule_id(1), &subj, t0.plus_days(1).unwrap()));
    // Before approval, expired, wrong set, wrong rule, wrong scope, wrong narrowing:
    assert!(!valid_blx.matches_mandatory(set_id(1), rule_id(1), &subj, Timestamp(t0.0 - 1)));
    assert!(!valid_blx.matches_mandatory(set_id(1), rule_id(1), &subj, t0.plus_days(90).unwrap()));
    assert!(!valid_blx.matches_mandatory(set_id(2), rule_id(1), &subj, t0.plus_days(1).unwrap()));
    assert!(!valid_blx.matches_mandatory(set_id(1), rule_id(2), &subj, t0.plus_days(1).unwrap()));
    assert!(!valid_blx.matches_mandatory(
        set_id(1),
        rule_id(1),
        &empty_subj,
        t0.plus_days(1).unwrap()
    ));

    let mut bad = valid_blx.clone();
    bad.id = "  ".to_owned();
    assert_eq!(bad.validate(), Err(BlocklistExemptionError::EmptyId));
    assert!(!bad.matches_mandatory(set_id(1), rule_id(1), &subj, t0.plus_days(1).unwrap()));

    let mut bad = valid_blx.clone();
    bad.register_id.clear();
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::MissingRegisterId)
    );

    let mut bad = valid_blx.clone();
    bad.justification.clear();
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::MissingJustification)
    );

    let mut bad = valid_blx.clone();
    bad.scope = ExemptionScope::TenantWide;
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::TenantWideScopeForbidden)
    );

    let mut bad = valid_blx.clone();
    bad.scope = ExemptionScope::Targeted {
        endpoints: vec![" ".to_owned()],
        device_groups: Vec::new(),
        users: Vec::new(),
    };
    assert_eq!(bad.validate(), Err(BlocklistExemptionError::EmptyScope));

    let mut bad = valid_blx.clone();
    bad.approval.second_approver = "ALICE".to_owned();
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::InvalidTwoPersonApproval)
    );

    let mut bad = valid_blx.clone();
    bad.expires_at = t0;
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::ExpiryNotAfterApproval)
    );

    let mut bad = valid_blx.clone();
    bad.expires_at = t0.plus_days(366).unwrap();
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::ExpiryExceeds365Days)
    );

    let mut bad = valid_blx.clone();
    bad.identity_narrowing = Some(IdentityNarrowing {
        sha256: Some("xyz".to_owned()),
        ..IdentityNarrowing::default()
    });
    assert_eq!(
        bad.validate(),
        Err(BlocklistExemptionError::InvalidSha256Narrowing)
    );

    // ScreenedDecision typestate transitions (both mandatory-blocked and non-mandatory):
    let doc = PolicyDocument::from_json(
        &serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7001-9f21-000000000001",
                "name": "P",
                "revision": 1,
                "mode": "enforce",
                "rule_sets": [set_id(1).to_string()]
            },
            "rule_sets": [{
                "id": set_id(1).to_string(),
                "name": "BL",
                "kind": "blocklist",
                "mandatory": true,
                "rules": [{
                    "id": rule_id(1).to_string(),
                    "name": "Deny bad",
                    "object_types": ["executable"],
                    "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                    "action": {"type": "deny"}
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let mand_decision = Decision::from_rule(
        &doc.policy,
        &doc.rule_sets[0],
        &doc.rule_sets[0].rules[0],
        TraceId([9; 16]),
    )
    .unwrap();

    // Unscreened -> BlocklistScreened without exemption:
    let mut blocked =
        ScreenedDecision::unscreened(mand_decision.clone()).screen_blocklist(&subj, &[], None);
    assert!(blocked.is_blocklist_denied());
    assert!(blocked.blocked_by().is_some());
    assert!(blocked.applied_exemption().is_none());

    let inactive_rel = DummyRelaxation {
        kind: RelaxationKind::OwnerTrust,
        id: "own-0".to_owned(),
        active: false,
        detail: None,
    };
    let active_rel = DummyRelaxation {
        kind: RelaxationKind::OtpSession,
        id: "otp-1".to_owned(),
        active: true,
        detail: Some("audit".to_owned()),
    };
    assert_eq!(
        blocked.apply_relaxation(&inactive_rel, &subj, t0),
        RelaxationOutcome::NotApplicable
    );
    assert_eq!(
        blocked.apply_relaxation(&active_rel, &subj, t0),
        RelaxationOutcome::SuppressedByBlocklist
    );
    // Dedup on second call:
    assert_eq!(
        blocked.apply_relaxation(&active_rel, &subj, t0),
        RelaxationOutcome::SuppressedByBlocklist
    );
    blocked.record_suppressed(SuppressedRelaxation::new(
        RelaxationKind::DeveloperExemption,
        "dev-1",
    ));
    blocked.record_suppressed(SuppressedRelaxation::new(
        RelaxationKind::DeveloperExemption,
        "dev-1",
    ));
    assert_eq!(blocked.suppressed_relaxations().len(), 2);
    let (dec, sup) = blocked.into_parts();
    assert_eq!(dec.outcome(), Outcome::Blocked);
    assert_eq!(sup.len(), 2);

    // Unscreened -> BlocklistScreened WITH valid exemption:
    let mut exempted = ScreenedDecision::unscreened(mand_decision).screen_blocklist(
        &subj,
        &[valid_blx],
        Some(t0.plus_days(1).unwrap()),
    );
    assert!(!exempted.is_blocklist_denied());
    assert_eq!(exempted.applied_exemption(), Some("blx-1"));
    assert_eq!(
        exempted.apply_relaxation(&active_rel, &subj, t0),
        RelaxationOutcome::Applied
    );
    assert_eq!(
        exempted.apply_relaxation(&active_rel, &subj, t0),
        RelaxationOutcome::Applied
    );
    assert_eq!(exempted.applied_relaxations().len(), 1);
    exempted.record_suppressed(SuppressedRelaxation::new(
        RelaxationKind::ApprovalGrant,
        "ignored",
    ));
    assert!(exempted.suppressed_relaxations().is_empty());

    // Non-mandatory decision -> never marked blocklist_denied:
    let implicit = Decision::implicit_deny(TraceId([3; 16]));
    let non_mand = ScreenedDecision::unscreened(implicit).screen_blocklist(&subj, &[], Some(t0));
    assert!(!non_mand.is_blocklist_denied());

    // Disabled device returns None from evaluate_screened:
    let validated = doc.validate().unwrap();
    let eval = Evaluator::new(&validated).unwrap();
    let disabled_state = DeviceState {
        mode: Mode::Disabled,
        connectivity: Connectivity::Connected,
        session: Some(SessionKind::Audit),
        lockdown: false,
    };
    assert!(
        eval.evaluate_screened(&subj, &disabled_state, TraceId([1; 16]), &[], Some(t0))
            .is_none()
    );
}

#[test]
fn exclusions_all_validation_matching_and_display_paths() {
    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subj = Subject {
        object_type: ObjectType::Executable,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };
    let empty_facts = ObjectFacts::new();
    let empty_ctx = EvaluationContext::new();
    let empty_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &empty_facts,
        variables: &vars,
        context: &empty_ctx,
    };
    let t0 = ts("2026-06-01T10:00:00Z"); // Monday

    // ExclusionError Display for all 10 variants:
    for err in [
        ExclusionError::EmptyId,
        ExclusionError::InvalidProcessExclusion("msg"),
        ExclusionError::NameOnlyForbiddenInStrictMode,
        ExclusionError::InvalidPathExclusion("msg"),
        ExclusionError::CriticalApprovalRequired,
        ExclusionError::InvalidSchedule("msg".to_owned()),
        ExclusionError::InvalidPolicySuspension("msg"),
        ExclusionError::ForbiddenKillSwitchModule("blocklists".to_owned()),
        ExclusionError::InvalidKillSwitchDuration,
        ExclusionError::KillSwitchApproverRequired,
    ] {
        assert!(!format!("{err}").is_empty());
    }

    // RelaxationScope matching:
    assert!(RelaxationScope::default().matches(&subj));
    assert!(
        RelaxationScope {
            endpoints: vec!["WKSTN-01".to_owned()],
            ..RelaxationScope::default()
        }
        .matches(&subj)
    );
    assert!(
        RelaxationScope {
            device_groups: vec!["GRP-DEV".to_owned()],
            ..RelaxationScope::default()
        }
        .matches(&subj)
    );
    assert!(
        RelaxationScope {
            users: vec!["S-1-5-21-1-2-3-500".to_owned()],
            ..RelaxationScope::default()
        }
        .matches(&subj)
    );
    assert!(
        !RelaxationScope {
            endpoints: vec!["OTHER".to_owned()],
            ..RelaxationScope::default()
        }
        .matches(&subj)
    );

    // ProcessExclusion:
    let mut proc_ex = ProcessExclusion {
        id: "pe-1".to_owned(),
        process: ProcessMatcher::PathAndSigner {
            path: r"C:\Tools\*".to_owned(),
            publisher: "Trusted Vendor".to_owned(),
        },
        file_path: Some(r"C:\Tools\*.exe".to_owned()),
        types: [ProcessExclusionType::ExecuteChildren]
            .into_iter()
            .collect(),
        scope: RelaxationScope::default(),
        expires_at: Some(Timestamp(t0.0 + 3600)),
    };
    assert!(proc_ex.validate(true).unwrap().is_empty());
    assert!(!proc_ex.suppresses_blocked_events());
    assert_eq!(proc_ex.relaxation_kind(), RelaxationKind::ProcessExclusion);
    assert_eq!(proc_ex.relaxation_id(), "pe-1");
    assert_eq!(proc_ex.exception_kind(), ExceptionKind::ProcessExclusion);
    assert_eq!(proc_ex.risk_rating(), RiskLevel::High);
    assert!(proc_ex.would_relax(&subj, t0));
    assert!(!proc_ex.would_relax(&subj, Timestamp(t0.0 + 3600))); // expired
    assert!(!proc_ex.would_relax(&empty_subj, t0)); // missing facts

    // Non-matching file_path & scope:
    proc_ex.file_path = Some(r"C:\Windows\*.exe".to_owned());
    assert!(!proc_ex.would_relax(&subj, t0));
    proc_ex.file_path = None;
    proc_ex.scope.endpoints = vec!["OTHER".to_owned()];
    assert!(!proc_ex.would_relax(&subj, t0));
    proc_ex.scope.endpoints.clear();

    // Parent publisher fallback & PathOnly & NameOnly:
    let parent_only_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &empty_facts,
        variables: &vars,
        context: &ctx,
    };
    assert!(
        ProcessMatcher::PathAndSigner {
            path: r"C:\IDE\*".to_owned(),
            publisher: "IDE Vendor".to_owned(),
        }
        .matches(&parent_only_subj)
    );
    assert!(ProcessMatcher::PathOnly(r"C:\Tools\*".to_owned()).matches(&subj));
    assert!(ProcessMatcher::NameOnly("BUILDER.EXE".to_owned()).matches(&subj));
    assert!(ProcessMatcher::NameOnly("studio.exe".to_owned()).matches(&parent_only_subj));

    // Risk ratings across types:
    proc_ex.types = [ProcessExclusionType::InstallTagging].into_iter().collect();
    assert_eq!(proc_ex.risk_rating(), RiskLevel::Medium);
    proc_ex.types = [ProcessExclusionType::Telemetry].into_iter().collect();
    assert_eq!(proc_ex.risk_rating(), RiskLevel::Low);

    // Validation errors on ProcessExclusion:
    let mut bad = proc_ex.clone();
    bad.id.clear();
    assert_eq!(bad.validate(true), Err(ExclusionError::EmptyId));
    let mut bad = proc_ex.clone();
    bad.types.clear();
    assert!(matches!(
        bad.validate(true),
        Err(ExclusionError::InvalidProcessExclusion(_))
    ));
    let mut bad = proc_ex.clone();
    bad.process = ProcessMatcher::PathAndSigner {
        path: String::new(),
        publisher: "X".to_owned(),
    };
    assert!(matches!(
        bad.validate(true),
        Err(ExclusionError::InvalidProcessExclusion(_))
    ));
    let mut bad = proc_ex.clone();
    bad.process = ProcessMatcher::PathOnly(String::new());
    assert!(matches!(
        bad.validate(true),
        Err(ExclusionError::InvalidProcessExclusion(_))
    ));
    bad.process = ProcessMatcher::PathOnly(r"C:\Tools\a.exe".to_owned());
    assert_eq!(
        bad.validate(true).unwrap(),
        vec!["path_only_process_exclusion_without_signer"]
    );
    bad.process = ProcessMatcher::NameOnly(String::new());
    assert!(matches!(
        bad.validate(false),
        Err(ExclusionError::InvalidProcessExclusion(_))
    ));
    bad.process = ProcessMatcher::NameOnly("builder.exe".to_owned());
    assert_eq!(bad.risk_rating(), RiskLevel::High);
    assert_eq!(
        bad.validate(true),
        Err(ExclusionError::NameOnlyForbiddenInStrictMode)
    );
    assert_eq!(
        bad.validate(false).unwrap(),
        vec!["name_only_process_exclusion_high_risk"]
    );

    // PathExclusion flags, validation, and Relaxation:
    for (flag, expected) in [
        (PathExclusionFlag::SkipTelemetry, RiskLevel::Low),
        (PathExclusionFlag::SkipOriginTagging, RiskLevel::Medium),
        (PathExclusionFlag::SkipChangeControl, RiskLevel::Medium),
        (PathExclusionFlag::SkipExecuteEvaluation, RiskLevel::High),
        (PathExclusionFlag::SkipScriptControl, RiskLevel::High),
        (PathExclusionFlag::SkipDllControl, RiskLevel::High),
        (PathExclusionFlag::DetachVolume, RiskLevel::Critical),
    ] {
        assert_eq!(flag.risk_rating(), expected);
    }

    let mut path_ex = PathExclusion {
        id: "px-1".to_owned(),
        path: r"C:\Tools\*".to_owned(),
        flags: [PathExclusionFlag::SkipExecuteEvaluation]
            .into_iter()
            .collect(),
        user_writable: true,
        critical_risk_acknowledged: false,
        critical_approver: None,
        scope: RelaxationScope::default(),
        expires_at: Some(Timestamp(t0.0 + 3600)),
    };
    assert_eq!(path_ex.effective_risk(), RiskLevel::Critical);
    assert_eq!(path_ex.risk_rating(), RiskLevel::Critical);
    assert_eq!(path_ex.exception_kind(), ExceptionKind::PathExclusion);
    assert_eq!(path_ex.relaxation_kind(), RelaxationKind::PathExclusion);
    assert_eq!(path_ex.relaxation_id(), "px-1");
    assert_eq!(
        path_ex.validate(),
        Err(ExclusionError::CriticalApprovalRequired)
    );
    assert!(!path_ex.would_relax(&subj, t0)); // fails closed when invalid!

    path_ex.critical_risk_acknowledged = true;
    assert_eq!(
        path_ex.validate(),
        Err(ExclusionError::CriticalApprovalRequired)
    );
    path_ex.critical_approver = Some("ciso@example.org".to_owned());
    assert!(path_ex.validate().is_ok());
    assert!(path_ex.would_relax(&subj, t0));
    assert!(!path_ex.would_relax(&subj, Timestamp(t0.0 + 3600)));
    assert!(!path_ex.would_relax(&empty_subj, t0));
    path_ex.scope.endpoints = vec!["OTHER".to_owned()];
    assert!(!path_ex.would_relax(&subj, t0));

    let mut bad_px = path_ex.clone();
    bad_px.id.clear();
    assert_eq!(bad_px.validate(), Err(ExclusionError::EmptyId));
    let mut bad_px = path_ex.clone();
    bad_px.path.clear();
    assert!(matches!(
        bad_px.validate(),
        Err(ExclusionError::InvalidPathExclusion(_))
    ));
    let mut bad_px = path_ex;
    bad_px.flags.clear();
    bad_px.user_writable = false;
    assert_eq!(bad_px.effective_risk(), RiskLevel::Low);
    assert!(matches!(
        bad_px.validate(),
        Err(ExclusionError::InvalidPathExclusion(_))
    ));

    // TimedAllow validation, DST, Relaxation:
    assert!(
        WeeklySlot {
            weekday: Weekday::Mon,
            start_minute: 60,
            end_minute: 120
        }
        .is_valid()
    );
    assert!(
        !WeeklySlot {
            weekday: Weekday::Mon,
            start_minute: 120,
            end_minute: 120
        }
        .is_valid()
    );
    assert!(
        !WeeklySlot {
            weekday: Weekday::Mon,
            start_minute: 0,
            end_minute: 1441
        }
        .is_valid()
    );

    let ta = TimedAllow {
        id: "ta-1".to_owned(),
        allow_rule_id: rule_id(1),
        active_schedule: vec![WeeklySlot {
            weekday: Weekday::Mon,
            start_minute: 9 * 60,
            end_minute: 17 * 60,
        }],
        timezone: "America/New_York".to_owned(),
        valid_from: Some(ts("2026-01-01T00:00:00Z")),
        valid_until: Some(ts("2026-12-31T23:59:59Z")),
        scope: RelaxationScope::default(),
    };
    assert_eq!(ta.relaxation_kind(), RelaxationKind::TimedAllow);
    assert_eq!(ta.relaxation_id(), "ta-1");
    assert_eq!(ta.exception_kind(), ExceptionKind::TimedAllow);
    assert_eq!(ta.risk_rating(), RiskLevel::Medium);
    assert!(!ta.is_active_at(ts("2025-12-31T15:00:00Z")).unwrap()); // before valid_from
    assert!(!ta.is_active_at(ts("2026-03-09T12:59:00Z")).unwrap()); // 08:59 EDT
    assert!(ta.is_active_at(ts("2026-03-09T13:00:00Z")).unwrap()); // 09:00 EDT
    assert!(ta.would_relax(&subj, ts("2026-03-09T13:00:00Z")));
    assert!(!ta.is_active_at(ts("2026-03-09T21:00:00Z")).unwrap()); // 17:00 EDT
    assert!(!ta.is_active_at(ts("2027-01-04T15:00:00Z")).unwrap()); // after valid_until

    let mut bad_ta = ta.clone();
    bad_ta.id.clear();
    assert_eq!(bad_ta.validate().unwrap_err(), ExclusionError::EmptyId);
    let mut bad_ta = ta.clone();
    bad_ta.active_schedule.clear();
    assert!(matches!(
        bad_ta.validate(),
        Err(ExclusionError::InvalidSchedule(_))
    ));
    let mut bad_ta = ta.clone();
    bad_ta.valid_until = bad_ta.valid_from;
    assert!(matches!(
        bad_ta.validate(),
        Err(ExclusionError::InvalidSchedule(_))
    ));
    let mut bad_ta = ta;
    bad_ta.timezone = "Mars/Olympus".to_owned();
    assert!(matches!(
        bad_ta.validate(),
        Err(ExclusionError::InvalidSchedule(_))
    ));
    assert!(!bad_ta.would_relax(&subj, t0));

    // PolicySuspension:
    let mut susp = PolicySuspension::new(
        "susp-1",
        vec!["S-1-5-21-1-2-3-500".to_owned()],
        MAX_POLICY_SUSPENSION_SECS,
        true,
    );
    assert!(susp.validate().is_ok());
    assert_eq!(susp.relaxation_kind(), RelaxationKind::PolicySuspension);
    assert_eq!(susp.relaxation_id(), "susp-1");
    assert_eq!(susp.exception_kind(), ExceptionKind::PolicySuspension);
    assert_eq!(susp.risk_rating(), RiskLevel::High);
    // Unactivated (active_until == None) must fail closed.
    assert!(!susp.would_relax(&subj, t0));
    susp.active_until = Some(Timestamp(t0.0 + 60));
    assert!(susp.would_relax(&subj, t0));
    assert!(!susp.would_relax(&subj, Timestamp(t0.0 + 60)));
    // Group SID match requires active_until too:
    susp.principals = vec!["S-1-5-32-544".to_owned()];
    assert!(susp.would_relax(&subj, t0));
    assert!(!susp.would_relax(&empty_subj, t0));
    susp.active_until = None;
    assert!(!susp.would_relax(&subj, t0));

    let mut bad_s = susp.clone();
    bad_s.id.clear();
    assert_eq!(bad_s.validate(), Err(ExclusionError::EmptyId));
    let mut bad_s = susp.clone();
    bad_s.principals.clear();
    assert!(matches!(
        bad_s.validate(),
        Err(ExclusionError::InvalidPolicySuspension(_))
    ));
    let mut bad_s = susp.clone();
    bad_s.max_duration_secs = MAX_POLICY_SUSPENSION_SECS + 1;
    assert!(matches!(
        bad_s.validate(),
        Err(ExclusionError::InvalidPolicySuspension(_))
    ));
    let mut bad_s = susp;
    bad_s.excluded_modules.remove(&ProtectedModule::Blocklists);
    assert!(matches!(
        bad_s.validate(),
        Err(ExclusionError::InvalidPolicySuspension(_))
    ));
    assert!(!bad_s.would_relax(&subj, t0));

    // ModuleKillSwitch:
    for (name, expected) in [
        ("script_control", KillSwitchModule::ScriptControl),
        ("dll_control", KillSwitchModule::DllControl),
        ("amsi", KillSwitchModule::Amsi),
        ("owner_trust", KillSwitchModule::OwnerTrust),
        ("agentic_policy", KillSwitchModule::AgenticPolicy),
        ("containment", KillSwitchModule::Containment),
        ("notifications", KillSwitchModule::Notifications),
    ] {
        assert_eq!(KillSwitchModule::parse(name).unwrap(), expected);
        assert_eq!(expected.as_str(), name);
    }
    for forbidden in [
        "blocklists",
        "tamper_protection",
        "telemetry",
        "decision_telemetry",
    ] {
        assert!(matches!(
            KillSwitchModule::parse(forbidden),
            Err(ExclusionError::ForbiddenKillSwitchModule(_))
        ));
    }

    let mut ks = ModuleKillSwitch {
        id: "ks-1".to_owned(),
        module: KillSwitchModule::Amsi,
        scope: RelaxationScope::default(),
        started_at: t0,
        expires_at: Timestamp(t0.0 + MAX_KILL_SWITCH_SECS),
        critical_approver: "ciso".to_owned(),
    };
    assert!(ks.validate().is_ok());
    assert!(ks.is_active_at(Timestamp(t0.0 + 100)));
    assert!(!ks.is_active_at(Timestamp(t0.0 + MAX_KILL_SWITCH_SECS)));
    assert_eq!(ks.relaxation_kind(), RelaxationKind::ModuleKillSwitch);
    assert_eq!(ks.relaxation_id(), "ks-1");
    assert_eq!(ks.relaxation_detail().as_deref(), Some("amsi"));
    assert_eq!(ks.exception_kind(), ExceptionKind::ModuleKillSwitch);
    assert_eq!(ks.risk_rating(), RiskLevel::Critical);
    assert!(ks.would_relax(&subj, Timestamp(t0.0 + 100)));

    let mut bad_ks = ks.clone();
    bad_ks.id.clear();
    assert_eq!(bad_ks.validate(), Err(ExclusionError::EmptyId));
    let mut bad_ks = ks.clone();
    bad_ks.critical_approver.clear();
    assert_eq!(
        bad_ks.validate(),
        Err(ExclusionError::KillSwitchApproverRequired)
    );
    ks.expires_at = Timestamp(t0.0 + MAX_KILL_SWITCH_SECS + 1);
    assert_eq!(
        ks.validate(),
        Err(ExclusionError::InvalidKillSwitchDuration)
    );
}

#[test]
fn register_validation_lifecycle_queries_and_csv_json_edge_cases() {
    // RiskLevel, ExceptionKind, ExceptionStatus, RegisterError helpers & Display:
    for (s, expected) in [
        ("low", Some(RiskLevel::Low)),
        ("medium", Some(RiskLevel::Medium)),
        ("high", Some(RiskLevel::High)),
        ("critical", Some(RiskLevel::Critical)),
        ("extreme", Some(RiskLevel::Critical)),
        ("nope", None),
    ] {
        assert_eq!(RiskLevel::parse(s), expected);
    }
    assert!(!RiskLevel::Low.requires_approval());
    assert!(RiskLevel::Medium.requires_approval());
    assert_eq!(format!("{}", RiskLevel::High), "high");

    for &kind in ExceptionKind::ALL {
        assert_eq!(ExceptionKind::parse(kind.as_str()), Some(kind));
        assert_eq!(format!("{kind}"), kind.as_str());
        assert!(!kind.relaxation_kind().as_str().is_empty());
    }
    assert_eq!(ExceptionKind::parse("unknown"), None);

    for (s, expected) in [
        ("active", Some(ExceptionStatus::Active)),
        ("expiring", Some(ExceptionStatus::Expiring)),
        ("expired", Some(ExceptionStatus::Expired)),
        ("revoked", Some(ExceptionStatus::Revoked)),
        ("pending_approval", Some(ExceptionStatus::PendingApproval)),
        ("bad", None),
    ] {
        assert_eq!(ExceptionStatus::parse(s), expected);
    }

    for err in [
        RegisterError::EmptyId,
        RegisterError::EmptyObjectRef,
        RegisterError::MissingJustification,
        RegisterError::EmptyOwner,
        RegisterError::ExpiryNotAfterCreation,
        RegisterError::ExpiryExceeds365Days,
        RegisterError::ReviewNotAfterBase,
        RegisterError::ReviewDateExceeds365Days,
        RegisterError::ApprovalRequired,
        RegisterError::TwoPersonApprovalRequired,
        RegisterError::NotFound("x".to_owned()),
        RegisterError::Json("bad".to_owned()),
    ] {
        assert!(!format!("{err}").is_empty());
    }

    let t0 = ts("2026-01-01T00:00:00Z");
    let base = sample_record(
        "exc-1",
        t0,
        t0.plus_days(180).unwrap(),
        t0.plus_days(365).unwrap(),
    );

    // Every validation error branch:
    let mut bad = base.clone();
    bad.id.clear();
    assert_eq!(bad.validate(), Err(RegisterError::EmptyId));
    let mut bad = base.clone();
    bad.object_ref.clear();
    assert_eq!(bad.validate(), Err(RegisterError::EmptyObjectRef));
    let mut bad = base.clone();
    bad.justification.clear();
    assert_eq!(bad.validate(), Err(RegisterError::MissingJustification));
    let mut bad = base.clone();
    bad.owner.clear();
    assert_eq!(bad.validate(), Err(RegisterError::EmptyOwner));
    let mut bad = base.clone();
    bad.expires_at = t0;
    assert_eq!(bad.validate(), Err(RegisterError::ExpiryNotAfterCreation));
    let mut bad = base.clone();
    bad.expires_at = t0.plus_days(366).unwrap();
    assert_eq!(bad.validate(), Err(RegisterError::ExpiryExceeds365Days));
    let mut bad = base.clone();
    bad.next_review_at = t0;
    assert_eq!(bad.validate(), Err(RegisterError::ReviewNotAfterBase));
    let mut bad = base.clone();
    bad.next_review_at = t0.plus_days(400).unwrap();
    assert_eq!(bad.validate(), Err(RegisterError::ReviewDateExceeds365Days));
    let mut bad = base.clone();
    bad.approved_by.clear();
    assert_eq!(bad.validate(), Err(RegisterError::ApprovalRequired));

    // BlocklistExemption register entry requires critical + 2 distinct approvers:
    let mut blx_rec = base.clone();
    blx_rec.kind = ExceptionKind::BlocklistExemption;
    assert_eq!(
        blx_rec.validate(),
        Err(RegisterError::TwoPersonApprovalRequired)
    );
    blx_rec.risk_before = RiskLevel::Critical;
    blx_rec.approved_by = vec!["alice".to_owned(), "ALICE".to_owned()];
    assert_eq!(
        blx_rec.validate(),
        Err(RegisterError::TwoPersonApprovalRequired)
    );
    blx_rec.approved_by = vec!["alice".to_owned(), "bob".to_owned()];
    assert!(blx_rec.validate().is_ok());

    // Effective status & reminder buckets (T-30, T-7, T-1, Expired, Revoked, Pending):
    assert_eq!(base.effective_status(t0), ExceptionStatus::Active);
    assert_eq!(base.reminder_bucket(t0), None);
    assert_eq!(
        base.reminder_bucket(t0.plus_days(155).unwrap()),
        Some(ReminderThreshold::ThirtyDays)
    );
    assert_eq!(
        base.effective_status(t0.plus_days(155).unwrap()),
        ExceptionStatus::Expiring
    );
    assert_eq!(
        base.reminder_bucket(t0.plus_days(175).unwrap()),
        Some(ReminderThreshold::SevenDays)
    );
    assert_eq!(
        base.reminder_bucket(t0.plus_days(179).unwrap()),
        Some(ReminderThreshold::OneDay)
    );
    assert_eq!(
        base.effective_status(t0.plus_days(365).unwrap()),
        ExceptionStatus::Expired
    );
    assert_eq!(base.reminder_bucket(t0.plus_days(365).unwrap()), None);

    let mut revoked_rec = base.clone();
    revoked_rec.status = ExceptionStatus::Revoked;
    assert_eq!(revoked_rec.effective_status(t0), ExceptionStatus::Revoked);
    assert_eq!(revoked_rec.reminder_bucket(t0), None);
    let mut pending_rec = base.clone();
    pending_rec.status = ExceptionStatus::PendingApproval;
    assert_eq!(
        pending_rec.effective_status(t0),
        ExceptionStatus::PendingApproval
    );
    let mut expired_rec = base.clone();
    expired_rec.status = ExceptionStatus::Expired;
    assert_eq!(expired_rec.effective_status(t0), ExceptionStatus::Expired);

    // Register mutations, queries, renew, revoke, counts:
    let mut reg = ExceptionRegister::new();
    assert!(reg.is_empty());
    let mut r1 = base;
    r1.affects_servers = true;
    r1.justification = "Allow ERP, \"quoted\" tool".to_owned();
    let mut r2 = sample_record(
        "exc-2",
        t0,
        t0.plus_days(10).unwrap(),
        t0.plus_days(20).unwrap(),
    );
    r2.compensating_controls.clear();
    r2.last_used_at = None;
    reg.insert(r1).unwrap();
    reg.insert(r2).unwrap();
    assert_eq!(reg.len(), 2);
    assert_eq!(reg.iter().count(), 2);
    assert_eq!(reg.active_at(t0.plus_days(5).unwrap()).len(), 2);
    assert_eq!(reg.active_at(t0.plus_days(25).unwrap()).len(), 1);
    assert_eq!(reg.review_due(t0, 15).len(), 1);
    assert_eq!(reg.stale_unused(t0.plus_days(15).unwrap(), 10).len(), 2);
    assert_eq!(reg.without_compensating_controls().len(), 1);
    assert_eq!(reg.affecting_servers().len(), 1);
    assert_eq!(
        reg.counts_by_kind_and_risk()
            .get(&(ExceptionKind::PathExclusion, RiskLevel::Medium)),
        Some(&2)
    );

    // Renew & revoke (valid + error paths):
    let t_renew = t0.plus_days(30).unwrap();
    reg.renew(
        "exc-1",
        t_renew.plus_days(180).unwrap(),
        t_renew.plus_days(300).unwrap(),
        "new-approver@example.org",
        t_renew,
    )
    .unwrap();
    assert!(matches!(
        reg.renew(
            "missing",
            t_renew.plus_days(10).unwrap(),
            t_renew.plus_days(10).unwrap(),
            "x",
            t_renew
        ),
        Err(RegisterError::NotFound(_))
    ));
    reg.revoke("exc-2").unwrap();
    assert_eq!(reg.get("exc-2").unwrap().status, ExceptionStatus::Revoked);
    assert!(matches!(
        reg.revoke("missing"),
        Err(RegisterError::NotFound(_))
    ));

    // JSON export & import (valid + malformed + per-row invalid):
    let json = reg.export_json().unwrap();
    let mut reg_json = ExceptionRegister::new();
    let jrep = reg_json.import_json(&json).unwrap();
    assert_eq!((jrep.accepted, jrep.rejected), (2, 0));
    assert_eq!(reg_json, reg);

    assert!(matches!(
        reg_json.import_json("not json"),
        Err(RegisterError::Json(_))
    ));
    let mixed_json = serde_json::json!([
        {"not": "a record"},
        {
            "id": "",
            "kind": "path_exclusion",
            "object_ref": "o",
            "scope_summary": "s",
            "justification": "j",
            "risk_before": "low",
            "risk_after": "low",
            "owner": "o",
            "created_at": t0,
            "expires_at": t0.plus_days(10).unwrap(),
            "next_review_at": t0.plus_days(10).unwrap(),
            "status": "active"
        }
    ]);
    let mixed_rep = reg_json.import_json(&mixed_json.to_string()).unwrap();
    assert_eq!((mixed_rep.accepted, mixed_rep.rejected), (0, 2));

    // CSV export & import (including CRLF, no-header, blank lines, bad columns/fields):
    let csv = reg.export_csv();
    let crlf_csv = csv.replace('\n', "\r\n");
    let mut reg_csv = ExceptionRegister::new();
    let crep = reg_csv.import_csv(&crlf_csv);
    assert_eq!((crep.accepted, crep.rejected), (2, 0));
    assert_eq!(reg_csv, reg);

    // Headerless CSV + blank line + malformed rows:
    let first_data_row = csv.lines().nth(1).unwrap();
    let bad_csv = format!(
        "{first_data_row}\n\nshort,row\n\
        bad-kind,nope,o,s,false,j,,low,low,,own,,1767225600,1767225600,1767312000,1767312000,,active,,false\n\
        bad-bool,path_exclusion,o,s,maybe,j,,low,low,,own,,,1767225600,1767312000,1767312000,,active,,false\n\
        bad-ts,path_exclusion,o,s,false,j,,low,low,,own,,,notanint,1767312000,1767312000,,active,,false\n\
        bad-opt-ts,path_exclusion,o,s,false,j,,low,low,,own,,bad,1767225600,1767312000,1767312000,,active,,false\n\
        bad-risk,path_exclusion,o,s,false,j,,bogus,low,,own,,,1767225600,1767312000,1767312000,,active,,false\n\
        bad-status,path_exclusion,o,s,false,j,,low,low,,own,,,1767225600,1767312000,1767312000,,bogus,,false\n\
        ,path_exclusion,o,s,false,j,,low,low,,own,,,1767225600,1767312000,1767312000,,active,,false"
    );
    let mut reg_bad = ExceptionRegister::new();
    let bad_rep = reg_bad.import_csv(&bad_csv);
    assert_eq!(bad_rep.accepted, 1);
    assert_eq!(bad_rep.rejected, 8);
}

#[test]
fn windows_all_kinds_rrule_frequencies_dst_validation_and_reconciliation() {
    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subj = Subject {
        object_type: ObjectType::Executable,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };

    // WindowKind helpers & Display:
    for &kind in WindowKind::ALL {
        assert_eq!(format!("{kind}"), kind.as_str());
        assert!(kind.max_duration_minutes() >= MAX_TAMPER_OFF_DURATION_MINUTES);
        let _ = (
            kind.relaxes_enforcement(),
            kind.authorises_changes(),
            kind.risk_level(),
        );
    }
    assert_eq!(
        WindowKind::TamperOff.max_duration_minutes(),
        MAX_TAMPER_OFF_DURATION_MINUTES
    );
    assert!(WindowKind::Monitor.relaxes_enforcement());
    assert!(WindowKind::Install.authorises_changes());

    // WindowError Display for all 10 variants:
    for err in [
        WindowError::EmptyId,
        WindowError::EmptyTargets,
        WindowError::EmptyRequester,
        WindowError::InvalidDuration {
            requested: 0,
            max: 60,
        },
        WindowError::TicketRequired,
        WindowError::NotesRequired,
        WindowError::InvalidCondition,
        WindowError::InvalidArmHorizon,
        WindowError::InvalidRrule("bad".to_owned()),
        WindowError::UnknownTimezone("Mars/Phobos".to_owned()),
    ] {
        assert!(!format!("{err}").is_empty());
    }

    // ConditionTrigger variants:
    assert!(
        ConditionTrigger::PathPattern(r"C:\Setup\?oo*.msi".to_owned()).matches(
            None,
            Some(r"c:\setup\foo_123.MSI"),
            None
        )
    );
    assert!(
        !ConditionTrigger::PathPattern(r"C:\Setup\*.msi".to_owned()).matches(
            None,
            Some(r"C:\Other\a.exe"),
            None
        )
    );
    assert!(ConditionTrigger::FileHashSha256("a".repeat(64)).matches(
        None,
        None,
        Some(&"A".repeat(64))
    ));

    // RRULE validation errors:
    let base_rrule = RruleSchedule {
        freq: RruleFreq::Daily,
        interval: 2,
        by_weekday: Vec::new(),
        by_month_day: Vec::new(),
        start_hour: 3,
        start_minute: 0,
        timezone: "UTC".to_owned(),
        start_date: "2026-03-01".to_owned(),
        until: None,
    };
    let daily = base_rrule
        .expand_occurrences(ts("2026-02-28T00:00:00Z"), 6, 30)
        .unwrap();
    assert_eq!(daily.len(), 3); // Mar 1, Mar 3, Mar 5

    // Empty when until <= from:
    let mut ended = base_rrule.clone();
    ended.until = Some(ts("2026-02-27T00:00:00Z"));
    assert!(
        ended
            .expand_occurrences(ts("2026-03-01T00:00:00Z"), 30, 30)
            .unwrap()
            .is_empty()
    );

    // Invalid duration on expand:
    assert!(matches!(
        base_rrule.expand_occurrences(ts("2026-03-01T00:00:00Z"), 30, 0),
        Err(WindowError::InvalidDuration { .. })
    ));

    // MonthlyByDay with interval 2:
    let monthly = RruleSchedule {
        freq: RruleFreq::MonthlyByDay,
        interval: 2,
        by_weekday: Vec::new(),
        by_month_day: vec![1, 15],
        start_hour: 1,
        start_minute: 0,
        timezone: "UTC".to_owned(),
        start_date: "2026-01-01".to_owned(),
        until: None,
    };
    let mo_occs = monthly
        .expand_occurrences(ts("2026-01-01T00:00:00Z"), 95, 60)
        .unwrap();
    // Jan 1, Jan 15, Mar 1, Mar 15 (Feb skipped because interval=2)
    assert_eq!(mo_occs.len(), 4);

    // Weekly DST spring-forward AND fall-back (America/New_York):
    let fall_back = RruleSchedule {
        freq: RruleFreq::Weekly,
        interval: 1,
        by_weekday: vec![Weekday::Sun],
        by_month_day: Vec::new(),
        start_hour: 1,
        start_minute: 30,
        timezone: "America/New_York".to_owned(),
        start_date: "2026-11-01".to_owned(),
        until: None,
    };
    let fb = fall_back
        .expand_occurrences(ts("2026-11-01T00:00:00Z"), 14, 60)
        .unwrap();
    assert_eq!(fb.len(), 2);
    // Compatible disambiguation picks first 01:30 (EDT = UTC-4 -> 05:30 UTC) on fall-back day.
    assert_eq!(fb[0].not_before, ts("2026-11-01T05:30:00Z"));
    assert_eq!(fb[0].not_after.0 - fb[0].not_before.0, 3600);

    // RRULE validation failure cases:
    for bad in [
        RruleSchedule {
            interval: 0,
            ..base_rrule.clone()
        },
        RruleSchedule {
            start_hour: 24,
            ..base_rrule.clone()
        },
        RruleSchedule {
            start_date: "not-a-date".to_owned(),
            ..base_rrule.clone()
        },
        RruleSchedule {
            timezone: "Invalid/Zone".to_owned(),
            ..base_rrule.clone()
        },
        RruleSchedule {
            freq: RruleFreq::Weekly,
            by_weekday: Vec::new(),
            ..base_rrule.clone()
        },
        RruleSchedule {
            freq: RruleFreq::MonthlyByDay,
            by_month_day: vec![32],
            ..base_rrule.clone()
        },
    ] {
        assert!(bad.validate().is_err());
    }

    // MaintenanceWindow validation & materialization:
    let t0 = ts("2026-05-01T10:00:00Z");
    let mut mw = MaintenanceWindow {
        id: "mw-1".to_owned(),
        kind: WindowKind::TamperOff,
        targets: vec!["ep-1".to_owned()],
        schedule: WindowSchedule::Immediate { started_at: t0 },
        duration_minutes: 120,
        condition: None,
        user_scope: None,
        learning_target: Some(LearningTarget::SystemOnly),
        user_can_end: true,
        ticket_ref: Some("CHG-1".to_owned()),
        notes: Some("Emergency patch".to_owned()),
        requested_by: "admin".to_owned(),
        approved_by: Some("sec".to_owned()),
        status: WindowStatus::Scheduled,
        created_at: t0,
    };
    assert!(mw.validate(TicketRequirement::Both).is_ok());
    assert_eq!(mw.materialize(t0, 30).unwrap().len(), 1);
    mw.schedule = WindowSchedule::ScheduledAt { start_at: t0 };
    assert_eq!(mw.materialize(t0, 30).unwrap().len(), 1);
    mw.schedule = WindowSchedule::Recurring(base_rrule.clone());
    assert!(
        !mw.materialize(ts("2026-03-01T00:00:00Z"), 10)
            .unwrap()
            .is_empty()
    );

    // MaintenanceWindow validation errors:
    let mut bad = mw.clone();
    bad.id.clear();
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::EmptyId)
    );
    let mut bad = mw.clone();
    bad.targets.clear();
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::EmptyTargets)
    );
    let mut bad = mw.clone();
    bad.requested_by.clear();
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::EmptyRequester)
    );
    let mut bad = mw.clone();
    bad.duration_minutes = MAX_TAMPER_OFF_DURATION_MINUTES + 1;
    assert!(matches!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::InvalidDuration { .. })
    ));
    let mut bad = mw.clone();
    bad.ticket_ref = None;
    assert_eq!(
        bad.validate(TicketRequirement::Ticket),
        Err(WindowError::TicketRequired)
    );
    assert_eq!(
        bad.validate(TicketRequirement::Both),
        Err(WindowError::TicketRequired)
    );
    let mut bad = mw.clone();
    bad.notes = None;
    assert_eq!(
        bad.validate(TicketRequirement::Notes),
        Err(WindowError::NotesRequired)
    );
    assert_eq!(
        bad.validate(TicketRequirement::Both),
        Err(WindowError::NotesRequired)
    );
    let mut bad = mw.clone();
    bad.condition = Some(StartCondition {
        triggers: Vec::new(),
        arm_expires_at: Timestamp(t0.0 + 3600),
    });
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::InvalidCondition)
    );
    bad.condition = Some(StartCondition {
        triggers: vec![ConditionTrigger::ProcessPath(String::new())],
        arm_expires_at: Timestamp(t0.0 + 3600),
    });
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::InvalidCondition)
    );
    bad.condition = Some(StartCondition {
        triggers: vec![ConditionTrigger::FileHashSha256("zz".to_owned())],
        arm_expires_at: Timestamp(t0.0 + 3600),
    });
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::InvalidCondition)
    );
    bad.condition = Some(StartCondition {
        triggers: vec![ConditionTrigger::ProcessPath("setup.exe".to_owned())],
        arm_expires_at: Timestamp(t0.0 + MAX_ARM_HORIZON_SECS + 1),
    });
    assert_eq!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::InvalidArmHorizon)
    );
    bad.condition = None;
    bad.schedule = WindowSchedule::Recurring(RruleSchedule {
        interval: 0,
        ..base_rrule
    });
    assert!(matches!(
        bad.validate(TicketRequirement::None),
        Err(WindowError::InvalidRrule(_))
    ));

    // ActiveWindowInstance trigger edge cases, Relaxation, EffectiveWindows, dwell & hygiene:
    let mut armed = ActiveWindowInstance {
        window_id: "w-arm".to_owned(),
        kind: WindowKind::Install,
        not_before: t0,
        not_after: Timestamp(t0.0 + 7200),
        duration_minutes: 60,
        condition: Some(StartCondition {
            triggers: vec![ConditionTrigger::ProcessPath(r"*\setup.exe".to_owned())],
            arm_expires_at: Timestamp(t0.0 + 3600),
        }),
        user_scope: Some(Vec::new()),
        learning_target: None,
        user_can_end: true,
        ticket_ref: None,
        status: WindowStatus::Armed,
        triggered_at: None,
        ended_at: None,
    };
    assert_eq!(armed.relaxation_kind(), RelaxationKind::MaintenanceWindow);
    assert_eq!(armed.relaxation_id(), "w-arm");
    assert_eq!(armed.relaxation_detail().as_deref(), Some("install"));
    assert_eq!(armed.exception_kind(), ExceptionKind::MaintenanceWindow);
    assert_eq!(armed.risk_rating(), RiskLevel::High);
    // Before not_before -> does not trigger:
    assert!(!armed.try_trigger(Timestamp(t0.0 - 1), Some(r"C:\setup.exe"), None, None));
    // Non-matching -> does not trigger:
    assert!(!armed.try_trigger(Timestamp(t0.0 + 10), Some(r"C:\other.exe"), None, None));
    // Past arm_expires_at -> transitions to Expired:
    let mut armed_exp = armed.clone();
    assert!(!armed_exp.try_trigger(Timestamp(t0.0 + 3600), Some(r"C:\setup.exe"), None, None));
    assert_eq!(armed_exp.status, WindowStatus::Expired);
    assert!(!armed_exp.is_active_at(Timestamp(t0.0 + 10), None));
    assert!(!armed_exp.try_trigger(Timestamp(t0.0 + 10), Some(r"C:\setup.exe"), None, None));

    // Trigger succeeds -> active & allows untrusted installers:
    assert!(armed.try_trigger(Timestamp(t0.0 + 10), Some(r"C:\setup.exe"), None, None));
    assert!(armed.would_relax(&subj, Timestamp(t0.0 + 20)));
    let eff = EffectiveWindows::evaluate(std::slice::from_ref(&armed), Timestamp(t0.0 + 20), None);
    assert!(!eff.is_empty());
    assert!(eff.allows_untrusted_installers());
    assert!(!eff.relaxes_default_deny());
    assert!(eff.tags_written_files());

    // Change reconciliation when window has no ticket vs mismatched ticket:
    let ev = ChangeEvent {
        occurred_at: Timestamp(t0.0 + 20),
        path: r"C:\App\x.dll".to_owned(),
        user_sid: None,
        ticket_ref: Some("CHG-1".to_owned()),
    };
    let missing_ticket = reconcile_change(&ev, std::slice::from_ref(&armed));
    assert!(!missing_ticket.authorised_change);
    assert_eq!(missing_ticket.reason, "window_missing_ticket");

    armed.ticket_ref = Some("CHG-OTHER".to_owned());
    let wrong_ticket = reconcile_change(&ev, std::slice::from_ref(&armed));
    assert!(!wrong_ticket.authorised_change);
    assert_eq!(wrong_ticket.reason, "outside_change_window");

    // Dwell time & recurring hygiene edge cases:
    let dcfg = DwellTimeConfig::default();
    assert!(check_dwell_time(t0, Timestamp(t0.0 + 100), &[], &dcfg).is_none());
    assert!(check_dwell_time(t0, t0, &["w1".to_owned()], &dcfg).is_none());
    assert!(check_dwell_time(t0, Timestamp(t0.0 + 100), &["w1".to_owned()], &dcfg).is_none());
    assert!(check_recurring_hygiene(&[], 3600, &dcfg).is_none());
    assert!(check_recurring_hygiene(&daily, 0, &dcfg).is_none());
    let heavy = vec![
        WindowOccurrence {
            not_before: Timestamp(0),
            not_after: Timestamp(2000),
        },
        WindowOccurrence {
            not_before: Timestamp(1000),
            not_after: Timestamp(3000),
        },
        WindowOccurrence {
            not_before: Timestamp(4000),
            not_after: Timestamp(5000),
        },
    ];
    let finding = check_recurring_hygiene(&heavy, 10_000, &dcfg).unwrap();
    assert_eq!(finding.total_relaxed_secs, 4000);
    assert_eq!(finding.relaxed_ratio_pct, 40);
}

struct DefaultDetailRelaxation;

impl Relaxation for DefaultDetailRelaxation {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::TimedAllow
    }

    fn relaxation_id(&self) -> &str {
        "default-detail"
    }

    fn would_relax(&self, _subject: &Subject<'_>, _now: Timestamp) -> bool {
        true
    }
}

#[test]
fn exceptions_remaining_edge_branches() {
    let t0 = ts("2026-06-01T12:00:00Z");
    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subj = Subject {
        object_type: ObjectType::Executable,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };

    // --- blocklist.rs remaining lines ---
    // Default Relaxation::relaxation_detail() -> None, plus ScreenedDecision::from_evaluator & decision():
    let allow_dec = Decision::self_allow(TraceId([1; 16]));
    let mut from_eval = ScreenedDecision::from_evaluator(allow_dec.clone(), None, None, Vec::new());
    assert_eq!(from_eval.decision(), &allow_dec);
    assert_eq!(
        from_eval.apply_relaxation(&DefaultDetailRelaxation, &subj, t0),
        RelaxationOutcome::Applied
    );
    assert!(from_eval.applied_relaxations()[0].detail.is_none());

    // MandatoryDeny without matched_rule -> (None, None):
    let mand_no_rule = Decision::unknown_handling(
        Outcome::Blocked,
        crate::model::ActionKind::Deny,
        crate::decision::Directives::default(),
        crate::model::Effects::default().resolve(crate::model::ActionKind::Deny),
        crate::decision::ReasonCode::MandatoryDeny,
        crate::unknown::UnknownHandling {
            resolved: crate::model::Level::Block,
            applied: crate::model::Level::Block,
            fallback: None,
            entries: Vec::new(),
            locations: Vec::new(),
            origins: Vec::new(),
            unknown_locations: Vec::new(),
            unknown_origins: Vec::new(),
            missing_facts: Vec::new(),
        },
        TraceId([2; 16]),
    );
    let screened_no_rule =
        ScreenedDecision::unscreened(mand_no_rule).screen_blocklist(&subj, &[], Some(t0));
    assert!(!screened_no_rule.is_blocklist_denied());

    // BlocklistExemption::matches_mandatory returning false when scope mismatches:
    let blx_wrong_scope = BlocklistExemption {
        id: "blx-scope".to_owned(),
        entry_ref: BlocklistEntryRef {
            rule_set_id: set_id(1),
            rule_id: rule_id(1),
        },
        scope: ExemptionScope::Targeted {
            endpoints: vec!["OTHER-HOST".to_owned()],
            device_groups: Vec::new(),
            users: Vec::new(),
        },
        identity_narrowing: None,
        register_id: "reg-1".to_owned(),
        justification: "Targeted host only".to_owned(),
        approval: TwoPersonApproval {
            first_approver: "alice".to_owned(),
            second_approver: "bob".to_owned(),
            approved_at: t0,
        },
        created_at: t0,
        expires_at: t0.plus_days(10).unwrap(),
    };
    assert!(!blx_wrong_scope.matches_mandatory(set_id(1), rule_id(1), &subj, t0));

    // --- mod.rs remaining lines ---
    // ProcessExclusion::would_relax with file_path mismatch:
    let p_excl_file = ProcessExclusion {
        id: "proc-file".to_owned(),
        process: ProcessMatcher::NameOnly("studio.exe".to_owned()),
        file_path: Some(r"C:\Different\*".to_owned()),
        types: [ProcessExclusionType::ExecuteChildren]
            .into_iter()
            .collect(),
        scope: RelaxationScope::default(),
        expires_at: None,
    };
    assert!(!p_excl_file.would_relax(&subj, t0));

    // PathExclusion::effective_risk when user_writable == false:
    let pe_ro = PathExclusion {
        id: "pe-ro".to_owned(),
        path: r"C:\Program Files\App\*".to_owned(),
        flags: [
            PathExclusionFlag::SkipTelemetry,
            PathExclusionFlag::SkipOriginTagging,
        ]
        .into_iter()
        .collect(),
        user_writable: false,
        critical_risk_acknowledged: false,
        critical_approver: None,
        scope: RelaxationScope::default(),
        expires_at: None,
    };
    assert_eq!(pe_ro.effective_risk(), RiskLevel::Medium);

    // TimedAllow with "UTC" timezone & out-of-range timestamp:
    let ta_utc = TimedAllow {
        id: "ta-utc".to_owned(),
        allow_rule_id: rule_id(9),
        active_schedule: vec![WeeklySlot {
            weekday: Weekday::Mon,
            start_minute: 0,
            end_minute: 24 * 60,
        }],
        timezone: "UTC".to_owned(),
        valid_from: None,
        valid_until: None,
        scope: RelaxationScope::default(),
    };
    assert!(ta_utc.is_active_at(t0).unwrap());
    assert!(matches!(
        ta_utc.is_active_at(Timestamp(i64::MAX)),
        Err(ExclusionError::InvalidSchedule(_))
    ));

    // --- register.rs remaining lines ---
    assert_eq!(RiskLevel::Low.as_str(), "low");
    assert_eq!(RiskLevel::Critical.as_str(), "critical");
    assert_eq!(ExceptionStatus::Expiring.as_str(), "expiring");
    assert_eq!(ExceptionStatus::Expired.as_str(), "expired");
    assert_eq!(
        ExceptionStatus::PendingApproval.as_str(),
        "pending_approval"
    );

    // CSV import with out-of-range optional timestamp and invalid risk_after:
    let mut reg = ExceptionRegister::new();
    let header = "id,kind,object_ref,scope_summary,affects_servers,justification,compensating_controls,risk_before,risk_after,caveats,owner,approved_by,approved_at,created_at,expires_at,next_review_at,ticket_ref,status,last_used_at,lightweight";
    let bad_opt_ts_csv = format!(
        "{header}\n\
         r-opt,path_exclusion,obj,scope,false,just,ctl,high,medium,,owner,app,99999999999999999,1700000000,1700086400,1700086400,,active,,false\n\
         r-ra,path_exclusion,obj,scope,false,just,ctl,high,bogus,,owner,app,,1700000000,1700086400,1700086400,,active,,false\n"
    );
    let rep = reg.import_csv(&bad_opt_ts_csv);
    assert_eq!(rep.accepted, 0);
    assert_eq!(rep.rejected, 2);

    // --- windows.rs remaining lines ---
    // RRULE spring-forward DST (2026-03-08 America/New_York) + `from` before `start_date` + out-of-range timestamps:
    let rrule_dst = RruleSchedule {
        freq: RruleFreq::Weekly,
        interval: 1,
        by_weekday: vec![Weekday::Sun],
        by_month_day: Vec::new(),
        start_hour: 2,
        start_minute: 30,
        timezone: "America/New_York".to_owned(),
        start_date: "2026-03-08".to_owned(),
        until: None,
    };
    // `from` is earlier than `start_date` -> exercises cur_date < anchor_date clamping:
    let dst_occs = rrule_dst
        .expand_occurrences(ts("2026-03-01T00:00:00Z"), 21, 60)
        .unwrap();
    assert_eq!(dst_occs.len(), 2);
    // 2026-03-08 DST gap 02:30 -> 03:30 EDT = 07:30 UTC; 2026-03-15 02:30 EDT = 06:30 UTC:
    assert_eq!(dst_occs[0].not_before, ts("2026-03-08T07:30:00Z"));
    assert_eq!(dst_occs[1].not_before, ts("2026-03-15T06:30:00Z"));

    assert!(matches!(
        rrule_dst.expand_occurrences(Timestamp(253_402_300_800), 1, 60),
        Err(WindowError::InvalidRrule(_))
    ));
    assert!(matches!(
        rrule_dst.expand_occurrences(Timestamp(253_402_300_799), 2, 60),
        Err(WindowError::InvalidRrule(_))
    ));

    // MaintenanceWindow::validate with TicketRequirement::Ticket (satisfied) & Notes (satisfied),
    // and MaintenanceWindow::materialize with Some(condition) -> WindowStatus::Armed:
    let spec_cond = MaintenanceWindow {
        id: "w-cond".to_owned(),
        kind: WindowKind::Update,
        targets: vec!["ep-1".to_owned()],
        schedule: WindowSchedule::Immediate { started_at: t0 },
        duration_minutes: 60,
        condition: Some(StartCondition {
            triggers: vec![ConditionTrigger::ProcessPath(r"C:\setup.exe".to_owned())],
            arm_expires_at: Timestamp(t0.0 + 3600),
        }),
        user_scope: Some(vec!["S-1-5-21-1-2-3-500".to_owned()]),
        learning_target: None,
        user_can_end: false,
        ticket_ref: Some("CHG-777".to_owned()),
        notes: Some("Monthly patching".to_owned()),
        requested_by: "admin".to_owned(),
        approved_by: Some("sec".to_owned()),
        status: WindowStatus::Scheduled,
        created_at: t0,
    };
    assert!(spec_cond.validate(TicketRequirement::Ticket).is_ok());
    assert!(spec_cond.validate(TicketRequirement::Notes).is_ok());
    let materialized = spec_cond.materialize(t0, 7).unwrap();
    assert_eq!(materialized.len(), 1);
    assert_eq!(materialized[0].status, WindowStatus::Armed);
    // Conditional armed window not yet triggered -> is_active_at == false:
    assert!(!materialized[0].is_active_at(Timestamp(t0.0 + 10), Some("S-1-5-21-1-2-3-500")));

    // ActiveWindowInstance time bounds, user_scope (None, empty, scoped), try_trigger without condition:
    let mut w_mon_short = ActiveWindowInstance {
        window_id: "w-mon-a".to_owned(),
        kind: WindowKind::Monitor,
        not_before: t0,
        not_after: Timestamp(t0.0 + 1800),
        duration_minutes: 30,
        condition: None,
        user_scope: None,
        learning_target: None,
        user_can_end: true,
        ticket_ref: Some("CHG-1".to_owned()),
        status: WindowStatus::Active,
        triggered_at: None,
        ended_at: None,
    };
    assert!(w_mon_short.matches_user_scope(None));
    assert!(!w_mon_short.is_active_at(Timestamp(t0.0 - 1), None));
    assert!(!w_mon_short.is_active_at(Timestamp(t0.0 + 1800), None));
    w_mon_short.user_scope = Some(Vec::new());
    assert!(w_mon_short.matches_user_scope(None));
    w_mon_short.user_scope = Some(vec!["S-1-5-21-1-2-3-500".to_owned()]);
    assert!(w_mon_short.matches_user_scope(Some("s-1-5-21-1-2-3-500")));
    assert!(!w_mon_short.matches_user_scope(Some("S-1-5-21-999")));
    assert!(!w_mon_short.matches_user_scope(None));

    // try_trigger when Armed but condition is None:
    let mut armed_no_cond = w_mon_short.clone();
    armed_no_cond.status = WindowStatus::Armed;
    assert!(!armed_no_cond.try_trigger(Timestamp(t0.0 + 10), Some("x"), None, None));

    // Concurrent windows of the same kind -> merged to latest not_after:
    let w_mon_long = ActiveWindowInstance {
        window_id: "w-mon-b".to_owned(),
        not_after: Timestamp(t0.0 + 7200),
        user_scope: None,
        ..w_mon_short.clone()
    };
    let w_mon_mid = ActiveWindowInstance {
        window_id: "w-mon-c".to_owned(),
        not_after: Timestamp(t0.0 + 3600),
        user_scope: None,
        ..w_mon_short.clone()
    };
    let eff_merged = EffectiveWindows::evaluate(
        &[w_mon_short.clone(), w_mon_long.clone(), w_mon_mid],
        Timestamp(t0.0 + 60),
        Some("S-1-5-21-1-2-3-500"),
    );
    assert_eq!(
        eff_merged.by_kind.get(&WindowKind::Monitor),
        Some(&Timestamp(t0.0 + 7200))
    );

    // Dwell time alert triggered when elapsed > threshold:
    let alert = check_dwell_time(
        t0,
        Timestamp(t0.0 + 25 * 3600),
        &["w-mon-b".to_owned()],
        &DwellTimeConfig::default(),
    )
    .unwrap();
    assert_eq!(alert.code, "window_dwell_exceeded");
    assert_eq!(alert.elapsed_secs, 25 * 3600);

    // reconcile_change: skips Monitor, skips inactive Update, skips mismatched ticket, matches valid Update:
    let w_upd_inactive = ActiveWindowInstance {
        window_id: "w-upd-expired".to_owned(),
        kind: WindowKind::Update,
        not_before: Timestamp(t0.0 - 7200),
        not_after: Timestamp(t0.0 - 3600),
        duration_minutes: 60,
        condition: None,
        user_scope: None,
        learning_target: None,
        user_can_end: false,
        ticket_ref: Some("CHG-777".to_owned()),
        status: WindowStatus::Active,
        triggered_at: None,
        ended_at: None,
    };
    let w_upd_wrong_ticket = ActiveWindowInstance {
        window_id: "w-upd-other".to_owned(),
        not_before: t0,
        not_after: Timestamp(t0.0 + 3600),
        ticket_ref: Some("CHG-999".to_owned()),
        ..w_upd_inactive.clone()
    };
    let w_upd_ok = ActiveWindowInstance {
        window_id: "w-upd-ok".to_owned(),
        ticket_ref: Some("CHG-777".to_owned()),
        ..w_upd_wrong_ticket.clone()
    };
    let ev = ChangeEvent {
        occurred_at: Timestamp(t0.0 + 60),
        path: r"C:\Program Files\Vendor\app.dll".to_owned(),
        user_sid: Some("S-1-5-21-1-2-3-500".to_owned()),
        ticket_ref: Some("chg-777".to_owned()),
    };
    let rec = reconcile_change(
        &ev,
        &[w_mon_long, w_upd_inactive, w_upd_wrong_ticket, w_upd_ok],
    );
    assert!(rec.authorised_change);
    assert_eq!(rec.window_id.as_deref(), Some("w-upd-ok"));
    assert_eq!(rec.ticket_ref.as_deref(), Some("CHG-777"));
    assert_eq!(rec.reason, "authorised_window");

    // wildcard_fold_match trailing `*` loop:
    assert!(crate::exceptions::windows::wildcard_fold_match(
        "abc*", "abc"
    ));
    assert!(crate::exceptions::windows::wildcard_fold_match(
        "abc**", "ABC"
    ));
}

#[test]
fn w4_1_hardening_suspensions_matchers_exclusions_and_blocklist_screening() {
    let t0 = ts("2026-06-01T12:00:00Z");
    let vars = PathVariables::default();
    let mut ctx = sample_context();
    ctx.process.parent.path = Some(r"C:\IDE\studio.exe".to_owned());
    ctx.process.parent.publisher = Some("Trusted Vendor".to_owned());

    // 1. ProcessMatcher::PathAndSigner binds path and verified signer to the SAME binary.
    let unsigned_target_facts = ObjectFacts::new()
        .with_path(PathFact::new(
            r"C:\Tools\unsigned.exe",
            &VolumeMap::default(),
        ))
        .with_signers(Vec::new());
    let unsigned_target = Subject {
        object_type: ObjectType::Executable,
        facts: &unsigned_target_facts,
        variables: &vars,
        context: &ctx,
    };
    let matcher = ProcessMatcher::PathAndSigner {
        path: r"C:\Tools\*".to_owned(),
        publisher: "Trusted Vendor".to_owned(),
    };
    // Must NOT combine target path (C:\Tools\unsigned.exe) with parent publisher ("Trusted Vendor").
    assert!(!matcher.matches(&unsigned_target));

    let mut untrusted_signer =
        SignerFact::new(SignerStatus::DigestMismatch, SignatureSource::Embedded);
    untrusted_signer.publisher = Some("Trusted Vendor".to_owned());
    let untrusted_target_facts = ObjectFacts::new()
        .with_path(PathFact::new(
            r"C:\Tools\tampered.exe",
            &VolumeMap::default(),
        ))
        .with_signers(vec![untrusted_signer]);
    let untrusted_target = Subject {
        object_type: ObjectType::Executable,
        facts: &untrusted_target_facts,
        variables: &vars,
        context: &ctx,
    };
    assert!(!matcher.matches(&untrusted_target));

    // Parent-only fallback must NOT mix parent path with target signers when parent has no publisher.
    let mut signer_only_facts = ObjectFacts::new();
    let mut valid_signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    valid_signer.publisher = Some("Trusted Vendor".to_owned());
    signer_only_facts = signer_only_facts.with_signers(vec![valid_signer]);
    let mut unsigned_parent_ctx = ctx.clone();
    unsigned_parent_ctx.process.parent.publisher = None;
    let mixed_parent_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &signer_only_facts,
        variables: &vars,
        context: &unsigned_parent_ctx,
    };
    assert!(
        !ProcessMatcher::PathAndSigner {
            path: r"C:\IDE\*".to_owned(),
            publisher: "Trusted Vendor".to_owned(),
        }
        .matches(&mixed_parent_subj)
    );

    // 2. ProcessExclusion::would_relax validates before relaxing.
    let valid_facts = sample_facts();
    let valid_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &valid_facts,
        variables: &vars,
        context: &ctx,
    };
    let base_proc_ex = ProcessExclusion {
        id: "pe-valid".to_owned(),
        process: ProcessMatcher::PathAndSigner {
            path: r"C:\Tools\*".to_owned(),
            publisher: "Trusted Vendor".to_owned(),
        },
        file_path: None,
        types: [ProcessExclusionType::ExecuteChildren]
            .into_iter()
            .collect(),
        scope: RelaxationScope::default(),
        expires_at: None,
    };
    assert!(base_proc_ex.would_relax(&valid_subj, t0));

    let mut invalid_empty_id = base_proc_ex.clone();
    invalid_empty_id.id = "  ".to_owned();
    assert!(!invalid_empty_id.would_relax(&valid_subj, t0));

    let mut invalid_empty_types = base_proc_ex.clone();
    invalid_empty_types.types.clear();
    assert!(!invalid_empty_types.would_relax(&valid_subj, t0));

    let mut invalid_empty_pub = base_proc_ex.clone();
    invalid_empty_pub.process = ProcessMatcher::PathAndSigner {
        path: r"C:\Tools\*".to_owned(),
        publisher: " ".to_owned(),
    };
    assert!(!invalid_empty_pub.would_relax(&valid_subj, t0));

    let mut valid_name_only = base_proc_ex;
    valid_name_only.process = ProcessMatcher::NameOnly("builder.exe".to_owned());
    assert!(valid_name_only.would_relax(&valid_subj, t0));

    // 3. PathExclusion::would_relax enforces runtime path.user_writable == Some(true).
    let mut writable_path = PathFact::new(r"C:\Tools\builder.exe", &VolumeMap::default());
    writable_path.user_writable = Some(true);
    let writable_facts = ObjectFacts::new().with_path(writable_path);
    let writable_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &writable_facts,
        variables: &vars,
        context: &ctx,
    };

    let mut readonly_path = PathFact::new(r"C:\Tools\builder.exe", &VolumeMap::default());
    readonly_path.user_writable = Some(false);
    let readonly_facts = ObjectFacts::new().with_path(readonly_path);
    let readonly_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &readonly_facts,
        variables: &vars,
        context: &ctx,
    };

    let mut path_ex = PathExclusion {
        id: "px-runtime-acl".to_owned(),
        path: r"C:\Tools\*".to_owned(),
        flags: [PathExclusionFlag::SkipExecuteEvaluation]
            .into_iter()
            .collect(),
        user_writable: false,
        critical_risk_acknowledged: false,
        critical_approver: None,
        scope: RelaxationScope::default(),
        expires_at: None,
    };
    assert!(path_ex.validate().is_ok());
    assert!(path_ex.would_relax(&readonly_subj, t0));
    // Runtime user_writable == Some(true) without critical approval must fail closed!
    assert!(!path_ex.would_relax(&writable_subj, t0));
    path_ex.critical_risk_acknowledged = true;
    assert!(!path_ex.would_relax(&writable_subj, t0));
    path_ex.critical_approver = Some("ciso@example.org".to_owned());
    assert!(path_ex.would_relax(&writable_subj, t0));

    // 4. IdentityNarrowing path_prefix boundary & blank rejection in validate() and matches().
    let app_evil_facts = ObjectFacts::new().with_path(PathFact::new(
        r"C:\Program Files\AppEvil\x.exe",
        &VolumeMap::default(),
    ));
    let app_evil_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &app_evil_facts,
        variables: &vars,
        context: &ctx,
    };
    let app_ok_facts = ObjectFacts::new().with_path(PathFact::new(
        r"C:\Program Files\App\tool.exe",
        &VolumeMap::default(),
    ));
    let app_ok_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &app_ok_facts,
        variables: &vars,
        context: &ctx,
    };
    let app_exact_facts = ObjectFacts::new().with_path(PathFact::new(
        r"C:\Program Files\App",
        &VolumeMap::default(),
    ));
    let app_exact_subj = Subject {
        object_type: ObjectType::Executable,
        facts: &app_exact_facts,
        variables: &vars,
        context: &ctx,
    };

    for prefix in [r"C:\Program Files\App", r"C:\Program Files\App\"] {
        let narrow = IdentityNarrowing {
            path_prefix: Some(prefix.to_owned()),
            ..IdentityNarrowing::default()
        };
        assert!(narrow.matches(&app_ok_subj), "{prefix}");
        assert!(narrow.matches(&app_exact_subj), "{prefix}");
        assert!(!narrow.matches(&app_evil_subj), "{prefix}");
    }
    assert!(
        IdentityNarrowing {
            path_prefix: Some(r"C:\".to_owned()),
            ..IdentityNarrowing::default()
        }
        .matches(&app_ok_subj)
    );
    for blank in ["", "   ", r"\", r"\\"] {
        let narrow = IdentityNarrowing {
            path_prefix: Some(blank.to_owned()),
            ..IdentityNarrowing::default()
        };
        assert!(!narrow.matches(&app_ok_subj), "{blank:?}");
        let blx = BlocklistExemption {
            id: "blx-blank".to_owned(),
            entry_ref: BlocklistEntryRef {
                rule_set_id: set_id(1),
                rule_id: rule_id(1),
            },
            scope: ExemptionScope::Targeted {
                endpoints: vec!["WKSTN-01".to_owned()],
                device_groups: Vec::new(),
                users: Vec::new(),
            },
            identity_narrowing: Some(narrow),
            register_id: "reg-1".to_owned(),
            justification: "test".to_owned(),
            approval: TwoPersonApproval {
                first_approver: "alice".to_owned(),
                second_approver: "bob".to_owned(),
                approved_at: t0,
            },
            created_at: t0,
            expires_at: t0.plus_days(10).unwrap(),
        };
        assert_eq!(
            blx.validate(),
            Err(BlocklistExemptionError::InvalidPathPrefixNarrowing),
            "{blank:?}"
        );
    }

    // 5. ScreenedDecision::screen_blocklist screens ALL matching mandatory hits
    //    without misclassifying non-mandatory overridden Allow rules as mandatory hits.
    let single_plus_allow_doc = PolicyDocument::from_json(
        &serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7001-9f21-000000000008",
                "name": "Single Mandatory Plus Allow",
                "revision": 1,
                "mode": "enforce",
                "rule_sets": [set_id(10).to_string(), set_id(12).to_string()]
            },
            "rule_sets": [
                {
                    "id": set_id(10).to_string(),
                    "name": "BL-1",
                    "kind": "blocklist",
                    "mandatory": true,
                    "rules": [{
                        "id": rule_id(10).to_string(),
                        "name": "Deny hash",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                        "action": {"type": "deny"}
                    }]
                },
                {
                    "id": set_id(12).to_string(),
                    "name": "Allow-1",
                    "kind": "allowlist",
                    "mandatory": false,
                    "rules": [{
                        "id": rule_id(12).to_string(),
                        "name": "Allow hash",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                        "action": {"type": "allow"}
                    }]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let single_val = single_plus_allow_doc.validate().unwrap();
    let single_eval = Evaluator::new(&single_val).unwrap();
    let single_dec = single_eval.evaluate(&valid_subj, TraceId([6; 16]));
    assert_eq!(single_dec.matched_rule().unwrap().rule_id, rule_id(10));
    // Non-mandatory Allow A1 is in `overridden()` but NOT in `mandatory_overridden()`.
    assert_eq!(single_dec.overridden().len(), 1);
    assert_eq!(single_dec.overridden()[0].rule_id, rule_id(12));

    let doc = PolicyDocument::from_json(
        &serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7001-9f21-000000000009",
                "name": "Dual Mandatory Plus Allow",
                "revision": 1,
                "mode": "enforce",
                "rule_sets": [set_id(10).to_string(), set_id(11).to_string(), set_id(12).to_string()]
            },
            "rule_sets": [
                {
                    "id": set_id(10).to_string(),
                    "name": "BL-1",
                    "kind": "blocklist",
                    "mandatory": true,
                    "rules": [{
                        "id": rule_id(10).to_string(),
                        "name": "Deny hash",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                        "action": {"type": "deny"}
                    }]
                },
                {
                    "id": set_id(11).to_string(),
                    "name": "BL-2",
                    "kind": "blocklist",
                    "mandatory": true,
                    "rules": [{
                        "id": rule_id(11).to_string(),
                        "name": "Deny path",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "path.file_name", "operator": "equals", "values": ["builder.exe"]}},
                        "action": {"type": "deny"}
                    }]
                },
                {
                    "id": set_id(12).to_string(),
                    "name": "Allow-1",
                    "kind": "allowlist",
                    "mandatory": false,
                    "rules": [{
                        "id": rule_id(12).to_string(),
                        "name": "Allow hash",
                        "object_types": ["executable"],
                        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                        "action": {"type": "allow"}
                    }]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let validated = doc.validate().unwrap();
    let eval = Evaluator::new(&validated).unwrap();
    let raw_dec = eval.evaluate(&valid_subj, TraceId([7; 16]));
    assert_eq!(raw_dec.matched_rule().unwrap().rule_id, rule_id(10));
    assert_eq!(raw_dec.overridden().len(), 2);

    let mk_ex = |id: &str, rs: RuleSetId, r: RuleId| BlocklistExemption {
        id: id.to_owned(),
        entry_ref: BlocklistEntryRef {
            rule_set_id: rs,
            rule_id: r,
        },
        scope: ExemptionScope::Targeted {
            endpoints: vec!["WKSTN-01".to_owned()],
            device_groups: Vec::new(),
            users: Vec::new(),
        },
        identity_narrowing: None,
        register_id: format!("reg-{id}"),
        justification: "Approved".to_owned(),
        approval: TwoPersonApproval {
            first_approver: "alice".to_owned(),
            second_approver: "bob".to_owned(),
            approved_at: t0,
        },
        created_at: t0,
        expires_at: t0.plus_days(10).unwrap(),
    };

    let ex1 = mk_ex("blx-10", set_id(10), rule_id(10));
    let ex2 = mk_ex("blx-11", set_id(11), rule_id(11));

    // M1 + Allow A1: exempting M1 succeeds cleanly even though A1 is in `overridden()`.
    let mut single_exempt = ScreenedDecision::unscreened(single_dec).screen_blocklist(
        &valid_subj,
        std::slice::from_ref(&ex1),
        Some(t0.plus_days(1).unwrap()),
    );
    assert!(!single_exempt.is_blocklist_denied());
    assert_eq!(single_exempt.applied_exemption(), Some("blx-10"));
    assert_eq!(
        single_exempt.apply_relaxation(&DefaultDetailRelaxation, &valid_subj, t0),
        RelaxationOutcome::Applied
    );

    // M1 + M2 + Allow A1: exempting only M1 stays blocked by M2.
    let mut partial = ScreenedDecision::unscreened(raw_dec.clone()).screen_blocklist(
        &valid_subj,
        std::slice::from_ref(&ex1),
        Some(t0.plus_days(1).unwrap()),
    );
    assert!(partial.is_blocklist_denied());
    assert_eq!(partial.blocked_by().unwrap().rule_id, rule_id(11));
    assert!(partial.applied_exemption().is_none());
    assert_eq!(
        partial.apply_relaxation(&DefaultDetailRelaxation, &valid_subj, t0),
        RelaxationOutcome::SuppressedByBlocklist
    );

    // M1 + M2 + Allow A1: exempting BOTH M1 and M2 allows relaxations to apply (A1 ignored).
    let mut full = ScreenedDecision::unscreened(raw_dec).screen_blocklist(
        &valid_subj,
        &[ex1, ex2],
        Some(t0.plus_days(1).unwrap()),
    );
    assert!(!full.is_blocklist_denied());
    assert_eq!(full.applied_exemption(), Some("blx-10"));
    assert_eq!(
        full.apply_relaxation(&DefaultDetailRelaxation, &valid_subj, t0),
        RelaxationOutcome::Applied
    );
}
