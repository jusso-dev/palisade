//! Cross-mechanism blocklist-always-wins invariant suite and 10,000-case property test (#125).
//!
//! Proves ADR 0004 & #125: a stage-1 mandatory blocklist deny can NEVER be
//! overridden by any allow rule, ignore rule, mode, trust source, exclusion,
//! timed allow, policy suspension, kill-switch, maintenance window, OTP
//! session, self-service session, challenge/response grant, armed install,
//! script signer trust, AI-agent allow, approval, elevation rule, or developer
//! exemption. Only a validated, active, entry-scoped, non-tenant-wide,
//! two-person-approved [`BlocklistExemption`] may exempt a specific entry.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use palisade_core::path::VolumeMap;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::{Outcome, ReasonCode, TraceId};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::exceptions::{
    ActiveWindowInstance, BlocklistEntryRef, BlocklistExemption, ExemptionScope, IdentityNarrowing,
    KillSwitchModule, ModuleKillSwitch, PathExclusion, PathExclusionFlag, PolicySuspension,
    ProcessExclusion, ProcessExclusionType, ProcessMatcher, Relaxation, RelaxationKind,
    RelaxationOutcome, RelaxationScope, SuppressedRelaxation, TimedAllow, TwoPersonApproval,
    WeeklySlot, WindowKind, WindowStatus,
};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::mode::{Connectivity, DeviceState, SessionKind};
use palisade_policy::model::{
    Field, Mode, ObjectType, PolicyDocument, PrecedenceModel, RuleId, RuleSetId, Timestamp,
};
use palisade_policy::scope::Weekday;
use palisade_policy::trace::{ObjectExtras, TraceLevel, TraceOptions, Tracer};
use proptest::prelude::*;
use serde_json::{Value, json};

const POLICY_ID: &str = "01936b2e-8c4a-7001-9f21-000000000001";
const MANDATORY_SET_ID: &str = "01936b2e-8c4a-7002-9f21-000000000001";
const MANDATORY_RULE_ID: &str = "01936b2e-8c4a-7003-9f21-000000000001";
const ALLOW_SET_ID: &str = "01936b2e-8c4a-7002-9f21-000000000002";
const ALLOW_RULE_ID: &str = "01936b2e-8c4a-7003-9f21-000000000002";
const IGNORE_RULE_ID: &str = "01936b2e-8c4a-7003-9f21-000000000003";
const TRUST_RULE_ID: &str = "01936b2e-8c4a-7003-9f21-000000000004";
const TRACE: TraceId = TraceId([0x42; 16]);

fn sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse(iso).unwrap()
}

fn build_policy(
    precedence: PrecedenceModel,
    mode: Mode,
    include_allow: bool,
    include_ignore: bool,
    include_trust: bool,
) -> palisade_policy::validate::ValidatedPolicy {
    let prec_str = match precedence {
        PrecedenceModel::DenyWins => "deny_wins",
        PrecedenceModel::AllowWins => "allow_wins",
        PrecedenceModel::Specificity => "specificity",
        PrecedenceModel::FirstMatch => "first_match",
        PrecedenceModel::Priority => "priority",
    };
    let mode_str = match mode {
        Mode::Enforce => "enforce",
        Mode::Audit => "audit",
        Mode::Learning => "learning",
        Mode::Monitor => "monitor",
        Mode::Disabled => "disabled",
    };
    let hash_match = json!({
        "criterion": {
            "field": "hash.sha256",
            "operator": "equals",
            "values": [sha('a')]
        }
    });
    let mut allow_rules: Vec<Value> = Vec::new();
    if include_allow {
        allow_rules.push(json!({
            "id": ALLOW_RULE_ID,
            "display_id": "R-000002",
            "name": "Broad allow",
            "order": 100001,
            "priority": 1000,
            "object_types": ["installer"],
            "match": hash_match,
            "action": { "type": "allow" }
        }));
    }
    if include_ignore {
        allow_rules.push(json!({
            "id": IGNORE_RULE_ID,
            "display_id": "R-000003",
            "name": "Broad ignore",
            "order": 100002,
            "priority": 1000,
            "object_types": ["installer"],
            "match": hash_match,
            "action": { "type": "ignore" }
        }));
    }
    if include_trust {
        allow_rules.push(json!({
            "id": TRUST_RULE_ID,
            "display_id": "R-000004",
            "name": "Trust source",
            "order": 100003,
            "priority": 1000,
            "object_types": ["installer"],
            "match": hash_match,
            "action": {
                "type": "trust_source",
                "mode": "direct",
                "scope_paths": ["C:\\Tools"],
                "tag_output": true
            }
        }));
    }

    let mut rule_sets = vec![json!({
        "id": MANDATORY_SET_ID,
        "name": "Managed LOLBin Blocklist",
        "kind": "blocklist",
        "mandatory": true,
        "rules": [{
            "id": MANDATORY_RULE_ID,
            "display_id": "R-000001",
            "name": "Blocklisted binary",
            "order": 100010,
            "priority": 1,
            "object_types": ["installer"],
            "match": hash_match,
            "action": { "type": "deny" }
        }]
    })];
    let mut set_ids = vec![MANDATORY_SET_ID];
    if !allow_rules.is_empty() {
        rule_sets.push(json!({
            "id": ALLOW_SET_ID,
            "name": "Relaxation rules",
            "kind": "mixed",
            "mandatory": false,
            "rules": allow_rules
        }));
        set_ids.push(ALLOW_SET_ID);
    }

    let doc_json = json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": POLICY_ID,
            "name": "Blocklist Invariant Policy",
            "revision": 1,
            "mode": mode_str,
            "precedence_model": prec_str,
            "rule_sets": set_ids
        },
        "rule_sets": rule_sets
    });

    PolicyDocument::from_json(&doc_json.to_string())
        .unwrap()
        .validate()
        .unwrap()
}

fn sample_facts() -> ObjectFacts {
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    signer.publisher = Some("Trusted Vendor".to_owned());
    ObjectFacts::new()
        .with(Field::HashSha256, sha('a'))
        .with_path(PathFact::new(r"C:\Tools\lolbin.exe", &VolumeMap::default()))
        .with_signers(vec![signer])
}

fn sample_context() -> EvaluationContext {
    let mut ctx = EvaluationContext::new();
    ctx.device.hostname = Some("WKSTN-01".to_owned());
    ctx.user.sid = Some("S-1-5-21-1000-2000-3000-500".to_owned());
    ctx.process.parent.path = Some(r"C:\Tools\ide.exe".to_owned());
    ctx.process.parent.file_name = Some("ide.exe".to_owned());
    ctx.process.parent.publisher = Some("Trusted Vendor".to_owned());
    ctx
}

/// Generic test relaxation fixture representing any mechanism in the #125 matrix.
struct MechanismRelaxation {
    kind: RelaxationKind,
    id: String,
    detail: Option<String>,
    active: bool,
}

impl Relaxation for MechanismRelaxation {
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
fn full_cross_mechanism_coverage_matrix_proves_blocklist_always_wins() {
    let policy = build_policy(PrecedenceModel::AllowWins, Mode::Audit, true, true, true);
    let evaluator = Evaluator::new(&policy).unwrap();
    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subject = Subject {
        object_type: ObjectType::Installer,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };
    let now = ts("2026-06-01T14:00:00Z"); // Monday 14:00 UTC

    let state = DeviceState {
        mode: Mode::Audit,
        connectivity: Connectivity::Connected,
        session: Some(SessionKind::FullBypass),
        lockdown: false,
    };

    let mut screened = evaluator
        .evaluate_screened(&subject, &state, TRACE, &[], Some(now))
        .unwrap();

    // Stage-1 mandatory blocklist MUST win even under AllowWins + Audit + FullBypass + Allow + Ignore + TrustSource.
    assert!(screened.is_blocklist_denied());
    assert_eq!(screened.decision().outcome(), Outcome::Blocked);
    assert_eq!(screened.decision().reason_code(), ReasonCode::MandatoryDeny);

    // Concrete E09 relaxations:
    let proc_excl = ProcessExclusion {
        id: "proc-excl-1".to_owned(),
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
    let path_excl = PathExclusion {
        id: "path-excl-1".to_owned(),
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
    let timed_allow = TimedAllow {
        id: "timed-allow-1".to_owned(),
        allow_rule_id: ALLOW_RULE_ID.parse::<RuleId>().unwrap(),
        active_schedule: vec![WeeklySlot {
            weekday: Weekday::Mon,
            start_minute: 0,
            end_minute: 1440,
        }],
        timezone: "UTC".to_owned(),
        valid_from: None,
        valid_until: None,
        scope: RelaxationScope::default(),
    };
    let mut policy_susp = PolicySuspension::new(
        "policy-susp-1",
        vec!["S-1-5-21-1000-2000-3000-500".to_owned()],
        3600,
        false,
    );
    policy_susp.active_until = Some(Timestamp(now.0 + 3600));
    let kill_switch = ModuleKillSwitch {
        id: "kill-switch-1".to_owned(),
        module: KillSwitchModule::ScriptControl,
        scope: RelaxationScope::default(),
        started_at: Timestamp(now.0 - 60),
        expires_at: Timestamp(now.0 + 3600),
        critical_approver: "ciso".to_owned(),
    };

    assert_eq!(
        screened.apply_relaxation(&proc_excl, &subject, now),
        RelaxationOutcome::SuppressedByBlocklist
    );
    assert_eq!(
        screened.apply_relaxation(&path_excl, &subject, now),
        RelaxationOutcome::SuppressedByBlocklist
    );
    assert_eq!(
        screened.apply_relaxation(&timed_allow, &subject, now),
        RelaxationOutcome::SuppressedByBlocklist
    );
    assert_eq!(
        screened.apply_relaxation(&policy_susp, &subject, now),
        RelaxationOutcome::SuppressedByBlocklist
    );
    assert_eq!(
        screened.apply_relaxation(&kill_switch, &subject, now),
        RelaxationOutcome::SuppressedByBlocklist
    );

    // Every maintenance window kind (#122):
    for kind in [
        WindowKind::Monitor,
        WindowKind::Learning,
        WindowKind::Update,
        WindowKind::Install,
        WindowKind::Elevation,
    ] {
        let win = ActiveWindowInstance {
            window_id: format!("win-{}", kind.as_str()),
            kind,
            not_before: Timestamp(now.0 - 60),
            not_after: Timestamp(now.0 + 3600),
            duration_minutes: 60,
            condition: None,
            user_scope: None,
            learning_target: None,
            user_can_end: true,
            ticket_ref: Some("CHG-1".to_owned()),
            status: WindowStatus::Active,
            triggered_at: None,
            ended_at: None,
        };
        assert_eq!(
            screened.apply_relaxation(&win, &subject, now),
            RelaxationOutcome::SuppressedByBlocklist
        );
    }

    // Every remaining mechanism in the #125 coverage table:
    for &kind in RelaxationKind::ALL {
        let mech = MechanismRelaxation {
            kind,
            id: format!("matrix-{}", kind.as_str()),
            detail: None,
            active: true,
        };
        assert_eq!(
            screened.apply_relaxation(&mech, &subject, now),
            RelaxationOutcome::SuppressedByBlocklist,
            "mechanism {kind} must never override a mandatory blocklist"
        );
    }

    // Decision remains blocked, zero relaxations applied, and EVERY mechanism kind is recorded in suppressed_relaxations!
    assert!(screened.applied_relaxations().is_empty());
    assert_eq!(screened.decision().outcome(), Outcome::Blocked);
    let recorded_kinds: BTreeSet<RelaxationKind> = screened
        .suppressed_relaxations()
        .iter()
        .map(|s| s.kind)
        .collect();
    for &kind in RelaxationKind::ALL {
        assert!(
            recorded_kinds.contains(&kind),
            "suppressed_relaxations missing {kind}"
        );
    }
}

#[test]
fn trace_records_suppressed_relaxations_including_otp_session() {
    let policy = build_policy(PrecedenceModel::DenyWins, Mode::Enforce, true, true, false);
    let tracer = Tracer::new(&policy).unwrap();
    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subject = Subject {
        object_type: ObjectType::Installer,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };
    let state = DeviceState {
        mode: Mode::Enforce,
        connectivity: Connectivity::Connected,
        session: Some(SessionKind::Audit),
        lockdown: false,
    };
    let extras = ObjectExtras {
        active_relaxations: vec![
            SuppressedRelaxation::new(RelaxationKind::OtpSession, "sess-99").with_detail("audit"),
            SuppressedRelaxation::new(RelaxationKind::MaintenanceWindow, "win-patch-1")
                .with_detail("install"),
        ],
        ..ObjectExtras::default()
    };

    let trace = tracer.trace(
        &subject,
        &extras,
        &state,
        TRACE,
        &TraceOptions::at(TraceLevel::Standard),
    );
    assert_eq!(trace.decision.as_ref().unwrap().outcome(), Outcome::Blocked);
    let refs: Vec<String> = trace
        .suppressed_relaxations
        .iter()
        .map(SuppressedRelaxation::canonical_ref)
        .collect();
    assert!(refs.contains(&"allow_rule/R-000002".to_owned()), "{refs:?}");
    assert!(
        refs.contains(&"ignore_rule/R-000003".to_owned()),
        "{refs:?}"
    );
    assert!(refs.contains(&"otp_session/sess-99".to_owned()), "{refs:?}");
    assert!(
        refs.contains(&"maintenance_window/win-patch-1".to_owned()),
        "{refs:?}"
    );
}

#[test]
fn only_valid_active_entry_scoped_two_person_blocklist_exemption_exempts_entry() {
    let policy = build_policy(PrecedenceModel::DenyWins, Mode::Enforce, true, false, false);
    let evaluator = Evaluator::new(&policy).unwrap();
    let facts = sample_facts();
    let vars = PathVariables::default();
    let ctx = sample_context();
    let subject = Subject {
        object_type: ObjectType::Installer,
        facts: &facts,
        variables: &vars,
        context: &ctx,
    };
    let state = DeviceState::of(evaluator.policy());
    let t0 = ts("2026-01-01T00:00:00Z");

    let valid_exemption = BlocklistExemption {
        id: "blx-valid".to_owned(),
        entry_ref: BlocklistEntryRef {
            rule_set_id: MANDATORY_SET_ID.parse::<RuleSetId>().unwrap(),
            rule_id: MANDATORY_RULE_ID.parse::<RuleId>().unwrap(),
        },
        scope: ExemptionScope::Targeted {
            endpoints: vec!["WKSTN-01".to_owned()],
            device_groups: Vec::new(),
            users: Vec::new(),
        },
        identity_narrowing: Some(IdentityNarrowing {
            sha256: Some(sha('a')),
            file_version: None,
            path_prefix: None,
        }),
        register_id: "reg-blx-1".to_owned(),
        justification: "Approved diagnostic exception".to_owned(),
        approval: TwoPersonApproval {
            first_approver: "alice".to_owned(),
            second_approver: "bob".to_owned(),
            approved_at: t0,
        },
        created_at: t0,
        expires_at: t0.plus_days(30).unwrap(),
    };

    // Active within window -> exempted -> falls through to allow rule.
    let allowed = evaluator
        .evaluate_screened(
            &subject,
            &state,
            TRACE,
            std::slice::from_ref(&valid_exemption),
            Some(t0.plus_days(5).unwrap()),
        )
        .unwrap();
    assert!(!allowed.is_blocklist_denied());
    assert_eq!(allowed.applied_exemption(), Some("blx-valid"));
    assert_eq!(allowed.decision().outcome(), Outcome::Allowed);

    // Expired -> mandatory blocklist enforces again!
    let expired = evaluator
        .evaluate_screened(
            &subject,
            &state,
            TRACE,
            std::slice::from_ref(&valid_exemption),
            Some(t0.plus_days(31).unwrap()),
        )
        .unwrap();
    assert!(expired.is_blocklist_denied());
    assert_eq!(expired.decision().outcome(), Outcome::Blocked);

    // Tenant-wide exemption -> rejected, mandatory blocklist enforces!
    let mut tenant_wide = valid_exemption.clone();
    tenant_wide.scope = ExemptionScope::TenantWide;
    let denied_tw = evaluator
        .evaluate_screened(
            &subject,
            &state,
            TRACE,
            &[tenant_wide],
            Some(t0.plus_days(5).unwrap()),
        )
        .unwrap();
    assert!(denied_tw.is_blocklist_denied());
    assert_eq!(denied_tw.decision().outcome(), Outcome::Blocked);

    // Wrong endpoint -> mandatory blocklist enforces!
    let mut wrong_ep = valid_exemption;
    wrong_ep.scope = ExemptionScope::Targeted {
        endpoints: vec!["WKSTN-99".to_owned()],
        device_groups: Vec::new(),
        users: Vec::new(),
    };
    let denied_ep = evaluator
        .evaluate_screened(
            &subject,
            &state,
            TRACE,
            &[wrong_ep],
            Some(t0.plus_days(5).unwrap()),
        )
        .unwrap();
    assert!(denied_ep.is_blocklist_denied());
    assert_eq!(denied_ep.decision().outcome(), Outcome::Blocked);
}

fn arb_precedence() -> impl Strategy<Value = PrecedenceModel> {
    prop_oneof![
        Just(PrecedenceModel::DenyWins),
        Just(PrecedenceModel::AllowWins),
        Just(PrecedenceModel::Specificity),
        Just(PrecedenceModel::FirstMatch),
        Just(PrecedenceModel::Priority),
    ]
}

fn arb_active_mode() -> impl Strategy<Value = Mode> {
    prop_oneof![
        Just(Mode::Enforce),
        Just(Mode::Audit),
        Just(Mode::Learning),
        Just(Mode::Monitor),
    ]
}

fn arb_session() -> impl Strategy<Value = Option<SessionKind>> {
    prop_oneof![
        Just(None),
        Just(Some(SessionKind::Audit)),
        Just(Some(SessionKind::FullBypass)),
    ]
}

fn arb_relaxation_kinds() -> impl Strategy<Value = Vec<RelaxationKind>> {
    prop::collection::vec(prop::sample::select(RelaxationKind::ALL), 0..=8)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn blocklist_always_wins_over_10000_random_policy_and_relaxation_combinations(
        precedence in arb_precedence(),
        mode in arb_active_mode(),
        session in arb_session(),
        lockdown in any::<bool>(),
        include_allow in any::<bool>(),
        include_ignore in any::<bool>(),
        include_trust in any::<bool>(),
        kinds in arb_relaxation_kinds(),
    ) {
        let policy = build_policy(precedence, mode, include_allow, include_ignore, include_trust);
        let evaluator = Evaluator::new(&policy).unwrap();
        let facts = sample_facts();
        let vars = PathVariables::default();
        let ctx = sample_context();
        let subject = Subject {
            object_type: ObjectType::Installer,
            facts: &facts,
            variables: &vars,
            context: &ctx,
        };
        let state = DeviceState {
            mode,
            connectivity: Connectivity::Connected,
            session,
            lockdown,
        };
        let now = ts("2026-06-01T14:00:00Z");

        let mut screened = evaluator
            .evaluate_screened(&subject, &state, TRACE, &[], Some(now))
            .unwrap();

        prop_assert!(screened.is_blocklist_denied());
        prop_assert_eq!(screened.decision().outcome(), Outcome::Blocked);
        prop_assert_eq!(screened.decision().reason_code(), ReasonCode::MandatoryDeny);

        for (idx, kind) in kinds.iter().copied().enumerate() {
            let mech = MechanismRelaxation {
                kind,
                id: format!("prop-{idx}"),
                detail: None,
                active: true,
            };
            let out = screened.apply_relaxation(&mech, &subject, now);
            prop_assert_eq!(out, RelaxationOutcome::SuppressedByBlocklist);
        }

        prop_assert!(screened.applied_relaxations().is_empty());
        prop_assert_eq!(screened.decision().outcome(), Outcome::Blocked);
        if include_allow {
            prop_assert!(screened.suppressed_relaxations().iter().any(|s| s.kind == RelaxationKind::AllowRule));
        }
        if include_ignore {
            prop_assert!(screened.suppressed_relaxations().iter().any(|s| s.kind == RelaxationKind::IgnoreRule));
        }
        if session.is_some() {
            prop_assert!(screened.suppressed_relaxations().iter().any(|s| s.kind == RelaxationKind::OtpSession));
        }
        for (idx, kind) in kinds.iter().copied().enumerate() {
            let expected = SuppressedRelaxation::new(kind, format!("prop-{idx}"));
            prop_assert!(screened.suppressed_relaxations().contains(&expected));
        }
    }
}
