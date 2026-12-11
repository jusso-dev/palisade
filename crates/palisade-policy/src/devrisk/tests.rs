//! Comprehensive unit tests for `palisade_policy::devrisk` (#172).

use std::collections::BTreeSet;

use crate::model::Mode;

use super::*;

const BASE_TS: i64 = 1_760_000_000;

fn sample_scope() -> ExceptionScope {
    ExceptionScope {
        devices: vec!["dev-wks-01".to_owned()],
        device_groups: vec!["eng-workstations".to_owned()],
        users: vec!["alice".to_owned()],
        user_groups: vec!["developers".to_owned()],
    }
}

fn sample_linked() -> Vec<LinkedObject> {
    vec![LinkedObject {
        kind: LinkedObjectKind::DevFolder,
        id: "rule-dev-folder-1".to_owned(),
    }]
}

#[test]
fn risk_table_has_100_percent_category_coverage_and_valid_metadata() {
    let table = risk_table();
    assert_eq!(table.len(), DevExceptionCategory::ALL.len());

    let mut seen = BTreeSet::new();
    for &cat in DevExceptionCategory::ALL {
        let entry = lookup_risk(cat);
        assert_eq!(entry.category, cat);
        assert!(seen.insert(cat), "duplicate category {cat}");
        assert!(!entry.mechanism_name.is_empty());
        assert!(!entry.what_it_allows.is_empty());
        assert!(!entry.threat_opened.is_empty());
        assert!(!entry.likelihood_factors.is_empty());
        assert!(!entry.default_compensating_controls.is_empty());
        assert!(!entry.affected_controls.is_empty());
        assert!(!entry.recommended_alternative.is_empty());
        assert!(!entry.default_caveats.is_empty());
        assert_eq!(entry.default_expiry_action, cat.default_expiry_action());

        let before = RiskScore::new(entry.default_risk_before.0, entry.default_risk_before.1)
            .expect("valid default_risk_before");
        let after = RiskScore::new(entry.default_risk_after.0, entry.default_risk_after.1)
            .expect("valid default_risk_after");
        assert!(after.score() <= before.score());

        // Verify parse/display/name round-trip for every category.
        assert_eq!(DevExceptionCategory::parse(cat.as_str()), Some(cat));
        assert_eq!(
            DevExceptionCategory::parse(&format!("  {}  ", cat.as_str().to_ascii_uppercase())),
            Some(cat)
        );
        assert_eq!(cat.to_string(), cat.as_str());
        assert!(!cat.display_name().is_empty());
    }
    assert_eq!(seen.len(), DevExceptionCategory::ALL.len());
    assert_eq!(DevExceptionCategory::parse("nonexistent_cat"), None);

    // Default expiry actions match issue #172.
    assert_eq!(
        DevExceptionCategory::BlocklistConflict.default_expiry_action(),
        ExpiryAction::Disable
    );
    assert_eq!(
        DevExceptionCategory::TestSigning.default_expiry_action(),
        ExpiryAction::Disable
    );
    assert_eq!(ExpiryAction::Audit.to_string(), "audit");
    assert_eq!(ExpiryAction::Disable.to_string(), "disable");
    for &cat in DevExceptionCategory::ALL {
        if !matches!(
            cat,
            DevExceptionCategory::BlocklistConflict | DevExceptionCategory::TestSigning
        ) {
            assert_eq!(cat.default_expiry_action(), ExpiryAction::Audit);
        }
    }
}

#[test]
fn render_markdown_table_contains_all_categories() {
    let md = render_markdown_table();
    assert!(md.starts_with("| Category | Mechanism |"));
    for &cat in DevExceptionCategory::ALL {
        assert!(
            md.contains(&format!("`{}`", cat.as_str())),
            "missing category {cat} in markdown table"
        );
    }
}

#[test]
fn mechanisms_map_to_all_categories_and_auto_create_valid_drafts() {
    let mut covered = BTreeSet::new();
    for &mech in DeveloperMechanism::ALL {
        let cat = mech.category();
        covered.insert(cat);
        let draft = auto_create_draft(
            mech,
            format!("exc-{}", mech.as_str()),
            format!("Auto draft for {}", mech.as_str()),
            "dev-lead",
            sample_scope(),
            sample_linked(),
            BASE_TS,
        );
        assert_eq!(draft.category, cat);
        assert_eq!(draft.status, DevExceptionStatus::Draft);
        assert_eq!(draft.expiry_action, cat.default_expiry_action());
        assert_eq!(draft.review_by, BASE_TS + MAX_REVIEW_WINDOW_SECS);
        assert!(!draft.compensating_controls.is_empty());
        assert!(draft.justification.contains(mech.as_str()));
        draft.validate().expect("auto-created draft must be valid");
    }
    assert_eq!(covered.len(), DevExceptionCategory::ALL.len());
}

#[test]
fn risk_score_bounds_and_bands() {
    assert_eq!(RiskScore::new(1, 1).unwrap().score(), 1);
    assert_eq!(RiskScore::new(2, 2).unwrap().band(), RiskBand::Low);
    assert_eq!(RiskBand::Low.to_string(), "low");

    assert_eq!(RiskScore::new(2, 3).unwrap().band(), RiskBand::Medium);
    assert_eq!(RiskBand::Medium.to_string(), "medium");

    assert_eq!(RiskScore::new(3, 4).unwrap().band(), RiskBand::High);
    assert_eq!(RiskBand::High.to_string(), "high");

    assert_eq!(RiskScore::new(4, 4).unwrap().band(), RiskBand::Critical);
    assert_eq!(RiskScore::new(5, 5).unwrap().band(), RiskBand::Critical);
    assert_eq!(RiskBand::Critical.to_string(), "critical");

    assert!(matches!(
        RiskScore::new(0, 3),
        Err(DevExceptionError::InvalidRiskScore { .. })
    ));
    assert!(matches!(
        RiskScore::new(6, 3),
        Err(DevExceptionError::InvalidRiskScore { .. })
    ));
    assert!(matches!(
        RiskScore::new(3, 0),
        Err(DevExceptionError::InvalidRiskScore { .. })
    ));
    assert!(matches!(
        RiskScore::new(3, 6),
        Err(DevExceptionError::InvalidRiskScore { .. })
    ));
}

#[test]
fn lifecycle_transitions_and_validation_errors() {
    let mut exc = auto_create_draft(
        DeveloperMechanism::DevFolder,
        "exc-1",
        "Rust target folder",
        "alice",
        sample_scope(),
        sample_linked(),
        BASE_TS,
    );
    assert_eq!(exc.status.to_string(), "draft");

    // Submit Draft -> PendingApproval.
    exc.submit_for_approval().unwrap();
    assert_eq!(exc.status, DevExceptionStatus::PendingApproval);
    assert_eq!(exc.status.to_string(), "pending_approval");

    // Cannot submit again once PendingApproval.
    let err = exc.submit_for_approval().unwrap_err();
    assert!(matches!(err, DevExceptionError::InvalidTransition { .. }));
    assert!(err.to_string().contains("cannot transition"));

    // Cannot expire before Active.
    let err = exc.expire().unwrap_err();
    assert!(matches!(err, DevExceptionError::InvalidTransition { .. }));

    // Cannot renew before Active/Expired.
    let err = exc
        .renew("sec", "CISO", "CISO", BASE_TS + 10, BASE_TS + 86_400)
        .unwrap_err();
    assert!(matches!(err, DevExceptionError::InvalidTransition { .. }));

    // Review window > 365 days rejected.
    let err = exc
        .approve(
            "sec-approver",
            "Security Architect",
            "CISO",
            BASE_TS + 100,
            BASE_TS + 100 + MAX_REVIEW_WINDOW_SECS + 1,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DevExceptionError::ReviewWindowExceeded { max_days: 365 }
    ));
    assert!(err.to_string().contains("365"));

    // Review date not after approval rejected.
    let err = exc
        .approve(
            "sec-approver",
            "Security Architect",
            "CISO",
            BASE_TS + 100,
            BASE_TS + 100,
        )
        .unwrap_err();
    assert_eq!(err, DevExceptionError::ReviewDateNotAfterReference);
    assert!(err.to_string().contains("strictly after"));

    // Missing approver rejected.
    let err = exc
        .approve(
            "   ",
            "Security Architect",
            "CISO",
            BASE_TS + 100,
            BASE_TS + 100 + 30 * SECS_PER_DAY,
        )
        .unwrap_err();
    assert_eq!(
        err,
        DevExceptionError::MissingApprovalMetadata("approved_by")
    );
    assert!(err.to_string().contains("approved_by"));

    // Approval fails and rolls back if compensating controls are empty.
    let saved_ctrls = std::mem::take(&mut exc.compensating_controls);
    let err = exc
        .approve(
            "sec-approver",
            "Security Architect",
            "CISO",
            BASE_TS + 100,
            BASE_TS + 100 + 30 * SECS_PER_DAY,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DevExceptionError::InvalidCompensatingControl(_)
    ));
    assert_eq!(exc.status, DevExceptionStatus::PendingApproval);
    assert!(exc.approved_by.is_none());
    exc.compensating_controls = saved_ctrls;

    // Valid approval succeeds.
    let review_at = BASE_TS + 100 + 90 * SECS_PER_DAY;
    exc.approve(
        "sec-approver",
        "Security Architect",
        "CISO",
        BASE_TS + 100,
        review_at,
    )
    .unwrap();
    assert_eq!(exc.status, DevExceptionStatus::Active);
    assert_eq!(exc.status.to_string(), "active");
    assert!(exc.is_active_at(BASE_TS + 100));
    assert!(!exc.is_expired_at(BASE_TS + 100));
    assert_eq!(exc.days_until_review(BASE_TS + 100), 90);
    assert_eq!(exc.days_until_review(review_at - 1), 1);
    assert_eq!(exc.days_until_review(review_at), 0);
    assert_eq!(exc.days_until_review(review_at + 2 * SECS_PER_DAY), -2);
    assert!(!exc.is_active_at(review_at));
    assert!(exc.is_expired_at(review_at));

    // Cannot approve an already Active exception.
    let err = exc
        .approve("a", "b", "c", BASE_TS + 200, review_at + 100)
        .unwrap_err();
    assert!(matches!(err, DevExceptionError::InvalidTransition { .. }));

    // Expire Active -> Expired.
    exc.expire().unwrap();
    assert_eq!(exc.status, DevExceptionStatus::Expired);
    assert_eq!(exc.status.to_string(), "expired");
    assert!(exc.is_expired_at(BASE_TS));

    // Renew Expired -> Active.
    let next_review = review_at + 180 * SECS_PER_DAY;
    exc.renew("sec-2", "CISO", "CISO", review_at, next_review)
        .unwrap();
    assert_eq!(exc.status, DevExceptionStatus::Active);
    assert_eq!(exc.review_by, next_review);
    assert!(
        exc.compensating_controls
            .iter()
            .all(|c| c.review_date == next_review)
    );

    // Retire Active -> Retired.
    exc.retire().unwrap();
    assert_eq!(exc.status, DevExceptionStatus::Retired);
    assert_eq!(exc.status.to_string(), "retired");
    assert!(!exc.is_active_at(review_at));
    assert!(!exc.is_expired_at(review_at));

    // Cannot retire twice.
    let err = exc.retire().unwrap_err();
    assert!(matches!(err, DevExceptionError::InvalidTransition { .. }));
}

#[test]
fn validate_catches_every_bad_field_variant() {
    let base = auto_create_draft(
        DeveloperMechanism::Other,
        "exc-bad",
        "Bad test",
        "owner",
        sample_scope(),
        vec![],
        BASE_TS,
    );

    // Empty title.
    let mut e = base.clone();
    e.title = "  ".to_owned();
    let err = e.validate().unwrap_err();
    assert_eq!(err, DevExceptionError::EmptyField("title"));
    assert!(err.to_string().contains("title"));

    // Empty scope.
    let mut e = base.clone();
    e.scope = ExceptionScope::default();
    let err = e.validate().unwrap_err();
    assert_eq!(err, DevExceptionError::EmptyScope);
    assert!(err.to_string().contains("scope"));

    // Invalid risk score.
    let mut e = base.clone();
    e.risk_before = RiskScore {
        likelihood: 0,
        impact: 3,
    };
    let err = e.validate().unwrap_err();
    assert!(matches!(
        err,
        DevExceptionError::InvalidRiskScore {
            field: "risk_before",
            ..
        }
    ));
    assert!(err.to_string().contains("risk_before"));

    // Empty compensating control description.
    let mut e = base.clone();
    e.compensating_controls[0].description = "".to_owned();
    let err = e.validate().unwrap_err();
    assert!(matches!(
        err,
        DevExceptionError::InvalidCompensatingControl(_)
    ));
    assert!(err.to_string().contains("compensating control"));

    // Lifetime out of range.
    let mut e = base.clone();
    e.compensating_controls[0].lifetime_days = 400;
    assert!(matches!(
        e.validate(),
        Err(DevExceptionError::InvalidCompensatingControl(_))
    ));

    // Non-positive review_date on compensating control.
    let mut e = base.clone();
    e.compensating_controls[0].review_date = 0;
    assert!(matches!(
        e.validate(),
        Err(DevExceptionError::InvalidCompensatingControl(_))
    ));

    // Active status without approval metadata.
    let mut e = base;
    e.status = DevExceptionStatus::Active;
    assert_eq!(
        e.validate(),
        Err(DevExceptionError::MissingApprovalMetadata("approved_by"))
    );
    e.approved_by = Some("approver".to_owned());
    assert_eq!(
        e.validate(),
        Err(DevExceptionError::MissingApprovalMetadata("approved_at"))
    );
}

#[test]
fn scope_matching_covers_devices_groups_and_user_only_scopes() {
    let scope = sample_scope();
    assert!(scope.matches_device("dev-wks-01", &[]));
    assert!(scope.matches_device("other-wks", &["eng-workstations".to_owned()]));
    assert!(!scope.matches_device("other-wks", &["finance".to_owned()]));

    let user_only = ExceptionScope {
        devices: vec![],
        device_groups: vec![],
        users: vec!["alice".to_owned()],
        user_groups: vec![],
    };
    assert!(!user_only.is_empty());
    assert!(user_only.matches_device("any-device", &[]));
}

#[test]
fn activation_gating_downgrades_unapproved_and_enforces_active() {
    let mut dev_folder_exc = auto_create_draft(
        DeveloperMechanism::DevFolder,
        "exc-df-1",
        "Cargo target dir",
        "alice",
        sample_scope(),
        sample_linked(),
        BASE_TS,
    );

    let rules = vec![
        // Plain non-developer rule.
        GatedRuleInput {
            rule_id: "rule-std-enforce".to_owned(),
            requested_mode: Mode::Enforce,
            linked_exception_id: None,
            category: None,
        },
        GatedRuleInput {
            rule_id: "rule-std-audit".to_owned(),
            requested_mode: Mode::Audit,
            linked_exception_id: None,
            category: None,
        },
        // Dev folder linked to Draft exception in Enforce mode -> downgraded to Audit.
        GatedRuleInput {
            rule_id: "rule-df-enforce".to_owned(),
            requested_mode: Mode::Enforce,
            linked_exception_id: Some("exc-df-1".to_owned()),
            category: Some(DevExceptionCategory::DevFolder),
        },
        // Dev folder linked to Draft exception in Audit mode -> allowed unchanged with warning.
        GatedRuleInput {
            rule_id: "rule-df-audit".to_owned(),
            requested_mode: Mode::Audit,
            linked_exception_id: Some("exc-df-1".to_owned()),
            category: Some(DevExceptionCategory::DevFolder),
        },
        // Dev allowance missing an exception link altogether.
        GatedRuleInput {
            rule_id: "rule-unlinked-dev".to_owned(),
            requested_mode: Mode::Enforce,
            linked_exception_id: None,
            category: Some(DevExceptionCategory::AiTooling),
        },
        // Unresolved exception references (enforce and monitor).
        GatedRuleInput {
            rule_id: "rule-missing-ref-enforce".to_owned(),
            requested_mode: Mode::Enforce,
            linked_exception_id: Some("exc-does-not-exist".to_owned()),
            category: Some(DevExceptionCategory::Subsystem),
        },
        GatedRuleInput {
            rule_id: "rule-missing-ref-monitor".to_owned(),
            requested_mode: Mode::Monitor,
            linked_exception_id: Some("exc-does-not-exist".to_owned()),
            category: None,
        },
    ];

    // Before approval: dev folder enforces downgraded to Audit.
    let res = compile_with_exception_gating(&rules, std::slice::from_ref(&dev_folder_exc), BASE_TS);
    assert_eq!(res.rules[0].outcome, CompiledRuleOutcome::Enforced);
    assert_eq!(res.rules[0].effective_mode, Some(Mode::Enforce));
    assert_eq!(res.rules[1].outcome, CompiledRuleOutcome::Unchanged);
    assert_eq!(res.rules[1].effective_mode, Some(Mode::Audit));

    assert_eq!(res.rules[2].outcome, CompiledRuleOutcome::DowngradedToAudit);
    assert_eq!(res.rules[2].effective_mode, Some(Mode::Audit));
    assert_eq!(res.rules[3].outcome, CompiledRuleOutcome::Unchanged);
    assert_eq!(res.rules[3].effective_mode, Some(Mode::Audit));

    assert_eq!(res.rules[4].outcome, CompiledRuleOutcome::DowngradedToAudit);
    assert_eq!(res.rules[5].outcome, CompiledRuleOutcome::DowngradedToAudit);
    assert_eq!(res.rules[6].outcome, CompiledRuleOutcome::Unchanged);
    assert_eq!(res.rules[6].effective_mode, Some(Mode::Monitor));

    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.rule_id == "rule-df-enforce"
                && d.code == CompileDiagnosticCode::ExceptionNotActive)
    );
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.rule_id == "rule-unlinked-dev"
                && d.code == CompileDiagnosticCode::MissingException)
    );
    assert!(res.diagnostics.iter().any(|d| {
        d.rule_id == "rule-missing-ref-enforce"
            && d.code == CompileDiagnosticCode::UnresolvedExceptionReference
            && d.severity == DiagnosticSeverity::Error
    }));
    assert!(res.expiry_events.is_empty());

    // After approval: dev folder rule enforces cleanly!
    dev_folder_exc
        .approve(
            "sec-approver",
            "Security Lead",
            "CISO",
            BASE_TS,
            BASE_TS + 180 * SECS_PER_DAY,
        )
        .unwrap();
    let res_active = compile_with_exception_gating(
        &rules[2..4],
        std::slice::from_ref(&dev_folder_exc),
        BASE_TS + 10,
    );
    assert_eq!(res_active.rules[0].outcome, CompiledRuleOutcome::Enforced);
    assert_eq!(res_active.rules[0].effective_mode, Some(Mode::Enforce));
    assert_eq!(res_active.rules[1].outcome, CompiledRuleOutcome::Unchanged);
    assert!(res_active.diagnostics.is_empty());
    assert!(res_active.expiry_events.is_empty());
}

#[test]
fn expiry_gating_downgrades_audit_and_disables_blocklist_and_test_signing() {
    let mut df_exc = auto_create_draft(
        DeveloperMechanism::DevFolder,
        "exc-df-exp",
        "Dev folder",
        "alice",
        sample_scope(),
        vec![],
        BASE_TS,
    );
    df_exc
        .approve("sec", "Lead", "CISO", BASE_TS, BASE_TS + 30 * SECS_PER_DAY)
        .unwrap();

    let mut bl_exc = auto_create_draft(
        DeveloperMechanism::BlocklistConflict,
        "exc-bl-exp",
        "Build engine exception",
        "alice",
        sample_scope(),
        vec![],
        BASE_TS,
    );
    bl_exc
        .approve("sec", "Lead", "CISO", BASE_TS, BASE_TS + 30 * SECS_PER_DAY)
        .unwrap();

    let rules = vec![
        GatedRuleInput {
            rule_id: "rule-df".to_owned(),
            requested_mode: Mode::Enforce,
            linked_exception_id: Some("exc-df-exp".to_owned()),
            category: Some(DevExceptionCategory::DevFolder),
        },
        GatedRuleInput {
            rule_id: "rule-bl".to_owned(),
            requested_mode: Mode::Enforce,
            linked_exception_id: Some("exc-bl-exp".to_owned()),
            category: Some(DevExceptionCategory::BlocklistConflict),
        },
        GatedRuleInput {
            rule_id: "rule-df-learning".to_owned(),
            requested_mode: Mode::Learning,
            linked_exception_id: Some("exc-df-exp".to_owned()),
            category: Some(DevExceptionCategory::DevFolder),
        },
        GatedRuleInput {
            rule_id: "rule-df-disabled".to_owned(),
            requested_mode: Mode::Disabled,
            linked_exception_id: Some("exc-df-exp".to_owned()),
            category: Some(DevExceptionCategory::DevFolder),
        },
    ];

    let after_expiry = BASE_TS + 31 * SECS_PER_DAY;
    let res = compile_with_exception_gating(&rules, &[df_exc, bl_exc], after_expiry);

    assert_eq!(res.rules[0].outcome, CompiledRuleOutcome::DowngradedToAudit);
    assert_eq!(res.rules[0].effective_mode, Some(Mode::Audit));
    assert_eq!(res.rules[1].outcome, CompiledRuleOutcome::Disabled);
    assert_eq!(res.rules[1].effective_mode, None);
    assert_eq!(res.rules[2].effective_mode, Some(Mode::Learning));
    assert_eq!(res.rules[3].effective_mode, Some(Mode::Disabled));

    assert_eq!(res.expiry_events.len(), 2);
    let bl_ev = res
        .expiry_events
        .iter()
        .find(|e| e.exception_id == "exc-bl-exp")
        .unwrap();
    assert_eq!(bl_ev.action_taken, ExpiryAction::Disable);
    assert_eq!(bl_ev.affected_rule_ids, vec!["rule-bl"]);
    let df_ev = res
        .expiry_events
        .iter()
        .find(|e| e.exception_id == "exc-df-exp")
        .unwrap();
    assert_eq!(df_ev.action_taken, ExpiryAction::Audit);
    assert_eq!(df_ev.affected_rule_ids.len(), 3);
}

#[test]
fn device_e8_outcome_labelling_covers_all_cases() {
    let groups = vec!["eng-workstations".to_owned()];

    // 1. No exceptions, enforcing -> Effective.
    let r1 = evaluate_device_outcome("dev-wks-01", &groups, true, &[], BASE_TS);
    assert_eq!(r1.overall_outcome, DeviceE8Outcome::Effective);
    assert_eq!(r1.ism_1544_outcome, DeviceE8Outcome::Effective);
    assert_eq!(r1.overall_outcome.label(), "Effective");
    assert_eq!(r1.overall_outcome.as_str(), "effective");
    assert_eq!(r1.overall_outcome.to_string(), "Effective");

    // 2. Non-enforcing -> Ineffective.
    let r2 = evaluate_device_outcome("dev-wks-01", &groups, false, &[], BASE_TS);
    assert_eq!(r2.overall_outcome, DeviceE8Outcome::Ineffective);
    assert_eq!(r2.ism_1544_outcome, DeviceE8Outcome::Ineffective);
    assert_eq!(r2.overall_outcome.as_str(), "ineffective");
    assert_eq!(r2.overall_outcome.label(), "Ineffective");
    assert_eq!(r2.overall_outcome.to_string(), "Ineffective");

    // Draft/retired exceptions do not alter an enforcing device's Effective outcome.
    let draft_exc = auto_create_draft(
        DeveloperMechanism::AiTooling,
        "exc-draft",
        "AI draft",
        "alice",
        sample_scope(),
        vec![],
        BASE_TS,
    );
    let r_draft = evaluate_device_outcome(
        "dev-wks-01",
        &groups,
        true,
        std::slice::from_ref(&draft_exc),
        BASE_TS,
    );
    assert_eq!(r_draft.overall_outcome, DeviceE8Outcome::Effective);

    // 3. Active non-blocklist dev exception -> Effective with documented exceptions.
    let mut df_exc = auto_create_draft(
        DeveloperMechanism::DevFolder,
        "exc-df",
        "Dev folder",
        "alice",
        sample_scope(),
        vec![],
        BASE_TS,
    );
    df_exc
        .approve("sec", "Lead", "CISO", BASE_TS, BASE_TS + 90 * SECS_PER_DAY)
        .unwrap();

    let r3 = evaluate_device_outcome(
        "dev-wks-01",
        &groups,
        true,
        std::slice::from_ref(&df_exc),
        BASE_TS + 10,
    );
    assert_eq!(
        r3.overall_outcome,
        DeviceE8Outcome::EffectiveWithDocumentedExceptions
    );
    assert_eq!(r3.ism_1544_outcome, DeviceE8Outcome::Effective);
    assert_eq!(
        r3.overall_outcome.label(),
        "Effective with documented exceptions"
    );
    assert_eq!(
        r3.overall_outcome.as_str(),
        "effective_with_documented_exceptions"
    );

    // Unrelated device is unaffected.
    let r_other = evaluate_device_outcome(
        "finance-wks-99",
        &["finance".to_owned()],
        true,
        std::slice::from_ref(&df_exc),
        BASE_TS + 10,
    );
    assert_eq!(r_other.overall_outcome, DeviceE8Outcome::Effective);

    // 4. Active BlocklistConflict -> Alternate control for ISM-1544 and overall.
    let mut bl_exc = auto_create_draft(
        DeveloperMechanism::BlocklistConflict,
        "exc-bl",
        "Compiler exception",
        "alice",
        sample_scope(),
        vec![],
        BASE_TS,
    );
    bl_exc
        .approve("sec", "Lead", "CISO", BASE_TS, BASE_TS + 60 * SECS_PER_DAY)
        .unwrap();

    let r4 = evaluate_device_outcome(
        "dev-wks-01",
        &groups,
        true,
        &[df_exc.clone(), bl_exc.clone()],
        BASE_TS + 10,
    );
    assert_eq!(r4.overall_outcome, DeviceE8Outcome::AlternateControl);
    assert_eq!(r4.ism_1544_outcome, DeviceE8Outcome::AlternateControl);
    assert_eq!(r4.overall_outcome.label(), "Alternate control");
    assert_eq!(r4.overall_outcome.as_str(), "alternate_control");
    assert_eq!(r4.blocklist_conflict_ids, vec!["exc-bl"]);

    // 5. Expired non-blocklist exception + active blocklist conflict -> overall Ineffective, ISM-1544 AlternateControl.
    let mut expired_df = df_exc.clone();
    expired_df.expire().unwrap();
    let r5 = evaluate_device_outcome(
        "dev-wks-01",
        &groups,
        true,
        &[expired_df.clone(), bl_exc.clone()],
        BASE_TS + 10,
    );
    assert_eq!(r5.overall_outcome, DeviceE8Outcome::Ineffective);
    assert_eq!(r5.ism_1544_outcome, DeviceE8Outcome::AlternateControl);

    // 6. Expired non-blocklist exception alone -> overall Ineffective, ISM-1544 Effective.
    let r6 = evaluate_device_outcome(
        "dev-wks-01",
        &groups,
        true,
        std::slice::from_ref(&expired_df),
        BASE_TS + 10,
    );
    assert_eq!(r6.overall_outcome, DeviceE8Outcome::Ineffective);
    assert_eq!(r6.ism_1544_outcome, DeviceE8Outcome::Effective);

    // 7. Expired blocklist conflict -> both overall and ISM-1544 Ineffective.
    let r7 = evaluate_device_outcome(
        "dev-wks-01",
        &groups,
        true,
        &[df_exc, bl_exc],
        BASE_TS + 61 * SECS_PER_DAY,
    );
    assert_eq!(r7.overall_outcome, DeviceE8Outcome::Ineffective);
    assert_eq!(r7.ism_1544_outcome, DeviceE8Outcome::Ineffective);
}
