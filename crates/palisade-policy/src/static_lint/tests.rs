//! Comprehensive unit, integration, and performance tests for `static_lint` (#191).

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::{Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};
use serde_json::Value;

use crate::model::{
    Action, AllowedEventsMode, ContainmentDirective, ContainmentProfileRef, ControlLevel,
    Criterion, Date, DenyOptions, Effects, ElevationAuth, ElevationCondition, ElevationDirective,
    EventSettings, Field, Level, LogLevel, Match, Metadata, ModeOptions, ModeTimeBox, OnExpire,
    Operator, Os, Policy, PolicyDocument, PolicySettings, PrecedenceModel, PrecedenceOptions,
    PreexistingPolicy, PriorityDirection, PromptOption, PromptSettings, RequestTemplateRef,
    RiskRating, Rule, RuleMetadata, RuleSet, RuleSetKind, SignerOptions, TbsPosition, Timestamp,
    TokenProfileRef, TrustMode, TrustSourceDirective, UnknownPolicy,
};
use crate::scope::{DeviceRef, PrincipalRef, RefList, Schedule, Scope, WellKnown};
use crate::scripts::{CmdMode, PowerShellLanguageMode, ScriptMasterMode, ScriptSettings};

use super::compat::{
    LARGE_HASH_CLUSTER_THRESHOLD, MAX_ACTIVE_NATIVE_POLICIES, MDM_WARN_SIZE_BYTES,
    is_simple_glob_regex,
};
use super::compliance::E8_REQUIRED_FILE_TYPES;
use super::security::{
    KNOWN_USER_WRITABLE_SUBFOLDERS, is_broad_path_wildcard, is_user_writable_path,
};
use super::*;

fn uuid(n: u128) -> Uuid7 {
    Uuid7::from_bytes((0x0193_6b2e_8c4a_7000_8000_0000_0000_0000u128 + n).to_be_bytes()).unwrap()
}

fn now() -> Timestamp {
    Timestamp::parse("2026-06-15T12:00:00Z").unwrap()
}

fn sha256_hex(n: usize) -> String {
    format!("{n:064x}")
}

fn good_meta() -> RuleMetadata {
    RuleMetadata::from(Metadata {
        owner: Some("sec-ops".to_owned()),
        justification: Some("Approved line-of-business application".to_owned()),
        ticket_ref: Some("CHG-1001".to_owned()),
        approved_by: Some("ciso".to_owned()),
        approved_at: Some(Timestamp::parse("2026-01-10T00:00:00Z").unwrap()),
        created_at: Some(Timestamp::parse("2026-01-10T00:00:00Z").unwrap()),
        review_by: Some(Date::parse("2026-12-31").unwrap()),
        ..Metadata::default()
    })
}

fn make_rule(id_n: u128, name: &str, match_: Match, action: Action) -> Rule {
    Rule {
        id: RuleId(uuid(id_n)),
        display_id: None,
        name: name.to_owned(),
        description: None,
        enabled: true,
        activates_at: None,
        expires_at: None,
        on_expire: OnExpire::Deactivate,
        object_types: Vec::new(),
        match_,
        catch_all: false,
        attribute: false,
        action,
        effects: Effects::default(),
        order: None,
        priority: None,
        enforcement_override: crate::model::EnforcementOverride::Inherit,
        scope: None,
        metadata: good_meta(),
    }
}

fn make_set(id_n: u128, name: &str, kind: RuleSetKind, rules: Vec<Rule>) -> RuleSet {
    RuleSet {
        id: RuleSetId(uuid(id_n)),
        name: name.to_owned(),
        description: None,
        version: None,
        kind,
        mandatory: false,
        os: Os::Windows,
        read_only: false,
        hidden: false,
        mode_override: None,
        allow_child_suppress: None,
        category_path: None,
        band: 0,
        rules,
        metadata: Metadata::default(),
    }
}

fn make_doc(rule_sets: Vec<RuleSet>) -> PolicyDocument {
    let ids = rule_sets.iter().map(|s| s.id).collect();
    PolicyDocument {
        schema_version: SchemaVersion::new(1, 0, 0),
        policy: Policy {
            id: PolicyId(uuid(1)),
            name: "Workstation Baseline".to_owned(),
            description: None,
            revision: 1,
            precedence_model: PrecedenceModel::DenyWins,
            precedence_options: PrecedenceOptions::default(),
            mode: Mode::Enforce,
            mode_options: ModeOptions::default(),
            settings: PolicySettings::default(),
            unknown: UnknownPolicy::default(),
            governance: crate::model::GovernanceSettings::default(),
            perf: crate::model::PerfSettings::default(),
            exclusions: crate::model::PerfExclusions::default(),
            rule_sets: ids,
            scope: None,
            rule_set_scopes: Vec::new(),
            location_profiles: Vec::new(),
            confirm_permit_all: None,
            metadata: Metadata::default(),
        },
        rule_sets,
    }
}

fn has_id(report: &LintReport, id: &str) -> bool {
    report.diagnostics.iter().any(|d| d.id == id)
}

fn crit(field: Field, op: Operator, vals: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, op, vals.iter().copied()))
}

// ============================================================================
// 1. Registry & Profiles Tests
// ============================================================================

#[test]
fn registry_ids_are_unique_stable_and_complete() {
    let expected: Vec<String> = (1001..=1011)
        .chain(2001..=2014)
        .chain(3001..=3009)
        .chain(4001..=4009)
        .chain(5001..=5006)
        .chain(6001..=6003)
        .map(|n| format!("PAL{n}"))
        .collect();

    assert_eq!(LINT_REGISTRY.len(), expected.len());

    let mut seen_ids = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    for (spec, exp_id) in LINT_REGISTRY.iter().zip(&expected) {
        assert_eq!(spec.id, exp_id, "lint ID order/stability mismatch");
        assert!(seen_ids.insert(spec.id), "duplicate lint ID {}", spec.id);
        assert!(
            seen_names.insert(spec.name),
            "duplicate lint name {}",
            spec.name
        );
        assert!(
            spec.name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "lint name `{}` must be kebab-case",
            spec.name
        );
        assert!(!spec.description.is_empty());
        assert!(!spec.rationale.is_empty());
        assert!(!spec.fix_hint.is_empty());
        assert_eq!(lookup_lint(spec.id), Some(spec));
        assert_eq!(lookup_lint_by_name(spec.name), Some(spec));
        assert_eq!(resolve_lint_spec(spec.id), Some(spec));
        assert_eq!(resolve_lint_spec(spec.name), Some(spec));
    }

    assert!(lookup_lint("PAL9999").is_none());
    assert!(lookup_lint_by_name("nonexistent").is_none());
    assert!(!lints_in_category(LintCategory::Correctness).is_empty());
    assert!(!lints_in_category(LintCategory::Security).is_empty());
    assert!(!lints_in_category(LintCategory::Governance).is_empty());
    assert!(!lints_in_category(LintCategory::Compliance).is_empty());
    assert!(!lints_in_category(LintCategory::Compat).is_empty());
    assert!(!lints_in_category(LintCategory::Performance).is_empty());
    assert!(!lints_in_category(LintCategory::Style).is_empty());

    // Display & parsing helpers.
    for cat in [
        LintCategory::Correctness,
        LintCategory::Security,
        LintCategory::Governance,
        LintCategory::Compliance,
        LintCategory::Compat,
        LintCategory::Performance,
        LintCategory::Style,
    ] {
        assert_eq!(cat.to_string(), cat.as_str());
    }
    for (sev, raw, sarif) in [
        (LintSeverity::Error, "error", "error"),
        (LintSeverity::Warning, "warn", "warning"),
        (LintSeverity::Info, "info", "note"),
        (LintSeverity::Hint, "hint", "note"),
    ] {
        assert_eq!(LintSeverity::parse(raw), Some(sev));
        assert_eq!(sev.sarif_level(), sarif);
        assert_eq!(sev.to_string(), sev.as_str());
    }
    assert_eq!(LintSeverity::parse("bogus"), None);
    assert_eq!(FailOn::parse("error"), Some(FailOn::Error));
    assert_eq!(FailOn::parse("warn"), Some(FailOn::Warning));
    assert_eq!(FailOn::parse("info"), Some(FailOn::Info));
    assert_eq!(FailOn::parse("hint"), Some(FailOn::Hint));
    assert_eq!(FailOn::parse("nope"), None);
    assert_eq!(
        CompileTarget::parse("palisade-agent"),
        Some(CompileTarget::PalisadeAgent)
    );
    assert_eq!(
        CompileTarget::parse("os_native_ci"),
        Some(CompileTarget::OsNativeCi)
    );
    assert_eq!(
        CompileTarget::parse("os-native-legacy"),
        Some(CompileTarget::OsNativeLegacy)
    );
    assert_eq!(CompileTarget::parse("other"), None);
}

#[test]
fn profiles_and_yaml_config_parsing() {
    for (raw, prof, is_e8, lvl) in [
        ("default", ProfileId::Default, false, None),
        ("e8-ml1", ProfileId::E8Ml1, true, Some(1)),
        ("e8_ml2", ProfileId::E8Ml2, true, Some(2)),
        ("e8-ml3", ProfileId::E8Ml3, true, Some(3)),
        ("strict", ProfileId::Strict, false, None),
        (
            "os-native-ci-compat",
            ProfileId::OsNativeCiCompat,
            false,
            None,
        ),
        (
            "os-native-legacy-compat",
            ProfileId::OsNativeLegacyCompat,
            false,
            None,
        ),
    ] {
        assert_eq!(ProfileId::parse(raw), Some(prof));
        assert_eq!(prof.is_e8(), is_e8);
        assert_eq!(prof.e8_level(), lvl);
        assert_eq!(prof.to_string(), prof.as_str());
    }
    assert_eq!(ProfileId::parse("unknown"), None);

    // Cumulative E8 profile severities.
    assert_eq!(
        profile_default_severity(ProfileId::Default, "PAL4001"),
        None
    );
    assert_eq!(profile_default_severity(ProfileId::E8Ml1, "PAL4001"), None);
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml1, "PAL4005"),
        Some(LintSeverity::Info)
    );
    assert_eq!(profile_default_severity(ProfileId::E8Ml1, "PAL5001"), None);
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml2, "PAL4001"),
        Some(LintSeverity::Error)
    );
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml2, "PAL4005"),
        Some(LintSeverity::Error)
    );
    assert_eq!(profile_default_severity(ProfileId::E8Ml2, "PAL4002"), None);
    assert_eq!(profile_default_severity(ProfileId::E8Ml2, "PAL5001"), None);
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml3, "PAL4002"),
        Some(LintSeverity::Error)
    );
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml3, "PAL4008"),
        Some(LintSeverity::Warning)
    );
    assert_eq!(profile_default_severity(ProfileId::E8Ml3, "PAL5001"), None);
    assert_eq!(
        profile_default_severity(ProfileId::Strict, "PAL3001"),
        Some(LintSeverity::Error)
    );
    assert_eq!(
        profile_default_severity(ProfileId::Strict, "PAL6003"),
        Some(LintSeverity::Hint)
    );
    assert_eq!(profile_default_severity(ProfileId::Strict, "PAL5001"), None);
    assert_eq!(
        profile_default_severity(ProfileId::OsNativeCiCompat, "PAL5001"),
        Some(LintSeverity::Warning)
    );
    assert_eq!(
        profile_default_severity(ProfileId::OsNativeCiCompat, "PAL5002"),
        None
    );
    assert_eq!(
        profile_default_severity(ProfileId::OsNativeCiCompat, "PAL4001"),
        None
    );
    assert_eq!(
        profile_default_severity(ProfileId::OsNativeLegacyCompat, "PAL5002"),
        Some(LintSeverity::Warning)
    );
    assert_eq!(
        profile_default_severity(ProfileId::OsNativeLegacyCompat, "PAL5001"),
        None
    );
    assert_eq!(
        profile_default_severity(ProfileId::OsNativeLegacyCompat, "PAL4001"),
        None
    );
    assert_eq!(
        profile_default_severity(ProfileId::Default, "PAL9999"),
        None
    );

    // Valid `.palisade-lint.yaml`.
    let yaml = "\
extends: e8-ml2
fail_on: warning
show_suppressed: true
rules:
  PAL3003: off
  publisher-without-product: error
";
    let cfg = LintConfig::from_yaml(yaml).unwrap();
    assert_eq!(cfg.profile, ProfileId::E8Ml2);
    assert_eq!(cfg.fail_on, FailOn::Warning);
    assert!(cfg.show_suppressed);
    assert_eq!(cfg.effective_severity("PAL3003"), None);
    assert_eq!(cfg.effective_severity("PAL2004"), Some(LintSeverity::Error));

    // Empty YAML returns default.
    assert_eq!(LintConfig::from_yaml("").unwrap(), LintConfig::default());

    // Error paths in `.palisade-lint.yaml`.
    for bad in [
        "[\n",
        "- not-a-map",
        "123: value",
        "extends: 42",
        "extends: nonexistent",
        "fail_on: 42",
        "fail_on: bogus",
        "show_suppressed: yes_str",
        "rules: not_a_map",
        "rules:\n  123: off",
        "rules:\n  PAL3001: 123",
        "rules:\n  PAL3001: bogus",
        "rules:\n  PAL9999: error",
        "unknown_top_key: true",
    ] {
        let err = LintConfig::from_yaml(bad).unwrap_err();
        assert!(!err.to_string().is_empty());
    }
}

// ============================================================================
// 2. Correctness Lints (PAL1001–PAL1011)
// ============================================================================

#[test]
fn correctness_duplicates_contradictions_and_shadowing() {
    let h = sha256_hex(1);
    let r1 = make_rule(
        10,
        "allow-app",
        crit(Field::HashSha256, Operator::Equals, &[&h]),
        Action::Allow {},
    );
    let r2 = make_rule(
        11,
        "allow-app-dup",
        crit(Field::HashSha256, Operator::Equals, &[&h]),
        Action::Allow {},
    );
    let r3 = make_rule(
        12,
        "deny-app-contradict",
        crit(Field::HashSha256, Operator::Equals, &[&h]),
        Action::deny(),
    );

    // DenyWins duplicate + contradiction.
    let mut doc = make_doc(vec![make_set(
        2,
        "Main",
        RuleSetKind::Mixed,
        vec![r1.clone(), r2, r3.clone()],
    )]);
    let report = lint_policy(&doc, &LintConfig::default(), &LintContext::at(now()));
    assert!(has_id(&report, "PAL1001"));
    assert!(has_id(&report, "PAL1002"));

    // FirstMatch contradiction reports winning rule.
    doc.policy.precedence_model = PrecedenceModel::FirstMatch;
    let mut r_first = r1.clone();
    r_first.order = Some(200);
    let mut r_second = r3;
    r_second.order = Some(100);
    doc.rule_sets[0].rules = vec![r_first, r_second];
    let report_fm = lint_policy(&doc, &LintConfig::default(), &LintContext::at(now()));
    let c = report_fm
        .diagnostics
        .iter()
        .find(|d| d.id == "PAL1002")
        .unwrap();
    assert!(c.message.contains("first_match"));

    // PAL1003: Path trie subsumption + signer subsumption + precedence variants + possibly shadowed.
    let broad_path = make_rule(
        20,
        "broad-pf",
        crit(
            Field::PathFull,
            Operator::StartsWith,
            &[r"C:\Program Files\Acme"],
        ),
        Action::Allow {},
    );
    let narrow_path = make_rule(
        21,
        "narrow-pf",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Program Files\Acme\app.exe"],
        ),
        Action::Allow {},
    );
    let wild_path = make_rule(
        22,
        "wild-pf",
        crit(
            Field::PathFull,
            Operator::Wildcard,
            &[r"C:\Program Files\Beta\*"],
        ),
        Action::Allow {},
    );
    let sub_wild = make_rule(
        23,
        "sub-wild",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Program Files\Beta\tool.exe"],
        ),
        Action::Allow {},
    );
    let broad_signer = make_rule(
        24,
        "broad-signer",
        crit(Field::SignerPublisher, Operator::Equals, &["Acme Corp"]),
        Action::Allow {},
    );
    let narrow_signer = make_rule(
        25,
        "narrow-signer",
        Match::All(vec![
            crit(Field::SignerPublisher, Operator::Equals, &["Acme Corp"]),
            crit(Field::MetaProductName, Operator::Equals, &["Widget"]),
        ]),
        Action::Allow {},
    );
    let mut regex_signer = make_rule(
        26,
        "regex-signer",
        crit(Field::SignerPublisher, Operator::Regex, &["^Contoso.*$"]),
        Action::Allow {},
    );
    regex_signer.order = Some(10);
    let mut exact_signer = make_rule(
        27,
        "exact-signer",
        Match::All(vec![
            crit(Field::SignerPublisher, Operator::Equals, &["Contoso Ltd"]),
            crit(Field::MetaProductName, Operator::Equals, &["Suite"]),
        ]),
        Action::Allow {},
    );
    exact_signer.order = Some(20);

    // Put regex_signer & exact_signer with shared signer key or test with DenyWins/AllowWins/Priority/Specificity.
    let doc_sub = make_doc(vec![make_set(
        3,
        "Subsumption",
        RuleSetKind::Allowlist,
        vec![
            broad_path,
            narrow_path,
            wild_path,
            sub_wild,
            broad_signer,
            narrow_signer,
        ],
    )]);
    let rep_sub = lint_policy(&doc_sub, &LintConfig::default(), &LintContext::at(now()));
    let shadowed: Vec<_> = rep_sub
        .diagnostics
        .iter()
        .filter(|d| d.id == "PAL1003")
        .collect();
    assert!(shadowed.len() >= 3);

    // Mandatory blocklist shadowing non-mandatory allow + AllowWins / Priority / Specificity.
    let mut mand_set = make_set(
        4,
        "Mandatory Deny",
        RuleSetKind::Blocklist,
        vec![make_rule(
            30,
            "mand-deny",
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(2)]),
            Action::deny(),
        )],
    );
    mand_set.mandatory = true;
    let allow_set = make_set(
        5,
        "User Allow",
        RuleSetKind::Allowlist,
        vec![make_rule(
            31,
            "shadowed-allow",
            Match::All(vec![
                crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(2)]),
                crit(Field::MetaProductName, Operator::Equals, &["Foo"]),
            ]),
            Action::Allow {},
        )],
    );
    let mut doc_m = make_doc(vec![allow_set, mand_set]);
    let rep_m = lint_policy(&doc_m, &LintConfig::default(), &LintContext::at(now()));
    assert!(has_id(&rep_m, "PAL1003"));

    // AllowWins, Priority (HigherWins & LowerWins), Specificity, and possibly-shadowed Info.
    for (model, dir) in [
        (PrecedenceModel::AllowWins, PriorityDirection::HigherWins),
        (PrecedenceModel::Priority, PriorityDirection::HigherWins),
        (PrecedenceModel::Priority, PriorityDirection::LowerWins),
        (PrecedenceModel::Specificity, PriorityDirection::HigherWins),
    ] {
        doc_m.policy.precedence_model = model;
        doc_m.policy.precedence_options.priority_direction = dir;
        let _ = lint_policy(&doc_m, &LintConfig::default(), &LintContext::at(now()));
    }

    // Possibly-shadowed info: regex + hash shared bucket.
    let h3 = sha256_hex(3);
    let r_rx = make_rule(
        35,
        "rx-rule",
        Match::All(vec![
            crit(Field::HashSha256, Operator::Equals, &[&h3]),
            crit(Field::MetaProductName, Operator::Regex, &["^App[0-9]+$"]),
        ]),
        Action::Allow {},
    );
    let r_eq = make_rule(
        36,
        "eq-rule",
        Match::All(vec![
            crit(Field::HashSha256, Operator::Equals, &[&h3]),
            crit(Field::MetaProductName, Operator::Equals, &["App1"]),
        ]),
        Action::Allow {},
    );
    let doc_poss = make_doc(vec![make_set(
        6,
        "Poss",
        RuleSetKind::Allowlist,
        vec![r_rx, r_eq],
    )]);
    let rep_poss = lint_policy(&doc_poss, &LintConfig::default(), &LintContext::at(now()));
    assert!(
        rep_poss
            .diagnostics
            .iter()
            .any(|d| d.id == "PAL1003" && d.severity == LintSeverity::Info)
    );

    // TBS signer subsumption (position Any covers Leaf).
    let tbs = sha256_hex(9);
    let mut c_any = Criterion::new(Field::SignerTbsHash, Operator::Equals, [&tbs]);
    c_any.signer = Some(Box::new(SignerOptions {
        position: Some(TbsPosition::Any),
        ..SignerOptions::default()
    }));
    let mut c_leaf = Criterion::new(Field::SignerTbsHash, Operator::Equals, [&tbs]);
    c_leaf.signer = Some(Box::new(SignerOptions {
        position: Some(TbsPosition::Leaf),
        ..SignerOptions::default()
    }));
    let r_tbs_a = make_rule(37, "tbs-any", Match::Criterion(c_any), Action::Allow {});
    let r_tbs_b = make_rule(
        38,
        "tbs-leaf",
        Match::All(vec![
            Match::Criterion(c_leaf),
            crit(Field::MetaProductName, Operator::Equals, &["X"]),
        ]),
        Action::Allow {},
    );
    let doc_tbs = make_doc(vec![make_set(
        7,
        "Tbs",
        RuleSetKind::Allowlist,
        vec![r_tbs_a, r_tbs_b],
    )]);
    assert!(has_id(
        &lint_policy(&doc_tbs, &LintConfig::default(), &LintContext::at(now())),
        "PAL1003"
    ));
}

#[test]
fn correctness_remaining_lints_pal1004_to_pal1011() {
    // PAL1004: unreachable after catch-all.
    let mut ca = make_rule(40, "Default Deny", Match::All(Vec::new()), Action::deny());
    ca.catch_all = true;
    let after = make_rule(
        41,
        "after-catch-all",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(4)]),
        Action::Allow {},
    );
    let doc_ca = make_doc(vec![make_set(
        10,
        "CA",
        RuleSetKind::Mixed,
        vec![ca, after],
    )]);
    assert!(has_id(
        &lint_policy(&doc_ca, &LintConfig::default(), &LintContext::at(now())),
        "PAL1004"
    ));

    // PAL1005 (missing rule set, library ref, template, computer group) + PAL1006 (empty policy & empty rule set).
    let mut empty_doc = make_doc(Vec::new());
    let rep_empty = lint_policy(&empty_doc, &LintConfig::default(), &LintContext::at(now()));
    assert!(has_id(&rep_empty, "PAL1006"));

    empty_doc.policy.rule_sets.push(RuleSetId(uuid(999)));
    let empty_set = make_set(11, "EmptySet", RuleSetKind::Allowlist, Vec::new());
    empty_doc.policy.rule_sets.push(empty_set.id);
    empty_doc.rule_sets.push(empty_set);

    let lib_ref_rule = make_rule(
        42,
        "has-ref",
        Match::Any(vec![Match::Not(Box::new(Match::Ref(
            crate::library::LibraryRef {
                id: crate::library::LibraryId(uuid(500)),
                pin: crate::library::Pin::Latest,
            },
        )))]),
        Action::Deny(DenyOptions {
            request_template: Some(RequestTemplateRef(uuid(501))),
            ..DenyOptions::default()
        }),
    );
    let mut contained_rule = make_rule(
        43,
        "contained-ref",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(5)]),
        Action::AllowContained(ContainmentDirective {
            profile_id: ContainmentProfileRef(uuid(502)),
        }),
    );
    contained_rule.scope = Some(Box::new(Scope {
        devices: Some(RefList {
            include: vec![DeviceRef::DirectoryComputerGroup(
                "S-1-5-21-unknown".to_owned(),
            )],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    }));
    let elev_rule = make_rule(
        44,
        "elev-ref",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(6)]),
        Action::AllowElevated(ElevationDirective {
            token_profile: TokenProfileRef(uuid(503)),
            condition: ElevationCondition::Always,
            reason_prompt: None,
            auth: ElevationAuth::None,
        }),
    );
    let refs_set = make_set(
        12,
        "Refs",
        RuleSetKind::Mixed,
        vec![lib_ref_rule, contained_rule, elev_rule],
    );
    empty_doc.policy.rule_sets.push(refs_set.id);
    empty_doc.rule_sets.push(refs_set);
    empty_doc.policy.scope = Some(Scope {
        devices: Some(RefList {
            include: vec![DeviceRef::DirectoryComputerGroup(
                "S-1-5-21-pol-unknown".to_owned(),
            )],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    });

    let mut ctx = LintContext::at(now());
    ctx.fleet = Some(FleetSnapshot {
        known_templates: BTreeSet::from(["known-tpl".to_owned()]),
        known_computer_groups: BTreeSet::from(["S-1-5-21-known".to_owned()]),
        is_supplemental: true,
        base_controls_mode: true,
        ..FleetSnapshot::default()
    });
    empty_doc.policy.mode = Mode::Audit;
    empty_doc.rule_sets[0].mode_override = Some(Mode::Audit);
    let rep_refs = lint_policy(&empty_doc, &LintConfig::default(), &ctx);
    assert!(
        rep_refs
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL1005")
            .count()
            >= 6
    );
    assert!(has_id(&rep_refs, "PAL1006"));
    assert!(
        rep_refs
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL1011")
            .count()
            >= 2
    );

    // PAL1007 (malformed version & inverted range), PAL1008 (invalid & catastrophic regex),
    // PAL1009 (expired rule), PAL1010 (duplicate rule ID & duplicate rule name).
    let r_bad_ver = make_rule(
        50,
        "bad-ver",
        Match::All(vec![
            crit(Field::MetaFileVersion, Operator::VersionEq, &["1.2.abc"]),
            crit(
                Field::MetaProductVersion,
                Operator::VersionBetween,
                &["2.0.0.0", "1.0.0.0"],
            ),
        ]),
        Action::Allow {},
    );
    let r_bad_rx = make_rule(
        51,
        "bad-rx",
        Match::All(vec![
            crit(Field::MetaProductName, Operator::Regex, &["[unclosed"]),
            crit(Field::MetaFileDescription, Operator::Regex, &["(a+)+$"]),
        ]),
        Action::Allow {},
    );
    let mut r_exp = make_rule(
        52,
        "expired-rule",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(7)]),
        Action::Allow {},
    );
    r_exp.expires_at = Some(Timestamp::parse("2025-01-01T00:00:00Z").unwrap());
    let r_dup_id = make_rule(
        52,
        "expired-rule",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(8)]),
        Action::Allow {},
    );
    let doc_defects = make_doc(vec![make_set(
        13,
        "Defects",
        RuleSetKind::Allowlist,
        vec![r_bad_ver, r_bad_rx, r_exp, r_dup_id],
    )]);
    let rep_def = lint_policy(
        &doc_defects,
        &LintConfig::default(),
        &LintContext::at(now()),
    );
    assert_eq!(
        rep_def
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL1007")
            .count(),
        2
    );
    assert_eq!(
        rep_def
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL1008")
            .count(),
        2
    );
    assert!(has_id(&rep_def, "PAL1009"));
    assert_eq!(
        rep_def
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL1010")
            .count(),
        2
    );
}

// ============================================================================
// 3. Security Lints (PAL2001–PAL2014)
// ============================================================================

#[test]
fn security_all_user_writable_subfolders_and_fleet_acl_pal2001() {
    // Every known user-writable subfolder triggers PAL2001.
    for sample in [
        r"%UserProfile%\Downloads\app.exe",
        r"%Temp%\tool.exe",
        r"%AppData%\vendor\run.exe",
        r"%LocalAppData%\pkg\bin.exe",
        r"%WinDir%\Temp\setup.exe",
        r"C:\Windows\System32\Tasks\job.exe",
        r"C:\Windows\System32\spool\drivers\color\evil.dll",
        r"C:\ProgramData\Crypto\RSA\MachineKeys\payload.exe",
        r"C:\Windows\Tasks\run.exe",
        r"C:\Windows\Temp\run.exe",
        r"C:\Windows\tracing\run.exe",
        r"C:\Windows\Registration\CRMLog\run.exe",
        r"C:\Windows\System32\Com\dmp\run.exe",
        r"C:\Windows\System32\FxsTmp\run.exe",
        r"C:\Windows\System32\spool\PRINTERS\run.exe",
        r"C:\Windows\System32\spool\SERVERS\run.exe",
    ] {
        assert!(
            is_user_writable_path(sample, &[]).is_some(),
            "expected `{sample}` to be flagged as user-writable"
        );
    }
    assert!(!KNOWN_USER_WRITABLE_SUBFOLDERS.is_empty());
    // Admin-protected folder is clean without fleet ACL issue.
    assert!(is_user_writable_path(r"C:\Program Files\Acme\app.exe", &[]).is_none());

    // Fleet ACL snapshot flags custom writable folder even under Program Files.
    let fleet_entries = vec![
        WritablePathEntry {
            path: r"C:\Program Files\SafeApp".to_owned(),
            non_admin_writable: false,
            principal: "Administrators".to_owned(),
            rights: "FullControl".to_owned(),
        },
        WritablePathEntry {
            path: r"C:\Program Files\CustomApp".to_owned(),
            non_admin_writable: true,
            principal: "Authenticated Users".to_owned(),
            rights: "WriteData, WriteDac".to_owned(),
        },
    ];
    let hit = is_user_writable_path(r"C:\Program Files\CustomApp\run.exe", &fleet_entries);
    assert!(hit.unwrap().contains("Authenticated Users"));

    // Repeated slashes and `.` / `..` path traversal must not bypass PAL2001.
    for bypass in [
        r"C:\Windows\\Temp\tool.exe",
        r"C:\Program Files\..\Users\alice\run.exe",
        r"C:\Users\.\alice\Downloads\app.exe",
        r"%WinDir%//System32/./Tasks/job.exe",
    ] {
        assert!(
            is_user_writable_path(bypass, &[]).is_some(),
            "normalised path `{bypass}` must trigger PAL2001"
        );
    }

    // Custom non-protected folder roots warn unless fleet ACLs verify admin-only.
    assert!(matches!(
        classify_folder_allow_risk(r"C:\Apps\*", &[]),
        Some(FolderAllowRisk::CustomNonProtectedRoot(_))
    ));
    assert!(matches!(
        classify_folder_allow_risk(r"\\fileserver\apps\*", &[]),
        Some(FolderAllowRisk::CustomNonProtectedRoot(_))
    ));
    assert_eq!(
        classify_folder_allow_risk(r"C:\Program Files\Vendor\*", &[]),
        None
    );
    let verified_admin_only = vec![WritablePathEntry {
        path: r"C:\Apps".to_owned(),
        principal: "BUILTIN\\Administrators".to_owned(),
        rights: "FullControl".to_owned(),
        non_admin_writable: false,
    }];
    assert_eq!(
        classify_folder_allow_risk(r"C:\Apps\*", &verified_admin_only),
        None
    );

    // Linting a folder allow targeting C:\Apps\* produces a Warning-level PAL2001.
    let custom_doc = make_doc(vec![make_set(
        1,
        "Custom",
        RuleSetKind::Allowlist,
        vec![make_rule(
            99,
            "custom-folder",
            crit(Field::PathFull, Operator::Wildcard, &[r"C:\Apps\*"]),
            Action::Allow {},
        )],
    )]);
    let rep = lint_policy(&custom_doc, &LintConfig::default(), &LintContext::at(now()));
    let pal2001 = rep
        .diagnostics
        .iter()
        .find(|d| d.id == "PAL2001")
        .expect("custom non-protected folder allow should warn with PAL2001");
    assert_eq!(pal2001.severity, LintSeverity::Warning);
}

#[test]
fn security_all_lints_pal2001_to_pal2014() {
    let mut rules = vec![
        // PAL2001
        make_rule(
            100,
            "writable-path",
            crit(
                Field::PathFull,
                Operator::StartsWith,
                &[r"C:\Windows\System32\Tasks\my.exe"],
            ),
            Action::Allow {},
        ),
        // PAL2002 (broad wildcard + mid-path wildcard + root CA only)
        make_rule(
            101,
            "broad-wild",
            crit(Field::PathFull, Operator::Wildcard, &[r"C:\*"]),
            Action::Allow {},
        ),
        make_rule(
            102,
            "root-ca-only",
            crit(
                Field::SignerRootThumbprint,
                Operator::Equals,
                &[&sha256_hex(10)],
            ),
            Action::Allow {},
        ),
        // PAL2003 (filename only)
        make_rule(
            103,
            "name-only",
            crit(Field::PathFileName, Operator::Equals, &["app.exe"]),
            Action::Allow {},
        ),
        // PAL2004 (publisher without product)
        make_rule(
            104,
            "pub-no-prod",
            crit(
                Field::SignerPublisher,
                Operator::Equals,
                &["Revoked Vendor"],
            ),
            Action::Allow {},
        ),
        // PAL2005 (expired timestamped signer -> Info)
        make_rule(
            105,
            "expired-ts-signer",
            Match::All(vec![
                crit(Field::SignerPublisher, Operator::Equals, &["Legacy Vendor"]),
                crit(Field::MetaProductName, Operator::Equals, &["OldApp"]),
            ]),
            Action::Allow {},
        ),
        // PAL2005 (expired non-timestamped signer -> Error)
        make_rule(
            106,
            "expired-nonts-signer",
            Match::All(vec![
                crit(
                    Field::SignerPublisher,
                    Operator::Equals,
                    &["Expired Vendor"],
                ),
                crit(Field::MetaProductName, Operator::Equals, &["OldApp2"]),
            ]),
            Action::Allow {},
        ),
        // PAL2006 (weak hash only)
        make_rule(
            107,
            "md5-only",
            crit(
                Field::HashMd5,
                Operator::Equals,
                &["0123456789abcdef0123456789abcdef"],
            ),
            Action::Allow {},
        ),
        // PAL2007 (allow LOLBin) + PAL2008 (unrestricted interpreter)
        make_rule(
            108,
            "allow-mshta",
            crit(
                Field::PathFull,
                Operator::Equals,
                &[r"C:\Windows\System32\mshta.exe"],
            ),
            Action::Allow {},
        ),
    ];
    // Negative PAL2008: admin-scoped interpreter should NOT trigger PAL2008.
    let mut ps_admin = make_rule(
        109,
        "allow-ps-admin",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"],
        ),
        Action::Allow {},
    );
    ps_admin.scope = Some(Box::new(Scope {
        principals: Some(RefList {
            include: vec![PrincipalRef::WellKnown(WellKnown::Administrators)],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    }));
    rules.push(ps_admin);
    // PAL2009 (catch-all allow)
    let mut ca_allow = make_rule(
        110,
        "Default Allow",
        Match::All(Vec::new()),
        Action::Allow {},
    );
    ca_allow.catch_all = true;
    rules.push(ca_allow);
    // PAL2010 (chained trust source writing to user-writable path)
    rules.push(make_rule(
        111,
        "chained-installer",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(11)]),
        Action::TrustSource(TrustSourceDirective {
            mode: TrustMode::Chained,
            scope_paths: vec![r"%AppData%\Vendor".to_owned()],
            tag_output: false,
        }),
    ));
    // PAL2011 (logging disabled on deny)
    let mut deny_nolog = make_rule(
        112,
        "deny-no-log",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(12)]),
        Action::deny(),
    );
    deny_nolog.effects.log = Some(LogLevel::Never);
    rules.push(deny_nolog);
    // Disabled rule should be skipped.
    let mut disabled = make_rule(
        113,
        "disabled-rule",
        crit(Field::PathFileName, Operator::Equals, &["ignored.exe"]),
        Action::Allow {},
    );
    disabled.enabled = false;
    rules.push(disabled);

    let mut doc = make_doc(vec![make_set(20, "Sec", RuleSetKind::Mixed, rules)]);
    // PAL2009 policy default allow + PAL2012 prompt self-approval + PAL2013 audit in prod + PAL2014 long windows.
    doc.policy.unknown.default = Level::Allow;
    doc.policy
        .unknown
        .by_location
        .insert(crate::model::LocationClass::Network, Level::Prompt);
    doc.policy.unknown.prompt = PromptSettings {
        options: vec![PromptOption::AllowOnce, PromptOption::Block],
        ..PromptSettings::default()
    };
    doc.policy.mode = Mode::Audit;
    doc.policy.metadata.tags.push("env: prod".to_owned());
    doc.policy.mode_options.time_box = Some(ModeTimeBox {
        mode: Mode::Audit,
        from: Timestamp::parse("2026-06-15T00:00:00Z").unwrap(),
        until: Timestamp::parse("2026-06-18T00:00:00Z").unwrap(),
        reason: "Long migration".to_owned(),
        ticket: None,
    });
    doc.policy.settings.override_durations = vec![2880];

    let mut certs = BTreeMap::new();
    certs.insert(
        "revoked vendor".to_owned(),
        SignerCatalogEntry {
            state: SignerCertState::Revoked,
            timestamped: false,
        },
    );
    certs.insert(
        "legacy vendor".to_owned(),
        SignerCatalogEntry {
            state: SignerCertState::Expired,
            timestamped: true,
        },
    );
    certs.insert(
        "expired vendor".to_owned(),
        SignerCatalogEntry {
            state: SignerCertState::Expired,
            timestamped: false,
        },
    );
    let mut ctx = LintContext::at(now());
    ctx.fleet = Some(FleetSnapshot {
        certificates: certs,
        extra_lolbins: BTreeSet::from(["custombin.exe".to_owned()]),
        maintenance_window_hours: vec![48],
        ..FleetSnapshot::default()
    });

    let report = lint_policy(&doc, &LintConfig::default(), &ctx);
    for id in [
        "PAL2001", "PAL2002", "PAL2003", "PAL2004", "PAL2005", "PAL2006", "PAL2007", "PAL2008",
        "PAL2009", "PAL2010", "PAL2011", "PAL2012", "PAL2013", "PAL2014",
    ] {
        assert!(has_id(&report, id), "expected `{id}` to fire");
    }
    // Timestamped expired cert was downgraded to Info.
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.id == "PAL2005" && d.severity == LintSeverity::Info)
    );
    // Admin-scoped powershell did not trigger PAL2008.
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.id == "PAL2008" && d.rule_id == Some(RuleId(uuid(109))))
    );

    // Helper checks for mid-path wildcards & broad patterns.
    assert!(is_broad_path_wildcard(r"%OSDrive%\*"));
    assert!(is_broad_path_wildcard(r"*.exe"));
    assert!(is_broad_path_wildcard(r"C:\*\App\run.exe"));
    assert!(!is_broad_path_wildcard(r"C:\Program Files\Acme\*.exe"));
}

// ============================================================================
// 4. Governance Lints (PAL3001–PAL3009)
// ============================================================================

#[test]
fn governance_all_lints_pal3001_to_pal3009() {
    // Missing owner, justification, ticket, review_by.
    let mut r_missing = make_rule(
        200,
        "missing-meta",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(20)]),
        Action::Allow {},
    );
    r_missing.metadata = RuleMetadata::default();

    // Overdue review_by (PAL3005).
    let mut r_overdue = make_rule(
        201,
        "overdue-review",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(21)]),
        Action::Allow {},
    );
    r_overdue.metadata.review_by = Some(Date::parse("2026-01-01").unwrap());

    // Review too far > 1 year (PAL3006) + incomplete exception (PAL3007).
    let mut r_exc = make_rule(
        202,
        "incomplete-exception",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(22)]),
        Action::Allow {},
    );
    r_exc.metadata.exception = true;
    r_exc.metadata.approved_by = None;
    r_exc.metadata.review_by = Some(Date::parse("2028-06-01").unwrap());
    r_exc.expires_at = Some(Timestamp::parse("2028-06-01T00:00:00Z").unwrap());

    // Exception missing expiry entirely.
    let mut r_exc2 = make_rule(
        203,
        "no-expiry-exception",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(23)]),
        Action::Allow {},
    );
    r_exc2.metadata.exception = true;
    r_exc2.metadata.compensating_controls = Some("EDR".to_owned());
    r_exc2.metadata.risk_rating = Some(RiskRating::Low);
    r_exc2.scope = Some(Box::new(Scope {
        principals: Some(RefList {
            include: vec![PrincipalRef::WellKnown(WellKnown::Administrators)],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    }));

    // Stale rule (PAL3008) — both never-hit and old-hit.
    let r_stale_never = make_rule(
        204,
        "stale-never",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(24)]),
        Action::Allow {},
    );
    let r_stale_old = make_rule(
        205,
        "stale-old",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(25)]),
        Action::Deny(DenyOptions::default()),
    );

    let doc = make_doc(vec![make_set(
        30,
        "Gov",
        RuleSetKind::Mixed,
        vec![
            r_missing,
            r_overdue,
            r_exc,
            r_exc2,
            r_stale_never,
            r_stale_old,
        ],
    )]);

    let mut rule_hits = BTreeMap::new();
    rule_hits.insert(
        RuleId(uuid(204)),
        RuleHitInfo {
            last_hit_at: None,
            days_observed: 200,
        },
    );
    rule_hits.insert(
        RuleId(uuid(205)),
        RuleHitInfo {
            last_hit_at: Some(Timestamp::parse("2025-10-01T00:00:00Z").unwrap()),
            days_observed: 300,
        },
    );

    let mut ctx = LintContext::at(now());
    ctx.fleet = Some(FleetSnapshot {
        rule_hits,
        ..FleetSnapshot::default()
    });
    // Add inline suppressions: valid, missing reason, invalid date, expired until.
    ctx.suppressions = vec![
        ScopedSuppression {
            target: SuppressionTarget::Rule(RuleId(uuid(200))),
            entry: InlineSuppression {
                id: "PAL3003".to_owned(),
                reason: Some("Legacy baseline import".to_owned()),
                until: Some("2027-01-01".to_owned()),
            },
        },
        ScopedSuppression {
            target: SuppressionTarget::Rule(RuleId(uuid(200))),
            entry: InlineSuppression {
                id: "PAL3001".to_owned(),
                reason: Some("   ".to_owned()),
                until: None,
            },
        },
        ScopedSuppression {
            target: SuppressionTarget::RuleSet(RuleSetId(uuid(30))),
            entry: InlineSuppression {
                id: "PAL3002".to_owned(),
                reason: Some("Temporary".to_owned()),
                until: Some("2026-01-01".to_owned()),
            },
        },
        ScopedSuppression {
            target: SuppressionTarget::Document,
            entry: InlineSuppression {
                id: "PAL3004".to_owned(),
                reason: Some("Bad date".to_owned()),
                until: Some("not-a-date".to_owned()),
            },
        },
    ];

    let report = lint_policy(&doc, &LintConfig::default(), &ctx);
    for id in [
        "PAL3001", "PAL3002", "PAL3004", "PAL3005", "PAL3006", "PAL3007", "PAL3008", "PAL3009",
    ] {
        assert!(has_id(&report, id), "expected `{id}` to fire");
    }
    // PAL3003 on rule 200 was validly suppressed!
    assert_eq!(report.summary.suppressed, 1);
    assert!(!has_id(&report, "PAL3003"));
    // Three invalid suppressions produced 3 PAL3009 diagnostics.
    assert_eq!(
        report
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL3009")
            .count(),
        3
    );
}

// ============================================================================
// 5. Compliance Lints (PAL4001–PAL4009)
// ============================================================================

#[test]
fn compliance_e8_ml2_and_ml3_all_lints_and_exit_code_10() {
    assert_eq!(E8_REQUIRED_FILE_TYPES.len(), 16);

    let r = make_rule(
        300,
        "good-allow",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(30)]),
        Action::Allow {},
    );
    let mut doc = make_doc(vec![make_set(40, "Apps", RuleSetKind::Allowlist, vec![r])]);
    doc.policy.mode = Mode::Audit;
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Executable, Mode::Audit);
    doc.policy.settings.driver_control = ControlLevel::Off;
    doc.policy.settings.dll_control = ControlLevel::Off;
    doc.policy.settings.script_control = ControlLevel::Off;
    doc.policy.settings.events = Some(EventSettings {
        allowed_mode: Some(AllowedEventsMode::Off),
        excluded_extensions: vec![".chm".to_owned(), ".hta".to_owned(), ".cpl".to_owned()],
        ..EventSettings::default()
    });
    doc.policy.settings.scripts = Some(ScriptSettings {
        mode: ScriptMasterMode::Disabled,
        cmd: crate::scripts::CmdSettings {
            mode: CmdMode::Off,
            ..crate::scripts::CmdSettings::default()
        },
        msi: crate::scripts::MsiSettings {
            mode: ControlLevel::Off,
            ..crate::scripts::MsiSettings::default()
        },
        powershell: crate::scripts::PowerShellSettings {
            language_mode: PowerShellLanguageMode::Full,
            ..crate::scripts::PowerShellSettings::default()
        },
        ..ScriptSettings::default()
    });
    doc.policy.unknown.preexisting_policy = PreexistingPolicy::LocalApprove;

    let mut ctx = LintContext::at(now());
    ctx.fleet = Some(FleetSnapshot {
        server_groups: vec![
            ServerGroupStatus {
                name: "DMZ Web".to_owned(),
                internet_facing: true,
                enforcing: false,
            },
            ServerGroupStatus {
                name: "Internal App".to_owned(),
                internet_facing: false,
                enforcing: false,
            },
            ServerGroupStatus {
                name: "Hardened".to_owned(),
                internet_facing: true,
                enforcing: true,
            },
        ],
        ..FleetSnapshot::default()
    });

    // E8 ML2: exits 10 with PAL4001 in SARIF and only internet-facing server flagged for PAL4007.
    let rep_ml2 = lint_policy(&doc, &LintConfig::for_profile(ProfileId::E8Ml2), &ctx);
    assert_eq!(rep_ml2.exit_code(FailOn::Error), EXIT_LINT_FAILURE);
    assert!(has_id(&rep_ml2, "PAL4001"));
    assert!(!has_id(&rep_ml2, "PAL4002"));
    assert_eq!(
        rep_ml2
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL4007")
            .count(),
        1
    );
    let sarif_text = format_sarif(&rep_ml2);
    assert!(sarif_text.contains("PAL4001"));

    // E8 ML3: triggers all PAL4001..PAL4009 and both unassigned server groups!
    let rep_ml3 = lint_policy(&doc, &LintConfig::for_profile(ProfileId::E8Ml3), &ctx);
    for id in [
        "PAL4001", "PAL4002", "PAL4003", "PAL4004", "PAL4005", "PAL4006", "PAL4007", "PAL4008",
        "PAL4009",
    ] {
        assert!(has_id(&rep_ml3, id), "expected `{id}` in e8-ml3");
    }
    assert_eq!(
        rep_ml3
            .diagnostics
            .iter()
            .filter(|d| d.id == "PAL4007")
            .count(),
        2
    );

    // Negative compliance test: fully compliant E8 ML3 policy has zero PAL4xxx diagnostics!
    let mut rec_bl = make_set(
        41,
        "Recommended Application Blocklist",
        RuleSetKind::Blocklist,
        vec![make_rule(
            301,
            "deny-mshta",
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(31)]),
            Action::deny(),
        )],
    );
    rec_bl.mandatory = true;
    let mut drv_bl = make_set(
        42,
        "Vulnerable Driver Blocklist",
        RuleSetKind::Blocklist,
        vec![make_rule(
            302,
            "deny-bad-drv",
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(32)]),
            Action::deny(),
        )],
    );
    drv_bl.mandatory = true;
    let mut clean = make_doc(vec![rec_bl, drv_bl]);
    clean.policy.settings.events = Some(EventSettings {
        allowed_mode: Some(AllowedEventsMode::Complete),
        ..EventSettings::default()
    });
    clean.policy.settings.scripts = Some(ScriptSettings::default());
    let mut clean_ctx = LintContext::at(now());
    clean_ctx.fleet = Some(FleetSnapshot {
        off_host_forwarder_configured: true,
        server_groups: vec![ServerGroupStatus {
            name: "Prod Servers".to_owned(),
            internet_facing: true,
            enforcing: true,
        }],
        ..FleetSnapshot::default()
    });
    let rep_clean = lint_policy(
        &clean,
        &LintConfig::for_profile(ProfileId::E8Ml3),
        &clean_ctx,
    );
    assert!(
        !rep_clean
            .diagnostics
            .iter()
            .any(|d| d.id.starts_with("PAL4")),
        "unexpected compliance diagnostics: {:?}",
        rep_clean.diagnostics
    );
    assert_eq!(rep_clean.exit_code(FailOn::Error), EXIT_OK);
}

// ============================================================================
// 6. Compatibility, Performance & Style Lints (PAL5001–PAL5006, PAL6001–PAL6003)
// ============================================================================

#[test]
fn compat_perf_and_style_all_lints() {
    let mut rules = Vec::new();
    // PAL5001: user condition, time condition, parent condition, cmdline, owner/ACL, containment, prompt, scope.
    let mut r_ci = make_rule(
        400,
        "ci-unsupported",
        Match::All(vec![
            crit(Field::UserSid, Operator::Equals, &["S-1-5-21-1"]),
            crit(Field::TimeWeekday, Operator::WeekdayIn, &["mon"]),
            crit(Field::ParentFileName, Operator::Equals, &["cmd.exe"]),
            crit(Field::ProcessCommandLine, Operator::Contains, &["-enc"]),
            crit(Field::PathUserCanChangeAcl, Operator::IsFalse, &[]),
        ]),
        Action::AllowContained(ContainmentDirective {
            profile_id: ContainmentProfileRef(uuid(600)),
        }),
    );
    r_ci.scope = Some(Box::new(Scope {
        principals: Some(RefList {
            include: vec![PrincipalRef::WellKnown(WellKnown::Users)],
            exclude: Vec::new(),
        }),
        schedule: Some(Schedule::default()),
        ..Scope::default()
    }));
    rules.push(r_ci);
    rules.push(make_rule(
        401,
        "ci-trust-src",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(40)]),
        Action::TrustSource(TrustSourceDirective {
            mode: TrustMode::Direct,
            scope_paths: vec![r"C:\Program Files\App".to_owned()],
            tag_output: false,
        }),
    ));
    rules.push(make_rule(
        402,
        "ci-deny-prompt",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(41)]),
        Action::Deny(DenyOptions {
            allow_request: true,
            ..DenyOptions::default()
        }),
    ));
    // PAL5003: writable path rule in CI target.
    rules.push(make_rule(
        403,
        "ci-writable-path",
        crit(Field::PathFull, Operator::StartsWith, &[r"%Temp%\app"]),
        Action::Allow {},
    ));
    // PAL5002: legacy unsupported (driver rule, page hash, signer EKU).
    let mut r_legacy = make_rule(
        404,
        "legacy-unsupported",
        Match::All(vec![
            crit(Field::HashPageSha256, Operator::Equals, &[&sha256_hex(42)]),
            crit(Field::SignerEku, Operator::MemberOf, &["1.3.6.1.5.5.7.3.3"]),
        ]),
        Action::Allow {},
    );
    r_legacy.object_types = vec![ObjectType::Driver];
    rules.push(r_legacy);
    // PAL6002: simple glob regex vs true regex.
    rules.push(make_rule(
        405,
        "simple-regex",
        Match::All(vec![
            crit(
                Field::MetaProductName,
                Operator::Regex,
                &[r"^Acme\.Tool.*$"],
            ),
            crit(
                Field::MetaCompanyName,
                Operator::Regex,
                &[r"^(Acme|Beta)[0-9]+$"],
            ),
        ]),
        Action::Allow {},
    ));

    // PAL6001: 10 hash rules sharing the same signer & product.
    let mut hash_signer_map = BTreeMap::new();
    for i in 0..LARGE_HASH_CLUSTER_THRESHOLD {
        let h = sha256_hex(1000 + i);
        hash_signer_map.insert(
            h.clone(),
            ("Acme Corp".to_owned(), "Widget Suite".to_owned()),
        );
        rules.push(make_rule(
            410 + i as u128,
            &format!("hash-cluster-{i}"),
            crit(Field::HashSha256, Operator::Equals, &[&h]),
            Action::Allow {},
        ));
    }

    let mut doc = make_doc(vec![make_set(50, "Compat", RuleSetKind::Mixed, rules)]);
    doc.policy.unknown.default = Level::Prompt;
    doc.policy
        .unknown
        .by_location
        .insert(crate::model::LocationClass::Network, Level::Restrict);
    doc.policy.scope = Some(Scope {
        principals: Some(RefList {
            include: vec![PrincipalRef::WellKnown(WellKnown::Users)],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    });

    let mut ctx = LintContext::at(now());
    ctx.compile_targets = vec![CompileTarget::OsNativeCi, CompileTarget::OsNativeLegacy];
    ctx.fleet = Some(FleetSnapshot {
        is_supplemental: true,
        supplemental_options: vec!["UMCI".to_owned(), "Enabled:Audit Mode".to_owned()],
        compiled_binary_size_bytes: Some(MDM_WARN_SIZE_BYTES + 1024),
        active_native_policy_count: MAX_ACTIVE_NATIVE_POLICIES + 5,
        hash_signer_map,
        ..FleetSnapshot::default()
    });

    let rep_ci = lint_policy(
        &doc,
        &LintConfig::for_profile(ProfileId::OsNativeCiCompat),
        &ctx,
    );
    for id in [
        "PAL5001", "PAL5003", "PAL5004", "PAL5005", "PAL5006", "PAL6001", "PAL6002",
    ] {
        assert!(
            has_id(&rep_ci, id),
            "expected `{id}` in os-native-ci-compat"
        );
    }
    let rep_leg = lint_policy(
        &doc,
        &LintConfig::for_profile(ProfileId::OsNativeLegacyCompat),
        &ctx,
    );
    assert!(has_id(&rep_leg, "PAL5002"));

    // Direct helper coverage for `is_simple_glob_regex`.
    assert!(is_simple_glob_regex(r"^C:\\Tools\\.*\.exe$"));
    assert!(!is_simple_glob_regex(""));
    assert!(!is_simple_glob_regex(r"\d+"));
    assert!(!is_simple_glob_regex(r"a.+b"));
    assert!(!is_simple_glob_regex(r"trailing\"));
}

// ============================================================================
// 7. End-to-End YAML Linting, Suppressions, Formatters (Human/JSON/SARIF/JUnit)
// ============================================================================

#[test]
fn yaml_lint_suppressions_pal6003_and_all_formatters() {
    let raw_yaml = "\
schema_version: 1.0.0
x-lint-ignore:
  - id: PAL3003
    reason: Ticket tracked in batch migration
    until: 2027-01-01
policy:
  id: 01936b2e-8c4a-7000-8000-000000000001
  name: Example Policy
  revision: 1
  mode: enforce
  rule_sets:
    - 01936b2e-8c4a-7000-8000-000000000002
rule_sets:
  - id: 01936b2e-8c4a-7000-8000-000000000002
    name: Allowlist
    kind: allowlist
    x-lint-ignore:
      - id: PAL3004
        reason: Reviewed quarterly externally
    rules:
      - id: 01936b2e-8c4a-7000-8000-000000000003
        name: Filename Allow
        x-lint-ignore: [{id: PAL3001, reason: Owned by platform team}]
        match:
          criterion:
            field: path.file_name
            operator: equals
            values: [demo.exe]
        action:
          type: allow
";
    let mut ctx = LintContext::at(now());
    ctx.source_file = Some("policies/example.yaml".to_owned());
    let cfg = LintConfig {
        show_suppressed: true,
        ..LintConfig::default()
    };

    let report = lint_yaml(raw_yaml, &cfg, &ctx).unwrap();
    assert!(has_id(&report, "PAL2003"));
    assert!(has_id(&report, "PAL6003"));
    assert!(report.summary.suppressed >= 3);
    assert_eq!(report.exit_code(FailOn::Error), EXIT_LINT_FAILURE);
    assert_eq!(report.exit_code(FailOn::Warning), EXIT_LINT_FAILURE);
    assert_eq!(report.exit_code(FailOn::Info), EXIT_LINT_FAILURE);
    assert_eq!(report.exit_code(FailOn::Hint), EXIT_LINT_FAILURE);

    // Apply PAL6003 autofix and confirm canonical YAML clears PAL6003.
    let fix = report
        .diagnostics
        .iter()
        .find(|d| d.id == "PAL6003")
        .unwrap()
        .autofix
        .as_ref()
        .unwrap();
    let rep_fixed = lint_yaml(&fix.replacement, &cfg, &ctx).unwrap();
    assert!(!has_id(&rep_fixed, "PAL6003"));

    // Invalid YAML returns YamlLintError.
    let err = lint_yaml("not: [valid: yaml", &cfg, &ctx).unwrap_err();
    assert!(!err.to_string().is_empty());

    // Human formatter with source lines and suppressed section.
    let human = format_human(&report, Some(raw_yaml), true);
    assert!(human.contains("PAL2003"));
    assert!(human.contains("Suppressed"));
    assert!(human.contains("policies/example.yaml:"));

    // JSON formatter.
    let json_text = format_json(&report, true);
    let parsed_json: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed_json["profile"], "default");
    assert!(parsed_json["diagnostics"].is_array());
    assert!(parsed_json["suppressed"].is_array());

    // SARIF 2.1.0 formatter.
    let sarif_text = format_sarif(&report);
    let sarif: Value = serde_json::from_str(&sarif_text).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["$schema"], sarif::SARIF_SCHEMA_URI);
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "palisade-lint");
    assert!(
        !run["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let first_result = &run["results"][0];
    assert!(
        first_result["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );

    // JUnit formatter (with failures, hints, and clean report).
    let junit = format_junit(&report);
    assert!(junit.contains("<testsuites>"));
    assert!(junit.contains("<failure "));
    assert!(junit.contains("<system-out>"));
    let clean_report = LintReport {
        profile: "default".to_owned(),
        summary: LintSummary::default(),
        diagnostics: Vec::new(),
        suppressed: Vec::new(),
    };
    let clean_junit = format_junit(&clean_report);
    assert!(clean_junit.contains("policy-clean"));
}

// ============================================================================
// 8. 50,000-Rule Performance Test (< 2 seconds)
// ============================================================================

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "wall-time budget check verifying 50k-rule bundle lints in < 2s (#191)"
)]
fn performance_50k_rules_lints_under_2_seconds() {
    let mut rules = Vec::with_capacity(50_000);
    for i in 0..50_000usize {
        let h = sha256_hex(i + 1);
        let r = make_rule(
            10_000 + i as u128,
            &format!("rule-{i}"),
            crit(Field::HashSha256, Operator::Equals, &[&h]),
            Action::Allow {},
        );
        rules.push(r);
    }
    let doc = make_doc(vec![make_set(
        99,
        "Scale50k",
        RuleSetKind::Allowlist,
        rules,
    )]);
    let cfg = LintConfig::default();
    let ctx = LintContext::at(now());

    let start = std::time::Instant::now();
    let report = lint_policy(&doc, &cfg, &ctx);
    let elapsed = start.elapsed();

    assert_eq!(report.summary.errors, 0);
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "50k-rule bundle lint took {:.3}s (must be < 2.0s)",
        elapsed.as_secs_f64()
    );
}

#[test]
fn coverage_edge_cases_across_all_modules() {
    // 1. profiles.rs: E8Ml1/Strict severities, malformed x-lint-ignore structures, PAL3009 off.
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml1, "PAL4004"),
        Some(LintSeverity::Error)
    );
    assert_eq!(
        profile_default_severity(ProfileId::E8Ml1, "PAL1001"),
        Some(LintSeverity::Warning)
    );
    assert_eq!(
        profile_default_severity(ProfileId::Strict, "PAL4001"),
        Some(LintSeverity::Error)
    );

    let (_, s_non_map) = extract_yaml_suppressions("- just a list\n");
    assert!(s_non_map.is_empty());

    let quirky_yaml = "\
x-lint-ignore: not-a-list
policy:
  x-lint-ignore:
    - not-a-map
    - id: ''
      reason: empty id skipped
    - id: PAL3001
      reason: valid policy ignore
rule_sets:
  - not-a-set-map
  - id: 01936b2e-8c4a-7000-8000-000000000002
    rules:
      - not-a-rule-map
      - id: 01936b2e-8c4a-7000-8000-000000000003
        name: plain
";
    let (_, extracted) = extract_yaml_suppressions(quirky_yaml);
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].entry.id, "PAL3001");

    // PAL3009 turned off via override silences invalid suppression errors cleanly.
    let mut cfg_no_3009 = LintConfig::default();
    cfg_no_3009
        .set_override("PAL3009", RuleAction::Off)
        .unwrap();
    let mut ctx_bad_sup = LintContext::at(now());
    ctx_bad_sup.suppressions = vec![
        ScopedSuppression {
            target: SuppressionTarget::Document,
            entry: InlineSuppression {
                id: "PAL3001".to_owned(),
                reason: None,
                until: None,
            },
        },
        ScopedSuppression {
            target: SuppressionTarget::Document,
            entry: InlineSuppression {
                id: "PAL3002".to_owned(),
                reason: Some("ok".to_owned()),
                until: Some("2020-01-01".to_owned()),
            },
        },
        ScopedSuppression {
            target: SuppressionTarget::Document,
            entry: InlineSuppression {
                id: "PAL3003".to_owned(),
                reason: Some("ok".to_owned()),
                until: Some("bad-date".to_owned()),
            },
        },
    ];
    let r_plain = make_rule(
        500,
        "plain-allow",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(50)]),
        Action::Allow {},
    );
    let doc_plain = make_doc(vec![make_set(
        60,
        "Plain",
        RuleSetKind::Allowlist,
        vec![r_plain],
    )]);
    let rep_no_3009 = lint_policy(&doc_plain, &cfg_no_3009, &ctx_bad_sup);
    assert!(!has_id(&rep_no_3009, "PAL3009"));

    // 2. sarif.rs: show_suppressed=false, span=None, xml_escape special chars.
    let special_diag = Diagnostic {
        id: "PAL2003".to_owned(),
        name: "filename-only-rule".to_owned(),
        category: LintCategory::Security,
        severity: LintSeverity::Error,
        message: "bad <&> \"quoted\" 'single'".to_owned(),
        rationale: "test".to_owned(),
        fix_hint: "fix <&>".to_owned(),
        ism_refs: Vec::new(),
        rule_set_id: None,
        rule_id: None,
        related_rule_id: None,
        span: None,
        autofix: None,
        suppressed: None,
    };
    let edge_rep = LintReport {
        profile: "default".to_owned(),
        summary: LintSummary {
            errors: 1,
            total_active: 1,
            ..LintSummary::default()
        },
        diagnostics: vec![special_diag],
        suppressed: Vec::new(),
    };
    let h_nosrc = format_human(&edge_rep, None, false);
    assert!(h_nosrc.contains("PAL2003"));
    let j_nosup = format_json(&edge_rep, false);
    assert!(!j_nosup.contains("\"suppressed\": ["));
    let s_nospan = format_sarif(&edge_rep);
    assert!(s_nospan.contains("<policy>"));
    let xml = format_junit(&edge_rep);
    assert!(xml.contains("&lt;&amp;&gt;"));
    assert!(xml.contains("&quot;quoted&quot;"));
    assert!(xml.contains("&apos;single&apos;"));

    // 3. governance.rs: non-stale hit + valid complete exception rule.
    let mut valid_exc = make_rule(
        501,
        "valid-exception",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(51)]),
        Action::Allow {},
    );
    valid_exc.metadata.exception = true;
    valid_exc.metadata.compensating_controls = Some("EDR + network isolation".to_owned());
    valid_exc.metadata.risk_rating = Some(RiskRating::Medium);
    valid_exc.expires_at = Some(Timestamp::parse("2026-10-01T00:00:00Z").unwrap());
    valid_exc.scope = Some(Box::new(Scope {
        principals: Some(RefList {
            include: vec![PrincipalRef::WellKnown(WellKnown::Administrators)],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    }));
    let mut doc_gov = make_doc(vec![make_set(
        61,
        "ValidGov",
        RuleSetKind::Allowlist,
        vec![valid_exc],
    )]);
    let mut ctx_gov = LintContext::at(now());
    let mut hits = BTreeMap::new();
    hits.insert(
        RuleId(uuid(501)),
        RuleHitInfo {
            last_hit_at: Some(Timestamp::parse("2026-06-10T00:00:00Z").unwrap()),
            days_observed: 30,
        },
    );
    ctx_gov.fleet = Some(FleetSnapshot {
        rule_hits: hits,
        ..FleetSnapshot::default()
    });
    let rep_gov = lint_policy(&doc_gov, &LintConfig::default(), &ctx_gov);
    assert!(!has_id(&rep_gov, "PAL3007"));
    assert!(!has_id(&rep_gov, "PAL3008"));

    // 4. compliance.rs: mode_by_type with Enforce + blocklist matched via tag.
    doc_gov
        .policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Executable, Mode::Enforce);
    let mut tagged_bl = make_set(
        62,
        "Baseline Deny",
        RuleSetKind::Blocklist,
        vec![make_rule(
            502,
            "deny-x",
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(52)]),
            Action::deny(),
        )],
    );
    tagged_bl.mandatory = true;
    tagged_bl.metadata.tags.push("lolbin".to_owned());
    doc_gov.policy.rule_sets.push(tagged_bl.id);
    doc_gov.rule_sets.push(tagged_bl);
    let rep_comp = lint_policy(
        &doc_gov,
        &LintConfig::for_profile(ProfileId::E8Ml2),
        &ctx_gov,
    );
    assert!(!has_id(&rep_comp, "PAL4001"));
    assert!(!has_id(&rep_comp, "PAL4006"));

    // 5. security.rs edge paths: valid cert, root TBS hash, subscribed LOLBin,
    //    UserIsAdmin interpreter, policy_labels env=prod, chained safe/broad, maintenance <=24h,
    //    fleet ACL without drive letter & non-match.
    let mut root_tbs = Criterion::new(Field::SignerTbsHash, Operator::Equals, [&sha256_hex(53)]);
    root_tbs.signer = Some(Box::new(SignerOptions {
        position: Some(TbsPosition::Root),
        ..SignerOptions::default()
    }));
    let r_root_tbs = make_rule(
        510,
        "root-tbs",
        Match::All(vec![
            Match::Criterion(root_tbs),
            crit(Field::PathFull, Operator::NotEquals, &[r"C:\bad.exe"]),
        ]),
        Action::Allow {},
    );
    let r_valid_cert = make_rule(
        511,
        "valid-cert",
        Match::All(vec![
            crit(Field::SignerPublisher, Operator::Equals, &["Good Vendor"]),
            crit(Field::MetaProductName, Operator::Equals, &["GoodApp"]),
        ]),
        Action::Allow {},
    );
    let r_lolbin_sub = make_rule(
        512,
        "lolbin-sub",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Windows\System32\certutil.exe"],
        ),
        Action::Allow {},
    );
    let r_admin_interp = make_rule(
        513,
        "admin-cmd",
        Match::All(vec![
            crit(Field::PathFileName, Operator::Equals, &["cmd.exe"]),
            crit(Field::UserIsAdmin, Operator::IsTrue, &[]),
        ]),
        Action::Allow {},
    );
    let r_chained_broad = make_rule(
        514,
        "chained-broad",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(54)]),
        Action::TrustSource(TrustSourceDirective {
            mode: TrustMode::Chained,
            scope_paths: vec![r"C:\Program Files\Safe".to_owned(), r"C:\*".to_owned()],
            tag_output: false,
        }),
    );
    let mut doc_sec = make_doc(vec![make_set(
        63,
        "SecEdge",
        RuleSetKind::Allowlist,
        vec![
            r_root_tbs,
            r_valid_cert,
            r_lolbin_sub,
            r_admin_interp,
            r_chained_broad,
        ],
    )]);
    doc_sec.policy.mode = Mode::Audit;
    let mut ctx_sec = LintContext::at(now());
    ctx_sec.fleet = Some(FleetSnapshot {
        recommended_app_blocklist_subscribed: true,
        policy_labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        maintenance_window_hours: vec![12],
        certificates: BTreeMap::from([(
            "good vendor".to_owned(),
            SignerCatalogEntry {
                state: SignerCertState::Valid,
                timestamped: false,
            },
        )]),
        writable_paths: vec![WritablePathEntry {
            path: r"D:\SharedBin".to_owned(),
            non_admin_writable: true,
            principal: "Users".to_owned(),
            rights: "Modify".to_owned(),
        }],
        ..FleetSnapshot::default()
    });
    let rep_sec = lint_policy(&doc_sec, &LintConfig::default(), &ctx_sec);
    assert!(has_id(&rep_sec, "PAL2002"));
    assert!(has_id(&rep_sec, "PAL2007"));
    assert!(has_id(&rep_sec, "PAL2010"));
    assert!(has_id(&rep_sec, "PAL2013"));
    assert!(!has_id(&rep_sec, "PAL2005"));
    assert!(!has_id(&rep_sec, "PAL2008"));
    assert!(!has_id(&rep_sec, "PAL2014"));
    assert!(
        is_user_writable_path(
            r"\SharedBin\a.exe",
            &ctx_sec.fleet.as_ref().unwrap().writable_paths
        )
        .is_some()
    );
    assert!(
        is_user_writable_path(
            r"\OtherDir\a.exe",
            &ctx_sec.fleet.as_ref().unwrap().writable_paths
        )
        .is_none()
    );

    // 6. compat.rs edge paths: clean CI/legacy with no fleet, disabled rule, non-base supplemental opt,
    //    small binary, <=32 policies, small hash cluster (<10), single-dot regex `a.b`.
    let mut dis_rule = make_rule(
        520,
        "disabled-compat",
        crit(Field::UserSid, Operator::Equals, &["S-1-5-18"]),
        Action::Allow {},
    );
    dis_rule.enabled = false;
    let r_dot_rx = make_rule(
        521,
        "dot-rx",
        crit(Field::MetaProductName, Operator::Regex, &["^App.1$"]),
        Action::Allow {},
    );
    let r_small_hash = make_rule(
        522,
        "small-hash",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(55)]),
        Action::Allow {},
    );
    let doc_compat_clean = make_doc(vec![make_set(
        64,
        "CompatClean",
        RuleSetKind::Allowlist,
        vec![dis_rule, r_dot_rx, r_small_hash],
    )]);
    // No fleet -> check_native_limits returns early cleanly.
    let rep_no_fleet = lint_policy(
        &doc_compat_clean,
        &LintConfig::for_profile(ProfileId::OsNativeCiCompat),
        &LintContext::at(now()),
    );
    assert!(has_id(&rep_no_fleet, "PAL6002"));
    assert!(!has_id(&rep_no_fleet, "PAL5001"));
    assert!(!has_id(&rep_no_fleet, "PAL5005"));

    let mut ctx_small = LintContext::at(now());
    ctx_small.compile_targets = vec![CompileTarget::OsNativeCi, CompileTarget::OsNativeLegacy];
    ctx_small.fleet = Some(FleetSnapshot {
        is_supplemental: true,
        supplemental_options: vec!["Enabled:Advanced Boot Options Menu".to_owned()],
        compiled_binary_size_bytes: Some(10_000),
        active_native_policy_count: 5,
        hash_signer_map: BTreeMap::from([(
            sha256_hex(55),
            ("Acme".to_owned(), "SmallApp".to_owned()),
        )]),
        ..FleetSnapshot::default()
    });
    let rep_small = lint_policy(
        &doc_compat_clean,
        &LintConfig::for_profile(ProfileId::OsNativeCiCompat),
        &ctx_small,
    );
    assert!(!has_id(&rep_small, "PAL5004"));
    assert!(!has_id(&rep_small, "PAL5005"));
    assert!(!has_id(&rep_small, "PAL5006"));
    assert!(!has_id(&rep_small, "PAL6001"));

    // 7. correctness.rs edge paths:
    //    - exact match with different object_types (skipped), same match with Audit vs Allow (neither dup nor opposite),
    //    - FirstMatch where first rule wins,
    //    - scope_and_types_cover false (narrow object_types vs broad),
    //    - negative operator skipped in indexing,
    //    - AllowWins, FirstMatch, Priority (HigherWins & LowerWins), Specificity on non-mandatory pairs,
    //    - path_pattern_covers non-matching wildcard/equals,
    //    - possibly_overlaps_same_verdict with opposite verdict,
    //    - bucket cap (> 64 peers).
    let h60 = sha256_hex(60);
    let mut r_t1 = make_rule(
        600,
        "t1",
        crit(Field::HashSha256, Operator::Equals, &[&h60]),
        Action::Allow {},
    );
    r_t1.object_types = vec![ObjectType::Executable];
    let mut r_t2 = make_rule(
        601,
        "t2",
        crit(Field::HashSha256, Operator::Equals, &[&h60]),
        Action::Allow {},
    );
    r_t2.object_types = vec![ObjectType::Library];
    let mut r_audit = make_rule(
        602,
        "t3-audit",
        crit(Field::HashSha256, Operator::Equals, &[&h60]),
        Action::Audit {},
    );
    r_audit.object_types = vec![ObjectType::Executable];

    let mut r_neg = make_rule(
        603,
        "neg-crit",
        Match::All(vec![
            crit(
                Field::PathFull,
                Operator::NotEquals,
                &[r"C:\Program Files\NoMatch\a.exe"],
            ),
            crit(
                Field::PathFull,
                Operator::Wildcard,
                &[r"C:\Program Files\Mid\*a.exe"],
            ),
        ]),
        Action::Allow {},
    );
    r_neg.priority = Some(10);
    let mut r_neg2 = make_rule(
        604,
        "neg-crit-2",
        Match::All(vec![
            crit(
                Field::PathFull,
                Operator::Equals,
                &[r"C:\Program Files\Mid\sub\b.exe"],
            ),
            crit(Field::PathFull, Operator::NotContains, &["foo"]),
        ]),
        Action::deny(),
    );
    r_neg2.priority = Some(5);

    // Non-mandatory allow vs deny sharing hash for AllowWins / FirstMatch / Priority / Specificity.
    let h61 = sha256_hex(61);
    let mut r_nm_allow = make_rule(
        605,
        "nm-allow",
        crit(Field::HashSha256, Operator::Equals, &[&h61]),
        Action::Allow {},
    );
    r_nm_allow.order = Some(1);
    r_nm_allow.priority = Some(20);
    let mut r_nm_deny = make_rule(
        606,
        "nm-deny",
        Match::All(vec![
            crit(Field::HashSha256, Operator::Equals, &[&h61]),
            crit(Field::MetaProductName, Operator::Equals, &["X"]),
        ]),
        Action::deny(),
    );
    r_nm_deny.order = Some(2);
    r_nm_deny.priority = Some(10);

    // FirstMatch contradiction where FIRST rule wins (order 1 < order 2).
    let h62 = sha256_hex(62);
    let mut r_fm1 = make_rule(
        607,
        "fm-first",
        crit(Field::HashSha256, Operator::Equals, &[&h62]),
        Action::Allow {},
    );
    r_fm1.order = Some(1);
    let mut r_fm2 = make_rule(
        608,
        "fm-second",
        crit(Field::HashSha256, Operator::Equals, &[&h62]),
        Action::deny(),
    );
    r_fm2.order = Some(2);

    // Path regex vs path equals (non-path-subsumption operator + opposite verdict).
    let r_p_rx = make_rule(
        609,
        "p-rx",
        crit(
            Field::PathFull,
            Operator::Regex,
            &[r"^C:\\Program Files\\Z.*$"],
        ),
        Action::Allow {},
    );
    let r_p_eq = make_rule(
        610,
        "p-eq",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Program Files\Z\a.exe"],
        ),
        Action::deny(),
    );

    // Path exact vs path deeper (Equals doesn't cover deeper path).
    let r_p_eq1 = make_rule(
        611,
        "p-eq1",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Program Files\Dir"],
        ),
        Action::Allow {},
    );
    let r_p_eq2 = make_rule(
        612,
        "p-eq2",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Program Files\Dir\file.exe"],
        ),
        Action::Allow {},
    );

    // Empty positive required criteria (Not node) in subsumption.
    let r_not_only = make_rule(
        613,
        "not-only",
        Match::All(vec![
            crit(Field::HashSha256, Operator::Equals, &[&h60]),
            Match::Not(Box::new(crit(
                Field::MetaProductName,
                Operator::Equals,
                &["Bad"],
            ))),
        ]),
        Action::Allow {},
    );

    // Rule with scope_and_types_cover mismatch (r_scoped_a has Executable, r_scoped_b has empty object_types).
    let mut r_scoped_a = make_rule(
        614,
        "scoped-a",
        crit(Field::SignerPublisher, Operator::Equals, &["ScopedVendor"]),
        Action::Allow {},
    );
    r_scoped_a.object_types = vec![ObjectType::Executable];
    let r_scoped_b = make_rule(
        615,
        "scoped-b",
        Match::All(vec![
            crit(Field::SignerPublisher, Operator::Equals, &["ScopedVendor"]),
            crit(Field::MetaProductName, Operator::Equals, &["Tool"]),
        ]),
        Action::Allow {},
    );

    // Policy with 70 rules sharing a hash, signer, and wildcard path to exercise MAX_BUCKET_PEERS cap!
    let mut cap_rules = vec![
        r_t1, r_t2, r_audit, r_neg, r_neg2, r_nm_allow, r_nm_deny, r_fm1, r_fm2, r_p_rx, r_p_eq,
        r_p_eq1, r_p_eq2, r_not_only, r_scoped_a, r_scoped_b,
    ];
    let shared_h = sha256_hex(70);
    for i in 0..66usize {
        cap_rules.push(make_rule(
            700 + i as u128,
            &format!("cap-{i}"),
            Match::All(vec![
                crit(Field::HashSha256, Operator::Equals, &[&shared_h]),
                crit(Field::SignerPublisher, Operator::Equals, &["CapVendor"]),
                crit(
                    Field::PathFull,
                    Operator::Wildcard,
                    &[r"C:\Program Files\Cap\*"],
                ),
                crit(
                    Field::PathDirectory,
                    Operator::Equals,
                    &[r"C:\Program Files\CapDir"],
                ),
                crit(
                    Field::MetaProductName,
                    Operator::Equals,
                    &[&format!("P{i}")],
                ),
            ]),
            Action::Allow {},
        ));
    }

    let mut doc_corr = make_doc(vec![make_set(
        65,
        "CorrEdge",
        RuleSetKind::Mixed,
        cap_rules,
    )]);
    for (model, dir) in [
        (PrecedenceModel::DenyWins, PriorityDirection::HigherWins),
        (PrecedenceModel::AllowWins, PriorityDirection::HigherWins),
        (PrecedenceModel::FirstMatch, PriorityDirection::HigherWins),
        (PrecedenceModel::Priority, PriorityDirection::HigherWins),
        (PrecedenceModel::Priority, PriorityDirection::LowerWins),
        (PrecedenceModel::Specificity, PriorityDirection::HigherWins),
    ] {
        doc_corr.policy.precedence_model = model;
        doc_corr.policy.precedence_options.priority_direction = dir;
        let _ = lint_policy(&doc_corr, &LintConfig::default(), &LintContext::at(now()));
    }

    // 8. Final targeted branch coverage:
    //    - compat.rs: rule with device-only scope (no principals/schedule),
    //    - sarif.rs: format_human with span=Some & raw_source=None,
    //    - correctness.rs: known template + known computer group + scope without devices + Allow with known_templates +
    //      Match::Any empty required_positive_criteria + Path Contains vs Equals + Path StartsWith same value as Equals.
    let mut r_dev_scope = make_rule(
        800,
        "dev-scope-only",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(80)]),
        Action::Allow {},
    );
    r_dev_scope.scope = Some(Box::new(Scope {
        devices: Some(RefList {
            include: vec![DeviceRef::DirectoryComputerGroup(
                "S-1-5-21-known".to_owned(),
            )],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    }));
    let mut r_no_dev_scope = make_rule(
        801,
        "no-dev-scope",
        crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(81)]),
        Action::Deny(DenyOptions {
            request_template: Some(RequestTemplateRef(uuid(888))),
            ..DenyOptions::default()
        }),
    );
    r_no_dev_scope.scope = Some(Box::new(Scope {
        principals: Some(RefList {
            include: vec![PrincipalRef::WellKnown(WellKnown::Users)],
            exclude: Vec::new(),
        }),
        ..Scope::default()
    }));
    let r_any_empty_req = make_rule(
        802,
        "any-req",
        Match::Any(vec![
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(82)]),
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(83)]),
        ]),
        Action::Allow {},
    );
    let r_any_peer = make_rule(
        803,
        "any-peer",
        Match::All(vec![
            crit(Field::HashSha256, Operator::Equals, &[&sha256_hex(82)]),
            crit(Field::MetaProductName, Operator::Equals, &["Z"]),
        ]),
        Action::Allow {},
    );
    let r_path_contains = make_rule(
        804,
        "path-contains",
        crit(
            Field::PathFull,
            Operator::Contains,
            &[r"C:\Program Files\Shared"],
        ),
        Action::Allow {},
    );
    let r_path_sw = make_rule(
        805,
        "path-sw-same",
        crit(
            Field::PathFull,
            Operator::StartsWith,
            &[r"C:\Program Files\Shared"],
        ),
        Action::Allow {},
    );
    let r_path_eq_same = make_rule(
        806,
        "path-eq-same",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Program Files\Shared"],
        ),
        Action::Allow {},
    );

    let doc_final = make_doc(vec![make_set(
        66,
        "FinalEdge",
        RuleSetKind::Mixed,
        vec![
            r_dev_scope,
            r_no_dev_scope,
            r_any_empty_req,
            r_any_peer,
            r_path_contains,
            r_path_sw,
            r_path_eq_same,
        ],
    )]);
    let mut ctx_final = LintContext::at(now());
    ctx_final.compile_targets = vec![CompileTarget::OsNativeCi];
    ctx_final.fleet = Some(FleetSnapshot {
        known_templates: BTreeSet::from([uuid(888).to_string()]),
        known_computer_groups: BTreeSet::from(["S-1-5-21-known".to_owned()]),
        ..FleetSnapshot::default()
    });
    let rep_final = lint_policy(
        &doc_final,
        &LintConfig::for_profile(ProfileId::OsNativeCiCompat),
        &ctx_final,
    );
    assert!(!has_id(&rep_final, "PAL1005"));
    // format_human with span=Some and raw_source=None covers the missing source line branch.
    let human_no_raw = format_human(&rep_final, None, false);
    assert!(human_no_raw.contains("--> <policy>:1:1"));
}

#[test]
fn a_comment_only_lint_config_is_the_default_and_bad_syntax_is_not() {
    for input in [
        "# Keep the default profile\n",
        "\n# one\n\n# two\n",
        "---\n",
    ] {
        assert_eq!(
            LintConfig::from_yaml(input).unwrap(),
            LintConfig::default(),
            "{input:?}"
        );
    }
    assert!(LintConfig::from_yaml("# comment\nrules: [").is_err());
    // A policy still needs a document.
    assert!(
        lint_yaml(
            "# nothing\n",
            &LintConfig::default(),
            &LintContext::at(now())
        )
        .is_err()
    );
}

#[test]
fn yaml_alias_bombs_are_rejected_by_lint_config_and_lint_yaml() {
    // Classic YAML alias-expansion bomb ("billion laughs").
    let bomb = "\
a: &a [\"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f]
";
    assert!(LintConfig::from_yaml(bomb).is_err());
    assert!(lint_yaml(bomb, &LintConfig::default(), &LintContext::at(now())).is_err());
    let (_, sups) = extract_yaml_suppressions(bomb);
    assert!(sups.is_empty());
}

#[test]
fn lint_yaml_preserves_block_scalars_containing_x_lint_ignore_text() {
    let yaml = "\
schema_version: 1.0.0
policy:
  id: 01936b2e-8c4a-7000-8000-000000000001
  name: Block Scalar Test
  description: |
    Example docs mentioning inline suppression:
    x-lint-ignore:
      - id: PAL3001
        reason: not a real suppression
  revision: 1
  mode: audit
";
    let report = lint_yaml(yaml, &LintConfig::default(), &LintContext::at(now()))
        .expect("block scalar containing x-lint-ignore text must parse cleanly");
    assert!(report.suppressed.is_empty());
}

#[test]
fn action_ignore_triggers_security_and_compat_lints() {
    let ignore_writable = make_rule(
        901,
        "ignore-users",
        crit(Field::PathFull, Operator::Wildcard, &[r"C:\Users\*"]),
        Action::Ignore {},
    );
    let ignore_all_exe = make_rule(
        902,
        "ignore-all-exe",
        crit(Field::PathFull, Operator::Wildcard, &["*.exe"]),
        Action::Ignore {},
    );
    let doc = make_doc(vec![make_set(
        90,
        "IgnoreRules",
        RuleSetKind::Allowlist,
        vec![ignore_writable, ignore_all_exe],
    )]);
    let mut ctx = LintContext::at(now());
    ctx.compile_targets = vec![CompileTarget::OsNativeCi];
    let rep = lint_policy(
        &doc,
        &LintConfig::for_profile(ProfileId::OsNativeCiCompat),
        &ctx,
    );
    assert!(has_id(&rep, "PAL2001"), "{:?}", rep.diagnostics);
    assert!(has_id(&rep, "PAL2002"), "{:?}", rep.diagnostics);
    assert!(has_id(&rep, "PAL5003"), "{:?}", rep.diagnostics);
}

#[test]
fn correctness_sub_buckets_mixed_scopes_and_distinguishes_single_star_wildcard() {
    let h = sha256_hex(99);
    // R0 has a distinct object_types filter; R1 and R2 share identical criteria and
    // object_types/scope with opposite verdicts and must still trigger PAL1002.
    let mut r0 = make_rule(
        910,
        "scoped-exe",
        crit(Field::HashSha256, Operator::Equals, &[&h]),
        Action::Allow {},
    );
    r0.object_types = vec![ObjectType::Executable];
    let mut r1 = make_rule(
        911,
        "dll-allow",
        crit(Field::HashSha256, Operator::Equals, &[&h]),
        Action::Allow {},
    );
    r1.object_types = vec![ObjectType::Library];
    let mut r2 = make_rule(
        912,
        "dll-deny",
        crit(Field::HashSha256, Operator::Equals, &[&h]),
        Action::deny(),
    );
    r2.object_types = vec![ObjectType::Library];

    let doc = make_doc(vec![make_set(
        91,
        "MixedBucket",
        RuleSetKind::Mixed,
        vec![r0, r1, r2],
    )]);
    let rep = lint_policy(&doc, &LintConfig::default(), &LintContext::at(now()));
    assert!(has_id(&rep, "PAL1002"), "{:?}", rep.diagnostics);

    // `C:\Apps\*` covers `C:\Apps\tool.exe` but does NOT shadow `C:\Apps\Sub\tool.exe`.
    let single_star = make_rule(
        920,
        "single-star",
        crit(Field::PathFull, Operator::Wildcard, &[r"C:\Apps\*"]),
        Action::Allow {},
    );
    let nested_child = make_rule(
        921,
        "nested-child",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Apps\Sub\tool.exe"],
        ),
        Action::Allow {},
    );
    let doc_star = make_doc(vec![make_set(
        92,
        "SingleStar",
        RuleSetKind::Allowlist,
        vec![single_star, nested_child],
    )]);
    let rep_star = lint_policy(&doc_star, &LintConfig::default(), &LintContext::at(now()));
    assert!(!has_id(&rep_star, "PAL1003"), "{:?}", rep_star.diagnostics);

    // `C:\Apps\**` DOES shadow `C:\Apps\Sub\tool.exe`.
    let double_star = make_rule(
        922,
        "double-star",
        crit(Field::PathFull, Operator::Wildcard, &[r"C:\Apps\**"]),
        Action::Allow {},
    );
    let nested_child2 = make_rule(
        923,
        "nested-child-2",
        crit(
            Field::PathFull,
            Operator::Equals,
            &[r"C:\Apps\Sub\tool.exe"],
        ),
        Action::Allow {},
    );
    let doc_dstar = make_doc(vec![make_set(
        93,
        "DoubleStar",
        RuleSetKind::Allowlist,
        vec![double_star, nested_child2],
    )]);
    let rep_dstar = lint_policy(&doc_dstar, &LintConfig::default(), &LintContext::at(now()));
    assert!(has_id(&rep_dstar, "PAL1003"), "{:?}", rep_dstar.diagnostics);
}

#[test]
fn security_path_normalisation_folder_allow_risk_and_yaml_suppression_edges() {
    use super::security::normalize_windows_lint_path;

    // normalize_windows_lint_path edge cases: empty, drive-relative, root-only, traversal clamp.
    assert_eq!(normalize_windows_lint_path(""), "");
    assert_eq!(normalize_windows_lint_path("   "), "");
    assert_eq!(normalize_windows_lint_path(r"C:foo\..\bar"), r"c:bar");
    assert_eq!(normalize_windows_lint_path(r"C:\"), r"c:\");
    assert_eq!(normalize_windows_lint_path(r"\\"), r"\\");
    assert_eq!(
        normalize_windows_lint_path(r"%WinDir%\..\System32\.\Tasks"),
        r"%windir%\system32\tasks"
    );
    assert_eq!(
        normalize_windows_lint_path(r"\\fileserver\share\a\..\b"),
        r"\\fileserver\share\b"
    );

    // classify_folder_allow_risk edge cases: user-writable, empty, bare filename,
    // mixed fleet entries (writable, blank path, verified cross-drive exact & child).
    assert!(matches!(
        classify_folder_allow_risk(r"C:\Users\alice\*", &[]),
        Some(FolderAllowRisk::UserWritable(_))
    ));
    assert_eq!(classify_folder_allow_risk("", &[]), None);
    assert_eq!(classify_folder_allow_risk("tool.exe", &[]), None);

    let mixed_fleet = vec![
        WritablePathEntry {
            path: String::new(),
            principal: "Everyone".to_owned(),
            rights: "WriteData".to_owned(),
            non_admin_writable: true,
        },
        WritablePathEntry {
            path: String::new(),
            principal: "BUILTIN\\Administrators".to_owned(),
            rights: "FullControl".to_owned(),
            non_admin_writable: false,
        },
        WritablePathEntry {
            path: r"D:\VerifiedApps".to_owned(),
            principal: "BUILTIN\\Administrators".to_owned(),
            rights: "FullControl".to_owned(),
            non_admin_writable: false,
        },
    ];
    assert_eq!(
        classify_folder_allow_risk(r"C:\VerifiedApps", &mixed_fleet),
        None
    );
    assert_eq!(
        classify_folder_allow_risk(r"C:\VerifiedApps\Sub\*", &mixed_fleet),
        None
    );

    // Non-path-directory/full criterion exercises `is_folder_scope_criterion` false branch.
    let fname_doc = make_doc(vec![make_set(
        94,
        "FilenameOnly",
        RuleSetKind::Allowlist,
        vec![make_rule(
            940,
            "filename-allow",
            crit(Field::PathFileName, Operator::Equals, &["tool.exe"]),
            Action::Allow {},
        )],
    )]);
    let rep_fname = lint_policy(&fname_doc, &LintConfig::default(), &LintContext::at(now()));
    assert!(!has_id(&rep_fname, "PAL2001"));

    // lint_yaml on comment-only input rejects empty YAML document cleanly.
    assert!(
        lint_yaml(
            "# only a comment\n",
            &LintConfig::default(),
            &LintContext::at(now())
        )
        .is_err()
    );

    // extract_yaml_suppressions ignores non-string rule_set/rule IDs and rule codes safely.
    let weird_yaml = "\
x-lint-ignore:
  - rule: 123
    reason: numeric rule id
rule_sets:
  - id: 100
    x-lint-ignore:
      - rule: PAL2001
        reason: numeric set id
    rules:
      - id: 200
        x-lint-ignore:
          - rule: PAL2001
            reason: numeric rule id
";
    let (_stripped, sups) = extract_yaml_suppressions(weird_yaml);
    assert!(sups.is_empty());
}
