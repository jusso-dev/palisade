use proptest::prelude::*;

use crate::model::arbitrary;
use crate::model::{
    Action, Criterion, Field, LoadError, Match, Operator, PolicyDocument, PolicySettings,
    RuleSetKind,
};
use crate::schema::CURRENT;
use crate::validate::{ErrorCode, Severity, ValidationError};

/// The smallest valid document, used as a base by tests that break one thing.
const MINIMAL: &str = r#"{
  "schema_version": "1.0.0",
  "policy": {
    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
    "name": "Minimal",
    "revision": 1,
    "mode": "audit"
  }
}"#;

fn minimal() -> PolicyDocument {
    PolicyDocument::from_json(MINIMAL).unwrap()
}

fn sha256(seed: char) -> String {
    std::iter::repeat_n(seed, 64).collect()
}

fn leaf(field: Field, operator: Operator, values: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, operator, values.iter().copied()))
}

/// Builds a document with one rule set holding one rule with this tree and action.
fn with_rule(tree: Match, action: Action) -> PolicyDocument {
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "One rule",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"]
        },
        "rule_sets": [{
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60",
            "name": "Set",
            "kind": "mixed",
            "rules": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61",
                "name": "Rule",
                "match": tree,
                "action": action
            }]
        }]
    });
    PolicyDocument::from_json(&json.to_string()).unwrap()
}

fn codes(errors: &[ValidationError]) -> Vec<(ErrorCode, &str)> {
    errors.iter().map(|e| (e.code, e.path.as_str())).collect()
}

#[test]
fn minimal_document_gets_documented_defaults() {
    let doc = minimal();
    assert_eq!(doc.policy.settings, PolicySettings::default());
    assert_eq!(doc.policy.settings.poll_interval_secs, 900);
    assert_eq!(doc.policy.settings.max_ancestor_depth, 8);
    assert!(!doc.policy.settings.capture_command_line);
    assert_eq!(
        doc.policy.precedence_model,
        crate::model::PrecedenceModel::DenyWins
    );
    let validated = doc.validate().unwrap();
    assert!(validated.warnings().is_empty());
}

#[test]
fn unknown_fields_are_rejected_everywhere() {
    let base: serde_json::Value = serde_json::from_str(MINIMAL).unwrap();
    for pointer in ["", "/policy", "/policy/settings"] {
        let mut doc = base.clone();
        if pointer == "/policy/settings" {
            doc["policy"]["settings"] = serde_json::json!({});
        }
        doc.pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("surprise".to_owned(), true.into());
        let err = PolicyDocument::from_json(&doc.to_string()).unwrap_err();
        assert!(
            err.to_string().contains("unknown field"),
            "{pointer}: {err}"
        );
    }
}

#[test]
fn enums_are_strings_not_integers() {
    let text = MINIMAL.replace("\"audit\"", "2");
    assert!(PolicyDocument::from_json(&text).is_err());
    let json = minimal().to_json_pretty().unwrap();
    assert!(json.contains("\"mode\": \"audit\""));
}

#[test]
fn schema_version_is_checked_before_the_body() {
    let newer = MINIMAL
        .replace("\"1.0.0\"", "\"2.0.0\"")
        .replace("\"revision\"", "\"renamed_in_v2\"");
    assert!(matches!(
        PolicyDocument::from_json(&newer),
        Err(LoadError::UnsupportedSchemaVersion(v)) if v.major == 2
    ));
    let minor = MINIMAL.replace("\"1.0.0\"", "\"1.7.0\"");
    assert!(PolicyDocument::from_json(&minor).is_ok());
    let missing = MINIMAL.replace("\"schema_version\": \"1.0.0\",", "");
    assert!(matches!(
        PolicyDocument::from_json(&missing),
        Err(LoadError::MissingSchemaVersion)
    ));
    let bad = MINIMAL.replace("\"1.0.0\"", "\"v1\"");
    assert!(matches!(
        PolicyDocument::from_json(&bad),
        Err(LoadError::MissingSchemaVersion)
    ));
}

#[test]
fn rename_keeps_id_and_ids_are_canonical() {
    let mut doc = minimal();
    let id = doc.policy.id;
    doc.policy.name = "Renamed".to_owned();
    let back = PolicyDocument::from_json(&doc.to_json_pretty().unwrap()).unwrap();
    assert_eq!(back.policy.id, id);
    let upper = MINIMAL.replace("0a1b2c3d4e5f", "0A1B2C3D4E5F");
    assert!(PolicyDocument::from_json(&upper).is_err());
}

#[test]
fn validation_reports_every_error_in_one_pass() {
    let mut doc = with_rule(
        Match::All(vec![
            leaf(Field::HashSha256, Operator::Wildcard, &["ABC"]),
            leaf(Field::MetaFileVersion, Operator::VersionGe, &["1.0", "2.0"]),
        ]),
        Action::Allow {},
    );
    doc.policy.name = " padded".to_owned();
    doc.policy.settings.poll_interval_secs = 10;
    doc.policy.rule_sets.push(doc.policy.rule_sets[0]);
    let errors = doc.validate().unwrap_err();
    let base = "/rule_sets/0/rules/0/match/all";
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::InvalidName, "/policy/name"),
            (
                ErrorCode::SettingOutOfRange,
                "/policy/settings/poll_interval_secs"
            ),
            (ErrorCode::DuplicateRuleSetRef, "/policy/rule_sets/1"),
            (
                ErrorCode::OperatorFieldMismatch,
                "/rule_sets/0/rules/0/match/all/0/criterion/operator"
            ),
            (
                ErrorCode::InvalidValue,
                &*format!("{base}/0/criterion/values/0")
            ),
            (
                ErrorCode::InvalidValueCount,
                &*format!("{base}/1/criterion/values")
            ),
        ]
    );
    assert!(errors.iter().all(|e| e.severity == Severity::Error));
}

#[test]
fn reversed_bounds_are_reported_with_a_misplaced_option() {
    let mut c = Criterion::new(Field::DeviceOsBuild, Operator::Between, ["22631", "19045"]);
    c.anchored = Some(false);
    let doc = with_rule(
        Match::All(vec![
            leaf(Field::HashSha256, Operator::Equals, &[&sha256('a')]),
            Match::Criterion(c),
        ]),
        Action::Deny(Default::default()),
    );
    let errors = doc.validate().unwrap_err();
    let base = "/rule_sets/0/rules/0/match/all/1/criterion";
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::OptionNotApplicable, &*format!("{base}/anchored")),
            (ErrorCode::InvalidValue, &*format!("{base}/values/1")),
        ]
    );
    // Ordered bounds: only the option.
    let mut c = Criterion::new(Field::DeviceOsBuild, Operator::Between, ["19045", "22631"]);
    c.anchored = Some(false);
    let doc = with_rule(
        Match::All(vec![
            leaf(Field::HashSha256, Operator::Equals, &[&sha256('a')]),
            Match::Criterion(c),
        ]),
        Action::Deny(Default::default()),
    );
    assert_eq!(
        codes(&doc.validate().unwrap_err()),
        vec![(ErrorCode::OptionNotApplicable, &*format!("{base}/anchored"))]
    );
}

#[test]
fn arg_index_out_of_the_schemas_range_is_rejected() {
    let at = "/rule_sets/0/rules/0/match/all/1/criterion/arg_index";
    for (index, ok) in [
        (256, false),
        (-256, false),
        (i16::MAX, false),
        (i16::MIN, false),
        (255, true),
        (-255, true),
    ] {
        let mut c = Criterion::new(Field::ProcessArgv, Operator::Equals, ["-s"]);
        c.arg_index = Some(index);
        let doc = with_rule(
            Match::All(vec![
                leaf(Field::HashSha256, Operator::Equals, &[&sha256('a')]),
                Match::Criterion(c),
            ]),
            Action::deny(),
        );
        // `process.argv` is user-controlled, so a warning comes with it.
        let errors: Vec<_> = doc
            .validate()
            .err()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        let expected = if ok {
            vec![]
        } else {
            vec![(ErrorCode::InvalidValue, at)]
        };
        assert_eq!(codes(&errors), expected, "{index}");
    }
}

#[test]
fn references_must_resolve_and_ids_must_be_unique() {
    let mut doc = with_rule(
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('a')]),
        Action::deny(),
    );
    let mut copy = doc.rule_sets[0].clone();
    copy.name = "Copy".to_owned();
    doc.rule_sets.push(copy);
    doc.policy.rule_sets.push(crate::model::RuleSetId(
        "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e99".parse().unwrap(),
    ));
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::DuplicateId, "/rule_sets/1/id"),
            (ErrorCode::UnknownRuleSet, "/policy/rule_sets/1"),
            (ErrorCode::DuplicateId, "/rule_sets/1/rules/0/id"),
        ]
    );
}

#[test]
fn tree_limits_are_enforced() {
    let hash = sha256('b');
    let mut deep = leaf(Field::HashSha256, Operator::Equals, &[&hash]);
    for _ in 0..8 {
        deep = Match::All(vec![deep]);
    }
    assert_eq!(deep.depth(), 9);
    let errors = with_rule(deep, Action::deny()).validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::TreeTooDeep, "/rule_sets/0/rules/0/match")]
    );

    let wide = Match::Any(
        (0..33)
            .map(|_| leaf(Field::HashSha256, Operator::Equals, &[&hash]))
            .collect(),
    );
    let errors = with_rule(wide, Action::deny()).validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::TooManyCriteria, "/rule_sets/0/rules/0/match")]
    );

    let values: Vec<&str> = std::iter::repeat_n(hash.as_str(), 26).collect();
    let errors = with_rule(
        leaf(Field::HashSha256, Operator::Equals, &values),
        Action::deny(),
    )
    .validate()
    .unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::InvalidValueCount,
            "/rule_sets/0/rules/0/match/criterion/values"
        )]
    );
}

#[test]
fn value_length_is_measured_in_bytes() {
    // 683 three-byte characters: 683 characters but 2049 bytes.
    let long: String = std::iter::repeat_n('\u{4e2d}', 683).collect();
    let errors = with_rule(
        Match::All(vec![
            leaf(Field::HashSha256, Operator::Equals, &[&sha256('c')]),
            leaf(Field::MetaProductName, Operator::Equals, &[&long]),
        ]),
        Action::Allow {},
    )
    .validate()
    .unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::InvalidValue,
            "/rule_sets/0/rules/0/match/all/1/criterion/values/0"
        )]
    );
}

#[test]
fn allow_rules_need_a_strong_positive_identity() {
    // Only a negated identity: nothing identifies the object.
    let negated = Match::Not(Box::new(leaf(
        Field::HashSha256,
        Operator::Equals,
        &[&sha256('d')],
    )));
    let errors = with_rule(negated.clone(), Action::Allow {})
        .validate()
        .unwrap_err();
    assert_eq!(errors[0].code, ErrorCode::NoIdentityAnchor);
    // On a deny rule, a negation alone matches almost everything (#32).
    let errors = with_rule(negated, Action::deny()).validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::NegationOnly, "/rule_sets/0/rules/0/match")]
    );

    // SHA-1 alone cannot allow (ADR 0008), but can deny.
    let sha1: String = std::iter::repeat_n('e', 40).collect();
    let weak = leaf(Field::HashSha1, Operator::Equals, &[&sha1]);
    let errors = with_rule(weak.clone(), Action::Allow {})
        .validate()
        .unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::WeakHashOnlyAllow, "/rule_sets/0/rules/0/match")]
    );
    assert!(with_rule(weak.clone(), Action::deny()).validate().is_ok());

    // `any` needs an identity on every branch.
    let path = leaf(Field::PathFull, Operator::Equals, &["C:\\Tools\\a.exe"]);
    let either = Match::Any(vec![weak.clone(), path.clone()]);
    let errors = with_rule(either, Action::Allow {}).validate().unwrap_err();
    assert_eq!(errors[0].code, ErrorCode::WeakHashOnlyAllow);
    let open_branch = Match::Any(vec![
        path.clone(),
        Match::Not(Box::new(leaf(
            Field::HashSha256,
            Operator::Equals,
            &[&sha256('9')],
        ))),
    ]);
    let errors = with_rule(open_branch, Action::Allow {})
        .validate()
        .unwrap_err();
    assert_eq!(errors[0].code, ErrorCode::NoIdentityAnchor);
    // A negative operator does not identify anything either.
    let negative = leaf(Field::PathFull, Operator::NotEquals, &["C:\\x.exe"]);
    let errors = with_rule(negative, Action::Allow {})
        .validate()
        .unwrap_err();
    assert_eq!(errors[0].code, ErrorCode::NoIdentityAnchor);
    // `all` takes the strongest child.
    let both_paths = Match::All(vec![Match::Any(vec![weak.clone(), path.clone()]), path]);
    assert!(with_rule(both_paths, Action::Allow {}).validate().is_ok());

    // SHA-1 together with SHA-256 is fine.
    let both = Match::All(vec![
        weak,
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('f')]),
    ]);
    assert!(with_rule(both, Action::Allow {}).validate().is_ok());
}

#[test]
fn mandatory_is_only_for_blocklists_of_denies() {
    let mut doc = with_rule(
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('1')]),
        Action::Audit {},
    );
    doc.rule_sets[0].mandatory = true;
    let errors = doc.clone().validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::MandatoryNotBlocklist, "/rule_sets/0/mandatory"),
            (
                ErrorCode::MandatoryRuleNotDeny,
                "/rule_sets/0/rules/0/action"
            ),
        ]
    );
    doc.rule_sets[0].kind = RuleSetKind::Blocklist;
    doc.rule_sets[0].rules[0].action = Action::deny();
    assert!(doc.clone().validate().is_ok());
    // A mandatory deny cannot be turned into a report-only rule.
    doc.rule_sets[0].rules[0].enforcement_override =
        crate::model::EnforcementOverride::NeverEnforce;
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::MandatoryRuleNotEnforced,
            "/rule_sets/0/rules/0/enforcement_override"
        )]
    );
}

#[test]
fn allow_wins_is_a_warning_not_an_error() {
    let mut doc = minimal();
    doc.policy.precedence_model = crate::model::PrecedenceModel::AllowWins;
    let validated = doc.validate().unwrap();
    assert_eq!(
        validated.warnings()[0].code,
        ErrorCode::AllowWinsNotRecommended
    );
    assert_eq!(validated.warnings()[0].severity, Severity::Warning);
}

#[test]
fn advanced_keys_need_the_registry_or_the_opt_in() {
    let mut doc = minimal();
    doc.policy.settings.advanced.insert(
        "engine.flag".to_owned(),
        crate::model::AdvancedValue::Bool(true),
    );
    let errors = doc.clone().validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::UnknownAdvancedKey,
            "/policy/settings/advanced/engine.flag"
        )]
    );
    doc.policy.settings.allow_unknown_advanced = true;
    assert!(doc.validate().is_ok());
}

#[test]
fn diagnostic_settings_support_bounded_scoped_windows() {
    use crate::model::AdvancedValue::{Int, Text};

    let mut doc = minimal();
    let settings = &mut doc.policy.settings.advanced;
    settings.insert("diagnostics.subsystem".into(), Text("inventory".into()));
    settings.insert("diagnostics.start_unix_secs".into(), Int(1_800_000_000));
    assert!(
        doc.clone().validate().is_ok(),
        "an explicit signed window should validate"
    );
    use crate::model::diagnostics::DiagnosticWindow;
    let window = DiagnosticWindow::from_settings(&doc.policy.settings)
        .unwrap()
        .unwrap();
    assert_eq!(window.ends_at - window.starts_at, 3_600_000_000);
    assert!(!window.trace);
    let mut full = doc.clone();
    full.policy
        .settings
        .advanced
        .insert("diagnostics.duration_secs".into(), Int(86_400));
    full.policy
        .settings
        .advanced
        .insert("diagnostics.level".into(), Text("trace".into()));
    assert!(full.clone().validate().is_ok());
    let window = DiagnosticWindow::from_settings(&full.policy.settings)
        .unwrap()
        .unwrap();
    assert_eq!(window.ends_at - window.starts_at, 86_400_000_000);
    assert!(window.trace);
    for (key, bad) in [
        ("diagnostics.subsystem", Text("all".into())),
        ("diagnostics.start_unix_secs", Int(-1)),
        ("diagnostics.start_unix_secs", Int(i64::MAX)),
        ("diagnostics.duration_secs", Int(0)),
        ("diagnostics.duration_secs", Int(86_401)),
        ("diagnostics.duration_secs", Text("3600".into())),
        ("diagnostics.level", Text("verbose".into())),
    ] {
        let mut broken = doc.clone();
        broken.policy.settings.allow_unknown_advanced = true;
        broken.policy.settings.advanced.insert(key.into(), bad);
        assert!(broken.validate().is_err(), "{key}");
    }
    for required in ["diagnostics.subsystem", "diagnostics.start_unix_secs"] {
        let mut partial = doc.clone();
        partial.policy.settings.advanced.remove(required);
        assert!(partial.validate().is_err());
    }
}

#[test]
fn text_limits_and_control_characters() {
    let mut doc = minimal();
    doc.policy.description = Some("x".repeat(4096));
    assert!(doc.clone().validate().is_ok());
    doc.policy.description = Some("x".repeat(4097));
    doc.policy.metadata.justification = Some("line one\nline two\ttab".to_owned());
    doc.policy.metadata.comment = Some("bell\u{7}".to_owned());
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::InvalidText, "/policy/description"),
            (ErrorCode::InvalidText, "/policy/metadata/comment"),
        ]
    );
}

#[test]
fn rule_count_limit_is_over_all_rule_sets() {
    let mut doc = with_rule(
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('2')]),
        Action::deny(),
    );
    let template = doc.rule_sets[0].rules[0].clone();
    let mut second = doc.rule_sets[0].clone();
    second.id = crate::model::RuleSetId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e90".parse().unwrap());
    doc.policy.rule_sets.push(second.id);
    doc.rule_sets.push(second);
    // Give every rule a distinct, valid UUIDv7.
    let id =
        |n: u32| crate::model::RuleId(format!("01936b2e-8c4a-7b3d-9f21-{n:012x}").parse().unwrap());
    let half = crate::model::limits::MAX_RULES_PER_POLICY / 2;
    for (s, set) in doc.rule_sets.iter_mut().enumerate() {
        set.rules = (0..half)
            .map(|i| {
                let mut r = template.clone();
                r.id = id(u32::try_from(s * half + i).unwrap());
                r
            })
            .collect();
    }
    assert!(doc.clone().validate().is_ok());
    let mut extra = template;
    extra.id = id(0xffff_fff0);
    doc.rule_sets[1].rules.push(extra);
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::TooManyRules, "/rule_sets")]
    );
}

#[test]
fn rule_shape_errors_have_codes_and_paths() {
    let mut doc = with_rule(
        Match::All(vec![
            leaf(Field::HashSha256, Operator::Equals, &[&sha256('3')]),
            Match::Any(Vec::new()),
        ]),
        Action::deny(),
    );
    let rule = &mut doc.rule_sets[0].rules[0];
    rule.display_id = Some("R-12".to_owned());
    rule.object_types = vec![
        crate::model::ObjectType::Executable,
        crate::model::ObjectType::Library,
        crate::model::ObjectType::Executable,
    ];
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (
                ErrorCode::InvalidDisplayId,
                "/rule_sets/0/rules/0/display_id"
            ),
            (
                ErrorCode::DuplicateObjectType,
                "/rule_sets/0/rules/0/object_types/2"
            ),
            (
                ErrorCode::EmptyGroup,
                "/rule_sets/0/rules/0/match/all/1/any"
            ),
        ]
    );
}

#[test]
fn validate_rejects_another_major_version() {
    let mut doc = minimal();
    doc.schema_version = crate::model::SchemaVersion::new(2, 0, 0);
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::UnsupportedSchemaVersion, "/schema_version")]
    );
}

#[test]
fn setting_ranges_are_checked() {
    let mut doc = minimal();
    let s = &mut doc.policy.settings;
    s.decision_cache_ttl_secs = 86_401;
    s.max_ancestor_depth = 0;
    s.override_durations = vec![15, 10_081, 0, 1, 2, 3];
    let errors = doc.clone().validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (
                ErrorCode::SettingOutOfRange,
                "/policy/settings/decision_cache_ttl_secs"
            ),
            (
                ErrorCode::SettingOutOfRange,
                "/policy/settings/max_ancestor_depth"
            ),
            (
                ErrorCode::SettingOutOfRange,
                "/policy/settings/override_durations"
            ),
            (
                ErrorCode::SettingOutOfRange,
                "/policy/settings/override_durations/1"
            ),
        ]
    );
    doc.policy.settings.max_ancestor_depth = 17;
    doc.policy.settings.decision_cache_ttl_secs = 0;
    doc.policy.settings.override_durations = vec![10_080];
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::SettingOutOfRange,
            "/policy/settings/max_ancestor_depth"
        )]
    );
}

#[test]
fn advanced_keys_and_values_are_bounded() {
    use crate::model::AdvancedValue;
    let mut doc = minimal();
    let s = &mut doc.policy.settings;
    s.allow_unknown_advanced = true;
    s.advanced
        .insert("ok.key".to_owned(), AdvancedValue::Int(1));
    s.advanced.insert(String::new(), AdvancedValue::Bool(true));
    s.advanced
        .insert("bad\nkey".to_owned(), AdvancedValue::Bool(true));
    // The reported path uses JSON Pointer escaping (RFC 6901).
    s.advanced
        .insert("a/b~c".to_owned(), AdvancedValue::Bool(true));
    s.advanced
        .insert("k".repeat(129), AdvancedValue::Bool(true));
    s.advanced.insert(
        "text.tab".to_owned(),
        AdvancedValue::Text("a\tb".to_owned()),
    );
    s.advanced.insert(
        "text.long".to_owned(),
        AdvancedValue::Text("x".repeat(2049)),
    );
    let errors = doc.clone().validate().unwrap_err();
    let long_key = format!("/policy/settings/advanced/{}", "k".repeat(129));
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::InvalidAdvancedKey, "/policy/settings/advanced/"),
            (
                ErrorCode::InvalidAdvancedKey,
                "/policy/settings/advanced/a~1b~0c"
            ),
            (
                ErrorCode::InvalidAdvancedKey,
                "/policy/settings/advanced/bad\nkey"
            ),
            (ErrorCode::InvalidAdvancedKey, long_key.as_str()),
            (
                ErrorCode::InvalidValue,
                "/policy/settings/advanced/text.long"
            ),
            (
                ErrorCode::InvalidValue,
                "/policy/settings/advanced/text.tab"
            ),
        ]
    );
    let mut doc = minimal();
    doc.policy.settings.allow_unknown_advanced = true;
    for i in 0..257 {
        doc.policy
            .settings
            .advanced
            .insert(format!("k{i}"), AdvancedValue::Bool(true));
    }
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::SettingOutOfRange, "/policy/settings/advanced")]
    );
}

#[test]
fn tags_are_trimmed_and_unique() {
    let mut doc = minimal();
    doc.policy.metadata.tags = vec!["prod".to_owned(), " prod ".to_owned(), "prod".to_owned()];
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::InvalidTag, "/policy/metadata/tags/1"),
            (ErrorCode::InvalidTag, "/policy/metadata/tags/2"),
        ]
    );
}

#[test]
fn duplicate_map_keys_are_rejected() {
    for settings in [
        r#"{"script_control_by_kind": {"powershell": "enforce", "powershell": "off"}}"#,
        r#"{"allow_unknown_advanced": true, "advanced": {"a": 1, "a": 2}}"#,
    ] {
        let text = MINIMAL.replace(
            "\"mode\": \"audit\"",
            &format!("\"mode\": \"audit\", \"settings\": {settings}"),
        );
        let err = PolicyDocument::from_json(&text).unwrap_err();
        assert!(err.to_string().contains("duplicate key"), "{err}");
    }
    let text = MINIMAL.replace(
        "\"mode\": \"audit\"",
        r#""mode": "audit", "mode_options": {"mode_by_type": {"library": "audit", "library": "enforce"}}"#,
    );
    let err = PolicyDocument::from_json(&text).unwrap_err();
    assert!(err.to_string().contains("duplicate key"), "{err}");
}

#[test]
fn rule_set_count_is_bounded() {
    let mut doc = minimal();
    let id = |n: usize| {
        crate::model::RuleSetId(format!("01936b2e-8c4a-7b3d-9f21-{n:012x}").parse().unwrap())
    };
    doc.policy.rule_sets = (0..1001).map(id).collect();
    let errors = doc.validate().unwrap_err();
    // Also reported: each reference is unknown, since the sets are not in the document.
    assert!(
        codes(&errors).contains(&(ErrorCode::TooManyRuleSets, "/policy/rule_sets")),
        "{errors:?}"
    );
}

#[test]
fn names_reject_bidirectional_formatting() {
    let mut doc = minimal();
    doc.policy.name = "invoice\u{202e}fdp.exe".to_owned();
    doc.policy.metadata.tags = vec!["a\u{2066}b".to_owned()];
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (ErrorCode::InvalidName, "/policy/name"),
            (ErrorCode::InvalidTag, "/policy/metadata/tags/0"),
        ]
    );
}

#[test]
fn deep_trees_drop_without_overflow() {
    let mut tree = leaf(Field::HashSha256, Operator::Equals, &[&sha256('4')]);
    for i in 0..200_000 {
        tree = if i % 2 == 0 {
            Match::Not(Box::new(tree))
        } else {
            Match::All(vec![tree])
        };
    }
    assert!(tree.depth() > 100_000);
    drop(tree);
}

#[test]
fn error_display_is_stable() {
    let mut doc = minimal();
    doc.policy.name = String::new();
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        errors[0].to_string(),
        "error[invalid_name] /policy/name: must not be empty or only whitespace"
    );
}

#[test]
fn schema_version_constant_matches_written_documents() {
    let json = minimal().to_json_pretty().unwrap();
    assert!(json.contains(&format!("\"schema_version\": \"{CURRENT}\"")));
}

struct CompiledSchema {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

thread_local! {
    static SCHEMA: CompiledSchema = {
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.enable_format_assertions();
        compiler.add_resource(crate::schema::SCHEMA_ID, crate::schema::generate()).unwrap();
        let index = compiler.compile(crate::schema::SCHEMA_ID, &mut schemas).unwrap();
        CompiledSchema { schemas, index }
    };
}

fn cases(default: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default);
    ProptestConfig::with_cases(cases)
}

proptest! {
    #![proptest_config(cases(512))]

    #[test]
    fn generated_documents_are_valid(doc in arbitrary::document_with_lifecycle()) {
        let result = doc.validate();
        prop_assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn generated_documents_match_the_json_schema(doc in arbitrary::document_with_lifecycle()) {
        let value = serde_json::to_value(&doc).unwrap();
        let result = SCHEMA.with(|s| s.schemas.validate(&value, s.index).map_err(|e| format!("{e:#}")));
        prop_assert!(result.is_ok(), "{}", result.err().unwrap_or_default());
    }

    #[test]
    fn from_json_never_panics(text in "\\PC{0,200}") {
        let _ = PolicyDocument::from_json(&text);
    }
}

proptest! {
    // The acceptance criterion in #30: 10k random policies round-trip.
    #![proptest_config(cases(10_000))]

    #[test]
    fn json_round_trip_is_lossless(doc in arbitrary::document_with_lifecycle()) {
        let text = doc.to_json_pretty().unwrap();
        let back = PolicyDocument::from_json(&text).unwrap();
        prop_assert_eq!(&back, &doc);
        // Serialising again gives the same bytes.
        prop_assert_eq!(back.to_json_pretty().unwrap(), text);
    }
}

#[test]
fn hash_values_are_normalised_on_validation() {
    let upper = format!("0x{}", sha256('A'));
    let doc = with_rule(
        leaf(Field::HashSha256, Operator::Equals, &[&upper]),
        Action::deny(),
    );
    let validated = doc.validate().unwrap();
    let Match::Criterion(c) = &validated.document().rule_sets[0].rules[0].match_ else {
        panic!("not a criterion");
    };
    assert_eq!(c.values, vec![sha256('a')]);
    // Normalising again changes nothing.
    let again = validated.into_document().validate().unwrap();
    let Match::Criterion(c) = &again.document().rule_sets[0].rules[0].match_ else {
        panic!("not a criterion");
    };
    assert_eq!(c.values, vec![sha256('a')]);
}

#[test]
fn negation_alone_is_an_error_for_every_action() {
    let negated = leaf(Field::PathFull, Operator::NotEquals, &["C:\\Tools\\a.exe"]);
    for (action, code) in [
        (Action::Allow {}, ErrorCode::NoIdentityAnchor),
        (Action::deny(), ErrorCode::NegationOnly),
        (Action::Audit {}, ErrorCode::NegationOnly),
    ] {
        let errors = with_rule(negated.clone(), action.clone())
            .validate()
            .unwrap_err();
        assert_eq!(
            codes(&errors),
            vec![(code, "/rule_sets/0/rules/0/match")],
            "{action:?}"
        );
    }
    // With a positive criterion beside it, the negation is fine.
    let anchored = Match::All(vec![
        leaf(Field::PathExtension, Operator::Equals, &["exe"]),
        negated,
    ]);
    assert!(with_rule(anchored, Action::deny()).validate().is_ok());
}

#[test]
fn weak_identity_allow_rules_warn() {
    let name_only = leaf(Field::PathFileName, Operator::Equals, &["setup.exe"]);
    let validated = with_rule(name_only.clone(), Action::Allow {})
        .validate()
        .unwrap();
    assert_eq!(
        codes(validated.warnings()),
        vec![(ErrorCode::WeakIdentity, "/rule_sets/0/rules/0/match")]
    );
    assert_eq!(validated.warnings()[0].severity, Severity::Warning);
    // A deny rule may use a weak identity.
    assert!(
        with_rule(name_only.clone(), Action::deny())
            .validate()
            .unwrap()
            .warnings()
            .is_empty()
    );
    // Publisher and product together is the recommended allow form.
    let publisher_product = Match::All(vec![
        leaf(Field::SignerPublisher, Operator::Equals, &["Example Ltd"]),
        leaf(
            Field::MetaProductName,
            Operator::Equals,
            &["Example Editor"],
        ),
    ]);
    assert!(
        with_rule(publisher_product, Action::Allow {})
            .validate()
            .unwrap()
            .warnings()
            .is_empty()
    );
    // `any` is as weak as its weakest branch.
    let either = Match::Any(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('5')]),
        name_only,
    ]);
    let validated = with_rule(either, Action::Allow {}).validate().unwrap();
    assert_eq!(validated.warnings()[0].code, ErrorCode::WeakIdentity);
}

#[test]
fn regex_and_pattern_problems_are_reported() {
    let tree = Match::All(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('6')]),
        leaf(Field::MetaProductName, Operator::Regex, &["ok.*", "a(?!b)"]),
        leaf(Field::MetaProductName, Operator::NotRegex, &["(a)\\1"]),
        leaf(Field::MetaProductName, Operator::Regex, &["a("]),
        leaf(
            Field::MetaProductName,
            Operator::Regex,
            &["(((a{100}){100}){100})"],
        ),
        leaf(
            Field::MetaFileVersion,
            Operator::VersionBetween,
            &["3.0", "2.0"],
        ),
        leaf(Field::PathFull, Operator::StartsWith, &["%NOPE%\\x"]),
    ]);
    let errors = with_rule(tree, Action::deny()).validate().unwrap_err();
    let base = "/rule_sets/0/rules/0/match/all";
    assert_eq!(
        codes(&errors),
        vec![
            (
                ErrorCode::UnsupportedRegex,
                &*format!("{base}/1/criterion/values/1")
            ),
            (
                ErrorCode::UnsupportedRegex,
                &*format!("{base}/2/criterion/values/0")
            ),
            (
                ErrorCode::InvalidRegex,
                &*format!("{base}/3/criterion/values/0")
            ),
            (
                ErrorCode::PatternTooLarge,
                &*format!("{base}/4/criterion/values/0")
            ),
            (
                ErrorCode::InvalidValue,
                &*format!("{base}/5/criterion/values/1")
            ),
            (
                ErrorCode::InvalidValue,
                &*format!("{base}/6/criterion/values/0")
            ),
        ]
    );
    assert!(
        errors[0].message.contains("not_regex"),
        "{}",
        errors[0].message
    );
}

#[test]
fn regex_count_is_capped_per_policy() {
    let regex = |i: usize| leaf(Field::MetaProductName, Operator::Regex, &[&format!("a{i}")]);
    let mut doc = with_rule(regex(0), Action::deny());
    let rule = doc.rule_sets[0].rules[0].clone();
    // 81 rules of 25 values each: 2025 regular expressions.
    let values: Vec<String> = (0..25).map(|i| format!("a{i}")).collect();
    doc.rule_sets[0].rules = (0..81u8)
        .map(|i| {
            let mut r = rule.clone();
            let mut id = *r.id.0.as_bytes();
            id[15] = i;
            r.id = crate::model::RuleId(palisade_core::Uuid7::from_bytes(id).unwrap());
            r.match_ = Match::Criterion(Criterion::new(
                Field::MetaProductName,
                Operator::Regex,
                values.clone(),
            ));
            r
        })
        .collect();
    // Past the cap, regular expressions are not compiled, so even invalid
    // ones are not reported: only the cap is.
    if let Match::Criterion(c) = &mut doc.rule_sets[0].rules[0].match_ {
        c.values[0] = "a(".to_owned();
    }
    let errors = doc.clone().validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::TooManyRegexes, "/rule_sets")]
    );
    if let Match::Criterion(c) = &mut doc.rule_sets[0].rules[0].match_ {
        c.values[0] = "a0".to_owned();
    }
    doc.rule_sets[0].rules.truncate(80);
    assert!(doc.validate().is_ok());
}

#[test]
fn value_counts_depend_on_the_operator() {
    let tree = Match::All(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('7')]),
        leaf(Field::MetaFileVersion, Operator::VersionBetween, &["1.0"]),
        leaf(
            Field::MetaFileVersion,
            Operator::VersionBetween,
            &["1.0", "2.0", "3.0"],
        ),
    ]);
    let errors = with_rule(tree, Action::deny()).validate().unwrap_err();
    let base = "/rule_sets/0/rules/0/match/all";
    assert_eq!(
        codes(&errors),
        vec![
            (
                ErrorCode::InvalidValueCount,
                &*format!("{base}/1/criterion/values")
            ),
            (
                ErrorCode::InvalidValueCount,
                &*format!("{base}/2/criterion/values")
            ),
        ]
    );
    assert!(
        errors[0].message.contains("exactly 2"),
        "{}",
        errors[0].message
    );
}

#[test]
fn every_weak_hash_is_refused_as_the_only_allow_identity() {
    for (field, len) in [
        (Field::HashSha1, 40),
        (Field::HashMd5, 32),
        (Field::HashAuthenticodeSha1, 40),
        (Field::HashPageSha1, 40),
    ] {
        let value = "e".repeat(len);
        let errors = with_rule(leaf(field, Operator::Equals, &[&value]), Action::Allow {})
            .validate()
            .unwrap_err();
        assert_eq!(
            codes(&errors),
            vec![(ErrorCode::WeakHashOnlyAllow, "/rule_sets/0/rules/0/match")],
            "{field:?}"
        );
    }
    // A first-page SHA-256 is not collision-prone, but covers one page, so
    // it is only a weak identity: a warning, not an error.
    let page = with_rule(
        leaf(Field::HashPageSha256, Operator::Equals, &[&sha256('8')]),
        Action::Allow {},
    )
    .validate()
    .unwrap();
    assert_eq!(page.warnings()[0].code, ErrorCode::WeakIdentity);
}

#[test]
fn context_alone_is_no_identity_anchor_for_every_action() {
    let admins = leaf(Field::UserGroups, Operator::MemberOf, &["S-1-5-32-544"]);
    for action in [Action::Allow {}, Action::deny(), Action::Audit {}] {
        let errors = with_rule(admins.clone(), action.clone())
            .validate()
            .unwrap_err();
        assert_eq!(
            codes(&errors),
            vec![(ErrorCode::NoIdentityAnchor, "/rule_sets/0/rules/0/match")],
            "{action:?}"
        );
        assert!(
            errors[0].message.contains("`match/criterion`"),
            "{}",
            errors[0].message
        );
    }
    // Context narrows an identity: a publisher for administrators only.
    let narrowed = Match::All(vec![
        leaf(Field::SignerPublisher, Operator::Equals, &["Example Ltd"]),
        admins.clone(),
        leaf(Field::UserIsElevated, Operator::IsTrue, &[]),
    ]);
    for action in [Action::Allow {}, Action::deny(), Action::Audit {}] {
        let validated = with_rule(narrowed.clone(), action.clone())
            .validate()
            .unwrap();
        assert!(validated.warnings().is_empty(), "{action:?}");
    }
    // A negated context criterion with an identity is fine too.
    let not_admin = Match::All(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('c')]),
        Match::Not(Box::new(admins)),
    ]);
    assert!(with_rule(not_admin, Action::deny()).validate().is_ok());
}

#[test]
fn no_identity_anchor_names_the_unanchored_path() {
    // The second `any` branch matches on the session alone.
    let tree = Match::Any(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('a')]),
        Match::All(vec![
            leaf(Field::SessionType, Operator::Equals, &["rdp"]),
            Match::Not(Box::new(leaf(
                Field::PathExtension,
                Operator::Equals,
                &["ps1"],
            ))),
        ]),
    ]);
    let errors = with_rule(tree.clone(), Action::deny())
        .validate()
        .unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(ErrorCode::NoIdentityAnchor, "/rule_sets/0/rules/0/match")]
    );
    assert!(
        errors[0]
            .message
            .contains("`match/any/1/all/0/criterion` and `match/any/1/all/1/not`"),
        "{}",
        errors[0].message
    );
    // An allow rule gets the same code and path.
    let errors = with_rule(tree, Action::Allow {}).validate().unwrap_err();
    assert_eq!(errors[0].code, ErrorCode::NoIdentityAnchor);
    assert!(errors[0].message.contains("`match/any/1/all/0/criterion`"));

    // Negations alone on a deny rule keep their own code, with the path.
    let tree = Match::All(vec![
        Match::Not(Box::new(leaf(
            Field::HashSha256,
            Operator::Equals,
            &[&sha256('b')],
        ))),
        leaf(Field::PathFull, Operator::NotEquals, &["C:\\x.exe"]),
    ]);
    let errors = with_rule(tree, Action::deny()).validate().unwrap_err();
    assert_eq!(errors[0].code, ErrorCode::NegationOnly);
    assert!(
        errors[0]
            .message
            .contains("`match/all/0/not` and `match/all/1/criterion`"),
        "{}",
        errors[0].message
    );
}

#[test]
fn non_allow_finding_does_not_depend_on_child_order() {
    // One path matches on a negation alone and the other on context alone.
    // Context is involved, so the finding is `no_identity_anchor` whichever
    // child comes first, and the witness names the context path.
    let negation = Match::Not(Box::new(leaf(
        Field::PathExtension,
        Operator::Equals,
        &["ps1"],
    )));
    let session = leaf(Field::SessionType, Operator::Equals, &["rdp"]);
    for (tree, witness) in [
        (
            Match::Any(vec![negation.clone(), session.clone()]),
            "`match/any/1/criterion`",
        ),
        (
            Match::Any(vec![session.clone(), negation.clone()]),
            "`match/any/0/criterion`",
        ),
    ] {
        for action in [Action::deny(), Action::Audit {}] {
            let errors = with_rule(tree.clone(), action.clone())
                .validate()
                .unwrap_err();
            assert_eq!(
                codes(&errors),
                vec![(ErrorCode::NoIdentityAnchor, "/rule_sets/0/rules/0/match")],
                "{action:?} {tree:?}"
            );
            assert!(errors[0].message.contains(witness), "{}", errors[0].message);
        }
    }
    // Context nested under an `all` with a negation still counts, in
    // either order.
    for tree in [
        Match::Any(vec![
            negation.clone(),
            Match::All(vec![negation.clone(), session.clone()]),
        ]),
        Match::Any(vec![
            Match::All(vec![session.clone(), negation.clone()]),
            negation.clone(),
        ]),
    ] {
        let errors = with_rule(tree, Action::deny()).validate().unwrap_err();
        assert_eq!(errors[0].code, ErrorCode::NoIdentityAnchor);
    }
    // A context criterion on an anchored branch does not make an
    // unanchored path of negations count as context.
    let anchored_context = Match::All(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('f')]),
        session,
    ]);
    for tree in [
        Match::Any(vec![negation.clone(), anchored_context.clone()]),
        Match::Any(vec![anchored_context, negation]),
    ] {
        let errors = with_rule(tree, Action::deny()).validate().unwrap_err();
        assert_eq!(errors[0].code, ErrorCode::NegationOnly);
    }
}

#[test]
fn identity_findings_name_a_structural_path() {
    // The second branch can never match (a known value fails one test and
    // a missing one passes neither), but the analysis is structural, so
    // the rule is still rejected. The message says the analysis cannot
    // show an identity on that path, not that the rule matches through it.
    let tree = Match::Any(vec![
        leaf(Field::HashSha256, Operator::Equals, &[&sha256('a')]),
        Match::All(vec![
            leaf(Field::UserIsAdmin, Operator::IsTrue, &[]),
            leaf(Field::UserIsAdmin, Operator::IsFalse, &[]),
        ]),
    ]);
    for action in [Action::Allow {}, Action::deny()] {
        let errors = with_rule(tree.clone(), action.clone())
            .validate()
            .unwrap_err();
        assert_eq!(errors[0].code, ErrorCode::NoIdentityAnchor);
        let message = &errors[0].message;
        assert!(
            message.contains(
                "has a path through `match/any/1/all/0/criterion` and `match/any/1/all/1/criterion`"
            ),
            "{message}"
        );
        assert!(
            message.contains("the analysis cannot show that it identifies the object"),
            "{message}"
        );
        assert!(!message.contains("can match"), "{message}");
    }
    // The other witness-based findings use the same wording.
    let weak = with_rule(
        leaf(Field::PathFileName, Operator::Equals, &["a.exe"]),
        Action::Allow {},
    )
    .validate()
    .unwrap();
    let message = &weak.warnings()[0].message;
    assert!(
        message.contains("has a path through `match/criterion`"),
        "{message}"
    );
    assert!(!message.contains("can match"), "{message}");
}

#[test]
fn yes_or_no_criteria_take_no_values() {
    let anchor = leaf(Field::HashSha256, Operator::Equals, &[&sha256('d')]);
    let ok = Match::All(vec![
        anchor.clone(),
        leaf(Field::UserIsAdmin, Operator::IsFalse, &[]),
    ]);
    let doc = with_rule(ok, Action::deny());
    // `values` is left out when it is empty, and may be left out on input.
    let json = doc.to_json_pretty().unwrap();
    assert!(json.contains(r#""operator": "is_false""#));
    assert_eq!(json.matches(r#""values""#).count(), 1, "{json}");
    assert_eq!(PolicyDocument::from_json(&json).unwrap(), doc);
    assert!(doc.validate().is_ok());

    let with_value = Match::All(vec![
        anchor.clone(),
        leaf(Field::UserIsAdmin, Operator::IsTrue, &["yes"]),
    ]);
    let errors = with_rule(with_value, Action::deny())
        .validate()
        .unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::InvalidValueCount,
            "/rule_sets/0/rules/0/match/all/1/criterion/values"
        )]
    );
    // Every other operator still needs a value.
    let empty = Match::All(vec![
        anchor,
        leaf(Field::UserGroups, Operator::MemberOf, &[]),
    ]);
    let errors = with_rule(empty, Action::deny()).validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![(
            ErrorCode::InvalidValueCount,
            "/rule_sets/0/rules/0/match/all/1/criterion/values"
        )]
    );
}

#[test]
fn context_values_are_checked_and_case_only_applies_to_text() {
    let anchor = leaf(Field::HashSha256, Operator::Equals, &[&sha256('e')]);
    let mut sid = Criterion {
        case_sensitive: Some(true),
        ..Criterion::new(
            Field::UserSid,
            Operator::Equals,
            vec!["S-1-5-18".to_owned()],
        )
    };
    let doc = with_rule(
        Match::All(vec![
            anchor.clone(),
            Match::Criterion(sid.clone()),
            leaf(Field::DeviceGroups, Operator::MemberOf, &["Workstations"]),
            leaf(Field::SessionType, Operator::Equals, &["terminal"]),
            leaf(Field::UserName, Operator::Regex, &[".*"]),
        ]),
        Action::deny(),
    );
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (
                ErrorCode::CaseSensitivityNotApplicable,
                "/rule_sets/0/rules/0/match/all/1/criterion/case_sensitive"
            ),
            (
                ErrorCode::InvalidValue,
                "/rule_sets/0/rules/0/match/all/2/criterion/values/0"
            ),
            (
                ErrorCode::InvalidValue,
                "/rule_sets/0/rules/0/match/all/3/criterion/values/0"
            ),
            (
                ErrorCode::OperatorFieldMismatch,
                "/rule_sets/0/rules/0/match/all/4/criterion/operator"
            ),
        ]
    );
    // Tags and account names have a case.
    sid.case_sensitive = None;
    let mut tag = Criterion {
        case_sensitive: Some(true),
        ..Criterion::new(
            Field::DeviceTags,
            Operator::MemberOf,
            vec!["Finance".to_owned()],
        )
    };
    let doc = with_rule(
        Match::All(vec![
            anchor,
            Match::Criterion(sid),
            Match::Criterion(tag.clone()),
        ]),
        Action::deny(),
    );
    assert!(doc.validate().is_ok());
    tag.field = Field::UserIsAdmin;
    tag.operator = Operator::IsTrue;
    tag.values.clear();
    let doc = with_rule(Match::Criterion(tag), Action::deny());
    let errors = doc.validate().unwrap_err();
    assert!(
        codes(&errors).contains(&(
            ErrorCode::CaseSensitivityNotApplicable,
            "/rule_sets/0/rules/0/match/criterion/case_sensitive"
        )),
        "{errors:?}"
    );
}

proptest! {
    #![proptest_config(cases(512))]

    #[test]
    fn validated_trees_always_compile(doc in arbitrary::document()) {
        let validated = doc.validate().unwrap();
        for rule in validated.document().rule_sets.iter().flat_map(|s| &s.rules) {
            let compiled = crate::condition::CompiledMatch::compile(&rule.match_);
            prop_assert!(compiled.is_ok(), "{:?}", compiled.err());
        }
    }
}

#[test]
fn unindexed_rules_are_a_warning_above_500() {
    // A deny on a negation alone has no index anchor; a hash allow does.
    let unindexed = |n: usize| {
        let base = with_rule(
            Match::All(vec![
                leaf(Field::PathExtension, Operator::Equals, &["exe"]),
                Match::Not(Box::new(leaf(
                    Field::MetaProductName,
                    Operator::Regex,
                    &["x.*"],
                ))),
            ]),
            Action::deny(),
        );
        let mut doc = base.clone();
        let rule = base.rule_sets[0].rules[0].clone();
        doc.rule_sets[0].rules = (0..n)
            .map(|i| {
                let mut r = rule.clone();
                let mut id = *r.id.0.as_bytes();
                id[14..16].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
                r.id = crate::model::RuleId(palisade_core::Uuid7::from_bytes(id).unwrap());
                // An extension is an index anchor; a regex on the product is
                // not, so make every other rule unindexed.
                if i % 2 == 1 {
                    r.match_ = Match::Not(Box::new(leaf(
                        Field::MetaProductName,
                        Operator::Equals,
                        &["x"],
                    )));
                }
                r
            })
            .collect();
        doc
    };
    let warnings = |doc: PolicyDocument| -> Vec<ErrorCode> {
        match doc.validate() {
            Ok(p) => p.warnings().iter().map(|w| w.code).collect(),
            Err(errors) => errors
                .iter()
                .filter(|e| e.code.severity() == Severity::Warning)
                .map(|e| e.code)
                .collect(),
        }
    };
    assert!(!warnings(unindexed(1000)).contains(&ErrorCode::UnindexedRules));
    assert!(warnings(unindexed(1002)).contains(&ErrorCode::UnindexedRules));
    assert_eq!(ErrorCode::UnindexedRules.severity(), Severity::Warning);
    assert_eq!(ErrorCode::UnindexedRules.as_str(), "unindexed_rules");
}

#[test]
fn a_policy_can_tighten_the_tree_limits_but_not_raise_them() {
    let hash = |c: char| serde_json::json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": [c.to_string().repeat(64)]}});
    let doc = |settings: serde_json::Value, tree: serde_json::Value| {
        let tree: Match = serde_json::from_value(tree).unwrap();
        let mut d = with_rule(tree, Action::deny());
        d.policy.settings = serde_json::from_value(settings).unwrap();
        d
    };
    let codes = |d: PolicyDocument| -> Vec<(ErrorCode, String)> {
        d.validate()
            .err()
            .unwrap_or_default()
            .into_iter()
            .map(|e| (e.code, e.path))
            .collect()
    };
    let at = |code, path: &str| (code, path.to_owned());
    let three = serde_json::json!({"all": [hash('a'), {"any": [hash('b'), hash('c')]}]});
    // Within the defaults.
    assert_eq!(codes(doc(serde_json::json!({}), three.clone())), []);
    // Tighter: two criteria, depth 1, two values.
    assert_eq!(
        codes(doc(
            serde_json::json!({"max_criteria_per_rule": 2, "max_tree_depth": 2}),
            three.clone()
        )),
        [
            at(ErrorCode::TreeTooDeep, "/rule_sets/0/rules/0/match"),
            at(ErrorCode::TooManyCriteria, "/rule_sets/0/rules/0/match"),
        ]
    );
    let values = serde_json::json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64), "b".repeat(64), "c".repeat(64)]}});
    assert_eq!(
        codes(doc(
            serde_json::json!({"max_values_per_criterion": 2}),
            values
        )),
        [at(
            ErrorCode::InvalidValueCount,
            "/rule_sets/0/rules/0/match/criterion/values"
        )]
    );
    // Never above the fixed maximums, and never zero.
    for (key, value) in [
        ("max_criteria_per_rule", 33),
        ("max_tree_depth", 9),
        ("max_values_per_criterion", 26),
        ("max_tree_depth", 0),
    ] {
        assert_eq!(
            codes(doc(serde_json::json!({ key: value }), hash('a'))),
            [at(
                ErrorCode::SettingOutOfRange,
                &format!("/policy/settings/{key}")
            )],
            "{key} {value}"
        );
    }
}

#[test]
fn case_family_matches_has_case_for_every_field() {
    for f in Field::ALL {
        assert_eq!(
            f.case_family().is_some(),
            f.class().has_case(),
            "field {f:?} case_family disagrees with FieldClass::has_case"
        );
    }
}

#[test]
fn admin_sids_validation_accepts_valid_and_rejects_malformed_or_excess() {
    let mut doc = minimal();
    doc.policy.settings.admin_sids = vec![
        "S-1-5-21-3623811015-3361044348-30300820-1013".to_owned(),
        "s-1-5-32-544".to_owned(),
    ];
    assert!(doc.clone().validate().is_ok());

    doc.policy.settings.admin_sids = vec![
        "S-1-5-32-544".to_owned(),
        "not-a-sid".to_owned(),
        "S-2-5-32-544".to_owned(),
    ];
    let errs = doc.clone().validate().unwrap_err();
    let got = codes(&errs);
    assert!(
        got.contains(&(ErrorCode::InvalidValue, "/policy/settings/admin_sids/1")),
        "{got:?}"
    );
    assert!(
        got.contains(&(ErrorCode::InvalidValue, "/policy/settings/admin_sids/2")),
        "{got:?}"
    );

    doc.policy.settings.admin_sids = vec!["S-1-5-32-544".to_owned(); 65];
    let errs = doc.validate().unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.code == ErrorCode::SettingOutOfRange
                && e.path == "/policy/settings/admin_sids"),
        "{errs:?}"
    );
}

#[test]
fn case_sensitivity_defaults_rule_override_and_case_sensitive_dir() {
    use crate::context::EvaluationContext;
    use crate::decision::{Outcome, TraceId};
    use crate::evaluate::{Evaluator, Subject};
    use crate::facts::{ObjectFacts, PathFact, PathVariables};
    use crate::model::{CaseSensitivityFamily, ObjectType};
    use crate::unknown::VolumeKind;
    use palisade_core::path::VolumeMap;

    // Policy sets `meta: true`, `path: true`; rule criterion 1 explicitly
    // overrides `case_sensitive: false` on `path.full`, while criterion 2
    // inherits `meta: true` on `meta.product_name`.
    let mut path_crit = Criterion::new(Field::PathFull, Operator::Equals, [r"C:\Apps\Tool.exe"]);
    path_crit.case_sensitive = Some(false);
    let meta_crit = Criterion::new(Field::MetaProductName, Operator::Equals, ["ExactProduct"]);

    let mut doc = with_rule(
        Match::All(vec![
            Match::Criterion(path_crit),
            Match::Criterion(meta_crit),
        ]),
        Action::Allow {},
    );
    doc.policy
        .settings
        .case_sensitivity_defaults
        .insert(CaseSensitivityFamily::Meta, true);
    doc.policy
        .settings
        .case_sensitivity_defaults
        .insert(CaseSensitivityFamily::Path, true);

    let validated = doc.validate().unwrap();
    let eval = Evaluator::new(&validated).unwrap();
    let volumes = VolumeMap::new();
    let vars = PathVariables::new();
    let ctx = EvaluationContext::default();
    let trace_id = TraceId([1; 16]);

    let decide = |path: &str, cs_dir: bool, product: &str| {
        let mut p = PathFact::new(path, &volumes)
            .with_volume(VolumeKind::Fixed)
            .with_user_writable(false);
        if cs_dir {
            p = p.with_case_sensitive_dir();
        }
        let mut f = ObjectFacts::new().with_path(p);
        f.set(Field::MetaProductName, product);
        eval.evaluate(
            &Subject {
                object_type: ObjectType::Executable,
                facts: &f,
                variables: &vars,
                context: &ctx,
            },
            trace_id,
        )
        .outcome()
    };

    // Exact path + exact product -> Allowed.
    assert_eq!(
        decide(r"C:\Apps\Tool.exe", false, "ExactProduct"),
        Outcome::Allowed
    );

    // Differing path case in normal dir -> STILL Allowed because rule set `case_sensitive: false`,
    // overriding `case_sensitivity_defaults.path = true`.
    assert_eq!(
        decide(r"C:\Apps\tool.exe", false, "ExactProduct"),
        Outcome::Allowed
    );

    // Differing product case -> Blocked because `case_sensitivity_defaults.meta = true` applies.
    assert_eq!(
        decide(r"C:\Apps\Tool.exe", false, "exactproduct"),
        Outcome::Blocked
    );

    // Differing path case in a case-sensitive directory -> Blocked even though the rule
    // explicitly set `case_sensitive: false`!
    assert_eq!(
        decide(r"C:\Apps\tool.exe", true, "ExactProduct"),
        Outcome::Blocked
    );

    // Exact path case in a case-sensitive directory -> Allowed.
    assert_eq!(
        decide(r"C:\Apps\Tool.exe", true, "ExactProduct"),
        Outcome::Allowed
    );
}

#[test]
fn event_settings_accept_nested_filters_and_valid_redaction_patterns() {
    let mut doc = minimal();
    doc.policy.settings.events = Some(serde_json::from_value(serde_json::json!({
        "summary_window_secs": 300,
        "block_dedup_window_secs": 86400,
        "disabled_types": ["exec.origin_check"],
        "excluded_extensions": [".tmp"],
        "exclude_filters": [{"all": [
            {"any": [{"predicate": {"field": "file.path", "op": "starts_with", "value": "cache"}}]},
            {"not": {"predicate": {"field": "user.name", "op": "equals", "value": "admin"}}}
        ]}],
        "redact_cmdline_patterns": ["secret=[A-Za-z0-9]+"],
        "drop_fields": ["process.cmdline"]
    })).unwrap());
    doc.validate().unwrap();
}

#[test]
fn event_settings_report_each_invalid_value_at_its_policy_path() {
    use crate::model::EventFilterExpr;

    let mut deep =
        serde_json::json!({"predicate": {"field":"file.path", "op":"equals", "value":"x"}});
    for _ in 0..EventFilterExpr::MAX_DEPTH {
        deep = serde_json::json!({"not": deep});
    }
    let mut doc = minimal();
    doc.policy.settings.events = Some(serde_json::from_value(serde_json::json!({
        "summary_window_secs": 299,
        "block_dedup_window_secs": 86401,
        "disabled_types": ["BAD-TYPE"],
        "excluded_extensions": ["   "],
        "exclude_filters": [deep, {"all": []}, {"predicate": {"field":"unknown.field", "op":"equals", "value":"ok"}}],
        "redact_cmdline_patterns": ["", "[unclosed"],
        "drop_fields": ["bad\nfield"]
    })).unwrap());
    let errors = doc.validate().unwrap_err();
    let found = codes(&errors);
    for (field, code) in [
        ("summary_window_secs", ErrorCode::SettingOutOfRange),
        ("block_dedup_window_secs", ErrorCode::SettingOutOfRange),
        ("disabled_types/0", ErrorCode::SettingOutOfRange),
        ("excluded_extensions/0", ErrorCode::SettingOutOfRange),
        ("exclude_filters/0", ErrorCode::SettingOutOfRange),
        ("exclude_filters/1", ErrorCode::SettingOutOfRange),
        ("exclude_filters/2", ErrorCode::SettingOutOfRange),
        ("redact_cmdline_patterns/0", ErrorCode::SettingOutOfRange),
        ("redact_cmdline_patterns/1", ErrorCode::InvalidRegex),
        ("drop_fields/0", ErrorCode::SettingOutOfRange),
    ] {
        let path = format!("/policy/settings/events/{field}");
        assert!(found.contains(&(code, path.as_str())), "{path}: {found:?}");
    }
}
