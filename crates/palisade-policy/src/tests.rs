use proptest::prelude::*;
use serde_json::{Value, json};

use crate::model::{
    Action, AdvancedValue, CaseSensitivityFamily, Criterion, EnforcementOverride, EventFilterExpr,
    Field as F, LoadError, Match, ObjectType, Operator as Op, PolicyDocument, PolicySettings,
    PrecedenceModel, RuleId, RuleSetId, RuleSetKind, SchemaVersion, arbitrary,
};
use crate::schema::CURRENT;
use crate::validate::{ErrorCode as E, Severity, ValidationError};

const MINIMAL: &str = r#"{"schema_version":"1.0.0","policy":{"id":"01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f","name":"Minimal","revision":1,"mode":"audit"}}"#;
const M: &str = "/rule_sets/0/rules/0/match";

fn minimal() -> PolicyDocument {
    PolicyDocument::from_json(MINIMAL).unwrap()
}
fn sha256(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn leaf(field: F, op: Op, values: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, op, values.iter().copied()))
}
fn sha(c: char) -> Match {
    leaf(F::HashSha256, Op::Equals, &[&sha256(c)])
}
fn not(m: Match) -> Match {
    Match::Not(Box::new(m))
}
fn all<const N: usize>(ms: [Match; N]) -> Match {
    Match::All(ms.into())
}
fn any_m<const N: usize>(ms: [Match; N]) -> Match {
    Match::Any(ms.into())
}
fn mp(suffix: &str) -> String {
    format!("{M}{suffix}")
}
fn codes(errors: &[ValidationError]) -> Vec<(E, &str)> {
    errors.iter().map(|e| (e.code, e.path.as_str())).collect()
}
fn err_codes(doc: PolicyDocument) -> Vec<(E, String)> {
    doc.validate()
        .err()
        .unwrap_or_default()
        .into_iter()
        .map(|e| (e.code, e.path))
        .collect()
}
fn assert_errs(doc: PolicyDocument, expected: &[(E, &str)]) {
    assert_eq!(codes(&doc.validate().unwrap_err()), expected);
}
fn rule_err0(tree: Match, action: Action) -> ValidationError {
    with_rule(tree, action)
        .validate()
        .unwrap_err()
        .into_iter()
        .next()
        .unwrap()
}

fn with_rule(tree: Match, action: Action) -> PolicyDocument {
    let j = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "One rule", "revision": 1, "mode": "enforce",
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "name": "Set", "kind": "mixed",
            "rules": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61", "name": "Rule", "match": tree, "action": action}]}]
    });
    PolicyDocument::from_json(&j.to_string()).unwrap()
}

#[test]
fn minimal_document_gets_documented_defaults() {
    let doc = minimal();
    assert_eq!(doc.policy.settings, PolicySettings::default());
    assert_eq!(
        (
            doc.policy.settings.poll_interval_secs,
            doc.policy.settings.max_ancestor_depth,
            doc.policy.settings.capture_command_line
        ),
        (900, 8, false)
    );
    assert_eq!(doc.policy.precedence_model, PrecedenceModel::DenyWins);
    assert!(doc.validate().unwrap().warnings().is_empty());
}

#[test]
fn load_defaults_schema_version_and_strict_json() {
    let pretty = minimal().to_json_pretty().unwrap();
    assert!(
        pretty.contains("\"mode\": \"audit\"")
            && pretty.contains(&format!("\"schema_version\": \"{CURRENT}\""))
    );
    assert!(PolicyDocument::from_json(&MINIMAL.replace("\"audit\"", "2")).is_err());

    // Unknown fields rejected at every level.
    let base: Value = serde_json::from_str(MINIMAL).unwrap();
    for ptr in ["", "/policy", "/policy/settings"] {
        let mut d = base.clone();
        if ptr == "/policy/settings" {
            d["policy"]["settings"] = json!({});
        }
        d.pointer_mut(ptr)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("surprise".into(), true.into());
        assert!(
            PolicyDocument::from_json(&d.to_string())
                .unwrap_err()
                .to_string()
                .contains("unknown field"),
            "{ptr}"
        );
    }

    // Schema version checked before body.
    let newer = MINIMAL
        .replace("\"1.0.0\"", "\"2.0.0\"")
        .replace("\"revision\"", "\"renamed_in_v2\"");
    assert!(
        matches!(PolicyDocument::from_json(&newer), Err(LoadError::UnsupportedSchemaVersion(v)) if v.major == 2)
    );
    assert!(PolicyDocument::from_json(&MINIMAL.replace("\"1.0.0\"", "\"1.7.0\"")).is_ok());
    for bad in [
        MINIMAL.replace("\"schema_version\":\"1.0.0\",", ""),
        MINIMAL.replace("\"1.0.0\"", "\"v1\""),
    ] {
        assert!(matches!(
            PolicyDocument::from_json(&bad),
            Err(LoadError::MissingSchemaVersion)
        ));
    }

    // Rename keeps ID; IDs must be lowercase canonical.
    let mut doc = minimal();
    let id = doc.policy.id;
    doc.policy.name = "Renamed".into();
    assert_eq!(
        PolicyDocument::from_json(&doc.to_json_pretty().unwrap())
            .unwrap()
            .policy
            .id,
        id
    );
    assert!(PolicyDocument::from_json(&MINIMAL.replace("0a1b2c3d4e5f", "0A1B2C3D4E5F")).is_err());

    // Duplicate map keys rejected.
    for extra in [
        r#""settings":{"script_control_by_kind":{"powershell":"enforce","powershell":"off"}}"#,
        r#""settings":{"allow_unknown_advanced":true,"advanced":{"a":1,"a":2}}"#,
        r#""mode_options":{"mode_by_type":{"library":"audit","library":"enforce"}}"#,
    ] {
        let text = MINIMAL.replace("\"mode\":\"audit\"", &format!("\"mode\":\"audit\",{extra}"));
        assert!(
            PolicyDocument::from_json(&text)
                .unwrap_err()
                .to_string()
                .contains("duplicate key")
        );
    }
}

#[test]
fn validation_collects_all_errors_and_checks_references_and_shapes() {
    let mut doc = with_rule(
        all([
            leaf(F::HashSha256, Op::Wildcard, &["ABC"]),
            leaf(F::MetaFileVersion, Op::VersionGe, &["1.0", "2.0"]),
        ]),
        Action::Allow {},
    );
    doc.policy.name = " padded".into();
    doc.policy.settings.poll_interval_secs = 10;
    doc.policy.rule_sets.push(doc.policy.rule_sets[0]);
    let errors = doc.validate().unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (E::InvalidName, "/policy/name"),
            (E::SettingOutOfRange, "/policy/settings/poll_interval_secs"),
            (E::DuplicateRuleSetRef, "/policy/rule_sets/1"),
            (E::OperatorFieldMismatch, &*mp("/all/0/criterion/operator")),
            (E::InvalidValue, &*mp("/all/0/criterion/values/0")),
            (E::InvalidValueCount, &*mp("/all/1/criterion/values")),
        ]
    );
    assert!(errors.iter().all(|e| e.severity == Severity::Error));

    // Reversed bounds + misplaced option.
    for (vals, want) in [
        (
            ["22631", "19045"],
            vec![
                (E::OptionNotApplicable, mp("/all/1/criterion/anchored")),
                (E::InvalidValue, mp("/all/1/criterion/values/1")),
            ],
        ),
        (
            ["19045", "22631"],
            vec![(E::OptionNotApplicable, mp("/all/1/criterion/anchored"))],
        ),
    ] {
        let mut c = Criterion::new(F::DeviceOsBuild, Op::Between, vals);
        c.anchored = Some(false);
        assert_eq!(
            err_codes(with_rule(
                all([sha('a'), Match::Criterion(c)]),
                Action::deny()
            )),
            want
        );
    }

    // arg_index range [-255, 255].
    let at = mp("/all/1/criterion/arg_index");
    for (index, ok) in [
        (256, false),
        (-256, false),
        (i16::MAX, false),
        (i16::MIN, false),
        (255, true),
        (-255, true),
    ] {
        let mut c = Criterion::new(F::ProcessArgv, Op::Equals, ["-s"]);
        c.arg_index = Some(index);
        let errs: Vec<_> = with_rule(all([sha('a'), Match::Criterion(c)]), Action::deny())
            .validate()
            .err()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(
            codes(&errs),
            if ok {
                vec![]
            } else {
                vec![(E::InvalidValue, at.as_str())]
            },
            "{index}"
        );
    }

    // References & unique IDs.
    let mut doc = with_rule(sha('a'), Action::deny());
    let mut copy = doc.rule_sets[0].clone();
    copy.name = "Copy".into();
    doc.rule_sets.push(copy);
    doc.policy.rule_sets.push(RuleSetId(
        "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e99".parse().unwrap(),
    ));
    assert_errs(
        doc,
        &[
            (E::DuplicateId, "/rule_sets/1/id"),
            (E::UnknownRuleSet, "/policy/rule_sets/1"),
            (E::DuplicateId, "/rule_sets/1/rules/0/id"),
        ],
    );

    // Rule shape, major schema version, and stable error display.
    let mut doc = with_rule(all([sha('3'), Match::Any(Vec::new())]), Action::deny());
    let r = &mut doc.rule_sets[0].rules[0];
    r.display_id = Some("R-12".into());
    r.object_types = vec![
        ObjectType::Executable,
        ObjectType::Library,
        ObjectType::Executable,
    ];
    assert_errs(
        doc,
        &[
            (E::InvalidDisplayId, "/rule_sets/0/rules/0/display_id"),
            (
                E::DuplicateObjectType,
                "/rule_sets/0/rules/0/object_types/2",
            ),
            (E::EmptyGroup, &*mp("/all/1/any")),
        ],
    );

    let mut doc = minimal();
    doc.schema_version = SchemaVersion::new(2, 0, 0);
    assert_errs(doc, &[(E::UnsupportedSchemaVersion, "/schema_version")]);

    let mut doc = minimal();
    doc.policy.name = String::new();
    assert_eq!(
        doc.validate().unwrap_err()[0].to_string(),
        "error[invalid_name] /policy/name: must not be empty or only whitespace"
    );
}

#[test]
fn tree_value_rule_and_ruleset_limits_are_enforced() {
    let hash = sha256('b');
    let mut deep = sha('b');
    for _ in 0..8 {
        deep = all([deep]);
    }
    assert_eq!(deep.depth(), 9);
    assert_errs(with_rule(deep, Action::deny()), &[(E::TreeTooDeep, M)]);
    assert_errs(
        with_rule(
            Match::Any((0..33).map(|_| sha('b')).collect()),
            Action::deny(),
        ),
        &[(E::TooManyCriteria, M)],
    );
    let vals: Vec<&str> = std::iter::repeat_n(hash.as_str(), 26).collect();
    assert_errs(
        with_rule(leaf(F::HashSha256, Op::Equals, &vals), Action::deny()),
        &[(E::InvalidValueCount, &*mp("/criterion/values"))],
    );

    // Byte length (683 * 3 = 2049 bytes).
    let long: String = std::iter::repeat_n('\u{4e2d}', 683).collect();
    assert_errs(
        with_rule(
            all([sha('c'), leaf(F::MetaProductName, Op::Equals, &[&long])]),
            Action::Allow {},
        ),
        &[(E::InvalidValue, &*mp("/all/1/criterion/values/0"))],
    );

    // Tightening tree limits vs fixed maximums.
    let h = |c: char| json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha256(c)]}});
    let mk = |settings: Value, tree: Value| {
        let mut d = with_rule(serde_json::from_value(tree).unwrap(), Action::deny());
        d.policy.settings = serde_json::from_value(settings).unwrap();
        d
    };
    let three = json!({"all": [h('a'), {"any": [h('b'), h('c')]}]});
    assert_eq!(err_codes(mk(json!({}), three.clone())), []);
    assert_errs(
        mk(
            json!({"max_criteria_per_rule": 2, "max_tree_depth": 2}),
            three,
        ),
        &[(E::TreeTooDeep, M), (E::TooManyCriteria, M)],
    );
    let three_vals = json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha256('a'), sha256('b'), sha256('c')]}});
    assert_errs(
        mk(json!({"max_values_per_criterion": 2}), three_vals),
        &[(E::InvalidValueCount, &*mp("/criterion/values"))],
    );
    for (k, v) in [
        ("max_criteria_per_rule", 33),
        ("max_tree_depth", 9),
        ("max_values_per_criterion", 26),
        ("max_tree_depth", 0),
    ] {
        assert_errs(
            mk(json!({ k: v }), h('a')),
            &[(E::SettingOutOfRange, &*format!("/policy/settings/{k}"))],
        );
    }

    // Total rule count limit across rule sets.
    let mut doc = with_rule(sha('2'), Action::deny());
    let tpl = doc.rule_sets[0].rules[0].clone();
    let mut second = doc.rule_sets[0].clone();
    second.id = RuleSetId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e90".parse().unwrap());
    doc.policy.rule_sets.push(second.id);
    doc.rule_sets.push(second);
    let rid = |n: u32| RuleId(format!("01936b2e-8c4a-7b3d-9f21-{n:012x}").parse().unwrap());
    let half = crate::model::limits::MAX_RULES_PER_POLICY / 2;
    for (s, set) in doc.rule_sets.iter_mut().enumerate() {
        set.rules = (0..half)
            .map(|i| {
                let mut r = tpl.clone();
                r.id = rid(u32::try_from(s * half + i).unwrap());
                r
            })
            .collect();
    }
    assert!(doc.clone().validate().is_ok());
    let mut extra = tpl;
    extra.id = rid(0xffff_fff0);
    doc.rule_sets[1].rules.push(extra);
    assert_errs(doc, &[(E::TooManyRules, "/rule_sets")]);

    // Rule set count bound.
    let mut doc = minimal();
    doc.policy.rule_sets = (0..1001)
        .map(|n| RuleSetId(format!("01936b2e-8c4a-7b3d-9f21-{n:012x}").parse().unwrap()))
        .collect();
    assert!(
        codes(&doc.validate().unwrap_err()).contains(&(E::TooManyRuleSets, "/policy/rule_sets"))
    );

    // Deep trees drop without stack overflow.
    let mut tree = sha('4');
    for i in 0..200_000 {
        tree = if i % 2 == 0 { not(tree) } else { all([tree]) };
    }
    assert!(tree.depth() > 100_000);
    drop(tree);
}

#[test]
fn allow_wins_is_a_warning_not_an_error() {
    let mut doc = minimal();
    doc.policy.precedence_model = PrecedenceModel::AllowWins;
    let v = doc.validate().unwrap();
    assert_eq!(
        (v.warnings()[0].code, v.warnings()[0].severity),
        (E::AllowWinsNotRecommended, Severity::Warning)
    );
}

#[test]
fn mandatory_text_tags_settings_and_diagnostics() {
    use crate::model::diagnostics::DiagnosticWindow;
    use AdvancedValue::{Bool, Int, Text};

    // Mandatory rules: blocklist + deny + enforced only.
    let mut doc = with_rule(sha('1'), Action::Audit {});
    doc.rule_sets[0].mandatory = true;
    assert_errs(
        doc.clone(),
        &[
            (E::MandatoryNotBlocklist, "/rule_sets/0/mandatory"),
            (E::MandatoryRuleNotDeny, "/rule_sets/0/rules/0/action"),
        ],
    );
    doc.rule_sets[0].kind = RuleSetKind::Blocklist;
    doc.rule_sets[0].rules[0].action = Action::deny();
    assert!(doc.clone().validate().is_ok());
    doc.rule_sets[0].rules[0].enforcement_override = EnforcementOverride::NeverEnforce;
    assert_errs(
        doc,
        &[(
            E::MandatoryRuleNotEnforced,
            "/rule_sets/0/rules/0/enforcement_override",
        )],
    );

    // Text limits, control chars, tags, bidi, setting ranges, and admin SIDs.
    let mut doc = minimal();
    doc.policy.description = Some("x".repeat(4096));
    assert!(doc.clone().validate().is_ok());
    doc.policy.description = Some("x".repeat(4097));
    doc.policy.metadata.justification = Some("line one\nline two\ttab".into());
    doc.policy.metadata.comment = Some("bell\u{7}".into());
    assert_errs(
        doc,
        &[
            (E::InvalidText, "/policy/description"),
            (E::InvalidText, "/policy/metadata/comment"),
        ],
    );

    let mut doc = minimal();
    doc.policy.metadata.tags = vec!["prod".into(), " prod ".into(), "prod".into()];
    assert_errs(
        doc,
        &[
            (E::InvalidTag, "/policy/metadata/tags/1"),
            (E::InvalidTag, "/policy/metadata/tags/2"),
        ],
    );

    let mut doc = minimal();
    doc.policy.name = "invoice\u{202e}fdp.exe".into();
    doc.policy.metadata.tags = vec!["a\u{2066}b".into()];
    assert_errs(
        doc,
        &[
            (E::InvalidName, "/policy/name"),
            (E::InvalidTag, "/policy/metadata/tags/0"),
        ],
    );

    let mut doc = minimal();
    let s = &mut doc.policy.settings;
    s.decision_cache_ttl_secs = 86_401;
    s.max_ancestor_depth = 0;
    s.override_durations = vec![15, 10_081, 0, 1, 2, 3];
    assert_errs(
        doc.clone(),
        &[
            (
                E::SettingOutOfRange,
                "/policy/settings/decision_cache_ttl_secs",
            ),
            (E::SettingOutOfRange, "/policy/settings/max_ancestor_depth"),
            (E::SettingOutOfRange, "/policy/settings/override_durations"),
            (
                E::SettingOutOfRange,
                "/policy/settings/override_durations/1",
            ),
        ],
    );
    doc.policy.settings.max_ancestor_depth = 17;
    doc.policy.settings.decision_cache_ttl_secs = 0;
    doc.policy.settings.override_durations = vec![10_080];
    assert_errs(
        doc,
        &[(E::SettingOutOfRange, "/policy/settings/max_ancestor_depth")],
    );

    let mut doc = minimal();
    doc.policy.settings.admin_sids = vec![
        "S-1-5-21-3623811015-3361044348-30300820-1013".into(),
        "s-1-5-32-544".into(),
    ];
    assert!(doc.clone().validate().is_ok());
    doc.policy.settings.admin_sids = vec![
        "S-1-5-32-544".into(),
        "not-a-sid".into(),
        "S-2-5-32-544".into(),
    ];
    let errs = doc.clone().validate().unwrap_err();
    assert!(
        codes(&errs).contains(&(E::InvalidValue, "/policy/settings/admin_sids/1"))
            && codes(&errs).contains(&(E::InvalidValue, "/policy/settings/admin_sids/2"))
    );
    doc.policy.settings.admin_sids = vec!["S-1-5-32-544".into(); 65];
    assert!(
        codes(&doc.validate().unwrap_err())
            .contains(&(E::SettingOutOfRange, "/policy/settings/admin_sids"))
    );

    // Advanced keys registry/opt-in, bounds, RFC 6901 escaping, and diagnostic windows.
    let mut doc = minimal();
    doc.policy
        .settings
        .advanced
        .insert("engine.flag".into(), Bool(true));
    assert_errs(
        doc.clone(),
        &[(
            E::UnknownAdvancedKey,
            "/policy/settings/advanced/engine.flag",
        )],
    );
    doc.policy.settings.allow_unknown_advanced = true;
    assert!(doc.validate().is_ok());

    let mut doc = minimal();
    doc.policy.settings.allow_unknown_advanced = true;
    for (k, v) in [
        ("ok.key".into(), Int(1)),
        (String::new(), Bool(true)),
        ("bad\nkey".into(), Bool(true)),
        ("a/b~c".into(), Bool(true)),
        ("k".repeat(129), Bool(true)),
        ("text.tab".into(), Text("a\tb".into())),
        ("text.long".into(), Text("x".repeat(2049))),
    ] {
        doc.policy.settings.advanced.insert(k, v);
    }
    let long_key = format!("/policy/settings/advanced/{}", "k".repeat(129));
    assert_errs(
        doc,
        &[
            (E::InvalidAdvancedKey, "/policy/settings/advanced/"),
            (E::InvalidAdvancedKey, "/policy/settings/advanced/a~1b~0c"),
            (E::InvalidAdvancedKey, "/policy/settings/advanced/bad\nkey"),
            (E::InvalidAdvancedKey, long_key.as_str()),
            (E::InvalidValue, "/policy/settings/advanced/text.long"),
            (E::InvalidValue, "/policy/settings/advanced/text.tab"),
        ],
    );
    let mut doc = minimal();
    doc.policy.settings.allow_unknown_advanced = true;
    for i in 0..257 {
        doc.policy
            .settings
            .advanced
            .insert(format!("k{i}"), Bool(true));
    }
    assert_errs(doc, &[(E::SettingOutOfRange, "/policy/settings/advanced")]);

    let mut doc = minimal();
    doc.policy
        .settings
        .advanced
        .insert("diagnostics.subsystem".into(), Text("inventory".into()));
    doc.policy
        .settings
        .advanced
        .insert("diagnostics.start_unix_secs".into(), Int(1_800_000_000));
    assert!(doc.clone().validate().is_ok());
    let w = DiagnosticWindow::from_settings(&doc.policy.settings)
        .unwrap()
        .unwrap();
    assert_eq!((w.ends_at - w.starts_at, w.trace), (3_600_000_000, false));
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
    let w = DiagnosticWindow::from_settings(&full.policy.settings)
        .unwrap()
        .unwrap();
    assert_eq!((w.ends_at - w.starts_at, w.trace), (86_400_000_000, true));
    for (key, bad) in [
        ("diagnostics.subsystem", Text("all".into())),
        ("diagnostics.start_unix_secs", Int(-1)),
        ("diagnostics.start_unix_secs", Int(i64::MAX)),
        ("diagnostics.duration_secs", Int(0)),
        ("diagnostics.duration_secs", Int(86_401)),
        ("diagnostics.duration_secs", Text("3600".into())),
        ("diagnostics.level", Text("verbose".into())),
    ] {
        let mut b = doc.clone();
        b.policy.settings.allow_unknown_advanced = true;
        b.policy.settings.advanced.insert(key.into(), bad);
        assert!(b.validate().is_err(), "{key}");
    }
    for req in ["diagnostics.subsystem", "diagnostics.start_unix_secs"] {
        let mut p = doc.clone();
        p.policy.settings.advanced.remove(req);
        assert!(p.validate().is_err());
    }
}

#[test]
fn allow_rules_need_a_strong_positive_identity() {
    let negated = not(sha('d'));
    assert_eq!(
        rule_err0(negated.clone(), Action::Allow {}).code,
        E::NoIdentityAnchor
    );
    assert_errs(with_rule(negated, Action::deny()), &[(E::NegationOnly, M)]);

    let weak = leaf(F::HashSha1, Op::Equals, &[&"e".repeat(40)]);
    let path = leaf(F::PathFull, Op::Equals, &["C:\\Tools\\a.exe"]);
    assert_errs(
        with_rule(weak.clone(), Action::Allow {}),
        &[(E::WeakHashOnlyAllow, M)],
    );
    assert!(with_rule(weak.clone(), Action::deny()).validate().is_ok());
    assert_eq!(
        rule_err0(any_m([weak.clone(), path.clone()]), Action::Allow {}).code,
        E::WeakHashOnlyAllow
    );
    assert_eq!(
        rule_err0(any_m([path.clone(), not(sha('9'))]), Action::Allow {}).code,
        E::NoIdentityAnchor
    );
    assert_eq!(
        rule_err0(
            leaf(F::PathFull, Op::NotEquals, &["C:\\x.exe"]),
            Action::Allow {}
        )
        .code,
        E::NoIdentityAnchor
    );
    assert!(
        with_rule(
            all([any_m([weak.clone(), path.clone()]), path]),
            Action::Allow {}
        )
        .validate()
        .is_ok()
    );
    assert!(
        with_rule(all([weak, sha('f')]), Action::Allow {})
            .validate()
            .is_ok()
    );

    for (f, len) in [
        (F::HashSha1, 40),
        (F::HashMd5, 32),
        (F::HashAuthenticodeSha1, 40),
        (F::HashPageSha1, 40),
    ] {
        assert_errs(
            with_rule(leaf(f, Op::Equals, &[&"e".repeat(len)]), Action::Allow {}),
            &[(E::WeakHashOnlyAllow, M)],
        );
    }
    assert_eq!(
        with_rule(
            leaf(F::HashPageSha256, Op::Equals, &[&sha256('8')]),
            Action::Allow {}
        )
        .validate()
        .unwrap()
        .warnings()[0]
            .code,
        E::WeakIdentity
    );
}

#[test]
fn identity_anchors_negation_and_structural_witnesses() {
    // Negation alone errors for every action; anchored negation is ok.
    let neg_path = leaf(F::PathFull, Op::NotEquals, &["C:\\Tools\\a.exe"]);
    for (act, code) in [
        (Action::Allow {}, E::NoIdentityAnchor),
        (Action::deny(), E::NegationOnly),
        (Action::Audit {}, E::NegationOnly),
    ] {
        assert_errs(with_rule(neg_path.clone(), act), &[(code, M)]);
    }
    assert!(
        with_rule(
            all([leaf(F::PathExtension, Op::Equals, &["exe"]), neg_path]),
            Action::deny()
        )
        .validate()
        .is_ok()
    );

    // Weak identity warnings & publisher+product clean allow.
    let name_only = leaf(F::PathFileName, Op::Equals, &["setup.exe"]);
    let v = with_rule(name_only.clone(), Action::Allow {})
        .validate()
        .unwrap();
    assert_eq!(
        (codes(v.warnings()), v.warnings()[0].severity),
        (vec![(E::WeakIdentity, M)], Severity::Warning)
    );
    assert!(
        with_rule(name_only.clone(), Action::deny())
            .validate()
            .unwrap()
            .warnings()
            .is_empty()
    );
    let pub_prod = all([
        leaf(F::SignerPublisher, Op::Equals, &["Example Ltd"]),
        leaf(F::MetaProductName, Op::Equals, &["Example Editor"]),
    ]);
    assert!(
        with_rule(pub_prod, Action::Allow {})
            .validate()
            .unwrap()
            .warnings()
            .is_empty()
    );
    assert_eq!(
        with_rule(any_m([sha('5'), name_only]), Action::Allow {})
            .validate()
            .unwrap()
            .warnings()[0]
            .code,
        E::WeakIdentity
    );

    // Context alone is never an identity anchor.
    let admins = leaf(F::UserGroups, Op::MemberOf, &["S-1-5-32-544"]);
    for act in [Action::Allow {}, Action::deny(), Action::Audit {}] {
        let e = rule_err0(admins.clone(), act);
        assert_eq!((e.code, e.path.as_str()), (E::NoIdentityAnchor, M));
        assert!(e.message.contains("`match/criterion`"), "{}", e.message);
    }
    let narrowed = all([
        leaf(F::SignerPublisher, Op::Equals, &["Example Ltd"]),
        admins.clone(),
        leaf(F::UserIsElevated, Op::IsTrue, &[]),
    ]);
    for act in [Action::Allow {}, Action::deny(), Action::Audit {}] {
        assert!(
            with_rule(narrowed.clone(), act)
                .validate()
                .unwrap()
                .warnings()
                .is_empty()
        );
    }
    assert!(
        with_rule(all([sha('c'), not(admins)]), Action::deny())
            .validate()
            .is_ok()
    );

    // Witness paths, order independence, and structural wording.
    let session = leaf(F::SessionType, Op::Equals, &["rdp"]);
    let neg_ext = not(leaf(F::PathExtension, Op::Equals, &["ps1"]));
    let tree = any_m([sha('a'), all([session.clone(), neg_ext.clone()])]);
    let e = rule_err0(tree.clone(), Action::deny());
    assert!(
        e.code == E::NoIdentityAnchor
            && e.path == M
            && e.message
                .contains("`match/any/1/all/0/criterion` and `match/any/1/all/1/not`")
    );
    let e = rule_err0(tree, Action::Allow {});
    assert!(e.code == E::NoIdentityAnchor && e.message.contains("`match/any/1/all/0/criterion`"));
    let e = rule_err0(
        all([
            not(sha('b')),
            leaf(F::PathFull, Op::NotEquals, &["C:\\x.exe"]),
        ]),
        Action::deny(),
    );
    assert!(
        e.code == E::NegationOnly
            && e.message
                .contains("`match/all/0/not` and `match/all/1/criterion`")
    );

    for (t, witness) in [
        (
            any_m([neg_ext.clone(), session.clone()]),
            "`match/any/1/criterion`",
        ),
        (
            any_m([session.clone(), neg_ext.clone()]),
            "`match/any/0/criterion`",
        ),
    ] {
        for act in [Action::deny(), Action::Audit {}] {
            let e = rule_err0(t.clone(), act);
            assert!(
                e.code == E::NoIdentityAnchor && e.path == M && e.message.contains(witness),
                "{}",
                e.message
            );
        }
    }
    for t in [
        any_m([neg_ext.clone(), all([neg_ext.clone(), session.clone()])]),
        any_m([all([session.clone(), neg_ext.clone()]), neg_ext.clone()]),
    ] {
        assert_eq!(rule_err0(t, Action::deny()).code, E::NoIdentityAnchor);
    }
    let anchored_ctx = all([sha('f'), session]);
    for t in [
        any_m([neg_ext.clone(), anchored_ctx.clone()]),
        any_m([anchored_ctx, neg_ext]),
    ] {
        assert_eq!(rule_err0(t, Action::deny()).code, E::NegationOnly);
    }
    let unsat = any_m([
        sha('a'),
        all([
            leaf(F::UserIsAdmin, Op::IsTrue, &[]),
            leaf(F::UserIsAdmin, Op::IsFalse, &[]),
        ]),
    ]);
    for act in [Action::Allow {}, Action::deny()] {
        let e = rule_err0(unsat.clone(), act);
        assert_eq!(e.code, E::NoIdentityAnchor);
        assert!(e.message.contains(
            "has a path through `match/any/1/all/0/criterion` and `match/any/1/all/1/criterion`"
        ));
        assert!(
            e.message
                .contains("the analysis cannot show that it identifies the object")
                && !e.message.contains("can match")
        );
    }
    let v = with_rule(
        leaf(F::PathFileName, Op::Equals, &["a.exe"]),
        Action::Allow {},
    )
    .validate()
    .unwrap();
    let msg = &v.warnings()[0].message;
    assert!(
        msg.contains("has a path through `match/criterion`") && !msg.contains("can match"),
        "{msg}"
    );
}

#[test]
fn regex_count_is_capped_per_policy() {
    let mut doc = with_rule(leaf(F::MetaProductName, Op::Regex, &["a0"]), Action::deny());
    let tpl = doc.rule_sets[0].rules[0].clone();
    let values: Vec<String> = (0..25).map(|i| format!("a{i}")).collect();
    doc.rule_sets[0].rules = (0..81u8)
        .map(|i| {
            let mut r = tpl.clone();
            let mut id = *r.id.0.as_bytes();
            id[15] = i;
            r.id = RuleId(palisade_core::Uuid7::from_bytes(id).unwrap());
            r.match_ = Match::Criterion(Criterion::new(
                F::MetaProductName,
                Op::Regex,
                values.clone(),
            ));
            r
        })
        .collect();
    if let Match::Criterion(c) = &mut doc.rule_sets[0].rules[0].match_ {
        c.values[0] = "a(".into();
    }
    assert_errs(doc.clone(), &[(E::TooManyRegexes, "/rule_sets")]);
    if let Match::Criterion(c) = &mut doc.rule_sets[0].rules[0].match_ {
        c.values[0] = "a0".into();
    }
    doc.rule_sets[0].rules.truncate(80);
    assert!(doc.validate().is_ok());
}

#[test]
fn hash_normalisation_regex_operators_context_unindexed_and_case_sensitivity() {
    use crate::context::EvaluationContext;
    use crate::decision::{Outcome, TraceId};
    use crate::evaluate::{Evaluator, Subject};
    use crate::facts::{ObjectFacts, PathFact, PathVariables};
    use crate::unknown::VolumeKind;
    use palisade_core::path::VolumeMap;

    // Idempotent hash normalisation.
    let v1 = with_rule(
        leaf(F::HashSha256, Op::Equals, &[&format!("0x{}", sha256('A'))]),
        Action::deny(),
    )
    .validate()
    .unwrap();
    let check_norm = |d: &PolicyDocument| {
        let Match::Criterion(c) = &d.rule_sets[0].rules[0].match_ else {
            panic!("not a criterion")
        };
        assert_eq!(c.values, vec![sha256('a')]);
    };
    check_norm(v1.document());
    check_norm(v1.into_document().validate().unwrap().document());

    // Regex, version bounds, and path variable errors.
    let errors = with_rule(
        all([
            sha('6'),
            leaf(F::MetaProductName, Op::Regex, &["ok.*", "a(?!b)"]),
            leaf(F::MetaProductName, Op::NotRegex, &["(a)\\1"]),
            leaf(F::MetaProductName, Op::Regex, &["a("]),
            leaf(F::MetaProductName, Op::Regex, &["(((a{100}){100}){100})"]),
            leaf(F::MetaFileVersion, Op::VersionBetween, &["3.0", "2.0"]),
            leaf(F::PathFull, Op::StartsWith, &["%NOPE%\\x"]),
        ]),
        Action::deny(),
    )
    .validate()
    .unwrap_err();
    assert_eq!(
        codes(&errors),
        vec![
            (E::UnsupportedRegex, &*mp("/all/1/criterion/values/1")),
            (E::UnsupportedRegex, &*mp("/all/2/criterion/values/0")),
            (E::InvalidRegex, &*mp("/all/3/criterion/values/0")),
            (E::PatternTooLarge, &*mp("/all/4/criterion/values/0")),
            (E::InvalidValue, &*mp("/all/5/criterion/values/1")),
            (E::InvalidValue, &*mp("/all/6/criterion/values/0")),
        ]
    );
    assert!(errors[0].message.contains("not_regex"));

    // Operator value counts & boolean criteria.
    let errs = with_rule(
        all([
            sha('7'),
            leaf(F::MetaFileVersion, Op::VersionBetween, &["1.0"]),
            leaf(
                F::MetaFileVersion,
                Op::VersionBetween,
                &["1.0", "2.0", "3.0"],
            ),
        ]),
        Action::deny(),
    )
    .validate()
    .unwrap_err();
    assert_eq!(
        codes(&errs),
        vec![
            (E::InvalidValueCount, &*mp("/all/1/criterion/values")),
            (E::InvalidValueCount, &*mp("/all/2/criterion/values"))
        ]
    );
    assert!(errs[0].message.contains("exactly 2"));

    let ok_bool = with_rule(
        all([sha('d'), leaf(F::UserIsAdmin, Op::IsFalse, &[])]),
        Action::deny(),
    );
    let json = ok_bool.to_json_pretty().unwrap();
    assert!(json.contains(r#""operator": "is_false""#) && json.matches(r#""values""#).count() == 1);
    assert_eq!(PolicyDocument::from_json(&json).unwrap(), ok_bool);
    assert!(ok_bool.validate().is_ok());
    for bad in [
        leaf(F::UserIsAdmin, Op::IsTrue, &["yes"]),
        leaf(F::UserGroups, Op::MemberOf, &[]),
    ] {
        assert_errs(
            with_rule(all([sha('d'), bad]), Action::deny()),
            &[(E::InvalidValueCount, &*mp("/all/1/criterion/values"))],
        );
    }

    // Context values & case_sensitive applicability.
    let mut sid = Criterion {
        case_sensitive: Some(true),
        ..Criterion::new(F::UserSid, Op::Equals, ["S-1-5-18"])
    };
    assert_errs(
        with_rule(
            all([
                sha('e'),
                Match::Criterion(sid.clone()),
                leaf(F::DeviceGroups, Op::MemberOf, &["Workstations"]),
                leaf(F::SessionType, Op::Equals, &["terminal"]),
                leaf(F::UserName, Op::Regex, &[".*"]),
            ]),
            Action::deny(),
        ),
        &[
            (
                E::CaseSensitivityNotApplicable,
                &*mp("/all/1/criterion/case_sensitive"),
            ),
            (E::InvalidValue, &*mp("/all/2/criterion/values/0")),
            (E::InvalidValue, &*mp("/all/3/criterion/values/0")),
            (E::OperatorFieldMismatch, &*mp("/all/4/criterion/operator")),
        ],
    );
    sid.case_sensitive = None;
    let mut tag = Criterion {
        case_sensitive: Some(true),
        ..Criterion::new(F::DeviceTags, Op::MemberOf, ["Finance"])
    };
    assert!(
        with_rule(
            all([
                sha('e'),
                Match::Criterion(sid),
                Match::Criterion(tag.clone())
            ]),
            Action::deny()
        )
        .validate()
        .is_ok()
    );
    tag.field = F::UserIsAdmin;
    tag.operator = Op::IsTrue;
    tag.values.clear();
    assert!(
        codes(
            &with_rule(Match::Criterion(tag), Action::deny())
                .validate()
                .unwrap_err()
        )
        .contains(&(
            E::CaseSensitivityNotApplicable,
            &*mp("/criterion/case_sensitive")
        ))
    );

    // Unindexed rules warning above 500.
    let build_unindexed = |n: usize| {
        let mut doc = with_rule(
            all([
                leaf(F::PathExtension, Op::Equals, &["exe"]),
                not(leaf(F::MetaProductName, Op::Regex, &["x.*"])),
            ]),
            Action::deny(),
        );
        let base = doc.rule_sets[0].rules[0].clone();
        doc.rule_sets[0].rules = (0..n)
            .map(|i| {
                let mut r = base.clone();
                let mut id = *r.id.0.as_bytes();
                id[14..16].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
                r.id = RuleId(palisade_core::Uuid7::from_bytes(id).unwrap());
                if i % 2 == 1 {
                    r.match_ = not(leaf(F::MetaProductName, Op::Equals, &["x"]));
                }
                r
            })
            .collect();
        doc
    };
    let warnings = |d: PolicyDocument| -> Vec<E> {
        match d.validate() {
            Ok(p) => p.warnings().iter().map(|w| w.code).collect(),
            Err(es) => es
                .iter()
                .filter(|e| e.code.severity() == Severity::Warning)
                .map(|e| e.code)
                .collect(),
        }
    };
    assert!(!warnings(build_unindexed(1000)).contains(&E::UnindexedRules));
    assert!(warnings(build_unindexed(1002)).contains(&E::UnindexedRules));
    assert_eq!(
        (E::UnindexedRules.severity(), E::UnindexedRules.as_str()),
        (Severity::Warning, "unindexed_rules")
    );

    // Case family vs has_case + defaults/rule overrides/case-sensitive dirs.
    for f in F::ALL {
        assert_eq!(
            f.case_family().is_some(),
            f.class().has_case(),
            "field {f:?}"
        );
    }
    let mut path_crit = Criterion::new(F::PathFull, Op::Equals, [r"C:\Apps\Tool.exe"]);
    path_crit.case_sensitive = Some(false);
    let mut doc = with_rule(
        all([
            Match::Criterion(path_crit),
            leaf(F::MetaProductName, Op::Equals, &["ExactProduct"]),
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
    let (volumes, vars, ctx, trace_id) = (
        VolumeMap::new(),
        PathVariables::new(),
        EvaluationContext::default(),
        TraceId([1; 16]),
    );
    for (path, cs_dir, product, want) in [
        (r"C:\Apps\Tool.exe", false, "ExactProduct", Outcome::Allowed),
        (r"C:\Apps\tool.exe", false, "ExactProduct", Outcome::Allowed),
        (r"C:\Apps\Tool.exe", false, "exactproduct", Outcome::Blocked),
        (r"C:\Apps\tool.exe", true, "ExactProduct", Outcome::Blocked),
        (r"C:\Apps\Tool.exe", true, "ExactProduct", Outcome::Allowed),
    ] {
        let mut p = PathFact::new(path, &volumes)
            .with_volume(VolumeKind::Fixed)
            .with_user_writable(false);
        if cs_dir {
            p = p.with_case_sensitive_dir();
        }
        let mut f = ObjectFacts::new().with_path(p);
        f.set(F::MetaProductName, product);
        assert_eq!(
            eval.evaluate(
                &Subject {
                    object_type: ObjectType::Executable,
                    facts: &f,
                    variables: &vars,
                    context: &ctx
                },
                trace_id
            )
            .outcome(),
            want
        );
    }
}

#[test]
fn event_settings_validation() {
    let mut doc = minimal();
    doc.policy.settings.events = Some(serde_json::from_value(json!({
        "summary_window_secs": 300, "block_dedup_window_secs": 86400,
        "disabled_types": ["exec.origin_check"], "excluded_extensions": [".tmp"],
        "exclude_filters": [{"all": [
            {"any": [{"predicate": {"field": "file.path", "op": "starts_with", "value": "cache"}}]},
            {"not": {"predicate": {"field": "user.name", "op": "equals", "value": "admin"}}}
        ]}],
        "redact_cmdline_patterns": ["secret=[A-Za-z0-9]+"], "drop_fields": ["process.cmdline"]
    })).unwrap());
    doc.validate().unwrap();

    let mut deep = json!({"predicate": {"field": "file.path", "op": "equals", "value": "x"}});
    for _ in 0..EventFilterExpr::MAX_DEPTH {
        deep = json!({"not": deep});
    }
    let mut doc = minimal();
    doc.policy.settings.events = Some(serde_json::from_value(json!({
        "summary_window_secs": 299, "block_dedup_window_secs": 86401,
        "disabled_types": ["BAD-TYPE"], "excluded_extensions": ["   "],
        "exclude_filters": [deep, {"all": []}, {"predicate": {"field": "unknown.field", "op": "equals", "value": "ok"}}],
        "redact_cmdline_patterns": ["", "[unclosed"], "drop_fields": ["bad\nfield"]
    })).unwrap());
    let errors = doc.validate().unwrap_err();
    let found = codes(&errors);
    for (field, code) in [
        ("summary_window_secs", E::SettingOutOfRange),
        ("block_dedup_window_secs", E::SettingOutOfRange),
        ("disabled_types/0", E::SettingOutOfRange),
        ("excluded_extensions/0", E::SettingOutOfRange),
        ("exclude_filters/0", E::SettingOutOfRange),
        ("exclude_filters/1", E::SettingOutOfRange),
        ("exclude_filters/2", E::SettingOutOfRange),
        ("redact_cmdline_patterns/0", E::SettingOutOfRange),
        ("redact_cmdline_patterns/1", E::InvalidRegex),
        ("drop_fields/0", E::SettingOutOfRange),
    ] {
        let path = format!("/policy/settings/events/{field}");
        assert!(found.contains(&(code, path.as_str())), "{path}: {found:?}");
    }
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
    ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default),
    )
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

    #[test]
    fn validated_trees_always_compile(doc in arbitrary::document()) {
        let validated = doc.validate().unwrap();
        for rule in validated.document().rule_sets.iter().flat_map(|s| &s.rules) {
            let compiled = crate::condition::CompiledMatch::compile(&rule.match_);
            prop_assert!(compiled.is_ok(), "{:?}", compiled.err());
        }
    }
}

proptest! {
    // #30: 10k random policies round-trip losslessly.
    #![proptest_config(cases(10_000))]

    #[test]
    fn json_round_trip_is_lossless(doc in arbitrary::document_with_lifecycle()) {
        let text = doc.to_json_pretty().unwrap();
        let back = PolicyDocument::from_json(&text).unwrap();
        prop_assert_eq!(&back, &doc);
        prop_assert_eq!(back.to_json_pretty().unwrap(), text);
    }
}
