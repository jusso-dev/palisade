//! Structural and security linter for legacy rule-collection policies (#86).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_core::Guid;
use serde::{Deserialize, Serialize};

use crate::native::rulecoll::ir::{
    CollectionType, EnforcementMode, HARDENED_COMMON_WRITABLE_PATHS, RuleAction,
    RuleCollectionPolicy, RuleCondition,
};

/// Severity of a rule-collection lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCollSeverity {
    /// Rejects policy emission or signals a critical misconfiguration.
    Error,
    /// Advisory security or hardening warning.
    Warning,
}

/// One finding produced by [`lint_rulecoll`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCollFinding {
    /// Severity level.
    pub severity: RuleCollSeverity,
    /// Stable short machine code.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
}

impl RuleCollFinding {
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: RuleCollSeverity::Error,
            code,
            message: message.into(),
        }
    }

    fn warning(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: RuleCollSeverity::Warning,
            code,
            message: message.into(),
        }
    }
}

/// Validates and lints a [`RuleCollectionPolicy`] against the `#86` schema and
/// Essential Eight hardening checks.
#[must_use]
pub fn lint_rulecoll(policy: &RuleCollectionPolicy) -> Vec<RuleCollFinding> {
    let mut findings = Vec::new();

    if policy.version != 1 {
        findings.push(RuleCollFinding::error(
            "invalid_version",
            format!("root Version must be 1 (found {})", policy.version),
        ));
    }

    let mut seen_types: BTreeSet<CollectionType> = BTreeSet::new();
    let mut seen_ids: BTreeSet<Guid> = BTreeSet::new();
    let mut exe_enforced = false;
    let mut appx_has_rules = false;
    let mut dll_enforced = false;

    for col in &policy.collections {
        if !seen_types.insert(col.collection_type) {
            findings.push(RuleCollFinding::error(
                "duplicate_collection_type",
                format!(
                    "duplicate RuleCollection Type `{}`",
                    col.collection_type.as_xml()
                ),
            ));
        }

        if col.enforcement_mode == EnforcementMode::NotConfigured && !col.rules.is_empty() {
            findings.push(RuleCollFinding::error(
                "not_configured_with_rules",
                format!(
                    "RuleCollection `{}` is NotConfigured but contains {} rule(s): the OS still enforces rules in NotConfigured collections",
                    col.collection_type.as_xml(),
                    col.rules.len()
                ),
            ));
        }

        if col.extensions.is_some() && !col.collection_type.supports_extensions() {
            findings.push(RuleCollFinding::error(
                "invalid_collection_extensions",
                format!(
                    "RuleCollectionExtensions is only valid on Exe and Dll (found on `{}`)",
                    col.collection_type.as_xml()
                ),
            ));
        }

        if col.collection_type == CollectionType::Exe
            && col.enforcement_mode == EnforcementMode::Enabled
        {
            exe_enforced = true;
        }
        if col.collection_type == CollectionType::Appx && !col.rules.is_empty() {
            appx_has_rules = true;
        }
        if col.collection_type == CollectionType::Dll
            && col.enforcement_mode != EnforcementMode::NotConfigured
            && !col.rules.is_empty()
        {
            dll_enforced = true;
        }

        for rule in &col.rules {
            if !seen_ids.insert(rule.id) {
                findings.push(RuleCollFinding::error(
                    "duplicate_rule_id",
                    format!("duplicate rule Id `{}`", rule.id),
                ));
            }
            let name_len = rule.name.chars().count();
            if name_len == 0 || name_len > 1024 {
                findings.push(RuleCollFinding::error(
                    "invalid_rule_name",
                    format!("rule `{}` @Name must be 1-1024 characters", rule.id),
                ));
            }
            if rule.description.chars().count() > 1024 {
                findings.push(RuleCollFinding::error(
                    "invalid_rule_description",
                    format!("rule `{}` @Description exceeds 1024 characters", rule.id),
                ));
            }
            if !is_valid_sid(&rule.user_or_group_sid) {
                findings.push(RuleCollFinding::error(
                    "invalid_sid",
                    format!(
                        "rule `{}` @UserOrGroupSid `{}` does not match S-1(-[0-9a-fA-F]+)+",
                        rule.id, rule.user_or_group_sid
                    ),
                ));
            }
            if col.collection_type == CollectionType::Appx
                && !matches!(rule.condition, RuleCondition::Publisher { .. })
            {
                findings.push(RuleCollFinding::error(
                    "appx_non_publisher_rule",
                    format!(
                        "Appx collection rule `{}` must be a FilePublisherRule",
                        rule.id
                    ),
                ));
            }
            if matches!(rule.condition, RuleCondition::Hash { .. }) && !rule.exceptions.is_empty() {
                findings.push(RuleCollFinding::error(
                    "hash_rule_exceptions",
                    format!("FileHashRule `{}` cannot carry <Exceptions>", rule.id),
                ));
            }

            validate_condition(rule.id, &rule.condition, &mut findings);
            for ex in &rule.exceptions {
                validate_condition(rule.id, ex, &mut findings);
            }

            // Warn if allowing %WINDIR%\* without hardened writable-folder exceptions.
            if rule.action == RuleAction::Allow
                && let RuleCondition::Path { path } = &rule.condition
                && path.eq_ignore_ascii_case("%WINDIR%\\*")
            {
                let has_all_hardened = HARDENED_COMMON_WRITABLE_PATHS.iter().all(|req_ex| {
                    rule.exceptions.iter().any(|e| {
                        matches!(e, RuleCondition::Path { path: p } if p.eq_ignore_ascii_case(req_ex))
                    })
                });
                if !has_all_hardened {
                    findings.push(RuleCollFinding::warning(
                        "unhardened_windir_allow",
                        format!(
                            "rule `{}` allows %WINDIR%\\* without all hardened user-writable OS subfolder exceptions (ISM-1870)",
                            rule.id
                        ),
                    ));
                }
            }
        }
    }

    if exe_enforced && !appx_has_rules {
        findings.push(RuleCollFinding::error(
            "exe_enforced_without_appx",
            "Exe collection is Enabled while Appx has no rules: every packaged app will be blocked (#86)"
                .to_owned(),
        ));
    }

    if !dll_enforced && !policy.collections.is_empty() {
        findings.push(RuleCollFinding::warning(
            "dll_collection_disabled",
            "Dll rule collection is not active; enable it for Essential Eight ISM-1657 coverage"
                .to_owned(),
        ));
    }

    findings
}

fn validate_condition(rule_id: Guid, cond: &RuleCondition, findings: &mut Vec<RuleCollFinding>) {
    match cond {
        RuleCondition::Publisher {
            publisher_name,
            product_name,
            binary_name,
            low_section,
            high_section,
        } => {
            if publisher_name.is_empty() {
                findings.push(RuleCollFinding::error(
                    "empty_publisher_name",
                    format!("rule `{rule_id}` @PublisherName must be at least 1 character"),
                ));
            }
            if has_invalid_publisher_wildcard(publisher_name) {
                findings.push(RuleCollFinding::error(
                    "invalid_publisher_wildcard",
                    format!(
                        "rule `{rule_id}` @PublisherName `{publisher_name}` uses partial `*` or `?` wildcard (only standalone `*` is valid)"
                    ),
                ));
            }
            if has_invalid_publisher_wildcard(product_name) {
                findings.push(RuleCollFinding::error(
                    "invalid_product_wildcard",
                    format!(
                        "rule `{rule_id}` @ProductName `{product_name}` uses partial `*` or `?` wildcard (only standalone `*` is valid)"
                    ),
                ));
            }
            if binary_name.is_empty() {
                findings.push(RuleCollFinding::error(
                    "empty_binary_name",
                    format!("rule `{rule_id}` @BinaryName must not be empty"),
                ));
            }
            if !is_valid_version_section(low_section) {
                findings.push(RuleCollFinding::error(
                    "invalid_version_section",
                    format!("rule `{rule_id}` invalid LowSection `{low_section}`"),
                ));
            }
            if !is_valid_version_section(high_section) {
                findings.push(RuleCollFinding::error(
                    "invalid_version_section",
                    format!("rule `{rule_id}` invalid HighSection `{high_section}`"),
                ));
            }
        }
        RuleCondition::Path { path } => {
            let len = path.chars().count();
            if len == 0 || len > 32_767 {
                findings.push(RuleCollFinding::error(
                    "invalid_path_length",
                    format!("rule `{rule_id}` @Path must be 1-32767 characters"),
                ));
            }
        }
        RuleCondition::Hash { hashes } => {
            if hashes.is_empty() {
                findings.push(RuleCollFinding::error(
                    "empty_hash_condition",
                    format!(
                        "rule `{rule_id}` FileHashCondition must contain at least one FileHash"
                    ),
                ));
            }
            for h in hashes {
                let Some(hex) = h
                    .data
                    .strip_prefix("0x")
                    .or_else(|| h.data.strip_prefix("0X"))
                else {
                    findings.push(RuleCollFinding::error(
                        "invalid_hash_data",
                        format!(
                            "rule `{rule_id}` FileHash @Data `{}` must start with `0x`",
                            h.data
                        ),
                    ));
                    continue;
                };
                if hex.is_empty()
                    || !hex.len().is_multiple_of(2)
                    || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    findings.push(RuleCollFinding::error(
                        "invalid_hash_data",
                        format!(
                            "rule `{rule_id}` FileHash @Data `{}` is not valid hex",
                            h.data
                        ),
                    ));
                }
            }
        }
    }
}

fn has_invalid_publisher_wildcard(val: &str) -> bool {
    if val == "*" {
        return false;
    }
    val.contains('*') || val.contains('?')
}

fn is_valid_version_section(s: &str) -> bool {
    if s == "*" {
        return true;
    }
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    !parts.is_empty()
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use crate::native::ci::ir::deterministic_guid;
    use crate::native::rulecoll::emit::{emit_fragment, emit_xml};
    use crate::native::rulecoll::ir::*;
    use crate::native::rulecoll::parse::parse_xml;

    use super::*;

    #[test]
    fn hardened_baseline_round_trips_and_passes_lint() {
        let opts = BaselineOptions {
            mode: EnforcementMode::Enabled,
            ..BaselineOptions::default()
        };
        let baseline = hardened_os_baseline(&opts);
        let findings = lint_rulecoll(&baseline);
        assert!(
            findings
                .iter()
                .all(|f| f.severity != RuleCollSeverity::Error),
            "unexpected errors: {findings:?}"
        );

        // Administrators * rule is disabled by default (ISM-0846).
        let exe = baseline
            .collections
            .iter()
            .find(|c| c.collection_type == CollectionType::Exe)
            .unwrap();
        assert!(
            !exe.rules
                .iter()
                .any(|r| r.user_or_group_sid == SID_ADMINISTRATORS)
        );

        let xml = emit_xml(&baseline).unwrap();
        let parsed = parse_xml(xml.as_bytes()).unwrap();
        assert_eq!(parsed.collections.len(), baseline.collections.len());
        assert_eq!(
            parsed.collections[0].extensions,
            baseline.collections[0].extensions
        );

        // Fragment emission for MDM CSP
        let frag = emit_fragment(exe).unwrap();
        assert!(frag.starts_with("<RuleCollection Type=\"Exe\""));
        let parsed_frag = parse_xml(frag.as_bytes()).unwrap();
        assert_eq!(parsed_frag.collections.len(), 1);
    }

    #[test]
    fn linter_catches_not_configured_partial_wildcard_hash_exceptions_and_exe_without_appx() {
        let bad = RuleCollectionPolicy {
            version: 1,
            collections: vec![
                RuleCollection {
                    collection_type: CollectionType::Exe,
                    enforcement_mode: EnforcementMode::Enabled,
                    rules: vec![
                        RuleCollectionRule {
                            id: deterministic_guid("lint-1"),
                            name: "Partial pub wildcard".into(),
                            description: String::new(),
                            user_or_group_sid: SID_EVERYONE.into(),
                            action: RuleAction::Allow,
                            condition: RuleCondition::Publisher {
                                publisher_name: "O=ACME*".into(),
                                product_name: "*".into(),
                                binary_name: "*".into(),
                                low_section: "*".into(),
                                high_section: "*".into(),
                            },
                            exceptions: Vec::new(),
                            backref: None,
                        },
                        RuleCollectionRule {
                            id: deterministic_guid("lint-2"),
                            name: "Hash with exception".into(),
                            description: String::new(),
                            user_or_group_sid: SID_EVERYONE.into(),
                            action: RuleAction::Allow,
                            condition: RuleCondition::Hash {
                                hashes: vec![FileHashEntry {
                                    algorithm: HashAlgorithm::Sha256,
                                    data: format!("0x{}", "AA".repeat(32)),
                                    source_file_name: None,
                                    source_file_length: None,
                                }],
                            },
                            exceptions: vec![RuleCondition::Path {
                                path: "%WINDIR%\\Temp\\*".into(),
                            }],
                            backref: None,
                        },
                    ],
                    extensions: None,
                },
                RuleCollection {
                    collection_type: CollectionType::Script,
                    enforcement_mode: EnforcementMode::NotConfigured,
                    rules: vec![RuleCollectionRule {
                        id: deterministic_guid("lint-3"),
                        name: "Sneaky script rule".into(),
                        description: String::new(),
                        user_or_group_sid: SID_EVERYONE.into(),
                        action: RuleAction::Allow,
                        condition: RuleCondition::Path {
                            path: "%WINDIR%\\*".into(),
                        },
                        exceptions: Vec::new(),
                        backref: None,
                    }],
                    extensions: None,
                },
            ],
            policy_extensions: Vec::new(),
        };

        let findings = lint_rulecoll(&bad);
        let codes: BTreeSet<&str> = findings.iter().map(|f| f.code).collect();
        assert!(codes.contains("invalid_publisher_wildcard"));
        assert!(codes.contains("hash_rule_exceptions"));
        assert!(codes.contains("not_configured_with_rules"));
        assert!(codes.contains("exe_enforced_without_appx"));
        assert!(codes.contains("unhardened_windir_allow"));
    }

    #[test]
    fn simulate_merge_gpo_and_local_semantics() {
        let local = hardened_os_baseline(&BaselineOptions {
            mode: EnforcementMode::Enabled,
            ..Default::default()
        });
        let gpo_far = RuleCollectionPolicy {
            version: 1,
            collections: vec![RuleCollection {
                collection_type: CollectionType::Exe,
                enforcement_mode: EnforcementMode::Enabled,
                rules: vec![RuleCollectionRule {
                    id: deterministic_guid("gpo-far-rule"),
                    name: "Far GPO rule".into(),
                    description: String::new(),
                    user_or_group_sid: SID_EVERYONE.into(),
                    action: RuleAction::Allow,
                    condition: RuleCondition::Path {
                        path: "%OSDRIVE%\\Corp\\*".into(),
                    },
                    exceptions: Vec::new(),
                    backref: None,
                }],
                extensions: None,
            }],
            policy_extensions: Vec::new(),
        };
        let gpo_near = RuleCollectionPolicy {
            version: 1,
            collections: vec![RuleCollection {
                collection_type: CollectionType::Exe,
                enforcement_mode: EnforcementMode::AuditOnly,
                rules: Vec::new(),
                extensions: None,
            }],
            policy_extensions: Vec::new(),
        };

        // GPO merge: closest GPO mode wins (AuditOnly) and rules union.
        let eff = simulate_merge(&[gpo_far.clone(), gpo_near.clone()], Some(&local));
        let exe = eff
            .collections
            .iter()
            .find(|c| c.collection_type == CollectionType::Exe)
            .unwrap();
        assert_eq!(exe.enforcement_mode, EnforcementMode::AuditOnly);
        assert!(
            exe.rules
                .iter()
                .any(|r| r.id == deterministic_guid("gpo-far-rule"))
        );

        // Local merge: most restrictive mode wins (Enabled > AuditOnly).
        let loc_merged = simulate_local_merge(&[gpo_near, gpo_far]);
        let exe_loc = loc_merged
            .collections
            .iter()
            .find(|c| c.collection_type == CollectionType::Exe)
            .unwrap();
        assert_eq!(exe_loc.enforcement_mode, EnforcementMode::Enabled);
    }

    #[test]
    fn rulecoll_enum_conversions_display_runbook_and_baseline_options() {
        for ct in [
            CollectionType::Exe,
            CollectionType::Dll,
            CollectionType::Script,
            CollectionType::Msi,
            CollectionType::Appx,
            CollectionType::ManagedInstaller,
        ] {
            assert_eq!(CollectionType::from_xml(ct.as_xml()), Some(ct));
        }
        assert_eq!(CollectionType::from_xml("Bogus"), None);

        for m in [
            EnforcementMode::NotConfigured,
            EnforcementMode::Enabled,
            EnforcementMode::AuditOnly,
        ] {
            assert_eq!(EnforcementMode::from_xml(m.as_xml()), Some(m));
        }
        assert_eq!(EnforcementMode::from_xml("Bogus"), None);

        for a in [RuleAction::Allow, RuleAction::Deny] {
            assert_eq!(RuleAction::from_xml(a.as_xml()), Some(a));
        }
        assert_eq!(RuleAction::from_xml("Bogus"), None);

        for h in [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha256Flat,
            HashAlgorithm::Sha1,
        ] {
            assert_eq!(HashAlgorithm::from_xml(h.as_xml()), Some(h));
        }
        assert_eq!(HashAlgorithm::from_xml("MD5"), None);

        for s in [
            ServicesEnforcementMode::NotConfigured,
            ServicesEnforcementMode::ServicesOnly,
            ServicesEnforcementMode::Enabled,
        ] {
            assert_eq!(ServicesEnforcementMode::from_xml(s.as_xml()), Some(s));
        }
        assert_eq!(ServicesEnforcementMode::from_xml("Bogus"), None);

        for sa in [SystemAppsAllow::NotEnabled, SystemAppsAllow::Enabled] {
            assert_eq!(SystemAppsAllow::from_xml(sa.as_xml()), Some(sa));
        }
        assert_eq!(SystemAppsAllow::from_xml("Bogus"), None);

        assert_eq!(clearing_runbook().len(), 4);

        let opts = BaselineOptions {
            mode: EnforcementMode::NotConfigured,
            include_administrators_wildcard: true,
            include_dll: false,
            extra_writable_paths: vec!["%OSDRIVE%\\CustomWritable\\*".into()],
            extensions: Some(RuleCollectionExtensions {
                services: ServicesEnforcementMode::Enabled,
                system_apps: SystemAppsAllow::Enabled,
            }),
        };
        let baseline = hardened_os_baseline(&opts);
        assert!(
            baseline
                .collections
                .iter()
                .all(|c| c.enforcement_mode == EnforcementMode::AuditOnly)
        );
        assert!(
            !baseline
                .collections
                .iter()
                .any(|c| c.collection_type == CollectionType::Dll)
        );
        assert!(
            baseline.collections[0]
                .rules
                .iter()
                .any(|r| r.user_or_group_sid == SID_ADMINISTRATORS)
        );

        // Display impls for RuleCollError
        let rid = palisade_core::RuleId(
            palisade_core::Uuid7::from_bytes([
                0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1,
            ])
            .unwrap(),
        );
        assert!(RuleCollError::Xml("bad".into()).to_string().contains("bad"));
        assert!(
            RuleCollError::InvalidValue("v".into())
                .to_string()
                .contains("v")
        );
        assert!(
            RuleCollError::UnresolvedSid("CORP\\Dev".into())
                .to_string()
                .contains("CORP\\Dev")
        );
        assert!(
            RuleCollError::HashRuleWithExceptions(rid)
                .to_string()
                .contains("FileHashRule")
        );

        // Invalid extension on non-Exe/Dll collection rejected by emit_fragment/emit_xml
        let bad_col = RuleCollection {
            collection_type: CollectionType::Script,
            enforcement_mode: EnforcementMode::Enabled,
            rules: Vec::new(),
            extensions: Some(RuleCollectionExtensions::default()),
        };
        assert!(emit_fragment(&bad_col).is_err());

        // Merge with no GPOs falls back to local
        let merged_local_only = simulate_merge(&[], Some(&baseline));
        assert_eq!(
            merged_local_only.collections.len(),
            baseline.collections.len()
        );
        let merged_gpo_only = simulate_merge(std::slice::from_ref(&baseline), None);
        assert_eq!(
            merged_gpo_only.collections.len(),
            baseline.collections.len()
        );
    }

    #[test]
    fn rulecoll_translate_emit_parse_and_lint_full_coverage() {
        use std::collections::BTreeMap;

        use palisade_core::{
            Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, ScriptKind, Uuid7,
        };

        use crate::model::{
            Action, Criterion, DenyOptions, Field, Match, Operator, Policy, PolicyDocument, Rule,
            RuleSet, RuleSetKind,
        };

        let make_uuid = |n: u8| {
            let mut b = [0u8; 16];
            b[6] = 0x70;
            b[8] = 0x80;
            b[15] = n;
            Uuid7::from_bytes(b).unwrap()
        };
        let crit = |field: Field, op: Operator, vals: &[&str]| {
            Match::Criterion(Criterion::new(
                field,
                op,
                vals.iter().map(|s| (*s).to_owned()),
            ))
        };
        let make_rule =
            |id_n: u8, action: Action, object_types: Vec<ObjectType>, match_: Match| -> Rule {
                Rule {
                    id: RuleId(make_uuid(id_n)),
                    display_id: None,
                    name: format!("Rule {id_n}"),
                    description: Some(format!("Desc {id_n}")),
                    enabled: true,
                    activates_at: None,
                    expires_at: None,
                    on_expire: Default::default(),
                    object_types,
                    match_,
                    catch_all: false,
                    attribute: false,
                    enforcement_override: Default::default(),
                    action,
                    order: None,
                    priority: None,
                    scope: None,
                    effects: Default::default(),
                    metadata: Default::default(),
                }
            };

        let rs_id = RuleSetId(make_uuid(100));
        let mut disabled_rule = make_rule(
            1,
            Action::Allow {},
            vec![ObjectType::Executable],
            crit(Field::HashSha256, Operator::Equals, &[&"aa".repeat(32)]),
        );
        disabled_rule.enabled = false;

        let doc = PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(make_uuid(200)),
                name: "RC Translate".into(),
                description: None,
                revision: 1,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rs_id, RuleSetId(make_uuid(201))],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rs_id,
                name: "Main".into(),
                description: None,
                version: None,
                kind: RuleSetKind::Mixed,
                mandatory: false,
                os: Default::default(),
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                metadata: Default::default(),
                rules: vec![
                    disabled_rule,
                    make_rule(
                        2,
                        Action::Allow {},
                        vec![ObjectType::Executable, ObjectType::Library],
                        Match::All(vec![
                            crit(
                                Field::HashAuthenticodeSha256,
                                Operator::Equals,
                                &[&"bb".repeat(32)],
                            ),
                            crit(Field::UserSid, Operator::Equals, &["S-1-5-32-545"]),
                        ]),
                    ),
                    make_rule(
                        3,
                        Action::Deny(DenyOptions::default()),
                        vec![ObjectType::Script(ScriptKind::Powershell)],
                        crit(Field::HashSha256, Operator::Equals, &[&"cc".repeat(32)]),
                    ),
                    make_rule(
                        4,
                        Action::Allow {},
                        vec![ObjectType::Installer],
                        crit(Field::HashSha1, Operator::Equals, &[&"dd".repeat(20)]),
                    ),
                    make_rule(
                        5,
                        Action::Allow {},
                        vec![ObjectType::PackagedApp, ObjectType::Driver],
                        Match::All(vec![
                            crit(
                                Field::SignerPublisher,
                                Operator::Equals,
                                &["O=ACME CORP, L=SYDNEY, C=AU"],
                            ),
                            crit(Field::MetaProductName, Operator::Equals, &["AcmeSuite"]),
                            crit(Field::MetaOriginalFilename, Operator::Equals, &["acme.exe"]),
                            Match::Not(Box::new(crit(
                                Field::PathFull,
                                Operator::Equals,
                                &["%WINDIR%\\Temp\\bad.exe"],
                            ))),
                            Match::Not(Box::new(crit(
                                Field::HashAuthenticodeSha256,
                                Operator::Equals,
                                &[&"ee".repeat(32)],
                            ))),
                            Match::Not(Box::new(crit(
                                Field::HashSha256,
                                Operator::Equals,
                                &[&"ff".repeat(32)],
                            ))),
                            crit(Field::UserName, Operator::Equals, &["CORP\\Alice"]),
                        ]),
                    ),
                    make_rule(
                        6,
                        Action::Allow {},
                        vec![],
                        Match::All(vec![
                            crit(
                                Field::PathDirectory,
                                Operator::Equals,
                                &["%OSDRIVE%\\Tools"],
                            ),
                            crit(Field::UserGroups, Operator::Equals, &["CORP\\Devs"]),
                        ]),
                    ),
                    make_rule(
                        7,
                        Action::Allow {},
                        vec![ObjectType::CompiledHtml],
                        crit(
                            Field::PathDirectory,
                            Operator::Equals,
                            &["%PROGRAMFILES%\\Tools\\"],
                        ),
                    ),
                    make_rule(
                        8,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        crit(Field::PathFull, Operator::Equals, &["%APPDATA%\\foo.exe"]),
                    ),
                    make_rule(
                        9,
                        Action::Audit {},
                        vec![ObjectType::Executable],
                        crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                    ),
                    make_rule(
                        10,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        crit(Field::MetaProductName, Operator::Equals, &["OnlyProduct"]),
                    ),
                    make_rule(
                        11,
                        Action::Allow {},
                        vec![ObjectType::PackagedApp],
                        crit(
                            Field::PathFull,
                            Operator::Equals,
                            &["%PROGRAMFILES%\\app.exe"],
                        ),
                    ),
                ],
            }],
        };

        let mut resolved_sids = BTreeMap::new();
        resolved_sids.insert("CORP\\Alice".into(), "S-1-5-21-1-2-3-1001".into());
        resolved_sids.insert("CORP\\Devs".into(), "S-1-5-21-1-2-3-2001".into());
        let opts = RuleCollTranslateOptions {
            mode: EnforcementMode::NotConfigured,
            include_hardened_baseline: false,
            baseline: BaselineOptions::default(),
            resolved_sids,
        };
        let (mut translated, report) = translate_to_rulecoll(&doc, &opts).unwrap();
        assert_eq!(report.translated_rules, 7);
        assert_eq!(report.untranslatable.len(), 4);

        if let Some(exe) = translated
            .collections
            .iter_mut()
            .find(|c| c.collection_type == CollectionType::Exe)
            && let Some(r) = exe.rules.first_mut()
            && let RuleCondition::Hash { hashes } = &mut r.condition
        {
            hashes[0].source_file_name = Some("tool.exe".into());
            hashes[0].source_file_length = Some(4096);
        }
        let xml = emit_xml(&translated).unwrap();
        let reparsed = parse_xml(xml.as_bytes()).unwrap();
        assert_eq!(reparsed.collections.len(), translated.collections.len());

        let mut doc_unresolved = doc.clone();
        doc_unresolved.rule_sets[0].rules = vec![make_rule(
            20,
            Action::Allow {},
            vec![ObjectType::Executable],
            Match::All(vec![
                crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                crit(Field::UserGroups, Operator::Equals, &["CORP\\Missing"]),
            ]),
        )];
        assert!(matches!(
            translate_to_rulecoll(&doc_unresolved, &RuleCollTranslateOptions::default()),
            Err(RuleCollError::UnresolvedSid(_))
        ));

        doc_unresolved.rule_sets[0].rules = vec![make_rule(
            21,
            Action::Allow {},
            vec![ObjectType::Executable],
            Match::All(vec![
                crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                crit(Field::UserName, Operator::Equals, &["CORP\\MissingUser"]),
            ]),
        )];
        assert!(matches!(
            translate_to_rulecoll(&doc_unresolved, &RuleCollTranslateOptions::default()),
            Err(RuleCollError::UnresolvedSid(_))
        ));

        doc_unresolved.rule_sets[0].rules = vec![make_rule(
            22,
            Action::Allow {},
            vec![ObjectType::Executable],
            Match::All(vec![
                crit(Field::HashSha256, Operator::Equals, &[&"aa".repeat(32)]),
                Match::Not(Box::new(crit(
                    Field::PathFull,
                    Operator::Equals,
                    &["%WINDIR%\\Temp\\*"],
                ))),
            ]),
        )];
        assert!(matches!(
            translate_to_rulecoll(&doc_unresolved, &RuleCollTranslateOptions::default()),
            Err(RuleCollError::HashRuleWithExceptions(_))
        ));

        // Cover parse_xml edge cases and error branches
        let root_el = crate::native::os_ids::RULECOLL_ROOT_ELEMENT;
        assert!(parse_xml(b"").is_err());
        assert!(parse_xml(format!("<!DOCTYPE foo><{root_el} Version=\"1\"/>").as_bytes()).is_err());
        assert!(parse_xml(b"<WrongRoot/>").is_err());
        assert!(parse_xml(b"<WrongRoot></WrongRoot>").is_err());
        assert!(parse_xml(format!("<{root_el} Version=\"abc\"/>").as_bytes()).is_err());
        assert!(parse_xml(format!("<{root_el} Version=\"abc\"></{root_el}>").as_bytes()).is_err());
        assert_eq!(
            parse_xml(format!("<{root_el} Version=\"1\"/>").as_bytes())
                .unwrap()
                .version,
            1
        );
        assert_eq!(
            parse_xml(b"<RuleCollection Type=\"Exe\" EnforcementMode=\"AuditOnly\"/>")
                .unwrap()
                .collections
                .len(),
            1
        );
        let with_empty_inner = format!(
            r#"<{root_el} Version="1">
            <PolicyExtensions/>
            <RuleCollection Type="Exe" EnforcementMode="Enabled"/>
            <RuleCollection Type="Dll" EnforcementMode="Enabled">
                <FilePublisherRule Id="11111111-1111-1111-1111-111111111111" Name="EmptyRule" UserOrGroupSid="S-1-1-0" Action="Allow"/>
                <FilePublisherRule Id="22222222-2222-2222-2222-222222222222" Name="EmptyCond" UserOrGroupSid="S-1-1-0" Action="Allow">
                    <Conditions>
                        <FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"/>
                    </Conditions>
                </FilePublisherRule>
                <FileHashRule Id="33333333-3333-3333-3333-333333333333" Name="EmptyHash" UserOrGroupSid="S-1-1-0" Action="Allow">
                    <Conditions><FileHashCondition/></Conditions>
                </FileHashRule>
            </RuleCollection>
        </{root_el}>"#
        );
        let parsed_misc = parse_xml(with_empty_inner.as_bytes()).unwrap();
        assert_eq!(parsed_misc.policy_extensions.len(), 1);
        assert_eq!(parsed_misc.collections.len(), 2);

        // Parse errors: bad type/mode/action/hash/length/services/sysapps/missing attr/depth/syntax
        for body in [
            "<RuleCollection Type=\"Bad\" EnforcementMode=\"Enabled\"/>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Bad\"/>",
            "<RuleCollection Type=\"Exe\"/>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\"><FilePathRule Id=\"not-a-guid\" Name=\"x\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\"/></RuleCollection>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\"><FilePathRule Id=\"11111111-1111-1111-1111-111111111111\" Name=\"x\" UserOrGroupSid=\"S-1-1-0\" Action=\"Bad\"/></RuleCollection>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\"><FileHashRule Id=\"11111111-1111-1111-1111-111111111111\" Name=\"x\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\"><Conditions><FileHashCondition><FileHash Type=\"MD5\" Data=\"0xAA\"/></FileHashCondition></Conditions></FileHashRule></RuleCollection>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\"><FileHashRule Id=\"11111111-1111-1111-1111-111111111111\" Name=\"x\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\"><Conditions><FileHashCondition><FileHash Type=\"SHA256\" Data=\"0xAA\" SourceFileLength=\"abc\"/></FileHashCondition></Conditions></FileHashRule></RuleCollection>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\"><RuleCollectionExtensions><ThresholdExtensions><Services EnforcementMode=\"Bad\"/></ThresholdExtensions></RuleCollectionExtensions></RuleCollection>",
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\"><RuleCollectionExtensions><RedstoneExtensions><SystemApps Allow=\"Bad\"/></RedstoneExtensions></RuleCollectionExtensions></RuleCollection>",
            "<unclosed>",
        ] {
            let bad_xml = format!("<{root_el} Version=\"1\">{body}</{root_el}>");
            assert!(
                parse_xml(bad_xml.as_bytes()).is_err(),
                "expected error for {bad_xml}"
            );
        }
        // Nesting depth > 32
        let deep = format!(
            "<{root_el} Version=\"1\">{}{}</{root_el}>",
            "<a>".repeat(35),
            "</a>".repeat(35)
        );
        assert!(parse_xml(deep.as_bytes()).is_err());

        // Cover every remaining lint_rulecoll error code
        let dup_id = deterministic_guid("lint-dup");
        let kitchen_sink_bad = RuleCollectionPolicy {
            version: 2,
            collections: vec![
                RuleCollection {
                    collection_type: CollectionType::Appx,
                    enforcement_mode: EnforcementMode::Enabled,
                    rules: vec![
                        RuleCollectionRule {
                            id: dup_id,
                            name: String::new(),
                            description: "x".repeat(1025),
                            user_or_group_sid: "not-a-sid".into(),
                            action: RuleAction::Allow,
                            condition: RuleCondition::Path {
                                path: String::new(),
                            },
                            exceptions: Vec::new(),
                            backref: None,
                        },
                        RuleCollectionRule {
                            id: dup_id,
                            name: "BadPub".into(),
                            description: String::new(),
                            user_or_group_sid: SID_EVERYONE.into(),
                            action: RuleAction::Allow,
                            condition: RuleCondition::Publisher {
                                publisher_name: String::new(),
                                product_name: "Prod*".into(),
                                binary_name: String::new(),
                                low_section: "1.2".into(),
                                high_section: "bad.ver.0.0".into(),
                            },
                            exceptions: Vec::new(),
                            backref: None,
                        },
                        RuleCollectionRule {
                            id: deterministic_guid("lint-good-ver"),
                            name: "GoodVerAndBadHashes".into(),
                            description: String::new(),
                            user_or_group_sid: SID_EVERYONE.into(),
                            action: RuleAction::Allow,
                            condition: RuleCondition::Publisher {
                                publisher_name: "O=VALID".into(),
                                product_name: "*".into(),
                                binary_name: "a.exe".into(),
                                low_section: "1.0.0.0".into(),
                                high_section: "2.0.0.0".into(),
                            },
                            exceptions: vec![
                                RuleCondition::Hash { hashes: Vec::new() },
                                RuleCondition::Hash {
                                    hashes: vec![
                                        FileHashEntry {
                                            algorithm: HashAlgorithm::Sha256,
                                            data: "no-prefix".into(),
                                            source_file_name: None,
                                            source_file_length: None,
                                        },
                                        FileHashEntry {
                                            algorithm: HashAlgorithm::Sha256,
                                            data: "0xZZZ".into(),
                                            source_file_name: None,
                                            source_file_length: None,
                                        },
                                    ],
                                },
                            ],
                            backref: None,
                        },
                    ],
                    extensions: Some(RuleCollectionExtensions::default()),
                },
                RuleCollection {
                    collection_type: CollectionType::Appx,
                    enforcement_mode: EnforcementMode::AuditOnly,
                    rules: Vec::new(),
                    extensions: None,
                },
            ],
            policy_extensions: Vec::new(),
        };
        let all_findings = lint_rulecoll(&kitchen_sink_bad);
        let codes: BTreeSet<&str> = all_findings.iter().map(|f| f.code).collect();
        for expected in [
            "invalid_version",
            "duplicate_collection_type",
            "invalid_collection_extensions",
            "duplicate_rule_id",
            "invalid_rule_name",
            "invalid_rule_description",
            "invalid_sid",
            "appx_non_publisher_rule",
            "invalid_path_length",
            "empty_publisher_name",
            "invalid_product_wildcard",
            "empty_binary_name",
            "invalid_version_section",
            "empty_hash_condition",
            "invalid_hash_data",
            "dll_collection_disabled",
        ] {
            assert!(codes.contains(expected), "missing lint code `{expected}`");
        }
    }

    #[test]
    fn rulecoll_translator_fails_closed_on_unsupported_negations_refs_and_extra_criteria() {
        use palisade_core::{Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};

        use crate::library::{LibraryId, LibraryRef, Pin};
        use crate::model::{
            Action, Criterion, Field, Match, Operator, Os, Policy, PolicyDocument, Rule, RuleSet,
            RuleSetKind,
        };

        let make_uuid = |n: u8| {
            let mut b = [0u8; 16];
            b[6] = 0x70;
            b[8] = 0x80;
            b[15] = n;
            Uuid7::from_bytes(b).unwrap()
        };
        let crit = |field: Field, op: Operator, vals: &[&str]| {
            Match::Criterion(Criterion::new(
                field,
                op,
                vals.iter().map(|s| (*s).to_owned()),
            ))
        };
        let make_rule =
            |id_n: u8, action: Action, object_types: Vec<ObjectType>, match_: Match| -> Rule {
                Rule {
                    id: RuleId(make_uuid(id_n)),
                    display_id: None,
                    name: format!("Rule {id_n}"),
                    description: Some(format!("Desc {id_n}")),
                    enabled: true,
                    activates_at: None,
                    expires_at: None,
                    on_expire: Default::default(),
                    object_types,
                    match_,
                    catch_all: false,
                    attribute: false,
                    enforcement_override: Default::default(),
                    action,
                    order: None,
                    priority: None,
                    scope: None,
                    effects: Default::default(),
                    metadata: Default::default(),
                }
            };

        let rs_id = RuleSetId(make_uuid(91));
        let doc = PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(make_uuid(90)),
                name: "FailClosed".into(),
                description: None,
                revision: 1,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rs_id],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rs_id,
                name: "Main".into(),
                description: None,
                version: None,
                kind: RuleSetKind::Allowlist,
                mandatory: false,
                os: Os::Windows,
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                metadata: Default::default(),
                rules: vec![
                    // 1. Unsupported negated publisher criterion must NOT be silently dropped.
                    make_rule(
                        30,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(
                                Field::PathDirectory,
                                Operator::Equals,
                                &["%PROGRAMFILES%\\App"],
                            ),
                            Match::Not(Box::new(crit(
                                Field::SignerPublisher,
                                Operator::Equals,
                                &["Untrusted"],
                            ))),
                        ]),
                    ),
                    // 2. Combining Publisher + Path must NOT drop Path and widen the allow.
                    make_rule(
                        31,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::SignerPublisher, Operator::Equals, &["Contoso"]),
                            crit(
                                Field::PathDirectory,
                                Operator::Equals,
                                &["%PROGRAMFILES%\\Contoso"],
                            ),
                        ]),
                    ),
                    // 3. Unresolved Match::Ref must fail closed.
                    make_rule(
                        32,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::Ref(LibraryRef {
                            id: LibraryId(make_uuid(92)),
                            pin: Pin::Latest,
                        }),
                    ),
                    // 4. Multi-value path exception must emit ALL exceptions (not only first).
                    make_rule(
                        33,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            Match::Not(Box::new(crit(
                                Field::PathDirectory,
                                Operator::Equals,
                                &["%WINDIR%\\Temp", "%WINDIR%\\Tasks"],
                            ))),
                        ]),
                    ),
                ],
            }],
        };
        let opts = RuleCollTranslateOptions {
            include_hardened_baseline: false,
            ..RuleCollTranslateOptions::default()
        };
        let (translated, report) = translate_to_rulecoll(&doc, &opts).unwrap();
        assert_eq!(report.translated_rules, 1);
        assert_eq!(
            report.untranslatable.len(),
            3,
            "{:?}",
            report.untranslatable
        );
        let exe = translated
            .collections
            .iter()
            .find(|c| c.collection_type == CollectionType::Exe)
            .expect("expected rule 33 in Exe collection");
        assert_eq!(exe.rules.len(), 1);
        assert_eq!(
            exe.rules[0].exceptions.len(),
            2,
            "both negated directories must be preserved as exceptions"
        );
    }

    #[test]
    fn rulecoll_translator_fails_closed_on_extra_criteria_multi_values_and_invalid_negations() {
        use palisade_core::{Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};

        use crate::model::{
            Action, Criterion, Field, Match, Operator, Os, Policy, PolicyDocument, Rule, RuleSet,
            RuleSetKind,
        };

        let make_uuid = |n: u8| {
            let mut b = [0u8; 16];
            b[6] = 0x70;
            b[8] = 0x80;
            b[15] = n;
            Uuid7::from_bytes(b).unwrap()
        };
        let crit = |field: Field, op: Operator, vals: &[&str]| {
            Match::Criterion(Criterion::new(
                field,
                op,
                vals.iter().map(|s| (*s).to_owned()),
            ))
        };
        let make_rule =
            |id_n: u8, action: Action, object_types: Vec<ObjectType>, match_: Match| -> Rule {
                Rule {
                    id: RuleId(make_uuid(id_n)),
                    display_id: None,
                    name: format!("Rule {id_n}"),
                    description: Some(format!("Desc {id_n}")),
                    enabled: true,
                    activates_at: None,
                    expires_at: None,
                    on_expire: Default::default(),
                    object_types,
                    match_,
                    catch_all: false,
                    attribute: false,
                    enforcement_override: Default::default(),
                    action,
                    order: None,
                    priority: None,
                    scope: None,
                    effects: Default::default(),
                    metadata: Default::default(),
                }
            };

        let rs_id = RuleSetId(make_uuid(120));
        let doc = PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(make_uuid(121)),
                name: "FailClosedEdges".into(),
                description: None,
                revision: 1,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rs_id],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rs_id,
                name: "Edges".into(),
                description: None,
                version: None,
                kind: RuleSetKind::Allowlist,
                mandatory: false,
                os: Os::Windows,
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                metadata: Default::default(),
                rules: vec![
                    // 1. Hash + extra non-principal criterion -> untranslatable.
                    make_rule(
                        40,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::HashSha256, Operator::Equals, &[&"aa".repeat(32)]),
                            crit(Field::PathDirectory, Operator::Equals, &["%PROGRAMFILES%"]),
                        ]),
                    ),
                    // 2. Hash with empty values -> untranslatable.
                    make_rule(
                        41,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        crit(Field::HashSha256, Operator::Equals, &[]),
                    ),
                    // 3. Publisher with multiple values -> untranslatable.
                    make_rule(
                        42,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        crit(
                            Field::SignerPublisher,
                            Operator::Equals,
                            &["Contoso", "Fabrikam"],
                        ),
                    ),
                    // 4. Path + extra non-principal criterion -> untranslatable.
                    make_rule(
                        43,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%PROGRAMFILES%"]),
                            crit(Field::MetaProductName, Operator::Equals, &["MyApp"]),
                        ]),
                    ),
                    // 5. Path with multiple values -> untranslatable.
                    make_rule(
                        44,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        crit(
                            Field::PathDirectory,
                            Operator::Equals,
                            &["%PROGRAMFILES%\\A", "%PROGRAMFILES%\\B"],
                        ),
                    ),
                    // 6. Negated path exception with empty values -> untranslatable.
                    make_rule(
                        45,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            Match::Not(Box::new(crit(Field::PathDirectory, Operator::Equals, &[]))),
                        ]),
                    ),
                    // 7. Negated path exception with unsupported variable -> untranslatable.
                    make_rule(
                        46,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            Match::Not(Box::new(crit(
                                Field::PathDirectory,
                                Operator::Equals,
                                &["%APPDATA%\\bad"],
                            ))),
                        ]),
                    ),
                    // 8. Negated hash exception with empty values -> untranslatable.
                    make_rule(
                        47,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            Match::Not(Box::new(crit(Field::HashSha256, Operator::Equals, &[]))),
                        ]),
                    ),
                    // 9. Negated `all` conjunction -> untranslatable.
                    make_rule(
                        48,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            Match::Not(Box::new(Match::All(vec![
                                crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%\\Temp"]),
                                crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%\\Tasks"]),
                            ]))),
                        ]),
                    ),
                    // 10. Positive `any` disjunction over paths -> untranslatable.
                    make_rule(
                        49,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::Any(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            crit(Field::PathDirectory, Operator::Equals, &["%PROGRAMFILES%"]),
                        ]),
                    ),
                    // 11. Valid path allow with negated SHA-1 hash exception -> translated.
                    make_rule(
                        50,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        Match::All(vec![
                            crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                            Match::Not(Box::new(crit(
                                Field::HashSha1,
                                Operator::Equals,
                                &[&"11".repeat(20)],
                            ))),
                        ]),
                    ),
                    // 12. Publisher with wildcard fallback for omitted values -> translated.
                    make_rule(
                        51,
                        Action::Allow {},
                        vec![ObjectType::Executable],
                        crit(Field::SignerPublisher, Operator::Equals, &[]),
                    ),
                ],
            }],
        };

        let opts = RuleCollTranslateOptions {
            include_hardened_baseline: false,
            ..RuleCollTranslateOptions::default()
        };
        let (translated, report) = translate_to_rulecoll(&doc, &opts).unwrap();
        assert_eq!(report.translated_rules, 2);
        assert_eq!(
            report.untranslatable.len(),
            10,
            "{:?}",
            report.untranslatable
        );
        let exe = translated
            .collections
            .iter()
            .find(|c| c.collection_type == CollectionType::Exe)
            .expect("expected translated rules in Exe collection");
        assert_eq!(exe.rules.len(), 2);
        assert!(matches!(
            &exe.rules[0].exceptions[..],
            [RuleCondition::Hash { hashes }] if hashes.len() == 1 && hashes[0].algorithm == HashAlgorithm::Sha1
        ));
        assert!(matches!(
            &exe.rules[1].condition,
            RuleCondition::Publisher {
                publisher_name,
                product_name,
                binary_name,
                ..
            } if publisher_name == "*" && product_name == "*" && binary_name == "*"
        ));
    }
}
