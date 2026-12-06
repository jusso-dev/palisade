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
}
