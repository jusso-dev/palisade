//! Lint profiles, `.palisade-lint.yaml` configuration parsing, and inline
//! `x-lint-ignore` suppression handling (#191).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::dsl::parse::{self, Node, Value};
use crate::dsl::{Limits, Location, YamlDocument, YamlError, YamlErrorKind};
use crate::model::{Date, RuleId, RuleSetId, Timestamp};

/// Strict parser bounds for `.palisade-lint.yaml` configuration files.
const LINT_CONFIG_LIMITS: Limits = Limits {
    max_bytes: 1024 * 1024,
    max_depth: 16,
    max_nodes: 16_384,
    max_lookahead: 64 * 1024,
};

use super::registry::{LintCategory, LintSeverity, lookup_lint, resolve_lint_spec};
use super::{Diagnostic, FailOn, SuppressionInfo};

/// Built-in static lint profile (#191).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileId {
    /// Standard correctness, security, and governance defaults.
    #[default]
    Default,
    /// Essential Eight Maturity Level 1 profile.
    E8Ml1,
    /// Essential Eight Maturity Level 2 profile (cumulative over ML1).
    E8Ml2,
    /// Essential Eight Maturity Level 3 profile (cumulative over ML2).
    E8Ml3,
    /// Strict profile elevating warnings to errors and enabling style/perf checks.
    Strict,
    /// Compatibility profile for OS-native code integrity compile targets.
    OsNativeCiCompat,
    /// Compatibility profile for OS-native legacy rule-collection compile targets.
    OsNativeLegacyCompat,
}

impl ProfileId {
    /// Stable kebab-case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::E8Ml1 => "e8-ml1",
            Self::E8Ml2 => "e8-ml2",
            Self::E8Ml3 => "e8-ml3",
            Self::Strict => "strict",
            Self::OsNativeCiCompat => "os-native-ci-compat",
            Self::OsNativeLegacyCompat => "os-native-legacy-compat",
        }
    }

    /// Parses a profile name (case-insensitive, accepts `-` or `_`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "default" => Some(Self::Default),
            "e8-ml1" => Some(Self::E8Ml1),
            "e8-ml2" => Some(Self::E8Ml2),
            "e8-ml3" => Some(Self::E8Ml3),
            "strict" => Some(Self::Strict),
            "os-native-ci-compat" => Some(Self::OsNativeCiCompat),
            "os-native-legacy-compat" => Some(Self::OsNativeLegacyCompat),
            _ => None,
        }
    }

    /// Whether this profile is an Essential Eight maturity profile (`e8-ml1`, `e8-ml2`, `e8-ml3`).
    #[must_use]
    pub const fn is_e8(self) -> bool {
        matches!(self, Self::E8Ml1 | Self::E8Ml2 | Self::E8Ml3)
    }

    /// Essential Eight maturity level number (1, 2, or 3), if applicable.
    #[must_use]
    pub const fn e8_level(self) -> Option<u8> {
        match self {
            Self::E8Ml1 => Some(1),
            Self::E8Ml2 => Some(2),
            Self::E8Ml3 => Some(3),
            _ => None,
        }
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configured severity override for a single lint in `.palisade-lint.yaml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Disable the lint completely.
    Off,
    /// Enable the lint at the specified severity.
    Severity(LintSeverity),
}

/// Configuration error when loading `.palisade-lint.yaml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// Human-readable error explanation.
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Active lint profile, per-rule overrides, and failure thresholds (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintConfig {
    /// Base built-in profile.
    pub profile: ProfileId,
    /// Per-lint overrides keyed by canonical lint ID (`PALxxxx`).
    #[serde(default)]
    pub overrides: BTreeMap<String, RuleAction>,
    /// Include suppressed findings in formatted output.
    #[serde(default)]
    pub show_suppressed: bool,
    /// Minimum severity that causes a non-zero exit code (`10`).
    #[serde(default)]
    pub fail_on: FailOn,
}

impl Default for LintConfig {
    fn default() -> Self {
        Self::for_profile(ProfileId::Default)
    }
}

impl LintConfig {
    /// Creates a configuration for a built-in profile with no overrides.
    #[must_use]
    pub fn for_profile(profile: ProfileId) -> Self {
        Self {
            profile,
            overrides: BTreeMap::new(),
            show_suppressed: false,
            fail_on: FailOn::Error,
        }
    }

    /// Sets an override by lint ID or kebab-case name.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `id_or_name` is not a registered lint.
    pub fn set_override(
        &mut self,
        id_or_name: &str,
        action: RuleAction,
    ) -> Result<(), ConfigError> {
        let spec = resolve_lint_spec(id_or_name).ok_or_else(|| ConfigError {
            message: format!("unknown lint rule `{id_or_name}`"),
        })?;
        self.overrides.insert(spec.id.to_owned(), action);
        Ok(())
    }

    /// Parses a `.palisade-lint.yaml` configuration document.
    ///
    /// Supported keys: `extends` (profile name), `fail_on` (`error|warning|info|hint`),
    /// `show_suppressed` (bool), and `rules` (map of lint ID/name to `off|error|warning|info|hint`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on invalid YAML, unknown profile/rule/severity, or wrong types.
    pub fn from_yaml(input: &str) -> Result<Self, ConfigError> {
        if input.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut root: Option<Node> = None;
        parse::parse_config(input, &LINT_CONFIG_LIMITS, |node| {
            root = Some(node);
            Ok(())
        })
        .map_err(|e| ConfigError {
            message: format!("invalid .palisade-lint.yaml syntax: {e}"),
        })?;
        let Some(root) = root else {
            return Ok(Self::default());
        };
        if matches!(root.value, Value::Null) {
            return Ok(Self::default());
        }
        let Value::Map(map) = &root.value else {
            return Err(ConfigError {
                message: ".palisade-lint.yaml root must be a mapping".to_owned(),
            });
        };

        let mut cfg = Self::default();
        for entry in &map.entries {
            match entry.key.as_str() {
                "extends" | "profile" => {
                    let Value::Str(raw) = &entry.value.value else {
                        return Err(ConfigError {
                            message: format!("`{}` must be a profile name string", entry.key),
                        });
                    };
                    cfg.profile = ProfileId::parse(raw).ok_or_else(|| ConfigError {
                        message: format!("unknown lint profile `{raw}`"),
                    })?;
                }
                "fail_on" | "fail-on" => {
                    let Value::Str(raw) = &entry.value.value else {
                        return Err(ConfigError {
                            message: format!("`{}` must be a severity string", entry.key),
                        });
                    };
                    cfg.fail_on = FailOn::parse(raw).ok_or_else(|| ConfigError {
                        message: format!("invalid fail_on severity `{raw}`"),
                    })?;
                }
                "show_suppressed" | "show-suppressed" => {
                    let Value::Bool(flag) = entry.value.value else {
                        return Err(ConfigError {
                            message: format!("`{}` must be a boolean", entry.key),
                        });
                    };
                    cfg.show_suppressed = flag;
                }
                "rules" => {
                    let Value::Map(rules) = &entry.value.value else {
                        return Err(ConfigError {
                            message: "`rules` must be a mapping of lint IDs to severities"
                                .to_owned(),
                        });
                    };
                    for rule_entry in &rules.entries {
                        let rkey = rule_entry.key.as_str();
                        let Value::Str(rval) = &rule_entry.value.value else {
                            return Err(ConfigError {
                                message: format!("rule `{rkey}` value must be a string"),
                            });
                        };
                        let action = if rval.eq_ignore_ascii_case("off") {
                            RuleAction::Off
                        } else {
                            let sev = LintSeverity::parse(rval).ok_or_else(|| ConfigError {
                                message: format!("invalid severity `{rval}` for rule `{rkey}`"),
                            })?;
                            RuleAction::Severity(sev)
                        };
                        cfg.set_override(rkey, action)?;
                    }
                }
                other => {
                    return Err(ConfigError {
                        message: format!("unknown .palisade-lint.yaml key `{other}`"),
                    });
                }
            }
        }
        Ok(cfg)
    }

    /// Computes the effective severity for `lint_id` under this configuration, or
    /// `None` if the lint is disabled in this profile.
    #[must_use]
    pub fn effective_severity(&self, lint_id: &str) -> Option<LintSeverity> {
        if let Some(&override_action) = self.overrides.get(lint_id) {
            return match override_action {
                RuleAction::Off => None,
                RuleAction::Severity(sev) => Some(sev),
            };
        }
        profile_default_severity(self.profile, lint_id)
    }
}

/// Computes the profile-specific default severity for `lint_id`.
#[must_use]
pub fn profile_default_severity(profile: ProfileId, lint_id: &str) -> Option<LintSeverity> {
    let spec = lookup_lint(lint_id)?;
    match profile {
        ProfileId::Default => match spec.category {
            LintCategory::Compliance | LintCategory::Compat => None,
            _ => Some(spec.default_severity),
        },
        ProfileId::E8Ml1 => match lint_id {
            "PAL4004" | "PAL4006" | "PAL4009" => Some(LintSeverity::Error),
            "PAL4005" => Some(LintSeverity::Info),
            "PAL4001" | "PAL4002" | "PAL4003" | "PAL4007" | "PAL4008" => None,
            _ if spec.category == LintCategory::Compat => None,
            _ => Some(spec.default_severity),
        },
        ProfileId::E8Ml2 => match lint_id {
            "PAL4001" | "PAL4004" | "PAL4005" | "PAL4006" | "PAL4007" | "PAL4009" | "PAL2004"
            | "PAL2008" => Some(LintSeverity::Error),
            "PAL4002" | "PAL4003" | "PAL4008" => None,
            _ if spec.category == LintCategory::Compat => None,
            _ => Some(spec.default_severity),
        },
        ProfileId::E8Ml3 => match lint_id {
            "PAL4001" | "PAL4002" | "PAL4003" | "PAL4004" | "PAL4005" | "PAL4006" | "PAL4007"
            | "PAL4009" | "PAL2004" | "PAL2008" | "PAL2012" => Some(LintSeverity::Error),
            "PAL4008" => Some(LintSeverity::Warning),
            _ if spec.category == LintCategory::Compat => None,
            _ => Some(spec.default_severity),
        },
        ProfileId::Strict => match spec.category {
            LintCategory::Compat => None,
            LintCategory::Compliance => Some(spec.default_severity),
            _ => Some(match spec.default_severity {
                LintSeverity::Warning => LintSeverity::Error,
                other => other,
            }),
        },
        ProfileId::OsNativeCiCompat => match lint_id {
            "PAL5001" | "PAL5003" | "PAL5004" | "PAL5005" | "PAL5006" => {
                Some(spec.default_severity)
            }
            "PAL5002" => None,
            _ if spec.category == LintCategory::Compliance => None,
            _ => Some(spec.default_severity),
        },
        ProfileId::OsNativeLegacyCompat => match lint_id {
            "PAL5002" | "PAL5005" | "PAL5006" => Some(spec.default_severity),
            "PAL5001" | "PAL5003" | "PAL5004" => None,
            _ if spec.category == LintCategory::Compliance => None,
            _ => Some(spec.default_severity),
        },
    }
}

/// Target scope of an inline `x-lint-ignore` suppression (#191).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionTarget {
    /// Applies to the entire policy document.
    Document,
    /// Applies to diagnostics on a specific rule set or rules inside it.
    RuleSet(RuleSetId),
    /// Applies to diagnostics on a specific rule.
    Rule(RuleId),
}

/// Raw inline suppression entry from `x-lint-ignore` (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InlineSuppression {
    /// Lint ID (`PAL2003`) or kebab-case name.
    pub id: String,
    /// Required justification reason.
    #[serde(default)]
    pub reason: Option<String>,
    /// Optional expiry date (`YYYY-MM-DD`).
    #[serde(default)]
    pub until: Option<String>,
}

/// An inline suppression bound to its document, rule set, or rule target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopedSuppression {
    /// Where the suppression was declared.
    pub target: SuppressionTarget,
    /// The suppression annotation itself.
    pub entry: InlineSuppression,
}

/// Parses `raw_yaml` under strict [`Limits::DEFAULT`] (rejecting anchors,
/// aliases, tags, and oversized/over-nested inputs), extracts and removes
/// inline `x-lint-ignore` annotations directly from the parsed AST, and
/// decodes the resulting policy document with preserved source locations.
pub(crate) fn parse_yaml_with_suppressions(
    raw_yaml: &str,
) -> Result<(YamlDocument, String, Vec<ScopedSuppression>), YamlError> {
    let mut root: Option<Node> = None;
    parse::parse(raw_yaml, &Limits::DEFAULT, true, |node| {
        root = Some(node);
        Ok(())
    })?;
    let mut root = root.ok_or_else(|| {
        YamlError::new(YamlErrorKind::Syntax, "the input holds no YAML document")
            .at(Location { line: 1, column: 1 })
    })?;
    let mut suppressions = Vec::new();
    let stripped_any = extract_and_strip_suppressions_from_node(&mut root, &mut suppressions);
    let doc = crate::dsl::decode_document(root)?;
    let raw_for_format = if stripped_any {
        strip_x_lint_ignore_lines(raw_yaml)
    } else {
        raw_yaml.to_owned()
    };
    Ok((doc, raw_for_format, suppressions))
}

/// Extracts `x-lint-ignore` blocks from raw YAML policy text under strict
/// [`Limits::DEFAULT`] and returns the stripped YAML (safe for strict
/// `dsl::from_str`) plus parsed suppressions.
#[must_use]
pub fn extract_yaml_suppressions(raw_yaml: &str) -> (String, Vec<ScopedSuppression>) {
    let mut suppressions = Vec::new();
    let mut root: Option<Node> = None;
    let mut stripped_any = false;
    if parse::parse(raw_yaml, &Limits::DEFAULT, true, |node| {
        root = Some(node);
        Ok(())
    })
    .is_ok()
        && let Some(mut node) = root
    {
        stripped_any = extract_and_strip_suppressions_from_node(&mut node, &mut suppressions);
    }
    let stripped = if stripped_any {
        strip_x_lint_ignore_lines(raw_yaml)
    } else {
        raw_yaml.to_owned()
    };
    (stripped, suppressions)
}

fn extract_and_strip_suppressions_from_node(
    root: &mut Node,
    out: &mut Vec<ScopedSuppression>,
) -> bool {
    let Value::Map(map) = &mut root.value else {
        return false;
    };
    let mut removed_any = false;
    if let Some(entry) = map.remove("x-lint-ignore") {
        removed_any = true;
        parse_ignore_list(&entry.value, SuppressionTarget::Document, out);
    }
    if let Some(policy_entry) = map.get_mut("policy")
        && let Value::Map(policy_map) = &mut policy_entry.value.value
        && let Some(entry) = policy_map.remove("x-lint-ignore")
    {
        removed_any = true;
        parse_ignore_list(&entry.value, SuppressionTarget::Document, out);
    }
    if let Some(sets_entry) = map.get_mut("rule_sets")
        && let Value::Seq(sets) = &mut sets_entry.value.value
    {
        for set in sets {
            let Value::Map(set_map) = &mut set.value else {
                continue;
            };
            let set_id = set_map.get("id").and_then(|e| match &e.value.value {
                Value::Str(s) => s.parse::<RuleSetId>().ok(),
                _ => None,
            });
            if let Some(entry) = set_map.remove("x-lint-ignore") {
                removed_any = true;
                if let Some(sid) = set_id {
                    parse_ignore_list(&entry.value, SuppressionTarget::RuleSet(sid), out);
                }
            }
            if let Some(rules_entry) = set_map.get_mut("rules")
                && let Value::Seq(rules) = &mut rules_entry.value.value
            {
                for rule in rules {
                    let Value::Map(rule_map) = &mut rule.value else {
                        continue;
                    };
                    let rule_id = rule_map.get("id").and_then(|e| match &e.value.value {
                        Value::Str(s) => s.parse::<RuleId>().ok(),
                        _ => None,
                    });
                    if let Some(entry) = rule_map.remove("x-lint-ignore") {
                        removed_any = true;
                        if let Some(rid) = rule_id {
                            parse_ignore_list(&entry.value, SuppressionTarget::Rule(rid), out);
                        }
                    }
                }
            }
        }
    }
    removed_any
}

fn node_str(node: &Node) -> Option<&str> {
    match &node.value {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn parse_ignore_list(node: &Node, target: SuppressionTarget, out: &mut Vec<ScopedSuppression>) {
    let Value::Seq(items) = &node.value else {
        return;
    };
    for item in items {
        let Value::Map(m) = &item.value else {
            continue;
        };
        let id = m
            .get("id")
            .and_then(|e| node_str(&e.value))
            .unwrap_or_default()
            .trim()
            .to_owned();
        if id.is_empty() {
            continue;
        }
        let reason = m
            .get("reason")
            .and_then(|e| node_str(&e.value))
            .map(ToOwned::to_owned);
        let until = m
            .get("until")
            .and_then(|e| node_str(&e.value))
            .map(ToOwned::to_owned);
        out.push(ScopedSuppression {
            target,
            entry: InlineSuppression { id, reason, until },
        });
    }
}

/// Removes `x-lint-ignore:` blocks from YAML source while preserving all other
/// lines and indentation so `dsl::from_str` parses strictly.
fn strip_x_lint_ignore_lines(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut skip_indent: Option<usize> = None;
    for line in raw.split_inclusive('\n') {
        let trimmed_start = line.trim_start_matches(' ');
        let indent = line.len() - trimmed_start.len();
        if let Some(base) = skip_indent {
            let trimmed = line.trim();
            if trimmed.is_empty() || indent > base || (indent == base && trimmed.starts_with('-')) {
                continue;
            }
            skip_indent = None;
        }
        if trimmed_start.starts_with("x-lint-ignore:") {
            let after = trimmed_start.trim_start_matches("x-lint-ignore:").trim();
            // Inline flow array on one line (`x-lint-ignore: [...]`) skips just this line.
            if !after.starts_with('[') || !after.ends_with(']') {
                skip_indent = Some(indent);
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

/// Result of validating inline suppressions against `now` (#191).
pub(crate) struct EvaluatedSuppressions {
    /// Active valid suppressions ready to silence matching diagnostics.
    pub(crate) active: Vec<(SuppressionTarget, SuppressionInfo)>,
    /// `PAL3009` diagnostics for missing reasons, malformed dates, or expired suppressions.
    pub(crate) invalid_diagnostics: Vec<Diagnostic>,
}

/// Validates every declared inline suppression against `now`, emitting `PAL3009`
/// for missing reasons, invalid dates, or expired `until` deadlines.
pub(crate) fn evaluate_suppressions(
    suppressions: &[ScopedSuppression],
    now: Timestamp,
    config: &LintConfig,
) -> EvaluatedSuppressions {
    let today = now.date();
    let mut active = Vec::new();
    let mut invalid_diagnostics = Vec::new();
    let pal3009_sev = config.effective_severity("PAL3009");

    for sup in suppressions {
        let canonical_id = resolve_lint_spec(&sup.entry.id)
            .map_or_else(|| sup.entry.id.clone(), |s| s.id.to_owned());
        let (rule_set_id, rule_id) = match sup.target {
            SuppressionTarget::Document => (None, None),
            SuppressionTarget::RuleSet(sid) => (Some(sid), None),
            SuppressionTarget::Rule(rid) => (None, Some(rid)),
        };

        let reason = sup
            .entry
            .reason
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        if reason.is_empty() {
            if let Some(sev) = pal3009_sev {
                invalid_diagnostics.push(make_pal3009(
                    sev,
                    rule_set_id,
                    rule_id,
                    format!(
                        "inline suppression for `{canonical_id}` is missing a required `reason`"
                    ),
                ));
            }
            continue;
        }

        let parsed_until = match sup.entry.until.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw_date) => match Date::parse(raw_date) {
                Some(d) if d < today => {
                    if let Some(sev) = pal3009_sev {
                        invalid_diagnostics.push(make_pal3009(
                            sev,
                            rule_set_id,
                            rule_id,
                            format!(
                                "inline suppression for `{canonical_id}` expired on {d} (current date {today})"
                            ),
                        ));
                    }
                    continue;
                }
                Some(d) => Some(d),
                None => {
                    if let Some(sev) = pal3009_sev {
                        invalid_diagnostics.push(make_pal3009(
                            sev,
                            rule_set_id,
                            rule_id,
                            format!(
                                "inline suppression for `{canonical_id}` has invalid `until` date `{raw_date}` (expected YYYY-MM-DD)"
                            ),
                        ));
                    }
                    continue;
                }
            },
        };

        active.push((
            sup.target,
            SuppressionInfo {
                id: canonical_id,
                reason: reason.to_owned(),
                until: parsed_until,
            },
        ));
    }

    EvaluatedSuppressions {
        active,
        invalid_diagnostics,
    }
}

fn make_pal3009(
    severity: LintSeverity,
    rule_set_id: Option<RuleSetId>,
    rule_id: Option<RuleId>,
    message: String,
) -> Diagnostic {
    let spec = super::registry::LINT_REGISTRY
        .iter()
        .find(|s| s.id == "PAL3009")
        .unwrap_or(&super::registry::LINT_REGISTRY[0]);
    Diagnostic {
        id: spec.id.to_owned(),
        name: spec.name.to_owned(),
        category: spec.category,
        severity,
        message,
        rationale: spec.rationale.to_owned(),
        fix_hint: spec.fix_hint.to_owned(),
        ism_refs: spec.ism_refs.iter().map(|r| (*r).to_owned()).collect(),
        rule_set_id,
        rule_id,
        related_rule_id: None,
        span: None,
        autofix: None,
        suppressed: None,
    }
}

/// Checks whether a validated suppression applies to a given diagnostic.
#[must_use]
pub(crate) fn suppression_matches(
    target: SuppressionTarget,
    info: &SuppressionInfo,
    diag: &Diagnostic,
) -> bool {
    if diag.id == "PAL3009" || info.id != diag.id {
        return false;
    }
    match target {
        SuppressionTarget::Document => true,
        SuppressionTarget::RuleSet(sid) => diag.rule_set_id == Some(sid),
        SuppressionTarget::Rule(rid) => diag.rule_id == Some(rid),
    }
}
