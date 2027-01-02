//! Policy static linter & compliance analyser (#191).
//!
//! Provides the full `PAL1001`–`PAL6003` static lint catalogue, cumulative
//! Essential Eight maturity profiles (`e8-ml1`, `e8-ml2`, `e8-ml3`),
//! `.palisade-lint.yaml` configuration, inline `x-lint-ignore` suppressions,
//! indexed O(n)-amortised conflict/shadowing detection, and human/JSON/SARIF
//! 2.1.0/JUnit output formatters.

#![forbid(unsafe_code)]

pub mod compat;
pub mod compliance;
pub mod correctness;
pub mod governance;
pub mod profiles;
pub mod registry;
pub mod sarif;
pub mod security;

#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::dsl::{SourceMap, YamlError};
use crate::model::{Date, PolicyDocument, RuleId, RuleSetId, Timestamp};

pub use profiles::{
    ConfigError, InlineSuppression, LintConfig, ProfileId, RuleAction, ScopedSuppression,
    SuppressionTarget, extract_yaml_suppressions, profile_default_severity,
};
pub use registry::{
    LINT_REGISTRY, LintCategory, LintSeverity, LintSpec, lints_in_category, lookup_lint,
    lookup_lint_by_name, resolve_lint_spec,
};
pub use sarif::{format_human, format_json, format_junit, format_sarif};
pub use security::{
    FolderAllowRisk, classify_folder_allow_risk, is_user_writable_path, normalize_windows_lint_path,
};

/// Process exit code when no active diagnostic meets the `--fail-on` threshold.
pub const EXIT_OK: u8 = 0;

/// Process exit code when one or more active diagnostics meet `--fail-on` (#189, #191).
pub const EXIT_LINT_FAILURE: u8 = 10;

/// Minimum diagnostic severity that fails a lint invocation (`--fail-on`).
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
#[serde(rename_all = "snake_case")]
pub enum FailOn {
    /// Fail only on errors (default).
    #[default]
    Error,
    /// Fail on warnings or errors.
    Warning,
    /// Fail on info, warnings, or errors.
    Info,
    /// Fail on any diagnostic including hints.
    Hint,
}

impl FailOn {
    /// Parses a `--fail-on` threshold (`error`, `warning`, `info`, `hint`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" => Some(Self::Info),
            "hint" => Some(Self::Hint),
            _ => None,
        }
    }

    /// Whether `severity` triggers failure under this threshold.
    #[must_use]
    pub const fn triggers(self, severity: LintSeverity) -> bool {
        match self {
            Self::Error => matches!(severity, LintSeverity::Error),
            Self::Warning => matches!(severity, LintSeverity::Error | LintSeverity::Warning),
            Self::Info => matches!(
                severity,
                LintSeverity::Error | LintSeverity::Warning | LintSeverity::Info
            ),
            Self::Hint => true,
        }
    }
}

/// Target enforcement engine for compatibility checks (#191).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CompileTarget {
    /// Palisade native enforcement agent.
    PalisadeAgent,
    /// OS-native code integrity policy (XML -> binary, base/supplemental).
    OsNativeCi,
    /// OS-native legacy rule-collection policy (Application Identity service).
    OsNativeLegacy,
}

impl CompileTarget {
    /// Parses a compile target name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "palisade-agent" => Some(Self::PalisadeAgent),
            "os-native-ci" => Some(Self::OsNativeCi),
            "os-native-legacy" => Some(Self::OsNativeLegacy),
            _ => None,
        }
    }
}

/// Target operating-system role for compliance checks (#191).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum TargetPlatform {
    /// Windows client workstation.
    WindowsWorkstation,
    /// Windows server.
    WindowsServer,
    /// Windows domain controller.
    WindowsDomainController,
}

/// Source location of a lint diagnostic inside a YAML/JSON policy file.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct SourceSpan {
    /// Logical file path or URI.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// 1-based column number.
    pub column: usize,
    /// Optional RFC 6901 JSON Pointer inside the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
}

/// Optional machine-applicable fix attached to a diagnostic.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct LintAutofix {
    /// Human-readable description of the fix.
    pub description: String,
    /// Replacement text (e.g. canonical YAML).
    pub replacement: String,
}

/// Metadata recording why a diagnostic was suppressed via `x-lint-ignore`.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct SuppressionInfo {
    /// Canonical lint ID that was suppressed.
    pub id: String,
    /// Mandatory justification reason.
    pub reason: String,
    /// Optional expiry date (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Date>,
}

/// A single resolved static-analysis diagnostic (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Diagnostic {
    /// Stable lint ID (`PAL1001`, ...).
    pub id: String,
    /// Stable kebab-case rule name.
    pub name: String,
    /// Functional category.
    pub category: LintCategory,
    /// Effective severity under the active profile and overrides.
    pub severity: LintSeverity,
    /// Contextual explanation of this finding.
    pub message: String,
    /// Security, correctness, or compliance rationale.
    pub rationale: String,
    /// Actionable remediation hint.
    pub fix_hint: String,
    /// Applicable ASD ISM control identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ism_refs: Vec<String>,
    /// Containing rule set, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set_id: Option<RuleSetId>,
    /// Primary rule, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<RuleId>,
    /// Covering, contradicting, or duplicate peer rule, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_rule_id: Option<RuleId>,
    /// Source span in the policy file, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<SourceSpan>,
    /// Optional autofix payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofix: Option<LintAutofix>,
    /// Present when this diagnostic was silenced by a valid `x-lint-ignore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<SuppressionInfo>,
}

/// Aggregate diagnostic counts for a [`LintReport`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintSummary {
    /// Active error-severity diagnostics.
    pub errors: usize,
    /// Active warning-severity diagnostics.
    pub warnings: usize,
    /// Active info-severity diagnostics.
    pub infos: usize,
    /// Active hint-severity diagnostics.
    pub hints: usize,
    /// Diagnostics silenced by valid inline suppressions.
    pub suppressed: usize,
    /// Total active (non-suppressed) diagnostics.
    pub total_active: usize,
}

/// Complete output of a static lint run (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintReport {
    /// Active profile name.
    pub profile: String,
    /// Aggregate severity and suppression counts.
    pub summary: LintSummary,
    /// Active (unsuppressed) diagnostics, deterministically sorted.
    pub diagnostics: Vec<Diagnostic>,
    /// Suppressed diagnostics (kept for `--show-suppressed` and compliance evidence).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<Diagnostic>,
}

impl LintReport {
    /// Returns [`EXIT_LINT_FAILURE`] (`10`) if any active diagnostic meets `fail_on`,
    /// or [`EXIT_OK`] (`0`) otherwise.
    #[must_use]
    pub fn exit_code(&self, fail_on: FailOn) -> u8 {
        if self
            .diagnostics
            .iter()
            .any(|d| fail_on.triggers(d.severity))
        {
            EXIT_LINT_FAILURE
        } else {
            EXIT_OK
        }
    }
}

/// Fleet ACL snapshot entry describing a scanned directory's writability (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WritablePathEntry {
    /// Normalised Windows path (e.g. `C:\Apps\Custom`).
    pub path: String,
    /// Whether any non-administrator principal holds write or change-permission rights.
    pub non_admin_writable: bool,
    /// Principal name or SID that holds the non-admin write/ACL right.
    #[serde(default)]
    pub principal: String,
    /// Summary of offending rights (e.g. `WriteData, WriteDac`).
    #[serde(default)]
    pub rights: String,
}

/// Certificate status in the fleet file catalogue (`PAL2005`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignerCertState {
    /// Certificate is valid and not revoked.
    Valid,
    /// Certificate validity period has elapsed.
    Expired,
    /// Certificate appears on a revocation list.
    Revoked,
}

/// Fleet file catalogue entry for a signer publisher or thumbprint (`PAL2005`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignerCatalogEntry {
    /// Certificate validity/revocation state.
    pub state: SignerCertState,
    /// Whether trusted RFC 3161 timestamped-signature semantics apply.
    #[serde(default)]
    pub timestamped: bool,
}

/// Aggregated server hit telemetry for a single rule (`PAL3008`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleHitInfo {
    /// Last recorded match timestamp, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit_at: Option<Timestamp>,
    /// Number of days devices in scope were observed online.
    pub days_observed: u32,
}

/// Assignment status of a server computer group (`PAL4007`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerGroupStatus {
    /// Group name or identifier.
    pub name: String,
    /// Whether the server group contains internet-facing servers (ISM-1490).
    #[serde(default)]
    pub internet_facing: bool,
    /// Whether an enforcing application control policy is assigned to the group.
    pub enforcing: bool,
}

/// Optional real-world fleet, catalogue, and deployment context (#191).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FleetSnapshot {
    /// Real ACL scan data for `PAL2001` (`ISM-1392`/`ISM-1746`).
    #[serde(default)]
    pub writable_paths: Vec<WritablePathEntry>,
    /// Certificate validity/revocation map keyed by lowercase publisher CN or SHA-256 thumbprint.
    #[serde(default)]
    pub certificates: BTreeMap<String, SignerCatalogEntry>,
    /// Server hit telemetry keyed by rule ID for `PAL3008`.
    #[serde(default)]
    pub rule_hits: BTreeMap<RuleId, RuleHitInfo>,
    /// Additional LOLBin executable names (lowercase) beyond the built-in recommended blocklist.
    #[serde(default)]
    pub extra_lolbins: BTreeSet<String>,
    /// Whether the tenant subscribes to the recommended application blocklist (`PAL4001`, `PAL2007`).
    #[serde(default)]
    pub recommended_app_blocklist_subscribed: bool,
    /// Whether the tenant subscribes to the vulnerable driver blocklist (`PAL4002`).
    #[serde(default)]
    pub vulnerable_driver_blocklist_subscribed: bool,
    /// Whether an off-host log forwarder (SIEM/syslog) is configured (`PAL4005`).
    #[serde(default)]
    pub off_host_forwarder_configured: bool,
    /// Server group policy assignment state (`PAL4007`).
    #[serde(default)]
    pub server_groups: Vec<ServerGroupStatus>,
    /// Known template/profile IDs for `PAL1005` reference verification (skipped when empty).
    #[serde(default)]
    pub known_templates: BTreeSet<String>,
    /// Known computer group names/IDs for `PAL1005` verification (skipped when empty).
    #[serde(default)]
    pub known_computer_groups: BTreeSet<String>,
    /// Count of active OS-native policies on target hosts (`PAL5006`).
    #[serde(default)]
    pub active_native_policy_count: usize,
    /// Pre-computed compiled OS-native binary size in bytes (`PAL5005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled_binary_size_bytes: Option<usize>,
    /// Whether this policy is a supplemental OS-native policy (`PAL1011`, `PAL5004`).
    #[serde(default)]
    pub is_supplemental: bool,
    /// Whether the base policy controls enforcement mode (`PAL1011`).
    #[serde(default)]
    pub base_controls_mode: bool,
    /// OS-native policy options declared on a supplemental policy (`PAL5004`).
    #[serde(default)]
    pub supplemental_options: Vec<String>,
    /// External policy labels such as `{"env": "prod"}` (`PAL2013`).
    #[serde(default)]
    pub policy_labels: BTreeMap<String, String>,
    /// Maintenance window template durations in hours (`PAL2014`).
    #[serde(default)]
    pub maintenance_window_hours: Vec<u32>,
    /// External self-approval flag (e.g. from server policy settings) (`PAL2012`, `PAL4009`).
    #[serde(default)]
    pub self_approval_enabled: bool,
    /// Staleness threshold in days for `PAL3008` (0 uses default 180 days).
    #[serde(default)]
    pub stale_threshold_days: u32,
    /// Catalogue mapping lowercase SHA-256 hash -> `(signer, product)` for `PAL6001`.
    #[serde(default)]
    pub hash_signer_map: BTreeMap<String, (String, String)>,
}

/// Optional contextual inputs for a static lint run (#191).
#[derive(Clone, Debug)]
pub struct LintContext {
    /// Injectable current UTC timestamp (never reads wall clock).
    pub now: Timestamp,
    /// Logical source file path for spans and SARIF locations.
    pub source_file: Option<String>,
    /// Raw YAML source text for canonical formatting check (`PAL6003`).
    pub raw_source: Option<String>,
    /// Parsed YAML source map for accurate line/column spans.
    pub source_map: Option<SourceMap>,
    /// Target OS platforms.
    pub platforms: Vec<TargetPlatform>,
    /// Target compilation engines.
    pub compile_targets: Vec<CompileTarget>,
    /// Optional fleet/server snapshot for ACL, catalogue, hit, and deployment checks.
    pub fleet: Option<FleetSnapshot>,
    /// Inline suppressions declared on the document, rule sets, or rules.
    pub suppressions: Vec<ScopedSuppression>,
}

impl LintContext {
    /// Creates a minimal context anchored at `now`.
    #[must_use]
    pub fn at(now: Timestamp) -> Self {
        Self {
            now,
            source_file: None,
            raw_source: None,
            source_map: None,
            platforms: Vec::new(),
            compile_targets: vec![CompileTarget::PalisadeAgent],
            fleet: None,
            suppressions: Vec::new(),
        }
    }

    /// Returns whether `target` is active either in `compile_targets` or via `profile`.
    #[must_use]
    pub(crate) fn targets_include(&self, target: CompileTarget, profile: ProfileId) -> bool {
        self.compile_targets.contains(&target)
            || (target == CompileTarget::OsNativeCi && profile == ProfileId::OsNativeCiCompat)
            || (target == CompileTarget::OsNativeLegacy
                && profile == ProfileId::OsNativeLegacyCompat)
    }
}

/// Unresolved diagnostic emitted by a lint pass before profile filtering and
/// suppression matching.
#[derive(Clone, Debug)]
pub struct RawDiagnostic {
    /// Registered lint ID (`PALxxxx`).
    pub id: &'static str,
    /// Optional severity override (e.g. `Info` for timestamped expired cert or possibly-shadowed).
    pub severity_override: Option<LintSeverity>,
    /// Contextual explanation.
    pub message: String,
    /// Containing rule set, when applicable.
    pub rule_set_id: Option<RuleSetId>,
    /// Primary rule, when applicable.
    pub rule_id: Option<RuleId>,
    /// Related peer rule (covering, duplicate, contradicting).
    pub related_rule_id: Option<RuleId>,
    /// RFC 6901 JSON pointer for source-map lookup.
    pub pointer: Option<String>,
    /// Optional autofix payload.
    pub autofix: Option<LintAutofix>,
}

impl RawDiagnostic {
    /// Creates a diagnostic with default optional fields.
    #[must_use]
    pub fn new(id: &'static str, message: impl Into<String>) -> Self {
        Self {
            id,
            severity_override: None,
            message: message.into(),
            rule_set_id: None,
            rule_id: None,
            related_rule_id: None,
            pointer: None,
            autofix: None,
        }
    }

    /// Associates a rule set and rule ID plus pointer.
    #[must_use]
    pub fn on_rule(
        mut self,
        rule_set_id: RuleSetId,
        rule_id: RuleId,
        set_idx: usize,
        rule_idx: usize,
    ) -> Self {
        self.rule_set_id = Some(rule_set_id);
        self.rule_id = Some(rule_id);
        self.pointer = Some(format!("/rule_sets/{set_idx}/rules/{rule_idx}"));
        self
    }

    /// Associates a rule set pointer.
    #[must_use]
    pub fn on_rule_set(mut self, rule_set_id: RuleSetId, set_idx: usize) -> Self {
        self.rule_set_id = Some(rule_set_id);
        self.pointer = Some(format!("/rule_sets/{set_idx}"));
        self
    }

    /// Sets a JSON pointer on the policy root.
    #[must_use]
    pub fn at_pointer(mut self, pointer: impl Into<String>) -> Self {
        self.pointer = Some(pointer.into());
        self
    }

    /// Sets a peer rule reference.
    #[must_use]
    pub const fn with_related(mut self, related: RuleId) -> Self {
        self.related_rule_id = Some(related);
        self
    }

    /// Overrides the default severity (for contextual downgrades like timestamped expiry).
    #[must_use]
    pub const fn with_severity_override(mut self, sev: LintSeverity) -> Self {
        self.severity_override = Some(sev);
        self
    }

    /// Attaches an autofix.
    #[must_use]
    pub fn with_autofix(mut self, autofix: LintAutofix) -> Self {
        self.autofix = Some(autofix);
        self
    }
}

/// Read-only environment passed to every [`LintCheck`] implementation.
pub struct LintEnv<'a> {
    /// Policy document under analysis.
    pub doc: &'a PolicyDocument,
    /// Active configuration and profile.
    pub config: &'a LintConfig,
    /// Contextual snapshot, time, and source metadata.
    pub ctx: &'a LintContext,
}

impl LintEnv<'_> {
    /// Returns the fleet snapshot if provided.
    #[must_use]
    pub const fn fleet(&self) -> Option<&FleetSnapshot> {
        self.ctx.fleet.as_ref()
    }
}

/// Trait implemented by modular lint check passes (#191).
pub trait LintCheck: Send + Sync {
    /// Runs this pass against `env`, appending findings to `out`.
    fn check(&self, env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>);
}

/// Error returned by [`lint_yaml`] when YAML parsing fails before linting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlLintError(pub YamlError);

impl fmt::Display for YamlLintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for YamlLintError {}

/// Lints raw YAML policy text, extracting inline `x-lint-ignore` suppressions,
/// mapping source locations, and checking canonical formatting (`PAL6003`).
///
/// # Errors
///
/// Returns [`YamlLintError`] if the YAML policy cannot be parsed by [`crate::dsl::from_str`].
pub fn lint_yaml(
    yaml: &str,
    config: &LintConfig,
    base_ctx: &LintContext,
) -> Result<LintReport, YamlLintError> {
    let (parsed, raw_for_format, extracted) =
        profiles::parse_yaml_with_suppressions(yaml).map_err(YamlLintError)?;

    let mut ctx = base_ctx.clone();
    ctx.raw_source = Some(raw_for_format);
    ctx.source_map = Some(parsed.source_map().clone());
    ctx.suppressions.extend(extracted);

    Ok(lint_policy(parsed.document(), config, &ctx))
}

/// Runs all static lint passes over `doc` under `config` and `ctx`.
#[must_use]
pub fn lint_policy(doc: &PolicyDocument, config: &LintConfig, ctx: &LintContext) -> LintReport {
    let env = LintEnv { doc, config, ctx };
    let passes: [&dyn LintCheck; 5] = [
        &correctness::CorrectnessPass,
        &security::SecurityPass,
        &governance::GovernancePass,
        &compliance::CompliancePass,
        &compat::CompatAndStylePass,
    ];

    let mut raw = Vec::new();
    for pass in passes {
        pass.check(&env, &mut raw);
    }

    let eval_sup = profiles::evaluate_suppressions(&ctx.suppressions, ctx.now, config);

    let mut diagnostics = Vec::new();
    let mut suppressed = Vec::new();

    for item in raw {
        let (Some(base_sev), Some(spec)) =
            (config.effective_severity(item.id), lookup_lint(item.id))
        else {
            continue;
        };
        let severity = item.severity_override.unwrap_or(base_sev);
        let span = resolve_span(ctx, item.pointer.as_deref());
        let mut diag = Diagnostic {
            id: spec.id.to_owned(),
            name: spec.name.to_owned(),
            category: spec.category,
            severity,
            message: item.message,
            rationale: spec.rationale.to_owned(),
            fix_hint: spec.fix_hint.to_owned(),
            ism_refs: spec.ism_refs.iter().map(|r| (*r).to_owned()).collect(),
            rule_set_id: item.rule_set_id,
            rule_id: item.rule_id,
            related_rule_id: item.related_rule_id,
            span,
            autofix: item.autofix,
            suppressed: None,
        };

        if let Some((_, info)) = eval_sup
            .active
            .iter()
            .find(|(target, info)| profiles::suppression_matches(*target, info, &diag))
        {
            diag.suppressed = Some(info.clone());
            suppressed.push(diag);
        } else {
            diagnostics.push(diag);
        }
    }

    diagnostics.extend(eval_sup.invalid_diagnostics);

    let cmp_diag = |a: &Diagnostic, b: &Diagnostic| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.rule_set_id.cmp(&b.rule_set_id))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    };
    diagnostics.sort_by(cmp_diag);
    suppressed.sort_by(cmp_diag);

    let mut summary = LintSummary {
        suppressed: suppressed.len(),
        total_active: diagnostics.len(),
        ..LintSummary::default()
    };
    for d in &diagnostics {
        match d.severity {
            LintSeverity::Error => summary.errors += 1,
            LintSeverity::Warning => summary.warnings += 1,
            LintSeverity::Info => summary.infos += 1,
            LintSeverity::Hint => summary.hints += 1,
        }
    }

    LintReport {
        profile: config.profile.as_str().to_owned(),
        summary,
        diagnostics,
        suppressed,
    }
}

fn resolve_span(ctx: &LintContext, pointer: Option<&str>) -> Option<SourceSpan> {
    let file = ctx
        .source_file
        .clone()
        .unwrap_or_else(|| "<policy>".to_owned());
    if let Some(sm) = &ctx.source_map {
        let ptr = pointer.unwrap_or("");
        let loc = sm.locate(ptr);
        return Some(SourceSpan {
            file,
            line: loc.line,
            column: loc.column,
            pointer: pointer.map(ToOwned::to_owned),
        });
    }
    pointer.map(|p| SourceSpan {
        file,
        line: 1,
        column: 1,
        pointer: Some(p.to_owned()),
    })
}
