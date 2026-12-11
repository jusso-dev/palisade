//! CI/CD gate evaluation, Markdown PR diff report generation (`pal ci report`),
//! and sticky PR comment management (`pal ci comment`) (#193).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::layout::SimulationThresholds;
use super::plan::{GitOpsExitCode, ManagedObject, PlanFile, ResourceKind, evaluate_gate_exit_code};

/// Prefix for the hidden HTML marker identifying sticky PR comments.
pub const DEFAULT_COMMENT_MARKER_PREFIX: &str = "<!-- palisade-gitops-report:v1:";

/// Formats the hidden HTML comment marker for `marker_key`.
#[must_use]
pub fn comment_marker(marker_key: &str) -> String {
    format!("{DEFAULT_COMMENT_MARKER_PREFIX}{marker_key} -->")
}

/// Risk highlights surfaced in semantic PR diffs and CI gates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskFlag {
    /// New allow rule targeting a user-writable location (`PAL2001`).
    UserWritableAllow,
    /// Rule grants broad default-allow access (`*` / catch-all).
    DefaultAllow,
    /// Managed blocklist subscription removed (ISM-1544 / ISM-1659).
    BlocklistUnsubscribed,
    /// Policy mode downgraded from `enforce` to `audit` or `learning`.
    ModeDowngradedToAudit,
    /// New or changed rule lacks required governance metadata (`owner` / `justification`).
    MissingGovernanceMetadata,
}

impl RiskFlag {
    /// Short human-readable badge text rendered in PR reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UserWritableAllow => "PAL2001: user-writable allow",
            Self::DefaultAllow => "HIGH: default-allow rule",
            Self::BlocklistUnsubscribed => "ISM-1544/1659: blocklist unsubscribed",
            Self::ModeDowngradedToAudit => "HIGH: mode downgraded to audit",
            Self::MissingGovernanceMetadata => "GOVERNANCE: missing owner/justification",
        }
    }
}

/// Returns `true` when `path` targets a known user-writable location (such as
/// `%UserProfile%\Downloads\*`, `%TEMP%`, `AppData\Local\Temp`, `Users\Public`,
/// or `/tmp`).
#[must_use]
pub fn is_user_writable_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    const WRITABLE_MARKERS: &[&str] = &[
        "%userprofile%",
        "%temp%",
        "%tmp%",
        "%localappdata%",
        "%appdata%",
        "/downloads/",
        "/downloads",
        "/appdata/",
        "/users/public",
        "/temp/",
        "/tmp/",
    ];
    WRITABLE_MARKERS.iter().any(|marker| lower.contains(marker)) || lower == "/tmp"
}

/// Evaluates risk flags for a single added or modified rule.
#[must_use]
pub fn detect_risky_rule_change(
    action: &str,
    rule_type: &str,
    match_summary: &str,
    owner: &str,
    justification: &str,
) -> Vec<RiskFlag> {
    let mut flags = Vec::new();
    let is_allow = action.eq_ignore_ascii_case("allow");
    let trimmed = match_summary.trim();
    if is_allow {
        if rule_type.eq_ignore_ascii_case("path") && is_user_writable_path(trimmed) {
            flags.push(RiskFlag::UserWritableAllow);
        }
        if trimmed == "*" || trimmed == "**" || trimmed == "/*" || trimmed.is_empty() {
            flags.push(RiskFlag::DefaultAllow);
        }
    }
    if owner.trim().is_empty() || justification.trim().is_empty() {
        flags.push(RiskFlag::MissingGovernanceMetadata);
    }
    flags
}

/// Kind of semantic rule change in a PR diff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Rule added.
    Added,
    /// Rule removed.
    Removed,
    /// Existing rule modified.
    Modified,
}

impl ChangeKind {
    /// Short display label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

/// One rule-level semantic diff row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticRuleChange {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Added, removed, or modified.
    pub change: ChangeKind,
    /// Rule action (`allow`, `deny`, etc.).
    pub action: String,
    /// Rule type (`path`, `publisher`, `hash`, etc.).
    pub rule_type: String,
    /// Human-readable match summary.
    pub match_summary: String,
    /// Governance owner.
    pub owner: String,
    /// Governance justification.
    pub justification: String,
    /// Risk flags identified on this change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_flags: Vec<RiskFlag>,
}

/// Semantic diff for a single policy or rule-group object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticObjectDiff {
    /// Resource kind.
    pub object_kind: ResourceKind,
    /// Object identifier.
    pub object_id: String,
    /// Object display name.
    pub object_name: String,
    /// Enforcement mode transition `(before, after)` when mode changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_change: Option<(String, String)>,
    /// Blocklist identifiers removed between base and head.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsubscribed_blocklists: Vec<String>,
    /// Per-rule semantic changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_changes: Vec<SemanticRuleChange>,
    /// Object-level risk flags (for example mode downgrade or blocklist removal).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_risks: Vec<RiskFlag>,
}

/// Computes semantic object and rule-level diffs between `before` (base ref)
/// and `after` (head ref).
#[must_use]
pub fn compute_semantic_diff(
    before: &[ManagedObject],
    after: &[ManagedObject],
) -> Vec<SemanticObjectDiff> {
    let mut before_map: BTreeMap<(ResourceKind, String), &ManagedObject> = BTreeMap::new();
    for obj in before {
        before_map.insert((obj.kind, obj.id.clone()), obj);
    }
    let mut after_map: BTreeMap<(ResourceKind, String), &ManagedObject> = BTreeMap::new();
    for obj in after {
        after_map.insert((obj.kind, obj.id.clone()), obj);
    }

    let mut all_keys: Vec<(ResourceKind, String)> =
        before_map.keys().chain(after_map.keys()).cloned().collect();
    all_keys.sort();
    all_keys.dedup();

    let mut out = Vec::new();
    for key in all_keys {
        let old = before_map.get(&key).copied();
        let new = after_map.get(&key).copied();
        let object_name = match new.or(old) {
            Some(o) => o.name.clone(),
            None => unreachable!(),
        };

        let old_mode = old.and_then(|o| extract_mode(&o.spec));
        let new_mode = new.and_then(|o| extract_mode(&o.spec));
        let mut object_risks = Vec::new();
        let mode_change = match (old_mode, new_mode) {
            (Some(b), Some(a)) if b != a => {
                if b.eq_ignore_ascii_case("enforce")
                    && (a.eq_ignore_ascii_case("audit") || a.eq_ignore_ascii_case("learning"))
                {
                    object_risks.push(RiskFlag::ModeDowngradedToAudit);
                }
                Some((b, a))
            }
            _ => None,
        };

        let old_blocklists = old.map(|o| extract_blocklists(&o.spec)).unwrap_or_default();
        let new_blocklists = new.map(|o| extract_blocklists(&o.spec)).unwrap_or_default();
        let unsubscribed_blocklists: Vec<String> = old_blocklists
            .into_iter()
            .filter(|b| !new_blocklists.contains(b))
            .collect();
        if !unsubscribed_blocklists.is_empty() {
            object_risks.push(RiskFlag::BlocklistUnsubscribed);
        }

        let old_rules = old.map(|o| extract_rules(&o.spec)).unwrap_or_default();
        let new_rules = new.map(|o| extract_rules(&o.spec)).unwrap_or_default();
        let mut rule_changes = Vec::new();

        for (rule_id, nr) in &new_rules {
            match old_rules.get(rule_id) {
                None => {
                    let risk_flags = detect_risky_rule_change(
                        &nr.action,
                        &nr.rule_type,
                        &nr.match_summary,
                        &nr.owner,
                        &nr.justification,
                    );
                    rule_changes.push(SemanticRuleChange {
                        rule_id: rule_id.clone(),
                        change: ChangeKind::Added,
                        action: nr.action.clone(),
                        rule_type: nr.rule_type.clone(),
                        match_summary: nr.match_summary.clone(),
                        owner: nr.owner.clone(),
                        justification: nr.justification.clone(),
                        risk_flags,
                    });
                }
                Some(or) if or != nr => {
                    let risk_flags = detect_risky_rule_change(
                        &nr.action,
                        &nr.rule_type,
                        &nr.match_summary,
                        &nr.owner,
                        &nr.justification,
                    );
                    rule_changes.push(SemanticRuleChange {
                        rule_id: rule_id.clone(),
                        change: ChangeKind::Modified,
                        action: nr.action.clone(),
                        rule_type: nr.rule_type.clone(),
                        match_summary: nr.match_summary.clone(),
                        owner: nr.owner.clone(),
                        justification: nr.justification.clone(),
                        risk_flags,
                    });
                }
                Some(_) => {}
            }
        }
        for (rule_id, or) in &old_rules {
            if !new_rules.contains_key(rule_id) {
                rule_changes.push(SemanticRuleChange {
                    rule_id: rule_id.clone(),
                    change: ChangeKind::Removed,
                    action: or.action.clone(),
                    rule_type: or.rule_type.clone(),
                    match_summary: or.match_summary.clone(),
                    owner: or.owner.clone(),
                    justification: or.justification.clone(),
                    risk_flags: Vec::new(),
                });
            }
        }

        if mode_change.is_some() || !unsubscribed_blocklists.is_empty() || !rule_changes.is_empty()
        {
            out.push(SemanticObjectDiff {
                object_kind: key.0,
                object_id: key.1,
                object_name,
                mode_change,
                unsubscribed_blocklists,
                rule_changes,
                object_risks,
            });
        }
    }
    out
}

#[derive(PartialEq, Eq)]
struct ExtractedRule {
    action: String,
    rule_type: String,
    match_summary: String,
    owner: String,
    justification: String,
}

fn extract_mode(spec: &Value) -> Option<String> {
    spec.get("mode")
        .and_then(Value::as_str)
        .or_else(|| {
            spec.get("policy")
                .and_then(|p| p.get("mode"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
}

fn extract_blocklists(spec: &Value) -> Vec<String> {
    spec.get("blocklists")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_rules(spec: &Value) -> BTreeMap<String, ExtractedRule> {
    let mut map = BTreeMap::new();
    let Some(arr) = spec.get("rules").and_then(Value::as_array) else {
        return map;
    };
    for item in arr {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let action = item
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let rule_type = item
            .get("rule_type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let match_summary = item
            .get("match_value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let owner = item
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let justification = item
            .get("justification")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        map.insert(
            id.to_owned(),
            ExtractedRule {
                action,
                rule_type,
                match_summary,
                owner,
                justification,
            },
        );
    }
    map
}

/// Severity of a lint diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Blocking lint error.
    Error,
    /// Non-blocking warning (unless `--fail-on warning`).
    Warning,
    /// Informational finding.
    Info,
}

impl LintSeverity {
    /// Display string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

/// One lint finding included in the PR summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintDiagnostic {
    /// Rule code (for example `PAL2001`).
    pub code: String,
    /// Finding severity.
    pub severity: LintSeverity,
    /// Source file path.
    pub path: String,
    /// Human-readable message.
    pub message: String,
}

/// Aggregate lint summary for `pal ci report`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintSummary {
    /// Lint maturity profile evaluated (for example `ml2`).
    pub profile: String,
    /// Error count.
    pub errors: usize,
    /// Warning count.
    pub warnings: usize,
    /// Informational count.
    pub info: usize,
    /// Optional URL to the uploaded SARIF report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sarif_url: Option<String>,
    /// Top diagnostics to display in the report.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_diagnostics: Vec<LintDiagnostic>,
}

/// Simulation impact for one environment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSimulationImpact {
    /// Environment name.
    pub env: String,
    /// Count of events newly blocked by this change.
    pub newly_blocked: u64,
    /// Count of events newly allowed by this change.
    pub newly_allowed: u64,
    /// Distinct affected hosts.
    pub affected_hosts: u64,
    /// Most-impacted file paths or digests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_files: Vec<String>,
    /// Most-impacted hostnames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_hosts: Vec<String>,
}

impl EnvSimulationImpact {
    /// Returns threshold violation descriptions when this environment exceeds
    /// `thresholds`.
    #[must_use]
    pub fn exceeds_thresholds(&self, thresholds: &SimulationThresholds) -> Vec<String> {
        let mut violations = Vec::new();
        if let Some(max) = thresholds.max_newly_blocked
            && self.newly_blocked > max
        {
            violations.push(format!(
                "{}: newly_blocked ({}) exceeds threshold ({max})",
                self.env, self.newly_blocked
            ));
        }
        if let Some(max) = thresholds.max_newly_allowed
            && self.newly_allowed > max
        {
            violations.push(format!(
                "{}: newly_allowed ({}) exceeds threshold ({max})",
                self.env, self.newly_allowed
            ));
        }
        if let Some(max) = thresholds.max_affected_hosts
            && self.affected_hosts > max
        {
            violations.push(format!(
                "{}: affected_hosts ({}) exceeds threshold ({max})",
                self.env, self.affected_hosts
            ));
        }
        violations
    }
}

/// Aggregate simulation impact across environments.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationImpact {
    /// Per-environment simulation results.
    pub environments: Vec<EnvSimulationImpact>,
}

/// One failing policy test case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestFailure {
    /// Test case name.
    pub name: String,
    /// Failure explanation.
    pub message: String,
}

/// Aggregate policy test summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSummary {
    /// Passing test count.
    pub passed: usize,
    /// Failing test count.
    pub failed: usize,
    /// Skipped test count.
    pub skipped: usize,
    /// Individual test failure details.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<TestFailure>,
}

/// One CI gate check outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheck {
    /// Gate name (`lint`, `tests`, `impact`, `governance`, `blocklist`).
    pub name: String,
    /// Whether the gate passed.
    pub passed: bool,
    /// Human-readable summary.
    pub detail: String,
}

/// Inputs to [`evaluate_ci_gates`].
#[derive(Clone, Debug)]
pub struct CiGateInput<'a> {
    /// Semantic diffs computed between base and head.
    pub semantic_diffs: &'a [SemanticObjectDiff],
    /// Lint summary.
    pub lint: &'a LintSummary,
    /// Simulation impact.
    pub simulation: &'a SimulationImpact,
    /// Simulation thresholds from `palisade.yaml`.
    pub thresholds: &'a SimulationThresholds,
    /// Policy test results.
    pub tests: &'a TestSummary,
    /// Whether governance metadata (`owner`, `justification`) is required.
    pub require_governance_metadata: bool,
    /// Whether the plan has changes.
    pub has_changes: bool,
    /// Whether `--detailed-exitcode` was requested.
    pub detailed_exitcode: bool,
}

/// Result of evaluating all CI gates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiGateResult {
    /// `true` when every gate passed.
    pub passed: bool,
    /// Recommended CLI exit code (`0`, `10`, `12`, `13`, `14`).
    pub exit_code: GitOpsExitCode,
    /// Per-gate check outcomes.
    pub checks: Vec<GateCheck>,
}

/// Evaluates lint, test, impact, governance metadata, and ML2/ML3 blocklist
/// subscription gates (#193).
#[must_use]
pub fn evaluate_ci_gates(input: &CiGateInput<'_>) -> CiGateResult {
    let has_pal2001 = input.semantic_diffs.iter().any(|d| {
        d.rule_changes
            .iter()
            .any(|r| r.risk_flags.contains(&RiskFlag::UserWritableAllow))
    });
    let lint_failed = input.lint.errors > 0 || has_pal2001;
    let lint_detail = if lint_failed {
        format!(
            "{} error(s), {} warning(s){}",
            input.lint.errors,
            input.lint.warnings,
            if has_pal2001 {
                " (PAL2001 user-writable allow detected)"
            } else {
                ""
            }
        )
    } else {
        format!(
            "0 errors, {} warning(s) (profile {})",
            input.lint.warnings, input.lint.profile
        )
    };

    let tests_failed = input.tests.failed > 0;
    let tests_detail = format!(
        "{} passed, {} failed, {} skipped",
        input.tests.passed, input.tests.failed, input.tests.skipped
    );

    let impact_violations: Vec<String> = input
        .simulation
        .environments
        .iter()
        .flat_map(|e| e.exceeds_thresholds(input.thresholds))
        .collect();
    let impact_exceeded = !impact_violations.is_empty();
    let impact_detail = if impact_exceeded {
        impact_violations.join("; ")
    } else {
        "within configured simulation thresholds".to_owned()
    };

    let missing_gov_count: usize = input
        .semantic_diffs
        .iter()
        .flat_map(|d| d.rule_changes.iter())
        .filter(|r| {
            r.change == ChangeKind::Added
                && r.risk_flags.contains(&RiskFlag::MissingGovernanceMetadata)
        })
        .count();
    let governance_failed = input.require_governance_metadata && missing_gov_count > 0;
    let governance_detail = if governance_failed {
        format!("{missing_gov_count} new rule(s) missing owner or justification")
    } else {
        "all new rules include governance metadata".to_owned()
    };

    let enforce_blocklist_gate = matches!(input.lint.profile.as_str(), "ml2" | "ml3");
    let unsubscribed_count: usize = input
        .semantic_diffs
        .iter()
        .map(|d| d.unsubscribed_blocklists.len())
        .sum();
    let blocklist_failed = enforce_blocklist_gate && unsubscribed_count > 0;
    let blocklist_detail = if blocklist_failed {
        format!(
            "{unsubscribed_count} managed blocklist(s) removed under {} profile (ISM-1544/ISM-1659)",
            input.lint.profile
        )
    } else {
        "managed blocklist subscriptions intact".to_owned()
    };

    let effective_lint_fail = lint_failed || governance_failed || blocklist_failed;
    let exit_code = evaluate_gate_exit_code(
        false,
        effective_lint_fail,
        tests_failed,
        impact_exceeded,
        input.has_changes,
        input.detailed_exitcode,
    );

    let checks = vec![
        GateCheck {
            name: "lint".to_owned(),
            passed: !lint_failed,
            detail: lint_detail,
        },
        GateCheck {
            name: "tests".to_owned(),
            passed: !tests_failed,
            detail: tests_detail,
        },
        GateCheck {
            name: "impact".to_owned(),
            passed: !impact_exceeded,
            detail: impact_detail,
        },
        GateCheck {
            name: "governance".to_owned(),
            passed: !governance_failed,
            detail: governance_detail,
        },
        GateCheck {
            name: "blocklist".to_owned(),
            passed: !blocklist_failed,
            detail: blocklist_detail,
        },
    ];
    let passed = checks.iter().all(|c| c.passed);

    CiGateResult {
        passed,
        exit_code,
        checks,
    }
}

/// Complete input bundle for [`render_markdown_report`].
#[derive(Clone, Debug)]
pub struct CiReportInput<'a> {
    /// Base Git ref or SHA.
    pub base_ref: &'a str,
    /// Head Git ref or SHA.
    pub head_ref: &'a str,
    /// Sticky comment marker key (for example `staging` or `default`).
    pub marker_key: &'a str,
    /// Semantic object/rule diffs.
    pub semantic_diffs: &'a [SemanticObjectDiff],
    /// Lint results.
    pub lint: &'a LintSummary,
    /// Simulation impact results.
    pub simulation: &'a SimulationImpact,
    /// Policy test results.
    pub tests: &'a TestSummary,
    /// Evaluated CI gate results.
    pub gates: &'a CiGateResult,
    /// Reconciliation plan included inside the collapsed `<details>` block.
    pub plan: &'a PlanFile,
}

/// Renders the `pal ci report --format markdown` pull-request report.
#[must_use]
pub fn render_markdown_report(input: &CiReportInput<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", comment_marker(input.marker_key));
    let status_label = if input.gates.passed {
        "PASSED"
    } else {
        "FAILED"
    };
    let _ = writeln!(out, "## Palisade Policy Report — {status_label}\n");
    let _ = writeln!(
        out,
        "- **Range:** `{}` -> `{}`\n- **Environment:** `{}`\n- **Bundle hash:** `{}`\n",
        input.base_ref, input.head_ref, input.plan.env, input.plan.bundle_hash
    );

    // Highlight risky changes prominently.
    let mut risky_notes = Vec::new();
    for obj in input.semantic_diffs {
        for flag in &obj.object_risks {
            risky_notes.push(format!(
                "- `{}:{}` ({}): **{}**",
                obj.object_kind,
                obj.object_id,
                obj.object_name,
                flag.label()
            ));
        }
        for rc in &obj.rule_changes {
            for flag in &rc.risk_flags {
                risky_notes.push(format!(
                    "- `{}:{}` rule `{}`: **{}** (`{}`)",
                    obj.object_kind,
                    obj.object_id,
                    rc.rule_id,
                    flag.label(),
                    rc.match_summary
                ));
            }
        }
    }
    if !risky_notes.is_empty() {
        let _ = writeln!(out, "### Risky Changes Highlighted\n");
        for note in risky_notes {
            let _ = writeln!(out, "{note}");
        }
        let _ = writeln!(out);
    }

    // Semantic diff table.
    let _ = writeln!(out, "### Semantic Diff\n");
    if input.semantic_diffs.is_empty() {
        let _ = writeln!(out, "No semantic policy rule changes detected.\n");
    } else {
        let _ = writeln!(
            out,
            "| Object | Rule ID | Change | Action | Type | Match Summary | Owner | Risks |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|---|");
        for obj in input.semantic_diffs {
            if let Some((from, to)) = &obj.mode_change {
                let risk = if obj.object_risks.contains(&RiskFlag::ModeDowngradedToAudit) {
                    RiskFlag::ModeDowngradedToAudit.label()
                } else {
                    "—"
                };
                let _ = writeln!(
                    out,
                    "| {} (`{}`) | _mode_ | modified | `{from}` -> `{to}` | mode | — | — | {risk} |",
                    escape_md(&obj.object_name),
                    obj.object_id
                );
            }
            for bl in &obj.unsubscribed_blocklists {
                let _ = writeln!(
                    out,
                    "| {} (`{}`) | _blocklist_ | removed | unsubscribe | blocklist | `{}` | — | {} |",
                    escape_md(&obj.object_name),
                    obj.object_id,
                    escape_md(bl),
                    RiskFlag::BlocklistUnsubscribed.label()
                );
            }
            for rc in &obj.rule_changes {
                let risks = if rc.risk_flags.is_empty() {
                    "—".to_owned()
                } else {
                    rc.risk_flags
                        .iter()
                        .map(|f| f.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let owner = if rc.owner.is_empty() {
                    "_missing_"
                } else {
                    rc.owner.as_str()
                };
                let _ = writeln!(
                    out,
                    "| {} (`{}`) | `{}` | {} | `{}` | `{}` | `{}` | {} | {} |",
                    escape_md(&obj.object_name),
                    obj.object_id,
                    rc.rule_id,
                    rc.change.as_str(),
                    rc.action,
                    rc.rule_type,
                    escape_md(&rc.match_summary),
                    escape_md(owner),
                    risks
                );
            }
        }
        let _ = writeln!(out);
    }

    // Lint summary.
    let _ = writeln!(out, "### Lint Summary\n");
    let _ = writeln!(
        out,
        "- **Profile:** `{}` | **Errors:** {} | **Warnings:** {} | **Info:** {}",
        input.lint.profile, input.lint.errors, input.lint.warnings, input.lint.info
    );
    if let Some(url) = &input.lint.sarif_url {
        let _ = writeln!(out, "- **SARIF report:** [View SARIF upload]({url})");
    }
    if !input.lint.top_diagnostics.is_empty() {
        let _ = writeln!(out);
        for diag in &input.lint.top_diagnostics {
            let _ = writeln!(
                out,
                "- `{}` [{}] `{}`: {}",
                diag.code,
                diag.severity.as_str(),
                diag.path,
                diag.message
            );
        }
    }
    let _ = writeln!(out);

    // Simulation impact.
    let _ = writeln!(out, "### Simulation Impact\n");
    if input.simulation.environments.is_empty() {
        let _ = writeln!(out, "No simulation corpus evaluated.\n");
    } else {
        let _ = writeln!(
            out,
            "| Environment | Newly Blocked | Newly Allowed | Affected Hosts | Top Files | Top Hosts |"
        );
        let _ = writeln!(out, "|---|---:|---:|---:|---|---|");
        for env in &input.simulation.environments {
            let files = if env.top_files.is_empty() {
                "—".to_owned()
            } else {
                env.top_files.join(", ")
            };
            let hosts = if env.top_hosts.is_empty() {
                "—".to_owned()
            } else {
                env.top_hosts.join(", ")
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                env.env,
                env.newly_blocked,
                env.newly_allowed,
                env.affected_hosts,
                escape_md(&files),
                escape_md(&hosts)
            );
        }
        let _ = writeln!(out);
    }

    // Test results.
    let _ = writeln!(out, "### Policy Tests\n");
    let _ = writeln!(
        out,
        "- **Passed:** {} | **Failed:** {} | **Skipped:** {}",
        input.tests.passed, input.tests.failed, input.tests.skipped
    );
    for failure in &input.tests.failures {
        let _ = writeln!(out, "- FAIL `{}`: {}", failure.name, failure.message);
    }
    let _ = writeln!(out);

    // Gate checks.
    let _ = writeln!(out, "### CI Gate Checks\n");
    let _ = writeln!(out, "| Gate | Status | Detail |");
    let _ = writeln!(out, "|---|---|---|");
    for check in &input.gates.checks {
        let st = if check.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "| `{}` | {st} | {} |",
            check.name,
            escape_md(&check.detail)
        );
    }
    let _ = writeln!(out);

    // Collapsed full plan.
    let plan_json = input.plan.to_json().unwrap_or_else(|_| "{}".to_owned());
    let _ = writeln!(
        out,
        "<details>\n<summary>Full Plan ({} create, {} update, {} adopt, {} delete, {} unchanged)</summary>\n",
        input.plan.summary.creates,
        input.plan.summary.updates,
        input.plan.summary.adopts,
        input.plan.summary.deletes,
        input.plan.summary.unchanged
    );
    let _ = writeln!(out, "```json\n{plan_json}\n```");
    let _ = writeln!(out, "</details>");
    out
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Supported PR comment forge backends (`--forge`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForgeKind {
    /// GitHub Pull Request Issues Comments REST API.
    GitHub,
    /// GitLab-compatible Merge Request Notes REST API.
    GitLabCompatible,
    /// Generic webhook or Markdown output file for other CI systems.
    GenericWebhook,
}

impl ForgeKind {
    /// Parses a CLI `--forge` argument value.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" => Some(Self::GitHub),
            "gitlab-compatible" | "gitlab" => Some(Self::GitLabCompatible),
            "generic-webhook" | "generic" => Some(Self::GenericWebhook),
            _ => None,
        }
    }
}

/// Destination metadata for posting or updating a sticky PR comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrCommentTarget {
    /// Repository slug (`owner/repo`).
    pub repo: String,
    /// Pull request / merge request number.
    pub pr_number: u64,
    /// Marker key used to identify the sticky comment.
    pub marker_key: String,
    /// Output Markdown file path when using [`ForgeKind::GenericWebhook`].
    pub output_path: Option<String>,
}

/// An existing comment returned by [`CommentForge::list_comments`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingComment {
    /// Forge comment identifier.
    pub id: String,
    /// Existing Markdown body.
    pub body: String,
}

/// Result of [`post_or_update_sticky_comment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommentOutcome {
    /// A new sticky comment was posted.
    Created {
        /// Newly assigned comment ID.
        comment_id: String,
    },
    /// An existing sticky comment was updated in place.
    Updated {
        /// Updated comment ID.
        comment_id: String,
    },
    /// Markdown report was written to a file for external CI delivery.
    WrittenToFile {
        /// Destination file path.
        path: String,
        /// Bytes written.
        bytes: usize,
    },
}

/// Errors produced while posting or writing a sticky PR comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportError(pub String);

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "report error: {}", self.0)
    }
}

impl std::error::Error for ReportError {}

/// Pluggable forge interface for `pal ci comment` (keeps `palisade-policy`
/// pure and free of HTTP/process I/O).
pub trait CommentForge {
    /// Which forge backend this implementation represents.
    fn forge_kind(&self) -> ForgeKind;

    /// Lists existing comments on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] on API or transport failures.
    fn list_comments(&self, target: &PrCommentTarget) -> Result<Vec<ExistingComment>, ReportError>;

    /// Creates a new comment on `target` and returns its forge ID.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] on API or transport failures.
    fn create_comment(&self, target: &PrCommentTarget, body: &str) -> Result<String, ReportError>;

    /// Updates an existing comment on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] on API or transport failures.
    fn update_comment(
        &self,
        target: &PrCommentTarget,
        comment_id: &str,
        body: &str,
    ) -> Result<(), ReportError>;

    /// Writes Markdown to a file (used by [`ForgeKind::GenericWebhook`]).
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] if unsupported or writing fails.
    fn write_markdown_file(&self, path: &str, body: &str) -> Result<usize, ReportError> {
        let _ = (path, body);
        Err(ReportError(
            "markdown file output is not supported by this forge".to_owned(),
        ))
    }
}

/// Posts or updates a single sticky PR comment identified by the hidden HTML
/// marker, or writes Markdown to a file for [`ForgeKind::GenericWebhook`].
///
/// # Errors
///
/// Propagates any [`ReportError`] returned by `forge`.
pub fn post_or_update_sticky_comment(
    forge: &dyn CommentForge,
    target: &PrCommentTarget,
    markdown_body: &str,
) -> Result<CommentOutcome, ReportError> {
    let marker = comment_marker(&target.marker_key);
    let body = if markdown_body.contains(&marker) {
        markdown_body.to_owned()
    } else {
        format!("{marker}\n{markdown_body}")
    };

    if forge.forge_kind() == ForgeKind::GenericWebhook
        && let Some(path) = &target.output_path
    {
        let bytes = forge.write_markdown_file(path, &body)?;
        return Ok(CommentOutcome::WrittenToFile {
            path: path.clone(),
            bytes,
        });
    }

    let existing = forge.list_comments(target)?;
    if let Some(found) = existing.into_iter().find(|c| c.body.contains(&marker)) {
        forge.update_comment(target, &found.id, &body)?;
        Ok(CommentOutcome::Updated {
            comment_id: found.id,
        })
    } else {
        let comment_id = forge.create_comment(target, &body)?;
        Ok(CommentOutcome::Created { comment_id })
    }
}
