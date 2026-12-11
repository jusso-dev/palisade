//! Pure, deterministic policy simulation engine (#192).
//!
//! Supports:
//! - Single-policy corpus replay ([`simulate_single`]).
//! - Baseline-vs-candidate version impact diffing ([`simulate_diff`]): newly
//!   blocked, newly allowed, newly allowed unsigned, rule-changed, per-group
//!   breakdown, top-N newly blocked files with host counts & sample paths,
//!   per-rule hit counts, and zero-hit rules.
//! - Strict [`SimVerdict::Indeterminate`] tracking: whenever a missing/unknown
//!   fact leaves an applicable rule undecided, the event is recorded as
//!   `Indeterminate` and is **never** treated as allowed.
//! - CI impact threshold gates ([`SimulationThresholds`], exit code
//!   [`EXIT_THRESHOLD_EXCEEDED`] = `14`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::decision::{Decision, Outcome, ReasonCode};
use crate::evaluate::{BuildError, Evaluator, Subject};
use crate::model::{Mode, RuleId};
use crate::scope::{NoLibrary, ScopeLibrary};
use crate::trace::{ObjectExtras, TraceLevel, TraceOptions, Tracer};
use crate::validate::ValidatedPolicy;

use super::corpus::CorpusEvent;
use super::{
    EXIT_OK, EXIT_THRESHOLD_EXCEEDED, deterministic_trace_id, outcome_name, reason_code_name,
};

/// Default number of top newly-blocked / blocked files listed in reports.
pub const DEFAULT_TOP_N: usize = 20;

/// Default maximum sample paths retained per file impact entry.
pub const DEFAULT_SAMPLE_PATHS: usize = 5;

/// Error returned when compiling a policy for simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulateError(pub String);

impl fmt::Display for SimulateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "simulation error: {}", self.0)
    }
}

impl std::error::Error for SimulateError {}

impl From<BuildError> for SimulateError {
    fn from(e: BuildError) -> Self {
        Self(e.to_string())
    }
}

/// Simulation verdict for a single corpus event.
///
/// [`Self::Indeterminate`] is strictly distinct from [`Self::Allowed`] and is
/// never counted as allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimVerdict {
    /// Definitively allowed (including excluded by `ignore`).
    Allowed,
    /// Definitively blocked (including `pending_user`).
    Blocked,
    /// Allowed only because the effective mode is non-enforcing (`audit`/`learning`/`monitor`).
    AllowedAudit,
    /// Allowed via an active override session.
    AllowedOverride,
    /// One or more applicable rules evaluated to `Unknown` due to missing facts;
    /// never treated as allowed.
    Indeterminate,
    /// Device mode is `disabled`; no decision was made.
    NotEvaluated,
}

impl SimVerdict {
    /// Returns `true` only when the object is definitively allowed to run.
    ///
    /// [`Self::Indeterminate`] always returns `false`.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// Returns `true` when the object ran without being blocked (allowed,
    /// audit-allowed, or override-allowed). Never returns `true` for
    /// [`Self::Indeterminate`].
    #[must_use]
    pub const fn permits_execution(self) -> bool {
        matches!(
            self,
            Self::Allowed | Self::AllowedAudit | Self::AllowedOverride
        )
    }

    /// Returns `true` when the object was blocked.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked)
    }

    /// Canonical snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::AllowedAudit => "allowed_audit",
            Self::AllowedOverride => "allowed_override",
            Self::Indeterminate => "indeterminate",
            Self::NotEvaluated => "not_evaluated",
        }
    }
}

/// Maps a core evaluator [`Outcome`] to its corresponding [`SimVerdict`].
#[must_use]
pub const fn verdict_from_outcome(outcome: Outcome) -> SimVerdict {
    match outcome {
        Outcome::Allowed | Outcome::Ignored => SimVerdict::Allowed,
        Outcome::Blocked | Outcome::PendingUser => SimVerdict::Blocked,
        Outcome::AllowedAudit => SimVerdict::AllowedAudit,
        Outcome::AllowedOverride => SimVerdict::AllowedOverride,
    }
}

/// Options controlling a simulation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationOptions {
    /// Optional enforcement mode override applied to evaluated policies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<Mode>,
    /// Maximum number of top blocked / newly-blocked files to include.
    #[serde(default = "default_top_n")]
    pub top_n: usize,
    /// Maximum sample paths retained per top-file entry.
    #[serde(default = "default_sample_paths")]
    pub max_sample_paths: usize,
}

const fn default_top_n() -> usize {
    DEFAULT_TOP_N
}

const fn default_sample_paths() -> usize {
    DEFAULT_SAMPLE_PATHS
}

impl Default for SimulationOptions {
    fn default() -> Self {
        Self {
            mode_override: None,
            top_n: DEFAULT_TOP_N,
            max_sample_paths: DEFAULT_SAMPLE_PATHS,
        }
    }
}

/// CI impact thresholds checked against a [`DiffSimulationReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationThresholds {
    /// Maximum permitted newly blocked executions (`--max-newly-blocked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_newly_blocked: Option<u64>,
    /// Maximum permitted distinct hosts with newly blocked executions
    /// (`--max-newly-blocked-hosts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_newly_blocked_hosts: Option<u64>,
    /// Fail the gate if any unsigned/untrusted file is newly allowed
    /// (`--fail-on-newly-allowed-unsigned`).
    #[serde(default)]
    pub fail_on_newly_allowed_unsigned: bool,
}

/// One violated CI impact threshold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdViolation {
    /// Threshold name (`max_newly_blocked`, `max_newly_blocked_hosts`,
    /// `fail_on_newly_allowed_unsigned`).
    pub threshold: String,
    /// Configured upper bound.
    pub limit: u64,
    /// Observed count.
    pub actual: u64,
    /// Human-readable message.
    pub message: String,
}

/// Result of checking [`SimulationThresholds`] against a diff simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdEvaluation {
    /// `true` when every configured threshold passed.
    pub passed: bool,
    /// Process exit code (`0` when passed, `14` when any threshold failed).
    pub exit_code: i32,
    /// Detailed list of violations (empty when `passed` is `true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<ThresholdViolation>,
}

/// Verdict tallies (measured in execution counts and unique tuples).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounts {
    /// Total execution count across all events.
    pub total_executions: u64,
    /// Total unique corpus tuples evaluated.
    pub unique_tuples: u64,
    /// Definitively allowed executions.
    pub allowed: u64,
    /// Definitively blocked executions.
    pub blocked: u64,
    /// Audit-allowed executions.
    pub allowed_audit: u64,
    /// Override-allowed executions.
    pub allowed_override: u64,
    /// Indeterminate executions (never counted in `allowed`).
    pub indeterminate: u64,
    /// Not-evaluated executions (disabled mode).
    pub not_evaluated: u64,
}

impl VerdictCounts {
    pub(crate) fn record(&mut self, verdict: SimVerdict, count: u64) {
        self.total_executions = self.total_executions.saturating_add(count);
        self.unique_tuples = self.unique_tuples.saturating_add(1);
        match verdict {
            SimVerdict::Allowed => self.allowed = self.allowed.saturating_add(count),
            SimVerdict::Blocked => self.blocked = self.blocked.saturating_add(count),
            SimVerdict::AllowedAudit => {
                self.allowed_audit = self.allowed_audit.saturating_add(count);
            }
            SimVerdict::AllowedOverride => {
                self.allowed_override = self.allowed_override.saturating_add(count);
            }
            SimVerdict::Indeterminate => {
                self.indeterminate = self.indeterminate.saturating_add(count);
            }
            SimVerdict::NotEvaluated => {
                self.not_evaluated = self.not_evaluated.saturating_add(count);
            }
        }
    }
}

/// Per-rule hit statistics across a simulation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitStat {
    /// Rule UUID.
    pub rule_id: String,
    /// Optional human short ID (`R-...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    /// Rule display name.
    pub rule_name: String,
    /// Rule set display name.
    pub rule_set_name: String,
    /// Rule action kind.
    pub action: String,
    /// Number of unique corpus tuples decided by this rule.
    pub tuple_hits: u64,
    /// Total execution count decided by this rule.
    pub execution_hits: u64,
}

/// An enabled policy rule that received zero hits during simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroHitRule {
    /// Rule UUID.
    pub rule_id: String,
    /// Optional human short ID (`R-...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    /// Rule display name.
    pub rule_name: String,
    /// Rule set display name.
    pub rule_set_name: String,
    /// Rule action kind.
    pub action: String,
}

/// Aggregated impact entry for a blocked or newly-blocked file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileImpactEntry {
    /// Stable file key (SHA-256 if known, otherwise lowercased path).
    pub file_key: String,
    /// SHA-256 digest if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Publisher common name if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Number of distinct hosts impacted.
    pub host_count: u64,
    /// Total execution count impacted.
    pub execution_count: u64,
    /// Up to `max_sample_paths` representative file paths.
    pub sample_paths: Vec<String>,
    /// Deciding rule under the baseline policy (for diffs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_rule: Option<String>,
    /// Deciding rule under the target/candidate policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_rule: Option<String>,
}

/// Evaluation outcome for one event under one policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleEventEval {
    /// Event identifier.
    pub event_id: String,
    /// Simulation verdict.
    pub verdict: SimVerdict,
    /// Raw evaluator outcome string (even when `verdict` is `Indeterminate`).
    pub raw_outcome: String,
    /// Deciding rule display ID or UUID, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Deciding rule name, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// Reason code string, if a decision was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// Missing/unknown fields that caused [`SimVerdict::Indeterminate`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_fields: Vec<String>,
    /// Execution count represented by this event.
    pub execution_count: u64,
}

/// Complete report for a single-policy simulation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleSimulationReport {
    /// Policy display name.
    pub policy_name: String,
    /// Policy revision number.
    pub policy_revision: u64,
    /// Aggregate verdict counts.
    pub summary: VerdictCounts,
    /// Per-group verdict breakdown (`"<unassigned>"` for events with no group).
    pub per_group: BTreeMap<String, VerdictCounts>,
    /// Top blocked files ordered by `(host_count DESC, execution_count DESC, file_key ASC)`.
    pub top_blocked_files: Vec<FileImpactEntry>,
    /// Per-rule hit counts keyed by rule UUID.
    pub per_rule_hits: BTreeMap<String, RuleHitStat>,
    /// Enabled rules that received zero hits.
    pub zero_hit_rules: Vec<ZeroHitRule>,
    /// Per-event results in deterministic corpus order.
    pub event_results: Vec<SingleEventEval>,
}

/// Classification of how an event changed between baseline and candidate policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Permitted in baseline, blocked in candidate.
    NewlyBlocked,
    /// Blocked in baseline, allowed in candidate.
    NewlyAllowed,
    /// Same verdict, but decided by a different rule.
    RuleChanged,
    /// Became indeterminate in candidate due to missing facts.
    BecameIndeterminate,
    /// Was indeterminate in baseline and resolved in candidate.
    ResolvedFromIndeterminate,
    /// Any other verdict transition (e.g., `allowed_audit` -> `allowed`).
    OtherTransition,
}

impl ChangeKind {
    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewlyBlocked => "newly_blocked",
            Self::NewlyAllowed => "newly_allowed",
            Self::RuleChanged => "rule_changed",
            Self::BecameIndeterminate => "became_indeterminate",
            Self::ResolvedFromIndeterminate => "resolved_from_indeterminate",
            Self::OtherTransition => "other_transition",
        }
    }
}

/// One changed event between baseline and candidate policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedEventRecord {
    /// Event identifier.
    pub event_id: String,
    /// Change classification.
    pub change_kind: ChangeKind,
    /// Hostname if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Computer group if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// User account or SID if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// File path if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// File SHA-256 if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    /// Publisher CN if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Object type string.
    pub object_type: String,
    /// Execution count represented by this tuple.
    pub execution_count: u64,
    /// Whether the object is unsigned or has an untrusted signature.
    pub unsigned_or_untrusted: bool,
    /// Verdict under baseline policy.
    pub baseline_verdict: SimVerdict,
    /// Deciding rule under baseline policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_rule: Option<String>,
    /// Verdict under candidate policy.
    pub candidate_verdict: SimVerdict,
    /// Deciding rule under candidate policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_rule: Option<String>,
    /// Unknown fields involved in an indeterminate verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_fields: Vec<String>,
}

/// Per-group impact breakdown in a baseline-vs-candidate diff.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDiffBreakdown {
    /// Total execution count in this group.
    pub total_executions: u64,
    /// Newly blocked executions in this group.
    pub newly_blocked: u64,
    /// Newly allowed executions in this group.
    pub newly_allowed: u64,
    /// Rule-changed executions in this group.
    pub rule_changed: u64,
    /// Candidate indeterminate executions in this group.
    pub indeterminate: u64,
    /// Distinct hosts in this group with newly blocked events.
    pub newly_blocked_hosts: u64,
}

/// Complete report for a baseline-vs-candidate impact diff simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSimulationReport {
    /// Baseline policy display name.
    pub baseline_policy_name: String,
    /// Baseline policy revision.
    pub baseline_revision: u64,
    /// Candidate policy display name.
    pub candidate_policy_name: String,
    /// Candidate policy revision.
    pub candidate_revision: u64,
    /// Baseline aggregate counts.
    pub baseline_summary: VerdictCounts,
    /// Candidate aggregate counts.
    pub candidate_summary: VerdictCounts,
    /// Total newly blocked executions.
    pub newly_blocked_executions: u64,
    /// Distinct tuples newly blocked.
    pub newly_blocked_tuples: u64,
    /// Distinct hosts impacted by newly blocked executions.
    pub newly_blocked_hosts: u64,
    /// Total newly allowed executions.
    pub newly_allowed_executions: u64,
    /// Newly allowed executions for unsigned or untrusted-signature files.
    pub newly_allowed_unsigned_executions: u64,
    /// Total executions whose verdict stayed the same while deciding rule changed.
    pub rule_changed_executions: u64,
    /// Per-group impact breakdown.
    pub per_group: BTreeMap<String, GroupDiffBreakdown>,
    /// Top-N newly blocked files with host counts and sample paths.
    pub top_newly_blocked: Vec<FileImpactEntry>,
    /// Per-rule hit counts for the candidate policy.
    pub per_rule_hits: BTreeMap<String, RuleHitStat>,
    /// Enabled rules in the candidate policy that received zero hits.
    pub zero_hit_rules: Vec<ZeroHitRule>,
    /// Deterministic list of all changed events.
    pub changed_events: Vec<ChangedEventRecord>,
}

struct RuleCatalog {
    meta: BTreeMap<RuleId, (Option<String>, String, String, String)>,
}

impl RuleCatalog {
    fn from_policy(policy: &ValidatedPolicy) -> Self {
        let mut meta = BTreeMap::new();
        let doc = policy.document();
        for set in &doc.rule_sets {
            if !doc.policy.rule_sets.contains(&set.id) {
                continue;
            }
            for rule in &set.rules {
                if !rule.enabled {
                    continue;
                }
                let action = serde_json::to_string(&rule.action.kind())
                    .map_or_else(|_| String::new(), |s| s.trim_matches('"').to_owned());
                meta.insert(
                    rule.id,
                    (
                        rule.display_id.clone(),
                        rule.name.clone(),
                        set.name.clone(),
                        action,
                    ),
                );
            }
        }
        Self { meta }
    }

    fn init_hits(&self) -> BTreeMap<String, RuleHitStat> {
        self.meta
            .iter()
            .map(|(id, (display_id, rule_name, rule_set_name, action))| {
                let key = id.to_string();
                (
                    key.clone(),
                    RuleHitStat {
                        rule_id: key,
                        display_id: display_id.clone(),
                        rule_name: rule_name.clone(),
                        rule_set_name: rule_set_name.clone(),
                        action: action.clone(),
                        tuple_hits: 0,
                        execution_hits: 0,
                    },
                )
            })
            .collect()
    }

    fn zero_hits(&self, hits: &BTreeMap<String, RuleHitStat>) -> Vec<ZeroHitRule> {
        self.meta
            .iter()
            .filter_map(|(id, (display_id, rule_name, rule_set_name, action))| {
                let key = id.to_string();
                let count = hits.get(&key).map_or(0, |h| h.tuple_hits);
                (count == 0).then(|| ZeroHitRule {
                    rule_id: key,
                    display_id: display_id.clone(),
                    rule_name: rule_name.clone(),
                    rule_set_name: rule_set_name.clone(),
                    action: action.clone(),
                })
            })
            .collect()
    }
}

struct CompiledSim<'p> {
    policy: &'p ValidatedPolicy,
    library: &'p dyn ScopeLibrary,
    evaluator: Evaluator<'p>,
    tracer: Tracer<'p>,
    catalog: RuleCatalog,
}

impl<'p> CompiledSim<'p> {
    fn new(
        policy: &'p ValidatedPolicy,
        library: &'p dyn ScopeLibrary,
    ) -> Result<Self, SimulateError> {
        let evaluator = Evaluator::with_library(policy, library)?;
        let tracer = Tracer::with_library(policy, library)?;
        let catalog = RuleCatalog::from_policy(policy);
        Ok(Self {
            policy,
            library,
            evaluator,
            tracer,
            catalog,
        })
    }

    fn eval_event(
        &self,
        event: &CorpusEvent,
        mode_override: Option<Mode>,
    ) -> Result<(SingleEventEval, Option<RuleId>), SimulateError> {
        let mode = mode_override.unwrap_or(self.policy.document().policy.mode);
        let built = event.to_eval_input(mode);
        let subject = Subject {
            object_type: built.object_type,
            facts: &built.facts,
            variables: &built.variables,
            context: &built.context,
        };
        let trace_id = deterministic_trace_id(&event.event_id);

        let (decision, explicit_known) = if let Some(clock) = built.rule_clock {
            let timed = Evaluator::with_library(self.policy, self.library)?.at(clock);
            (
                timed.evaluate_in(&subject, &built.device_state, trace_id),
                timed.explicit_matches_known(&subject),
            )
        } else {
            (
                self.evaluator
                    .evaluate_in(&subject, &built.device_state, trace_id),
                self.evaluator.explicit_matches_known(&subject),
            )
        };

        let raw_outcome = decision
            .as_ref()
            .map_or("not_evaluated", |d| outcome_name(d.outcome()))
            .to_owned();
        let matched = decision.as_ref().and_then(Decision::matched_rule);
        let matched_uuid = matched.map(|r| r.rule_id);
        let rule_id = matched.map(|r| {
            r.display_id
                .map_or_else(|| r.rule_id.to_string(), |d| d.to_string())
        });
        let rule_name = matched
            .and_then(|r| self.catalog.meta.get(&r.rule_id))
            .map(|(_, n, _, _)| n.clone());
        let reason_code = decision.as_ref().map(reason_code_name);

        let mandatory_block = decision.as_ref().is_some_and(|d| {
            d.outcome() == Outcome::Blocked && d.reason_code() == ReasonCode::MandatoryDeny
        });

        let mut unknown_fields: BTreeSet<String> = BTreeSet::new();
        let verdict = if decision.is_none() {
            SimVerdict::NotEvaluated
        } else if !explicit_known && !mandatory_block {
            // Collect the exact unknown fields from a standard trace.
            let trace = self.tracer.trace(
                &subject,
                &ObjectExtras::default(),
                &built.device_state,
                trace_id,
                &TraceOptions::at(TraceLevel::Standard),
            );
            for uf in &trace.unknown_facts {
                if let Ok(name) = serde_json::to_string(&uf.field) {
                    unknown_fields.insert(name.trim_matches('"').to_owned());
                }
            }
            for mf in &event.missing_fields {
                unknown_fields.insert(mf.clone());
            }
            SimVerdict::Indeterminate
        } else {
            verdict_from_outcome(
                decision
                    .as_ref()
                    .map_or(Outcome::Blocked, Decision::outcome),
            )
        };

        let eval = SingleEventEval {
            event_id: event.event_id.clone(),
            verdict,
            raw_outcome,
            rule_id,
            rule_name,
            reason_code,
            unknown_fields: unknown_fields.into_iter().collect(),
            execution_count: event.execution_count,
        };
        Ok((eval, matched_uuid))
    }
}

#[derive(Default)]
struct FileImpactAcc {
    sha256: Option<String>,
    publisher: Option<String>,
    hosts: BTreeSet<String>,
    execution_count: u64,
    sample_paths: BTreeSet<String>,
    baseline_rule: Option<String>,
    candidate_rule: Option<String>,
}

impl FileImpactAcc {
    fn record(
        &mut self,
        event: &CorpusEvent,
        baseline_rule: Option<&str>,
        candidate_rule: Option<&str>,
        max_paths: usize,
    ) {
        if self.sha256.is_none() {
            self.sha256 = event.file_sha256.as_str().map(str::to_owned);
        }
        if self.publisher.is_none() {
            self.publisher = event.publisher.as_str().map(str::to_owned);
        }
        if let Some(h) = event.host.as_str() {
            self.hosts.insert(h.to_ascii_lowercase());
        }
        self.execution_count = self.execution_count.saturating_add(event.execution_count);
        if self.sample_paths.len() < max_paths
            && let Some(p) = event.file_path.as_str()
        {
            self.sample_paths.insert(p.to_owned());
        }
        if self.baseline_rule.is_none() {
            self.baseline_rule = baseline_rule.map(str::to_owned);
        }
        if self.candidate_rule.is_none() {
            self.candidate_rule = candidate_rule.map(str::to_owned);
        }
    }

    fn into_entry(self, file_key: String) -> FileImpactEntry {
        FileImpactEntry {
            file_key,
            sha256: self.sha256,
            publisher: self.publisher,
            host_count: u64::try_from(self.hosts.len()).unwrap_or(u64::MAX),
            execution_count: self.execution_count,
            sample_paths: self.sample_paths.into_iter().collect(),
            baseline_rule: self.baseline_rule,
            candidate_rule: self.candidate_rule,
        }
    }
}

fn finalize_top_files(acc: BTreeMap<String, FileImpactAcc>, top_n: usize) -> Vec<FileImpactEntry> {
    let mut entries: Vec<FileImpactEntry> = acc.into_iter().map(|(k, v)| v.into_entry(k)).collect();
    entries.sort_by(|a, b| {
        b.host_count
            .cmp(&a.host_count)
            .then_with(|| b.execution_count.cmp(&a.execution_count))
            .then_with(|| a.file_key.cmp(&b.file_key))
    });
    entries.truncate(top_n);
    entries
}

/// Replays `corpus` against a single validated policy deterministically.
///
/// # Errors
///
/// Returns [`SimulateError`] if the policy fails to compile.
pub fn simulate_single(
    policy: &ValidatedPolicy,
    corpus: &[CorpusEvent],
    options: &SimulationOptions,
) -> Result<SingleSimulationReport, SimulateError> {
    simulate_single_with_library(policy, &NoLibrary, corpus, options)
}

/// Replays `corpus` against a single validated policy with an explicit [`ScopeLibrary`].
///
/// # Errors
///
/// Returns [`SimulateError`] if the policy fails to compile.
pub fn simulate_single_with_library(
    policy: &ValidatedPolicy,
    library: &dyn ScopeLibrary,
    corpus: &[CorpusEvent],
    options: &SimulationOptions,
) -> Result<SingleSimulationReport, SimulateError> {
    let sim = CompiledSim::new(policy, library)?;
    let mut summary = VerdictCounts::default();
    let mut per_group: BTreeMap<String, VerdictCounts> = BTreeMap::new();
    let mut per_rule_hits = sim.catalog.init_hits();
    let mut blocked_files: BTreeMap<String, FileImpactAcc> = BTreeMap::new();
    let mut event_results = Vec::with_capacity(corpus.len());

    for ev in corpus {
        let (res, matched_uuid) = sim.eval_event(ev, options.mode_override)?;
        summary.record(res.verdict, ev.execution_count);

        let group_key = ev
            .group
            .as_deref()
            .filter(|g| !g.is_empty())
            .unwrap_or("<unassigned>")
            .to_owned();
        per_group
            .entry(group_key)
            .or_default()
            .record(res.verdict, ev.execution_count);

        if let Some(uid) = matched_uuid
            && let Some(stat) = per_rule_hits.get_mut(&uid.to_string())
        {
            stat.tuple_hits = stat.tuple_hits.saturating_add(1);
            stat.execution_hits = stat.execution_hits.saturating_add(ev.execution_count);
        }

        if res.verdict.is_blocked() {
            blocked_files
                .entry(ev.file_identity_key())
                .or_default()
                .record(ev, None, res.rule_id.as_deref(), options.max_sample_paths);
        }

        event_results.push(res);
    }

    let zero_hit_rules = sim.catalog.zero_hits(&per_rule_hits);
    let top_blocked_files = finalize_top_files(blocked_files, options.top_n);
    let p = &policy.document().policy;

    Ok(SingleSimulationReport {
        policy_name: p.name.clone(),
        policy_revision: p.revision,
        summary,
        per_group,
        top_blocked_files,
        per_rule_hits,
        zero_hit_rules,
        event_results,
    })
}

/// Compares `baseline` vs `candidate` policies across `corpus` deterministically.
///
/// # Errors
///
/// Returns [`SimulateError`] if either policy fails to compile.
pub fn simulate_diff(
    baseline: &ValidatedPolicy,
    candidate: &ValidatedPolicy,
    corpus: &[CorpusEvent],
    options: &SimulationOptions,
) -> Result<DiffSimulationReport, SimulateError> {
    simulate_diff_with_libraries(baseline, &NoLibrary, candidate, &NoLibrary, corpus, options)
}

/// Compares `baseline` vs `candidate` policies with explicit scope libraries.
///
/// # Errors
///
/// Returns [`SimulateError`] if either policy fails to compile.
pub fn simulate_diff_with_libraries(
    baseline: &ValidatedPolicy,
    baseline_lib: &dyn ScopeLibrary,
    candidate: &ValidatedPolicy,
    candidate_lib: &dyn ScopeLibrary,
    corpus: &[CorpusEvent],
    options: &SimulationOptions,
) -> Result<DiffSimulationReport, SimulateError> {
    let base_sim = CompiledSim::new(baseline, baseline_lib)?;
    let cand_sim = CompiledSim::new(candidate, candidate_lib)?;

    let mut baseline_summary = VerdictCounts::default();
    let mut candidate_summary = VerdictCounts::default();
    let mut newly_blocked_executions = 0u64;
    let mut newly_blocked_tuples = 0u64;
    let mut newly_blocked_hosts_set: BTreeSet<String> = BTreeSet::new();
    let mut newly_allowed_executions = 0u64;
    let mut newly_allowed_unsigned_executions = 0u64;
    let mut rule_changed_executions = 0u64;

    let mut per_group: BTreeMap<String, GroupDiffBreakdown> = BTreeMap::new();
    let mut per_group_nb_hosts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut newly_blocked_files: BTreeMap<String, FileImpactAcc> = BTreeMap::new();
    let mut per_rule_hits = cand_sim.catalog.init_hits();
    let mut changed_events = Vec::new();

    for ev in corpus {
        let (base_res, _) = base_sim.eval_event(ev, options.mode_override)?;
        let (cand_res, cand_uuid) = cand_sim.eval_event(ev, options.mode_override)?;

        baseline_summary.record(base_res.verdict, ev.execution_count);
        candidate_summary.record(cand_res.verdict, ev.execution_count);

        if let Some(uid) = cand_uuid
            && let Some(stat) = per_rule_hits.get_mut(&uid.to_string())
        {
            stat.tuple_hits = stat.tuple_hits.saturating_add(1);
            stat.execution_hits = stat.execution_hits.saturating_add(ev.execution_count);
        }

        let group_key = ev
            .group
            .as_deref()
            .filter(|g| !g.is_empty())
            .unwrap_or("<unassigned>")
            .to_owned();
        let grp = per_group.entry(group_key.clone()).or_default();
        grp.total_executions = grp.total_executions.saturating_add(ev.execution_count);
        if cand_res.verdict == SimVerdict::Indeterminate {
            grp.indeterminate = grp.indeterminate.saturating_add(ev.execution_count);
        }

        let change_kind = classify_change(&base_res, &cand_res);
        if let Some(kind) = change_kind {
            let unsigned_or_untrusted = ev.is_unsigned_or_untrusted();
            match kind {
                ChangeKind::NewlyBlocked => {
                    newly_blocked_executions =
                        newly_blocked_executions.saturating_add(ev.execution_count);
                    newly_blocked_tuples = newly_blocked_tuples.saturating_add(1);
                    grp.newly_blocked = grp.newly_blocked.saturating_add(ev.execution_count);
                    if let Some(h) = ev.host.as_str() {
                        let lower = h.to_ascii_lowercase();
                        newly_blocked_hosts_set.insert(lower.clone());
                        per_group_nb_hosts
                            .entry(group_key.clone())
                            .or_default()
                            .insert(lower);
                    }
                    newly_blocked_files
                        .entry(ev.file_identity_key())
                        .or_default()
                        .record(
                            ev,
                            base_res.rule_id.as_deref(),
                            cand_res.rule_id.as_deref(),
                            options.max_sample_paths,
                        );
                }
                ChangeKind::NewlyAllowed => {
                    newly_allowed_executions =
                        newly_allowed_executions.saturating_add(ev.execution_count);
                    grp.newly_allowed = grp.newly_allowed.saturating_add(ev.execution_count);
                    if unsigned_or_untrusted {
                        newly_allowed_unsigned_executions =
                            newly_allowed_unsigned_executions.saturating_add(ev.execution_count);
                    }
                }
                ChangeKind::RuleChanged => {
                    rule_changed_executions =
                        rule_changed_executions.saturating_add(ev.execution_count);
                    grp.rule_changed = grp.rule_changed.saturating_add(ev.execution_count);
                }
                ChangeKind::BecameIndeterminate
                | ChangeKind::ResolvedFromIndeterminate
                | ChangeKind::OtherTransition => {}
            }

            let mut unknown_fields = cand_res.unknown_fields.clone();
            if unknown_fields.is_empty() {
                unknown_fields = base_res.unknown_fields.clone();
            }
            let object_type = serde_json::to_string(&ev.object_type)
                .map_or_else(|_| String::new(), |s| s.trim_matches('"').to_owned());

            changed_events.push(ChangedEventRecord {
                event_id: ev.event_id.clone(),
                change_kind: kind,
                host: ev.host.as_str().map(str::to_owned),
                group: ev.group.clone(),
                user: ev
                    .user
                    .as_str()
                    .or_else(|| ev.user_sid.as_str())
                    .map(str::to_owned),
                file_path: ev.file_path.as_str().map(str::to_owned),
                file_sha256: ev.file_sha256.as_str().map(str::to_owned),
                publisher: ev.publisher.as_str().map(str::to_owned),
                object_type,
                execution_count: ev.execution_count,
                unsigned_or_untrusted,
                baseline_verdict: base_res.verdict,
                baseline_rule: base_res.rule_id,
                candidate_verdict: cand_res.verdict,
                candidate_rule: cand_res.rule_id,
                unknown_fields,
            });
        }
    }

    for (group_key, hosts) in per_group_nb_hosts {
        per_group.entry(group_key).or_default().newly_blocked_hosts =
            u64::try_from(hosts.len()).unwrap_or(u64::MAX);
    }

    let zero_hit_rules = cand_sim.catalog.zero_hits(&per_rule_hits);
    let top_newly_blocked = finalize_top_files(newly_blocked_files, options.top_n);
    let bp = &baseline.document().policy;
    let cp = &candidate.document().policy;

    Ok(DiffSimulationReport {
        baseline_policy_name: bp.name.clone(),
        baseline_revision: bp.revision,
        candidate_policy_name: cp.name.clone(),
        candidate_revision: cp.revision,
        baseline_summary,
        candidate_summary,
        newly_blocked_executions,
        newly_blocked_tuples,
        newly_blocked_hosts: u64::try_from(newly_blocked_hosts_set.len()).unwrap_or(u64::MAX),
        newly_allowed_executions,
        newly_allowed_unsigned_executions,
        rule_changed_executions,
        per_group,
        top_newly_blocked,
        per_rule_hits,
        zero_hit_rules,
        changed_events,
    })
}

fn classify_change(base: &SingleEventEval, cand: &SingleEventEval) -> Option<ChangeKind> {
    if base.verdict == cand.verdict {
        return (base.rule_id != cand.rule_id).then_some(ChangeKind::RuleChanged);
    }
    if base.verdict.permits_execution() && cand.verdict.is_blocked() {
        return Some(ChangeKind::NewlyBlocked);
    }
    if base.verdict.is_blocked() && cand.verdict.is_allowed() {
        return Some(ChangeKind::NewlyAllowed);
    }
    if cand.verdict == SimVerdict::Indeterminate {
        return Some(ChangeKind::BecameIndeterminate);
    }
    if base.verdict == SimVerdict::Indeterminate {
        return Some(ChangeKind::ResolvedFromIndeterminate);
    }
    Some(ChangeKind::OtherTransition)
}

/// Evaluates CI impact thresholds against a [`DiffSimulationReport`].
///
/// Returns `exit_code == 14` ([`EXIT_THRESHOLD_EXCEEDED`]) when any configured
/// threshold is breached, or `0` ([`EXIT_OK`]) when all pass.
#[must_use]
pub fn evaluate_thresholds(
    report: &DiffSimulationReport,
    thresholds: &SimulationThresholds,
) -> ThresholdEvaluation {
    let mut violations = Vec::new();
    if let Some(limit) = thresholds.max_newly_blocked
        && report.newly_blocked_executions > limit
    {
        violations.push(ThresholdViolation {
            threshold: "max_newly_blocked".to_owned(),
            limit,
            actual: report.newly_blocked_executions,
            message: format!(
                "newly blocked executions ({}) exceeds --max-newly-blocked ({limit})",
                report.newly_blocked_executions
            ),
        });
    }
    if let Some(limit) = thresholds.max_newly_blocked_hosts
        && report.newly_blocked_hosts > limit
    {
        violations.push(ThresholdViolation {
            threshold: "max_newly_blocked_hosts".to_owned(),
            limit,
            actual: report.newly_blocked_hosts,
            message: format!(
                "newly blocked hosts ({}) exceeds --max-newly-blocked-hosts ({limit})",
                report.newly_blocked_hosts
            ),
        });
    }
    if thresholds.fail_on_newly_allowed_unsigned && report.newly_allowed_unsigned_executions > 0 {
        violations.push(ThresholdViolation {
            threshold: "fail_on_newly_allowed_unsigned".to_owned(),
            limit: 0,
            actual: report.newly_allowed_unsigned_executions,
            message: format!(
                "{} newly allowed execution(s) for unsigned/untrusted files (--fail-on-newly-allowed-unsigned)",
                report.newly_allowed_unsigned_executions
            ),
        });
    }
    let passed = violations.is_empty();
    ThresholdEvaluation {
        passed,
        exit_code: if passed {
            EXIT_OK
        } else {
            EXIT_THRESHOLD_EXCEEDED
        },
        violations,
    }
}
