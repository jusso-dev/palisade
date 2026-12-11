//! E17 "Developer workstations" assessor evidence pack section generator (#172).
//!
//! Produces a deterministic JSON evidence section summarising:
//! - developer-profile device and user counts
//! - active exceptions grouped by category with risk before and after
//! - expired or overdue reviews
//! - developer-mode session statistics (count and average duration)
//! - allow events granted by developer allowances (with bounded samples)
//! - explicit ISM-1544 recommended-blocklist conflict exceptions
//! - unmanaged execution environments (subsystems and VMs)
//! - signing-pipeline coverage (% of internal products trusted by publisher
//!   rules vs hash or path)
//! - Essential Eight per-device outcome labels (`Effective`, `Effective with
//!   documented exceptions`, `Alternate control`, `Ineffective`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::devrisk::{
    DevExceptionCategory, DevExceptionStatus, DeveloperException, DeviceE8Outcome,
    DeviceOutcomeReport, ExceptionScope, RiskBand, RiskScore, evaluate_device_outcome,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::mgmt::MgmtState;
use crate::mgmt::groups::EnforcementMode;

use super::store::{
    DevModeSessionRecord, ExceptionUsageHit, InternalProductTrustMethod,
    InternalProductTrustRecord, UnmanagedEnvironmentRecord,
};

/// Schema identifier of the E17 "Developer workstations" evidence section.
pub const DEV_EVIDENCE_SCHEMA: &str = "palisade.e17.developer-workstations.v1";

/// Default maximum allow-event samples embedded in the evidence section.
pub const DEFAULT_MAX_ALLOW_SAMPLES: usize = 25;

/// Snapshot of one developer-profile workstation used to evaluate E17 evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevDeviceSnapshot {
    /// Managed device identifier.
    pub device_id: String,
    /// Hostname.
    pub hostname: String,
    /// Computer group IDs or names assigned to the device.
    #[serde(default)]
    pub device_groups: Vec<String>,
    /// Whether the device's base application control policy is in enforce mode.
    pub base_enforcing: bool,
    /// Developer users assigned to this workstation.
    #[serde(default)]
    pub assigned_users: Vec<String>,
}

/// Complete deterministic input snapshot for [`generate_developer_workstations_evidence`].
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevEvidenceInput {
    /// Tenant identifier.
    pub tenant_id: String,
    /// Reporting period start (Unix seconds).
    pub period_from: i64,
    /// Reporting period end (Unix seconds).
    pub period_to: i64,
    /// Evaluation instant `as_of` (Unix seconds).
    pub as_of: i64,
    /// Developer-profile devices in scope.
    #[serde(default)]
    pub dev_devices: Vec<DevDeviceSnapshot>,
    /// All developer exception records in the tenant.
    #[serde(default)]
    pub exceptions: Vec<DeveloperException>,
    /// Developer-mode sessions observed during the period.
    #[serde(default)]
    pub dev_mode_sessions: Vec<DevModeSessionRecord>,
    /// Allow events triggered by developer exceptions during the period.
    #[serde(default)]
    pub allow_events: Vec<ExceptionUsageHit>,
    /// Observed unmanaged execution environments (subsystems, local VMs).
    #[serde(default)]
    pub unmanaged_environments: Vec<UnmanagedEnvironmentRecord>,
    /// Internal product trust inventory for signing-pipeline coverage.
    #[serde(default)]
    pub internal_products: Vec<InternalProductTrustRecord>,
    /// Maximum allow-event samples included in the evidence output.
    #[serde(default = "default_max_allow_samples")]
    pub max_allow_samples: usize,
}

const fn default_max_allow_samples() -> usize {
    DEFAULT_MAX_ALLOW_SAMPLES
}

/// Summary of one active developer exception with risk ratings before and after.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActiveExceptionSummary {
    /// Exception ID.
    pub id: String,
    /// Exception title.
    pub title: String,
    /// Target scope.
    pub scope: ExceptionScope,
    /// Unmitigated risk score.
    pub risk_before: RiskScore,
    /// Unmitigated risk band.
    pub risk_before_band: RiskBand,
    /// Residual risk score with compensating controls.
    pub risk_after: RiskScore,
    /// Residual risk band.
    pub risk_after_band: RiskBand,
    /// Approving authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Authority who accepted residual risk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_risk_accepted_by: Option<String>,
    /// Mandatory next-review timestamp (Unix seconds).
    pub review_by: i64,
}

/// Active developer exceptions grouped under one [`DevExceptionCategory`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CategoryExceptionSummary {
    /// Exception category.
    pub category: DevExceptionCategory,
    /// Number of active exceptions in this category.
    pub count: usize,
    /// Active exception entries in deterministic ID order.
    pub exceptions: Vec<ActiveExceptionSummary>,
}

/// Expired or overdue developer exception requiring governance remediation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverdueExceptionRecord {
    /// Exception ID.
    pub id: String,
    /// Exception title.
    pub title: String,
    /// Category.
    pub category: DevExceptionCategory,
    /// Owner responsible for remediation.
    pub owner: String,
    /// Stored status (`active` if overdue at `as_of`, or `expired`).
    pub status: DevExceptionStatus,
    /// Missed review deadline (Unix seconds).
    pub review_by: i64,
    /// Whole days past `review_by`.
    pub days_overdue: i64,
}

/// Aggregated developer-mode session metrics for the reporting period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevModeSessionStats {
    /// Total sessions started within `[period_from, period_to]`.
    pub count: u64,
    /// Cumulative duration in seconds.
    pub total_duration_secs: u64,
    /// Mean duration in seconds (`0` when `count == 0`).
    pub average_duration_secs: u64,
    /// Distinct developer workstations using developer mode in the period.
    pub distinct_devices: u64,
    /// Distinct developer users opening sessions in the period.
    pub distinct_users: u64,
}

/// Sampled allow event granted by a developer allowance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevAllowEventSample {
    /// Exception ID that granted execution.
    pub exception_id: String,
    /// Exception category, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<DevExceptionCategory>,
    /// Device ID.
    pub device_id: String,
    /// User ID.
    pub user_id: String,
    /// Allowed file path.
    pub file_path: String,
    /// Event timestamp (Unix seconds).
    pub occurred_at: i64,
}

/// Summary of allow events granted under developer allowances in the period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevAllowEventSummary {
    /// Total developer-allowance allow events in `[period_from, period_to]`.
    pub total_count: u64,
    /// Counts grouped by exception category name (`"unknown"` if unresolved).
    pub by_category: BTreeMap<String, u64>,
    /// Deterministic bounded sample of allow events (newest first).
    pub samples: Vec<DevAllowEventSample>,
}

/// Explicit ISM-1544 recommended-blocklist conflict entry for assessors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlocklistConflictRecord {
    /// Exception ID.
    pub exception_id: String,
    /// Title describing the conflicting tool.
    pub title: String,
    /// Target scope.
    pub scope: ExceptionScope,
    /// Unmitigated risk score.
    pub risk_before: RiskScore,
    /// Residual risk score.
    pub risk_after: RiskScore,
    /// Current status.
    pub status: DevExceptionStatus,
    /// Review deadline.
    pub review_by: i64,
    /// Compensating control descriptions.
    pub compensating_controls: Vec<String>,
    /// ISM-1544 outcome (`Alternate control` when active, `Ineffective` when expired).
    pub ism_1544_outcome: DeviceE8Outcome,
}

/// Signing-pipeline adoption metrics (% of internal products trusted by
/// publisher rules vs hash or path).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SigningPipelineCoverage {
    /// Total internal engineering products tracked.
    pub total_internal_products: usize,
    /// Products trusted via Authenticode publisher rules.
    pub trusted_by_publisher: usize,
    /// Products trusted via file hash rules.
    pub trusted_by_hash: usize,
    /// Products trusted via path / dev-folder allowances.
    pub trusted_by_path: usize,
    /// Percentage trusted by publisher rules (`0.0..=100.0`, rounded to 2 d.p.).
    pub publisher_coverage_pct: f64,
}

/// Rollup of Essential Eight device outcome labels across developer workstations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutcomeCounts {
    /// Devices labelled `Effective`.
    pub effective: usize,
    /// Devices labelled `Effective with documented exceptions`.
    pub effective_with_documented_exceptions: usize,
    /// Devices labelled `Alternate control` (ISM-1544 blocklist conflict).
    pub alternate_control: usize,
    /// Devices labelled `Ineffective` (expired exception or non-enforcing).
    pub ineffective: usize,
}

/// Complete E17 "Developer workstations" evidence pack section (#172).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeveloperWorkstationsEvidence {
    /// Schema tag ([`DEV_EVIDENCE_SCHEMA`]).
    pub schema: String,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Reporting period start (Unix seconds).
    pub period_from: i64,
    /// Reporting period end (Unix seconds).
    pub period_to: i64,
    /// Evaluation instant `as_of` (Unix seconds).
    pub as_of: i64,
    /// Count of developer-profile workstations.
    pub dev_profile_device_count: usize,
    /// Count of distinct developer users across workstations and active scopes.
    pub dev_profile_user_count: usize,
    /// Active exceptions grouped by category with risk before and after.
    pub active_exceptions_by_category: BTreeMap<String, CategoryExceptionSummary>,
    /// Expired or overdue developer exception reviews.
    pub expired_or_overdue_reviews: Vec<OverdueExceptionRecord>,
    /// Developer-mode session count and average duration.
    pub dev_mode_sessions: DevModeSessionStats,
    /// Developer-allowance allow events and bounded samples.
    pub dev_allow_events: DevAllowEventSummary,
    /// Explicit list of ISM-1544 recommended-blocklist conflict exceptions.
    pub blocklist_conflicts: Vec<BlocklistConflictRecord>,
    /// Observed unmanaged execution environments (subsystems, local VMs).
    pub unmanaged_environments: Vec<UnmanagedEnvironmentRecord>,
    /// Signing pipeline coverage (% trusted by publisher vs hash or path).
    pub signing_pipeline_coverage: SigningPipelineCoverage,
    /// Per-device Essential Eight outcome labels.
    pub device_outcomes: Vec<DeviceOutcomeReport>,
    /// Counts by E8 outcome label.
    pub outcome_counts: OutcomeCounts,
    /// Overall E8 section outcome label.
    pub section_outcome: DeviceE8Outcome,
    /// Human-readable E8-APG label of `section_outcome`.
    pub section_outcome_label: String,
    /// Essential Eight and ISM controls supported by this evidence section.
    pub ism_controls: Vec<String>,
}

/// Builds a [`DevEvidenceInput`] snapshot from live [`MgmtState`] stores.
#[must_use]
pub fn snapshot_from_state(
    state: &MgmtState,
    tenant_id: &str,
    period_from: i64,
    period_to: i64,
    as_of: i64,
) -> DevEvidenceInput {
    let exceptions = state
        .dev_exceptions
        .store
        .list_exceptions(tenant_id, None, None);

    let scoped_device_ids: BTreeSet<&str> = exceptions
        .iter()
        .flat_map(|e| e.scope.devices.iter().map(String::as_str))
        .collect();
    let scoped_groups: BTreeSet<&str> = exceptions
        .iter()
        .flat_map(|e| e.scope.device_groups.iter().map(String::as_str))
        .collect();

    let mut dev_devices = Vec::new();
    for computer in state.groups.list_computers(tenant_id) {
        let mut groups = vec![computer.primary_group_id.clone()];
        groups.extend(computer.additional_group_ids.iter().cloned());
        let is_dev_tagged = computer.tags.iter().any(|t| {
            matches!(
                t.to_ascii_lowercase().as_str(),
                "developer" | "dev-profile" | "dev_profile" | "dev-workstation"
            )
        });
        let is_in_scope = scoped_device_ids.contains(computer.id.as_str())
            || groups.iter().any(|g| scoped_groups.contains(g.as_str()));
        if is_dev_tagged || is_in_scope {
            dev_devices.push(DevDeviceSnapshot {
                device_id: computer.id,
                hostname: computer.hostname,
                device_groups: groups,
                base_enforcing: computer.mode == EnforcementMode::Enforce,
                assigned_users: Vec::new(),
            });
        }
    }

    DevEvidenceInput {
        tenant_id: tenant_id.to_owned(),
        period_from,
        period_to,
        as_of,
        dev_devices,
        exceptions,
        dev_mode_sessions: state.dev_exceptions.store.list_dev_mode_sessions(tenant_id),
        allow_events: state.dev_exceptions.store.list_usage_hits(tenant_id),
        unmanaged_environments: state
            .dev_exceptions
            .store
            .list_unmanaged_environments(tenant_id),
        internal_products: state.dev_exceptions.store.list_internal_products(tenant_id),
        max_allow_samples: DEFAULT_MAX_ALLOW_SAMPLES,
    }
}

/// Generates the deterministic E17 "Developer workstations" evidence section
/// from `input` (#172).
#[must_use]
pub fn generate_developer_workstations_evidence(
    input: &DevEvidenceInput,
) -> DeveloperWorkstationsEvidence {
    let mut exceptions = input.exceptions.clone();
    exceptions.sort_by(|a, b| a.id.cmp(&b.id));

    let exc_category_by_id: BTreeMap<&str, DevExceptionCategory> = exceptions
        .iter()
        .map(|e| (e.id.as_str(), e.category))
        .collect();

    // Distinct developer users across workstations, active scopes, and sessions.
    let mut distinct_users: BTreeSet<&str> = BTreeSet::new();
    for dev in &input.dev_devices {
        for u in &dev.assigned_users {
            if !u.trim().is_empty() {
                distinct_users.insert(u.as_str());
            }
        }
    }
    for exc in &exceptions {
        if exc.is_active_at(input.as_of) {
            for u in &exc.scope.users {
                if !u.trim().is_empty() {
                    distinct_users.insert(u.as_str());
                }
            }
        }
    }

    // Active exceptions grouped by category + overdue/expired + blocklist conflicts.
    let mut active_by_cat: BTreeMap<String, CategoryExceptionSummary> = BTreeMap::new();
    let mut overdue = Vec::new();
    let mut blocklist_conflicts = Vec::new();

    for exc in &exceptions {
        if exc.is_active_at(input.as_of) {
            let entry = active_by_cat
                .entry(exc.category.as_str().to_owned())
                .or_insert_with(|| CategoryExceptionSummary {
                    category: exc.category,
                    count: 0,
                    exceptions: Vec::new(),
                });
            entry.count += 1;
            entry.exceptions.push(ActiveExceptionSummary {
                id: exc.id.clone(),
                title: exc.title.clone(),
                scope: exc.scope.clone(),
                risk_before: exc.risk_before,
                risk_before_band: exc.risk_before.band(),
                risk_after: exc.risk_after,
                risk_after_band: exc.risk_after.band(),
                approved_by: exc.approved_by.clone(),
                residual_risk_accepted_by: exc.residual_risk_accepted_by.clone(),
                review_by: exc.review_by,
            });
        } else if exc.is_expired_at(input.as_of) {
            let overdue_secs = input.as_of.saturating_sub(exc.review_by).max(0);
            overdue.push(OverdueExceptionRecord {
                id: exc.id.clone(),
                title: exc.title.clone(),
                category: exc.category,
                owner: exc.owner.clone(),
                status: exc.status,
                review_by: exc.review_by,
                days_overdue: overdue_secs / palisade_policy::devrisk::SECS_PER_DAY,
            });
        }

        if exc.category == DevExceptionCategory::BlocklistConflict
            && (exc.is_active_at(input.as_of) || exc.is_expired_at(input.as_of))
        {
            let ism_1544_outcome = if exc.is_active_at(input.as_of) {
                DeviceE8Outcome::AlternateControl
            } else {
                DeviceE8Outcome::Ineffective
            };
            blocklist_conflicts.push(BlocklistConflictRecord {
                exception_id: exc.id.clone(),
                title: exc.title.clone(),
                scope: exc.scope.clone(),
                risk_before: exc.risk_before,
                risk_after: exc.risk_after,
                status: exc.status,
                review_by: exc.review_by,
                compensating_controls: exc
                    .compensating_controls
                    .iter()
                    .map(|c| c.description.clone())
                    .collect(),
                ism_1544_outcome,
            });
        }
    }

    // Developer-mode sessions within reporting period.
    let mut sess_count = 0u64;
    let mut sess_total_dur = 0u64;
    let mut sess_devices = BTreeSet::new();
    let mut sess_users = BTreeSet::new();
    for s in &input.dev_mode_sessions {
        if s.started_at >= input.period_from && s.started_at <= input.period_to {
            sess_count = sess_count.saturating_add(1);
            sess_total_dur = sess_total_dur.saturating_add(s.duration_secs);
            sess_devices.insert(s.device_id.as_str());
            sess_users.insert(s.user_id.as_str());
            distinct_users.insert(s.user_id.as_str());
        }
    }
    let dev_mode_sessions = DevModeSessionStats {
        count: sess_count,
        total_duration_secs: sess_total_dur,
        average_duration_secs: sess_total_dur.checked_div(sess_count).unwrap_or(0),
        distinct_devices: u64::try_from(sess_devices.len()).unwrap_or(u64::MAX),
        distinct_users: u64::try_from(sess_users.len()).unwrap_or(u64::MAX),
    };

    // Developer allow events + bounded samples.
    let mut in_period_hits: Vec<&ExceptionUsageHit> = input
        .allow_events
        .iter()
        .filter(|h| h.occurred_at >= input.period_from && h.occurred_at <= input.period_to)
        .collect();
    in_period_hits.sort_by(|a, b| {
        b.occurred_at
            .cmp(&a.occurred_at)
            .then_with(|| a.exception_id.cmp(&b.exception_id))
            .then_with(|| a.device_id.cmp(&b.device_id))
    });

    let mut allow_by_cat: BTreeMap<String, u64> = BTreeMap::new();
    for hit in &in_period_hits {
        let cat_key = exc_category_by_id
            .get(hit.exception_id.as_str())
            .map_or("unknown", |c| c.as_str())
            .to_owned();
        let entry = allow_by_cat.entry(cat_key).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    let sample_cap = input.max_allow_samples;
    let samples: Vec<DevAllowEventSample> = in_period_hits
        .iter()
        .take(sample_cap)
        .map(|h| DevAllowEventSample {
            exception_id: h.exception_id.clone(),
            category: exc_category_by_id.get(h.exception_id.as_str()).copied(),
            device_id: h.device_id.clone(),
            user_id: h.user_id.clone(),
            file_path: h.file_path.clone(),
            occurred_at: h.occurred_at,
        })
        .collect();

    let dev_allow_events = DevAllowEventSummary {
        total_count: u64::try_from(in_period_hits.len()).unwrap_or(u64::MAX),
        by_category: allow_by_cat,
        samples,
    };

    // Unmanaged execution environments sorted deterministically.
    let mut unmanaged = input.unmanaged_environments.clone();
    unmanaged.sort_by(|a, b| {
        a.device_id
            .cmp(&b.device_id)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Signing pipeline coverage (% of internal products trusted by publisher rules vs hash/path).
    let mut trusted_by_publisher = 0usize;
    let mut trusted_by_hash = 0usize;
    let mut trusted_by_path = 0usize;
    for prod in &input.internal_products {
        match prod.trust_method {
            InternalProductTrustMethod::Publisher => trusted_by_publisher += 1,
            InternalProductTrustMethod::Hash => trusted_by_hash += 1,
            InternalProductTrustMethod::Path => trusted_by_path += 1,
        }
    }
    let total_products = input.internal_products.len();
    let publisher_coverage_pct = if total_products == 0 {
        0.0
    } else {
        let bps = u64::try_from(trusted_by_publisher)
            .unwrap_or(0)
            .saturating_mul(10_000)
            / u64::try_from(total_products).unwrap_or(1);
        let whole = bps / 100;
        let frac = bps % 100;
        format!("{whole}.{frac:02}").parse::<f64>().unwrap_or(0.0)
    };
    let signing_pipeline_coverage = SigningPipelineCoverage {
        total_internal_products: total_products,
        trusted_by_publisher,
        trusted_by_hash,
        trusted_by_path,
        publisher_coverage_pct,
    };

    // Per-device E8 outcome labels.
    let mut dev_devices = input.dev_devices.clone();
    dev_devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let mut device_outcomes = Vec::with_capacity(dev_devices.len());
    let mut outcome_counts = OutcomeCounts::default();
    let mut section_outcome = DeviceE8Outcome::Effective;

    for dev in &dev_devices {
        let report = evaluate_device_outcome(
            &dev.device_id,
            &dev.device_groups,
            dev.base_enforcing,
            &exceptions,
            input.as_of,
        );
        match report.overall_outcome {
            DeviceE8Outcome::Effective => outcome_counts.effective += 1,
            DeviceE8Outcome::EffectiveWithDocumentedExceptions => {
                outcome_counts.effective_with_documented_exceptions += 1;
            }
            DeviceE8Outcome::AlternateControl => outcome_counts.alternate_control += 1,
            DeviceE8Outcome::Ineffective => outcome_counts.ineffective += 1,
        }
        if report.overall_outcome > section_outcome {
            section_outcome = report.overall_outcome;
        }
        device_outcomes.push(report);
    }

    // Even if there are no enrolled dev devices yet, expired exceptions make the section Ineffective.
    if dev_devices.is_empty() && !overdue.is_empty() {
        section_outcome = DeviceE8Outcome::Ineffective;
    }

    DeveloperWorkstationsEvidence {
        schema: DEV_EVIDENCE_SCHEMA.to_owned(),
        tenant_id: input.tenant_id.clone(),
        period_from: input.period_from,
        period_to: input.period_to,
        as_of: input.as_of,
        dev_profile_device_count: dev_devices.len(),
        dev_profile_user_count: distinct_users.len(),
        active_exceptions_by_category: active_by_cat,
        expired_or_overdue_reviews: overdue,
        dev_mode_sessions,
        dev_allow_events,
        blocklist_conflicts,
        unmanaged_environments: unmanaged,
        signing_pipeline_coverage,
        device_outcomes,
        outcome_counts,
        section_outcome,
        section_outcome_label: section_outcome.label().to_owned(),
        ism_controls: vec![
            "E8-APG".to_owned(),
            "ISM-0846".to_owned(),
            "ISM-1392".to_owned(),
            "ISM-1544".to_owned(),
            "ISM-1582".to_owned(),
            "ISM-1746".to_owned(),
        ],
    }
}
