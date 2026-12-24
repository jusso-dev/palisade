//! Staged rollout rings, deploy queue, deterministic canary selection,
//! health & block-delta gates with auto-rollback, and emergency lockdown /
//! restore (#135).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::BTreeMap;
use std::sync::PoisonError;

use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::groups::EnforcementMode;

/// Strategy for rolling out published policy revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RolloutStrategy {
    /// Deploy to all targets immediately.
    Immediate,
    /// Ordered named rings (for example canary -> pilot -> prod).
    Rings {
        /// Ordered ring definitions.
        rings: Vec<RingDefinition>,
    },
    /// Deterministic canary percentages (for example `[1, 10, 50, 100]`).
    CanaryPercent {
        /// Cumulative percentage steps (`1..=100`).
        percentages: Vec<u8>,
        /// Minimum soak time between stages in seconds.
        soak_secs: u32,
    },
}

/// Definition of one rollout ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RingDefinition {
    /// Display name (e.g. `"Ring 0 - Canary"`, `"Ring 1 - Pilot"`, `"Ring 2 - Production"`).
    pub name: String,
    /// Optional target group IDs for this ring.
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// Optional deterministic percentage (`1..=100`) when targeting by percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    /// Minimum soak duration in seconds before advancing.
    pub soak_secs: u32,
    /// Gate configuration for advancing out of this ring.
    #[serde(default)]
    pub gate: RingGateConfig,
}

/// Action taken when a rollout ring fails a health or block-delta gate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GateFailureAction {
    /// Pause deployment for operator review (default).
    #[default]
    Pause,
    /// Automatically roll back affected rings to the previous revision.
    AutoRollback,
    /// Record warning and continue.
    ContinueWithWarning,
}

/// Configurable health & impact gate thresholds for a ring (#135).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RingGateConfig {
    /// Minimum apply success rate in basis points (`9800` = 98.00%).
    pub min_apply_success_bps: u16,
    /// Maximum allowed newly blocked executions per computer per hour (scaled x100; `500` = 5.00).
    pub max_block_delta_x100: u32,
    /// Fail gate if any agent reports crash/service restart health regressions.
    pub fail_on_health_regression: bool,
    /// Require explicit manual approval before advancing.
    pub require_manual_approval: bool,
    /// Explicitly permit advancing a ring with zero online targets when
    /// `metrics.cohort_known_empty` is true.
    #[serde(default)]
    pub allow_empty_cohort: bool,
    /// Action when any gate fails.
    pub on_failure: GateFailureAction,
}

impl Default for RingGateConfig {
    fn default() -> Self {
        Self {
            min_apply_success_bps: 9800,
            max_block_delta_x100: 500,
            fail_on_health_regression: true,
            require_manual_approval: false,
            allow_empty_cohort: false,
            on_failure: GateFailureAction::Pause,
        }
    }
}

/// Observed metrics for an active rollout ring.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RingMetrics {
    /// Total online target computers in this ring.
    pub online_targets: u32,
    /// Computers that successfully applied the revision.
    pub applied_targets: u32,
    /// Computers that reported an apply error.
    pub failed_targets: u32,
    /// Count of agent health regressions (crash/restart/OOM) observed.
    pub health_regressions: u32,
    /// Newly blocked executions per computer per hour (scaled x100).
    pub block_delta_x100: u32,
    /// Seconds elapsed since the ring became active (overwritten on the server
    /// from the ring's `activated_at_secs` during gate evaluation).
    #[serde(default)]
    pub elapsed_soak_secs: u32,
    /// Whether an operator manually approved advancing this ring.
    #[serde(default)]
    pub manual_approved: bool,
    /// Explicit attestation that the ring's target cohort is known to be empty
    /// (as opposed to missing telemetry).
    #[serde(default)]
    pub cohort_known_empty: bool,
}

/// Result of evaluating a ring's gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GateEvaluation {
    /// Whether every configured gate passed.
    pub passed: bool,
    /// Whether the ring is still soaking (not a failure, just waiting).
    pub waiting: bool,
    /// Human-readable failure or wait reasons.
    pub reasons: Vec<String>,
    /// Recommended action when `!passed && !waiting`.
    pub failure_action: GateFailureAction,
}

/// Evaluates all configured gates on a ring against observed [`RingMetrics`].
#[must_use]
pub fn evaluate_ring_gate(
    gate: &RingGateConfig,
    soak_secs: u32,
    metrics: &RingMetrics,
) -> GateEvaluation {
    let mut failures = Vec::new();
    let mut waiting_reasons = Vec::new();

    if metrics.online_targets > 0 {
        let bps = u32::try_from(
            u64::from(metrics.applied_targets).saturating_mul(10_000)
                / u64::from(metrics.online_targets),
        )
        .unwrap_or(0);
        if bps < u32::from(gate.min_apply_success_bps) {
            failures.push(format!(
                "apply success rate {:.2}% below minimum {:.2}%",
                f64::from(bps) / 100.0,
                f64::from(gate.min_apply_success_bps) / 100.0
            ));
        }
    } else if gate.min_apply_success_bps > 0
        && !(gate.allow_empty_cohort && metrics.cohort_known_empty)
    {
        failures.push(
            "no online targets reported for ring (missing telemetry; set allow_empty_cohort + cohort_known_empty for intentionally empty cohorts)"
                .to_owned(),
        );
    }

    if gate.fail_on_health_regression && metrics.health_regressions > 0 {
        failures.push(format!(
            "{} agent health regression(s) reported in ring",
            metrics.health_regressions
        ));
    }

    if metrics.block_delta_x100 > gate.max_block_delta_x100 {
        failures.push(format!(
            "block delta {:.2}/computer/hr exceeds gate {:.2}",
            f64::from(metrics.block_delta_x100) / 100.0,
            f64::from(gate.max_block_delta_x100) / 100.0
        ));
    }

    if !failures.is_empty() {
        return GateEvaluation {
            passed: false,
            waiting: false,
            reasons: failures,
            failure_action: gate.on_failure,
        };
    }

    if metrics.elapsed_soak_secs < soak_secs {
        waiting_reasons.push(format!(
            "soaking: {}s / {}s elapsed",
            metrics.elapsed_soak_secs, soak_secs
        ));
    }
    if gate.require_manual_approval && !metrics.manual_approved {
        waiting_reasons.push("awaiting manual approval to advance".to_owned());
    }
    if !waiting_reasons.is_empty() {
        return GateEvaluation {
            passed: false,
            waiting: true,
            reasons: waiting_reasons,
            failure_action: gate.on_failure,
        };
    }

    GateEvaluation {
        passed: true,
        waiting: false,
        reasons: Vec::new(),
        failure_action: gate.on_failure,
    }
}

/// Deterministic canary bucket (`0..10_000`) for `(computer_id, tenant_salt)`
/// so canary selection is stable across deployments (#135).
#[must_use]
pub fn canary_bucket(computer_id: &str, tenant_salt: &str) -> u16 {
    let mut hasher = Sha256::new();
    hasher.update(computer_id.as_bytes());
    hasher.update(b":");
    hasher.update(tenant_salt.as_bytes());
    let digest = hasher.finalize();
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    u16::try_from(raw % 10_000).unwrap_or(0)
}

/// Selects the deterministic subset of `computer_ids` belonging to a `percent`
/// (`0..=100`) canary cohort.
#[must_use]
pub fn select_canary_computers(
    computer_ids: &[String],
    tenant_salt: &str,
    percent: u8,
) -> Vec<String> {
    let threshold = u16::from(percent.min(100)) * 100;
    computer_ids
        .iter()
        .filter(|cid| canary_bucket(cid, tenant_salt) < threshold)
        .cloned()
        .collect()
}

/// State of an overall deployment (#135).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentState {
    /// Queued and not yet started.
    Queued,
    /// Actively rolling out rings.
    InProgress,
    /// Paused manually or by a gate failure.
    Paused,
    /// All rings completed successfully.
    Completed,
    /// Completed with warnings/errors.
    CompletedWithErrors,
    /// Aborted by an operator.
    Aborted,
    /// Rolled back automatically or manually.
    RolledBack,
}

/// State of a single ring inside a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RingState {
    /// Waiting for earlier rings to complete.
    Pending,
    /// Active / soaking.
    Active,
    /// Paused due to gate failure or manual pause.
    Paused,
    /// Completed.
    Completed,
    /// Rolled back.
    RolledBack,
}

/// Policy + revision pair included in a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeployItem {
    /// Policy ID.
    pub policy_id: String,
    /// Target revision number to deploy.
    pub revision_no: i64,
    /// Previous active revision number (for rollback).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_revision_no: Option<i64>,
}

/// Pending undeployed change in a tenant's deploy queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingQueueItem {
    /// Policy ID.
    pub policy_id: String,
    /// Published revision number waiting for deploy.
    pub revision_no: i64,
    /// Publisher principal ID.
    pub published_by: String,
    /// Publish timestamp (epoch seconds).
    pub published_at_secs: i64,
    /// Short summary of changes.
    pub diff_summary: String,
}

/// Runtime state of one ring inside a [`PolicyDeployment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeploymentRingState {
    /// 0-based ring index.
    pub ring_index: usize,
    /// Ring name.
    pub name: String,
    /// Group IDs targeted by this ring.
    pub group_ids: Vec<String>,
    /// Optional canary percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    /// Minimum soak duration in seconds.
    pub soak_secs: u32,
    /// Gate configuration.
    pub gate: RingGateConfig,
    /// Current ring state.
    pub state: RingState,
    /// Server-recorded activation timestamp (epoch seconds) used to enforce soak.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activated_at_secs: Option<i64>,
    /// Latest metrics reported for this ring.
    pub metrics: RingMetrics,
    /// Last gate evaluation verdict, if evaluated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_evaluation: Option<GateEvaluation>,
    /// Whether the ring's groups were given the revisions. Rings stored
    /// before deployments reached devices count as done.
    #[serde(default = "done")]
    pub applied: bool,
}

const fn done() -> bool {
    true
}

/// A staged policy deployment (#135).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDeployment {
    /// Deployment UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Policy revisions being deployed.
    pub items: Vec<DeployItem>,
    /// Rollout strategy.
    pub strategy: RolloutStrategy,
    /// Overall deployment state.
    pub state: DeploymentState,
    /// Index of the currently active ring.
    pub current_ring: usize,
    /// Per-ring state.
    pub rings: Vec<DeploymentRingState>,
    /// True if any earlier ring advanced with `ContinueWithWarning`.
    #[serde(default)]
    pub had_warnings: bool,
    /// Actor who initiated the deployment.
    pub created_by: String,
    /// Justification reason.
    pub reason: String,
    /// Optional ticket reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Correlation ID.
    pub correlation_id: String,
    /// Start timestamp (epoch seconds).
    pub started_at_secs: i64,
    /// Completion timestamp (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at_secs: Option<i64>,
    /// What each group ran before this deployment, for a rollback:
    /// group ID to policy ID to revision number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replaced: BTreeMap<String, BTreeMap<String, Option<i64>>>,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

/// The policy revisions a group's computers were given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupRollout {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Policy ID to revision number.
    #[serde(default)]
    pub revisions: BTreeMap<String, i64>,
    /// The published revisions that automatic deployment already gave the
    /// group. It gives each one once, so that somebody can deploy an older one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub automatic: BTreeMap<String, i64>,
    /// Revisions that only some of the group's computers have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<CanaryRollout>,
}

/// Revisions given to a share of a group's computers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CanaryRollout {
    /// The deployment this belongs to.
    pub deployment_id: String,
    /// The share, in percent.
    pub percent: u8,
    /// Policy ID to revision number, over [`GroupRollout::revisions`].
    pub revisions: BTreeMap<String, i64>,
}

/// A group as deployments see it.
#[derive(Debug, Clone)]
pub struct RolloutGroup {
    /// Group ID.
    pub id: String,
    /// The group and its ancestors, nearest first.
    pub chain: Vec<String>,
    /// Policies that apply to it, its ancestors' included.
    pub policies: Vec<String>,
    /// Takes newly published revisions without a deployment.
    pub auto_deploy: bool,
}

/// Tenant-wide emergency lockdown state and pre-lockdown mode snapshot (#135).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EmergencyLockdown {
    /// Lockdown UUIDv7.
    pub id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Whether lockdown is currently active.
    pub active: bool,
    /// Reason given by operator.
    pub reason: String,
    /// Actor who triggered lockdown.
    pub triggered_by: String,
    /// Trigger timestamp (epoch seconds).
    pub triggered_at_secs: i64,
    /// Actor who restored from lockdown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_by: Option<String>,
    /// Restore timestamp (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_at_secs: Option<i64>,
    /// Whether maintenance/install windows were suspended.
    pub suspend_windows: bool,
    /// Whether self-approval was disabled.
    pub disable_self_approval: bool,
    /// Snapshot of exact group modes prior to lockdown.
    pub group_modes_snapshot: BTreeMap<String, EnforcementMode>,
    /// Snapshot of exact computer modes prior to lockdown.
    pub computer_modes_snapshot: BTreeMap<String, EnforcementMode>,
}

/// Errors from deployment and lockdown operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployError {
    /// Invalid input or confirmation mismatch.
    Validation(String),
    /// Deployment or lockdown not found.
    NotFound(String),
    /// Invalid state transition.
    Conflict(String),
}

impl std::fmt::Display for DeployError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) | Self::NotFound(m) | Self::Conflict(m) => f.write_str(m),
        }
    }
}

#[derive(Debug, Default)]
struct DeployInner {
    pending_queue: BTreeMap<String, Vec<PendingQueueItem>>,
    deployments: BTreeMap<String, PolicyDeployment>,
    lockdowns: BTreeMap<String, EmergencyLockdown>,
    rollouts: BTreeMap<String, GroupRollout>,
}

/// Thread-safe in-memory store for deploy queue, staged rollouts, and
/// emergency lockdowns.
#[derive(Debug, Default)]
pub struct DeployStore {
    inner: Tracked<DeployInner>,
}

impl DeployStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "deploy_queue", pending_queue, |k, _| Some(
                k.clone()
            ))
            .readable(),
            part!(self.inner, "deployment", deployments, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.inner, "lockdown", lockdowns, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.inner, "group_rollout", rollouts, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, DeployInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a published policy revision to the tenant's pending deploy queue,
    /// never regressing a newer queued revision to an older one.
    pub fn enqueue_pending(&self, tenant_id: &str, item: PendingQueueItem) {
        let mut guard = self.lock();
        let queue = guard.pending_queue.entry(tenant_id.to_owned()).or_default();
        match queue
            .iter_mut()
            .find(|existing| existing.policy_id == item.policy_id)
        {
            Some(existing) if existing.revision_no >= item.revision_no => {}
            Some(existing) => *existing = item,
            None => queue.push(item),
        }
    }

    /// Lists pending undeployed revisions for `tenant_id`.
    #[must_use]
    pub fn list_pending(&self, tenant_id: &str) -> Vec<PendingQueueItem> {
        self.lock()
            .pending_queue
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Starts a new deployment across the configured rollout strategy.
    #[allow(clippy::too_many_arguments)]
    pub fn start_deployment(
        &self,
        id: Uuid7,
        tenant_id: String,
        items: Vec<DeployItem>,
        strategy: RolloutStrategy,
        created_by: String,
        reason: String,
        ticket_ref: Option<String>,
        correlation_id: String,
        now_secs: i64,
    ) -> Result<PolicyDeployment, DeployError> {
        if items.is_empty() {
            return Err(DeployError::Validation(
                "deployment must contain at least one policy revision".to_owned(),
            ));
        }
        let rings = build_rings(&strategy, now_secs)?;
        // All deployments start `InProgress` with Ring 0 active until target
        // application confirms completion via ring evaluation (never falsely
        // claiming `Completed` before targets apply the revision).
        let state = DeploymentState::InProgress;
        let finished_at_secs = None;

        let dep = PolicyDeployment {
            id: id.to_string(),
            tenant_id: tenant_id.clone(),
            items: items.clone(),
            strategy,
            state,
            current_ring: 0,
            rings,
            had_warnings: false,
            created_by,
            reason,
            ticket_ref,
            correlation_id,
            started_at_secs: now_secs,
            finished_at_secs,
            replaced: BTreeMap::new(),
            revision: 1,
        };

        let mut guard = self.lock();
        // Clear deployed policies from pending queue.
        if let Some(queue) = guard.pending_queue.get_mut(&tenant_id) {
            queue.retain(|q| {
                !items
                    .iter()
                    .any(|it| it.policy_id == q.policy_id && it.revision_no >= q.revision_no)
            });
        }
        guard.deployments.insert(dep.id.clone(), dep.clone());
        Ok(dep)
    }

    /// Lists all deployments in `tenant_id`.
    #[must_use]
    pub fn list_deployments(&self, tenant_id: &str) -> Vec<PolicyDeployment> {
        self.lock()
            .deployments
            .values()
            .filter(|d| d.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Gets a single deployment in `tenant_id`.
    #[must_use]
    pub fn get_deployment(&self, tenant_id: &str, dep_id: &str) -> Option<PolicyDeployment> {
        self.lock()
            .deployments
            .get(dep_id)
            .filter(|d| d.tenant_id == tenant_id)
            .cloned()
    }

    /// Updates metrics on the active ring and evaluates its gates,
    /// automatically advancing, pausing, or rolling back according to the
    /// ring's [`GateFailureAction`].
    pub fn evaluate_active_ring(
        &self,
        tenant_id: &str,
        dep_id: &str,
        metrics: RingMetrics,
        now_secs: i64,
    ) -> Result<(PolicyDeployment, GateEvaluation), DeployError> {
        self.evaluate_ring_checked(tenant_id, dep_id, None, metrics, now_secs)
    }

    /// Evaluates a metrics report bound to `expected_ring_index` under the
    /// deployment lock, measuring soak time from server-recorded ring
    /// activation rather than client-supplied `elapsed_soak_secs`.
    pub fn evaluate_ring_checked(
        &self,
        tenant_id: &str,
        dep_id: &str,
        expected_ring_index: Option<usize>,
        mut metrics: RingMetrics,
        now_secs: i64,
    ) -> Result<(PolicyDeployment, GateEvaluation), DeployError> {
        let mut guard = self.lock();
        let dep = guard
            .deployments
            .get_mut(dep_id)
            .filter(|d| d.tenant_id == tenant_id)
            .ok_or_else(|| DeployError::NotFound(format!("deployment '{dep_id}' not found")))?;

        if dep.state != DeploymentState::InProgress {
            return Err(DeployError::Conflict(format!(
                "deployment is in state {:?}, cannot evaluate ring",
                dep.state
            )));
        }

        let idx = dep.current_ring;
        if let Some(exp) = expected_ring_index
            && exp != idx
        {
            return Err(DeployError::Conflict(format!(
                "stale ring metrics: report targets ring {exp}, active ring is {idx}"
            )));
        }

        let eval = {
            let ring = dep
                .rings
                .get_mut(idx)
                .ok_or_else(|| DeployError::Conflict("no active ring".to_owned()))?;
            let activated_at = ring.activated_at_secs.unwrap_or(dep.started_at_secs);
            let server_soak =
                u32::try_from(now_secs.saturating_sub(activated_at).max(0)).unwrap_or(u32::MAX);
            metrics.elapsed_soak_secs = server_soak;
            ring.metrics = metrics;
            let eval = evaluate_ring_gate(&ring.gate, ring.soak_secs, &ring.metrics);
            ring.last_evaluation = Some(eval.clone());
            eval
        };

        if eval.passed {
            dep.rings[idx].state = RingState::Completed;
            if idx + 1 < dep.rings.len() {
                dep.current_ring += 1;
                dep.rings[dep.current_ring].state = RingState::Active;
                dep.rings[dep.current_ring].activated_at_secs = Some(now_secs);
            } else {
                dep.state = if dep.had_warnings {
                    DeploymentState::CompletedWithErrors
                } else {
                    DeploymentState::Completed
                };
                dep.finished_at_secs = Some(now_secs);
            }
        } else if !eval.waiting {
            match eval.failure_action {
                GateFailureAction::Pause => {
                    dep.rings[idx].state = RingState::Paused;
                    dep.state = DeploymentState::Paused;
                }
                GateFailureAction::AutoRollback => {
                    for r in dep.rings.iter_mut().take(idx + 1) {
                        r.state = RingState::RolledBack;
                    }
                    dep.state = DeploymentState::RolledBack;
                    dep.finished_at_secs = Some(now_secs);
                }
                GateFailureAction::ContinueWithWarning => {
                    dep.had_warnings = true;
                    dep.rings[idx].state = RingState::Completed;
                    if idx + 1 < dep.rings.len() {
                        dep.current_ring += 1;
                        dep.rings[dep.current_ring].state = RingState::Active;
                        dep.rings[dep.current_ring].activated_at_secs = Some(now_secs);
                    } else {
                        dep.state = DeploymentState::CompletedWithErrors;
                        dep.finished_at_secs = Some(now_secs);
                    }
                }
            }
        }
        dep.revision += 1;
        Ok((dep.clone(), eval))
    }

    /// Pauses an in-progress deployment.
    pub fn pause(&self, tenant_id: &str, dep_id: &str) -> Result<PolicyDeployment, DeployError> {
        let mut guard = self.lock();
        let dep = guard
            .deployments
            .get_mut(dep_id)
            .filter(|d| d.tenant_id == tenant_id)
            .ok_or_else(|| DeployError::NotFound(format!("deployment '{dep_id}' not found")))?;
        if dep.state != DeploymentState::InProgress {
            return Err(DeployError::Conflict(
                "deployment is not in progress".to_owned(),
            ));
        }
        dep.state = DeploymentState::Paused;
        if let Some(r) = dep.rings.get_mut(dep.current_ring) {
            r.state = RingState::Paused;
        }
        dep.revision += 1;
        Ok(dep.clone())
    }

    /// Resumes a paused deployment.
    pub fn resume(&self, tenant_id: &str, dep_id: &str) -> Result<PolicyDeployment, DeployError> {
        let mut guard = self.lock();
        let dep = guard
            .deployments
            .get_mut(dep_id)
            .filter(|d| d.tenant_id == tenant_id)
            .ok_or_else(|| DeployError::NotFound(format!("deployment '{dep_id}' not found")))?;
        if dep.state != DeploymentState::Paused {
            return Err(DeployError::Conflict("deployment is not paused".to_owned()));
        }
        dep.state = DeploymentState::InProgress;
        if let Some(r) = dep.rings.get_mut(dep.current_ring) {
            r.state = RingState::Active;
        }
        dep.revision += 1;
        Ok(dep.clone())
    }

    /// Aborts a queued, active, or paused deployment.
    pub fn abort(
        &self,
        tenant_id: &str,
        dep_id: &str,
        now_secs: i64,
    ) -> Result<PolicyDeployment, DeployError> {
        let mut guard = self.lock();
        let dep = guard
            .deployments
            .get_mut(dep_id)
            .filter(|d| d.tenant_id == tenant_id)
            .ok_or_else(|| DeployError::NotFound(format!("deployment '{dep_id}' not found")))?;
        if matches!(
            dep.state,
            DeploymentState::Completed
                | DeploymentState::CompletedWithErrors
                | DeploymentState::Aborted
                | DeploymentState::RolledBack
        ) {
            return Err(DeployError::Conflict(
                "deployment already finalized".to_owned(),
            ));
        }
        dep.state = DeploymentState::Aborted;
        dep.finished_at_secs = Some(now_secs);
        dep.revision += 1;
        Ok(dep.clone())
    }

    /// Advances the active ring immediately ("advance now").
    pub fn advance_now(
        &self,
        tenant_id: &str,
        dep_id: &str,
        now_secs: i64,
    ) -> Result<PolicyDeployment, DeployError> {
        let mut guard = self.lock();
        let dep = guard
            .deployments
            .get_mut(dep_id)
            .filter(|d| d.tenant_id == tenant_id)
            .ok_or_else(|| DeployError::NotFound(format!("deployment '{dep_id}' not found")))?;
        if !matches!(
            dep.state,
            DeploymentState::InProgress | DeploymentState::Paused
        ) {
            return Err(DeployError::Conflict(
                "deployment cannot be advanced".to_owned(),
            ));
        }
        dep.state = DeploymentState::InProgress;
        if let Some(r) = dep.rings.get_mut(dep.current_ring) {
            r.state = RingState::Completed;
        }
        if dep.current_ring + 1 < dep.rings.len() {
            dep.current_ring += 1;
            dep.rings[dep.current_ring].state = RingState::Active;
            dep.rings[dep.current_ring].activated_at_secs = Some(now_secs);
        } else {
            dep.state = if dep.had_warnings {
                DeploymentState::CompletedWithErrors
            } else {
                DeploymentState::Completed
            };
            dep.finished_at_secs = Some(now_secs);
        }
        dep.revision += 1;
        Ok(dep.clone())
    }

    /// What `group_id`'s computers were given.
    #[must_use]
    pub fn rollout(&self, group_id: &str) -> GroupRollout {
        self.lock()
            .rollouts
            .get(group_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Deployments of every tenant that still have rings to complete.
    pub(crate) fn in_progress(&self) -> Vec<PolicyDeployment> {
        self.lock()
            .deployments
            .values()
            .filter(|d| d.state == DeploymentState::InProgress)
            .cloned()
            .collect()
    }

    /// Gives groups the revisions that deployments and automatic deployment
    /// say they should have now. Idempotent: every ring is applied, and every
    /// rollback undone, once. `published` is the active revision of each policy.
    pub(crate) fn settle(
        &self,
        tenant_id: &str,
        groups: &[RolloutGroup],
        published: &BTreeMap<String, i64>,
    ) {
        let mut guard = self.lock();
        let mut rollouts = guard.rollouts.clone();
        let mut deployments: Vec<PolicyDeployment> = guard
            .deployments
            .values()
            .filter(|d| d.tenant_id == tenant_id)
            .cloned()
            .collect();
        deployments.sort_by(|a, b| (a.started_at_secs, &a.id).cmp(&(b.started_at_secs, &b.id)));

        let mut changed = Vec::new();
        for dep in &mut deployments {
            let before = dep.clone();
            dep.settle(groups, &mut rollouts);
            if *dep != before {
                changed.push(dep.clone());
            }
        }

        // Automatic deployment, except of what a deployment is rolling out.
        let rolling: std::collections::BTreeSet<&str> = deployments
            .iter()
            .filter(|d| {
                matches!(
                    d.state,
                    DeploymentState::InProgress | DeploymentState::Paused
                )
            })
            .flat_map(|d| d.items.iter().map(|i| i.policy_id.as_str()))
            .collect();
        for group in groups.iter().filter(|g| g.auto_deploy) {
            for policy in &group.policies {
                let Some(revision) = published.get(policy) else {
                    continue;
                };
                if !rolling.contains(policy.as_str()) {
                    let entry = rollouts.entry(group.id.clone()).or_default();
                    tenant_id.clone_into(&mut entry.tenant_id);
                    if entry.automatic.insert(policy.clone(), *revision) != Some(*revision) {
                        entry.revisions.insert(policy.clone(), *revision);
                    }
                }
            }
        }
        let known: std::collections::BTreeSet<&str> =
            groups.iter().map(|g| g.id.as_str()).collect();
        rollouts.retain(|id, r| r.tenant_id != tenant_id || known.contains(id.as_str()));

        // Nothing waits for a deployment once every group has it.
        let mut waiting = guard
            .pending_queue
            .get(tenant_id)
            .cloned()
            .unwrap_or_default();
        let queued = waiting.len();
        waiting.retain(|item| {
            let mut users = groups
                .iter()
                .filter(|g| g.policies.contains(&item.policy_id))
                .peekable();
            users.peek().is_none()
                || users.any(|g| {
                    rollouts
                        .get(&g.id)
                        .and_then(|r| r.revisions.get(&item.policy_id))
                        .is_none_or(|n| *n < item.revision_no)
                })
        });

        if waiting.len() != queued {
            guard.pending_queue.insert(tenant_id.to_owned(), waiting);
        }
        for dep in changed {
            guard.deployments.insert(dep.id.clone(), dep);
        }
        if rollouts != guard.rollouts {
            guard.rollouts = rollouts;
        }
    }

    /// Records an active emergency lockdown for `tenant_id` with its snapshot.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_lockdown(
        &self,
        id: Uuid7,
        tenant_id: String,
        reason: String,
        triggered_by: String,
        suspend_windows: bool,
        disable_self_approval: bool,
        group_modes_snapshot: BTreeMap<String, EnforcementMode>,
        computer_modes_snapshot: BTreeMap<String, EnforcementMode>,
        now_secs: i64,
    ) -> Result<EmergencyLockdown, DeployError> {
        if reason.trim().is_empty() {
            return Err(DeployError::Validation(
                "emergency lockdown requires a non-empty reason".to_owned(),
            ));
        }
        let mut guard = self.lock();
        if guard.lockdowns.get(&tenant_id).is_some_and(|l| l.active) {
            return Err(DeployError::Conflict(
                "emergency lockdown is already active for this tenant".to_owned(),
            ));
        }
        let lockdown = EmergencyLockdown {
            id: id.to_string(),
            tenant_id: tenant_id.clone(),
            active: true,
            reason,
            triggered_by,
            triggered_at_secs: now_secs,
            restored_by: None,
            restored_at_secs: None,
            suspend_windows,
            disable_self_approval,
            group_modes_snapshot,
            computer_modes_snapshot,
        };
        guard.lockdowns.insert(tenant_id, lockdown.clone());
        Ok(lockdown)
    }

    /// Marks the tenant's active lockdown as restored and returns the snapshot
    /// so the caller can restore group & computer modes.
    pub fn restore_lockdown(
        &self,
        tenant_id: &str,
        restored_by: String,
        now_secs: i64,
    ) -> Result<EmergencyLockdown, DeployError> {
        let mut guard = self.lock();
        let lockdown = guard
            .lockdowns
            .get_mut(tenant_id)
            .filter(|l| l.active)
            .ok_or_else(|| {
                DeployError::NotFound("no active emergency lockdown for tenant".to_owned())
            })?;
        lockdown.active = false;
        lockdown.restored_by = Some(restored_by);
        lockdown.restored_at_secs = Some(now_secs);
        Ok(lockdown.clone())
    }

    /// Returns current lockdown status for `tenant_id` (if any).
    #[must_use]
    pub fn lockdown_status(&self, tenant_id: &str) -> Option<EmergencyLockdown> {
        self.lock().lockdowns.get(tenant_id).cloned()
    }
}

impl PolicyDeployment {
    fn settle(&mut self, groups: &[RolloutGroup], rollouts: &mut BTreeMap<String, GroupRollout>) {
        if self.state == DeploymentState::RolledBack {
            for (group, before) in std::mem::take(&mut self.replaced) {
                let Some(rollout) = rollouts.get_mut(&group) else {
                    continue;
                };
                for (policy, revision) in before {
                    // Leave what a later deployment has put there since.
                    let ours = self.items.iter().any(|i| {
                        i.policy_id == policy
                            && rollout.revisions.get(&policy) == Some(&i.revision_no)
                    });
                    if ours {
                        match revision {
                            Some(r) => rollout.revisions.insert(policy, r),
                            None => rollout.revisions.remove(&policy),
                        };
                    }
                }
            }
        }
        if matches!(
            self.state,
            DeploymentState::RolledBack | DeploymentState::Aborted
        ) {
            for rollout in rollouts.values_mut() {
                rollout.canary = rollout.canary.take().filter(|c| c.deployment_id != self.id);
            }
            for ring in &mut self.rings {
                ring.applied = true;
            }
            return;
        }
        for index in 0..self.rings.len() {
            let ring = &self.rings[index];
            if ring.applied || !matches!(ring.state, RingState::Active | RingState::Completed) {
                continue;
            }
            let percent = ring.percent.filter(|p| *p < 100);
            let targets: Vec<&RolloutGroup> =
                groups.iter().filter(|g| self.targets(index, g)).collect();
            for group in targets {
                let rollout = rollouts.entry(group.id.clone()).or_default();
                self.tenant_id.clone_into(&mut rollout.tenant_id);
                let revisions: BTreeMap<String, i64> = self
                    .items
                    .iter()
                    .filter(|i| group.policies.contains(&i.policy_id))
                    .map(|i| (i.policy_id.clone(), i.revision_no))
                    .collect();
                if let Some(percent) = percent {
                    if !revisions.is_empty() {
                        rollout.canary = Some(CanaryRollout {
                            deployment_id: self.id.clone(),
                            percent,
                            revisions,
                        });
                    }
                    continue;
                }
                rollout.canary = rollout.canary.take().filter(|c| c.deployment_id != self.id);
                for (policy, revision) in revisions {
                    let before = rollout.revisions.insert(policy.clone(), revision);
                    self.replaced
                        .entry(group.id.clone())
                        .or_default()
                        .entry(policy)
                        .or_insert(before);
                }
            }
            self.rings[index].applied = true;
        }
    }

    /// Whether ring `index` includes `group`: it names the group, or its
    /// nearest ancestor that any ring names. A ring that names none has all.
    pub(crate) fn targets(&self, index: usize, group: &RolloutGroup) -> bool {
        let Some(ring) = self.rings.get(index) else {
            return false;
        };
        if ring.group_ids.is_empty() {
            return true;
        }
        group
            .chain
            .iter()
            .find(|id| self.rings.iter().any(|r| r.group_ids.contains(id)))
            .is_some_and(|id| ring.group_ids.contains(id))
    }
}

fn build_rings(
    strategy: &RolloutStrategy,
    now_secs: i64,
) -> Result<Vec<DeploymentRingState>, DeployError> {
    match strategy {
        RolloutStrategy::Immediate => Ok(vec![DeploymentRingState {
            ring_index: 0,
            name: "Immediate (100%)".to_owned(),
            group_ids: Vec::new(),
            percent: Some(100),
            soak_secs: 0,
            gate: RingGateConfig::default(),
            state: RingState::Active,
            activated_at_secs: Some(now_secs),
            metrics: RingMetrics::default(),
            last_evaluation: None,
            applied: false,
        }]),
        RolloutStrategy::Rings { rings } => {
            if rings.is_empty() {
                return Err(DeployError::Validation(
                    "rings strategy requires at least one ring".to_owned(),
                ));
            }
            for r in rings {
                if let Some(pct) = r.percent
                    && !(1..=100).contains(&pct)
                {
                    return Err(DeployError::Validation(format!(
                        "ring '{}' percentage {} must be within 1..=100",
                        r.name, pct
                    )));
                }
            }
            Ok(rings
                .iter()
                .enumerate()
                .map(|(i, r)| DeploymentRingState {
                    ring_index: i,
                    name: r.name.clone(),
                    group_ids: r.group_ids.clone(),
                    percent: r.percent,
                    soak_secs: r.soak_secs,
                    gate: r.gate.clone(),
                    state: if i == 0 {
                        RingState::Active
                    } else {
                        RingState::Pending
                    },
                    activated_at_secs: (i == 0).then_some(now_secs),
                    metrics: RingMetrics::default(),
                    last_evaluation: None,
                    applied: false,
                })
                .collect())
        }
        RolloutStrategy::CanaryPercent {
            percentages,
            soak_secs,
        } => {
            if percentages.is_empty() {
                return Err(DeployError::Validation(
                    "canary_percent requires at least one percentage".to_owned(),
                ));
            }
            let mut prev = 0_u8;
            for &pct in percentages {
                if !(1..=100).contains(&pct) {
                    return Err(DeployError::Validation(format!(
                        "canary percentage {pct} must be within 1..=100"
                    )));
                }
                if pct < prev {
                    return Err(DeployError::Validation(format!(
                        "canary percentages must be non-decreasing ({pct} follows {prev})"
                    )));
                }
                prev = pct;
            }
            Ok(percentages
                .iter()
                .enumerate()
                .map(|(i, &pct)| DeploymentRingState {
                    ring_index: i,
                    name: format!("Canary {pct}%"),
                    group_ids: Vec::new(),
                    percent: Some(pct),
                    soak_secs: *soak_secs,
                    gate: RingGateConfig::default(),
                    state: if i == 0 {
                        RingState::Active
                    } else {
                        RingState::Pending
                    },
                    activated_at_secs: (i == 0).then_some(now_secs),
                    metrics: RingMetrics::default(),
                    last_evaluation: None,
                    applied: false,
                })
                .collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uuid(n: u8) -> Uuid7 {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(bytes).unwrap()
    }

    #[test]
    fn three_ring_rollout_pauses_and_auto_rolls_back_on_block_delta() {
        let store = DeployStore::default();
        let dep = store
            .start_deployment(
                test_uuid(1),
                "t1".to_owned(),
                vec![DeployItem {
                    policy_id: "pol-1".to_owned(),
                    revision_no: 2,
                    previous_revision_no: Some(1),
                }],
                RolloutStrategy::Rings {
                    rings: vec![
                        RingDefinition {
                            name: "Canary".to_owned(),
                            group_ids: vec!["g-canary".to_owned()],
                            percent: None,
                            soak_secs: 60,
                            gate: RingGateConfig::default(),
                        },
                        RingDefinition {
                            name: "Pilot".to_owned(),
                            group_ids: vec!["g-pilot".to_owned()],
                            percent: None,
                            soak_secs: 60,
                            gate: RingGateConfig {
                                on_failure: GateFailureAction::AutoRollback,
                                ..RingGateConfig::default()
                            },
                        },
                        RingDefinition {
                            name: "Prod".to_owned(),
                            group_ids: vec!["g-prod".to_owned()],
                            percent: None,
                            soak_secs: 0,
                            gate: RingGateConfig::default(),
                        },
                    ],
                },
                "alice".to_owned(),
                "rollout v2".to_owned(),
                None,
                "corr-1".to_owned(),
                1000,
            )
            .unwrap();

        // Ring 0 passes cleanly -> advances to Ring 1.
        let (dep, eval0) = store
            .evaluate_active_ring(
                "t1",
                &dep.id,
                RingMetrics {
                    online_targets: 100,
                    applied_targets: 100,
                    failed_targets: 0,
                    health_regressions: 0,
                    block_delta_x100: 100,
                    elapsed_soak_secs: 120,
                    manual_approved: false,
                    cohort_known_empty: false,
                },
                1120,
            )
            .unwrap();
        assert!(eval0.passed);
        assert_eq!(dep.current_ring, 1);
        assert_eq!(dep.rings[0].state, RingState::Completed);
        assert_eq!(dep.rings[1].state, RingState::Active);

        // Ring 1 hits block delta storm (12.00 > 5.00) -> auto-rollback!
        let (dep, eval1) = store
            .evaluate_active_ring(
                "t1",
                &dep.id,
                RingMetrics {
                    online_targets: 100,
                    applied_targets: 100,
                    failed_targets: 0,
                    health_regressions: 0,
                    block_delta_x100: 1200,
                    elapsed_soak_secs: 60,
                    manual_approved: false,
                    cohort_known_empty: false,
                },
                1200,
            )
            .unwrap();
        assert!(!eval1.passed);
        assert_eq!(dep.state, DeploymentState::RolledBack);
        assert_eq!(dep.rings[0].state, RingState::RolledBack);
        assert_eq!(dep.rings[1].state, RingState::RolledBack);
    }

    #[test]
    fn canary_selection_is_deterministic_and_monotonic() {
        let ids: Vec<String> = (0..1000).map(|i| format!("host-{i:04}")).collect();
        let c10_a = select_canary_computers(&ids, "tenant-salt-1", 10);
        let c10_b = select_canary_computers(&ids, "tenant-salt-1", 10);
        let c50 = select_canary_computers(&ids, "tenant-salt-1", 50);
        assert_eq!(c10_a, c10_b);
        assert!(c10_a.iter().all(|id| c50.contains(id)));
    }

    #[test]
    fn deploy_regression_queue_monotonic_soak_ring_index_empty_cohort_canary_and_warnings() {
        let store = DeployStore::default();
        // 1. Pending queue never downgrades a newer revision.
        store.enqueue_pending(
            "t1",
            PendingQueueItem {
                policy_id: "p1".to_owned(),
                revision_no: 5,
                published_by: "alice".to_owned(),
                published_at_secs: 100,
                diff_summary: "r5".to_owned(),
            },
        );
        store.enqueue_pending(
            "t1",
            PendingQueueItem {
                policy_id: "p1".to_owned(),
                revision_no: 3,
                published_by: "bob".to_owned(),
                published_at_secs: 90,
                diff_summary: "r3".to_owned(),
            },
        );
        assert_eq!(store.list_pending("t1")[0].revision_no, 5);

        // 2. Decreasing or out-of-range canary percentages are rejected.
        let bad_canary = store.start_deployment(
            test_uuid(10),
            "t1".to_owned(),
            vec![DeployItem {
                policy_id: "p1".to_owned(),
                revision_no: 5,
                previous_revision_no: None,
            }],
            RolloutStrategy::CanaryPercent {
                percentages: vec![20, 10],
                soak_secs: 60,
            },
            "alice".to_owned(),
            "bad canary".to_owned(),
            None,
            "c1".to_owned(),
            1000,
        );
        assert!(matches!(bad_canary, Err(DeployError::Validation(_))));

        // 3. Immediate deployment starts InProgress with Ring 0 Active (not Completed).
        let imm = store
            .start_deployment(
                test_uuid(11),
                "t1".to_owned(),
                vec![DeployItem {
                    policy_id: "p1".to_owned(),
                    revision_no: 5,
                    previous_revision_no: None,
                }],
                RolloutStrategy::Immediate,
                "alice".to_owned(),
                "immediate".to_owned(),
                None,
                "c2".to_owned(),
                1000,
            )
            .unwrap();
        assert_eq!(imm.state, DeploymentState::InProgress);
        assert_eq!(imm.rings[0].state, RingState::Active);

        // 4. Zero online targets fails apply gate unless explicitly allowed & known empty.
        let zero_eval = evaluate_ring_gate(
            &RingGateConfig::default(),
            0,
            &RingMetrics {
                online_targets: 0,
                applied_targets: 0,
                failed_targets: 0,
                health_regressions: 0,
                block_delta_x100: 0,
                elapsed_soak_secs: 0,
                manual_approved: false,
                cohort_known_empty: false,
            },
        );
        assert!(!zero_eval.passed);

        // 5. Server-measured soak time ignores spoofed elapsed_soak_secs,
        //    ring_index mismatch is rejected, and ContinueWithWarning retains CompletedWithErrors.
        let staged = store
            .start_deployment(
                test_uuid(12),
                "t1".to_owned(),
                vec![DeployItem {
                    policy_id: "p1".to_owned(),
                    revision_no: 5,
                    previous_revision_no: None,
                }],
                RolloutStrategy::Rings {
                    rings: vec![
                        RingDefinition {
                            name: "Pilot".to_owned(),
                            group_ids: vec!["g1".to_owned()],
                            percent: None,
                            soak_secs: 600,
                            gate: RingGateConfig {
                                on_failure: GateFailureAction::ContinueWithWarning,
                                ..RingGateConfig::default()
                            },
                        },
                        RingDefinition {
                            name: "Prod".to_owned(),
                            group_ids: vec!["g2".to_owned()],
                            percent: None,
                            soak_secs: 0,
                            gate: RingGateConfig::default(),
                        },
                    ],
                },
                "alice".to_owned(),
                "staged".to_owned(),
                None,
                "c3".to_owned(),
                2000,
            )
            .unwrap();

        // Stale ring_index fails with Conflict.
        assert!(matches!(
            store.evaluate_ring_checked(
                "t1",
                &staged.id,
                Some(1),
                RingMetrics {
                    online_targets: 10,
                    applied_targets: 10,
                    failed_targets: 0,
                    health_regressions: 0,
                    block_delta_x100: 0,
                    elapsed_soak_secs: 9999,
                    manual_approved: false,
                    cohort_known_empty: false,
                },
                2010,
            ),
            Err(DeployError::Conflict(_))
        ));

        // Client claims elapsed_soak_secs=9999 at t=2010 (only 10s elapsed) -> server
        // overrides soak to 10s, so gate stays in `waiting` and does NOT advance early.
        let (dep_wait, eval_wait) = store
            .evaluate_ring_checked(
                "t1",
                &staged.id,
                Some(0),
                RingMetrics {
                    online_targets: 10,
                    applied_targets: 10,
                    failed_targets: 0,
                    health_regressions: 0,
                    block_delta_x100: 0,
                    elapsed_soak_secs: 9999,
                    manual_approved: false,
                    cohort_known_empty: false,
                },
                2010,
            )
            .unwrap();
        assert!(!eval_wait.passed);
        assert!(eval_wait.waiting);
        assert_eq!(dep_wait.current_ring, 0);

        // Once a non-waiting gate failure occurs (health_regressions=1),
        // ContinueWithWarning advances to ring 1 and records had_warnings=true.
        let (dep_after_0, eval0) = store
            .evaluate_ring_checked(
                "t1",
                &staged.id,
                Some(0),
                RingMetrics {
                    online_targets: 10,
                    applied_targets: 10,
                    failed_targets: 0,
                    health_regressions: 1,
                    block_delta_x100: 0,
                    elapsed_soak_secs: 0,
                    manual_approved: false,
                    cohort_known_empty: false,
                },
                2700,
            )
            .unwrap();
        assert!(!eval0.passed);
        assert!(!eval0.waiting);
        assert_eq!(dep_after_0.current_ring, 1);

        // Ring 1 passes cleanly, but final state must be CompletedWithErrors due to Ring 0 warning.
        let (dep_final, eval1) = store
            .evaluate_ring_checked(
                "t1",
                &staged.id,
                Some(1),
                RingMetrics {
                    online_targets: 10,
                    applied_targets: 10,
                    failed_targets: 0,
                    health_regressions: 0,
                    block_delta_x100: 0,
                    elapsed_soak_secs: 0,
                    manual_approved: false,
                    cohort_known_empty: false,
                },
                2720,
            )
            .unwrap();
        assert!(eval1.passed);
        assert_eq!(dep_final.state, DeploymentState::CompletedWithErrors);

        // 6. CompletedWithErrors is terminal and cannot be overwritten by abort().
        let abort_final = store.abort("t1", &staged.id, 2800);
        assert!(matches!(abort_final, Err(DeployError::Conflict(_))));
        assert_eq!(
            store.get_deployment("t1", &staged.id).unwrap().state,
            DeploymentState::CompletedWithErrors
        );

        // In-progress and paused deployments remain abortable.
        let active_dep = store
            .start_deployment(
                test_uuid(13),
                "t1".to_owned(),
                vec![DeployItem {
                    policy_id: "p1".to_owned(),
                    revision_no: 5,
                    previous_revision_no: None,
                }],
                RolloutStrategy::Immediate,
                "alice".to_owned(),
                "abort active".to_owned(),
                None,
                "c4".to_owned(),
                3000,
            )
            .unwrap();
        let aborted_active = store.abort("t1", &active_dep.id, 3005).unwrap();
        assert_eq!(aborted_active.state, DeploymentState::Aborted);

        let paused_dep = store
            .start_deployment(
                test_uuid(14),
                "t1".to_owned(),
                vec![DeployItem {
                    policy_id: "p1".to_owned(),
                    revision_no: 5,
                    previous_revision_no: None,
                }],
                RolloutStrategy::Immediate,
                "alice".to_owned(),
                "abort paused".to_owned(),
                None,
                "c5".to_owned(),
                3100,
            )
            .unwrap();
        store.pause("t1", &paused_dep.id).unwrap();
        let aborted_paused = store.abort("t1", &paused_dep.id, 3105).unwrap();
        assert_eq!(aborted_paused.state, DeploymentState::Aborted);
    }
}
