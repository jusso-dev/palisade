//! Agent-side pre-elevation risk enforcement, device-risk TTL cache, JIT grant
//! revocation, and sandboxed decision hook execution (#157).
//!
//! Pure policy evaluation lives in `palisade_policy::elevation_risk`. This
//! module supplies the endpoint seams:
//!
//! - [`DeviceRiskCache`]: caches the server-pushed `low|medium|high` device
//!   risk level from check-in (E04) with a configurable TTL.
//! - [`JitGrantRegistry`]: tracks active JIT elevation grants (#158) and
//!   revokes them immediately when device risk transitions to `high`,
//!   terminating elevated process trees when `kill_on_expiry` is set.
//! - [`runner`]: executes sandboxed WASM or signed PowerShell decision hooks
//!   under strict timeouts, host capability checks, fail-closed fallbacks,
//!   and `max_outcome` clamping, plus an offline test harness for `pal hook test`.

#![forbid(unsafe_code)]

pub mod runner;

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex};

use palisade_core::platform::Clock;
use palisade_policy::elevation_risk::{
    ChainOutcome, DeviceRiskLevel, ElevationAction, ElevationContext, ElevationRiskRule, HookEvent,
    HookInput, HookOutcome, RiskCheckResult,
};
use serde::{Deserialize, Serialize};

pub use runner::{
    HookDialogKind, HookDialogResponse, HookFuture, HookHostBridge, HookHostError,
    HookHostServices, HookLogEntry, HookLogLevel, HookRunResult, HookRunner, HookRuntime,
    HookRuntimeError, HttpGetResponse, OfflineHookHost, OfflineHookTestResult,
    run_offline_hook_test, verify_powershell_signer,
};

/// Default TTL in seconds for a cached server-pushed device risk state (5 minutes).
pub const DEFAULT_DEVICE_RISK_TTL_SECS: u64 = 300;

/// Snapshot read from [`DeviceRiskCache`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRiskSnapshot {
    /// Cached risk level.
    pub level: DeviceRiskLevel,
    /// `true` if the cached state is older than the configured TTL.
    pub is_stale: bool,
    /// Age of the cached value in seconds.
    pub age_secs: u64,
    /// Source that last updated the level (e.g. `"check-in"`, `"xdr-api"`).
    pub source: String,
}

/// TTL cache for the server-pushed device risk level (E04 / E16).
#[derive(Clone, Debug)]
pub struct DeviceRiskCache {
    level: DeviceRiskLevel,
    updated_at_unix_secs: Option<i64>,
    ttl_secs: u64,
    source: String,
}

impl DeviceRiskCache {
    /// Creates a new cache defaulting to [`DeviceRiskLevel::Low`] with `ttl_secs`.
    #[must_use]
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            level: DeviceRiskLevel::Low,
            updated_at_unix_secs: None,
            ttl_secs: ttl_secs.max(1),
            source: "default".to_owned(),
        }
    }

    /// Records a fresh device risk update from the server or check-in protocol.
    pub fn update(
        &mut self,
        level: DeviceRiskLevel,
        source: impl Into<String>,
        now_unix_secs: i64,
    ) {
        self.level = level;
        self.updated_at_unix_secs = Some(now_unix_secs);
        self.source = source.into();
    }

    /// Reads the current cached risk state and whether its TTL has elapsed.
    #[must_use]
    pub fn read(&self, now_unix_secs: i64) -> DeviceRiskSnapshot {
        let (age_secs, is_stale) = match self.updated_at_unix_secs {
            Some(ts) => {
                let delta = now_unix_secs.saturating_sub(ts);
                let age = u64::try_from(delta).unwrap_or(0);
                (age, age > self.ttl_secs)
            }
            None => (0, true),
        };
        DeviceRiskSnapshot {
            level: self.level,
            is_stale,
            age_secs,
            source: self.source.clone(),
        }
    }
}

/// One active Just-in-Time elevation grant tracked by the agent (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveJitGrant {
    /// Stable JIT grant identifier.
    pub grant_id: String,
    /// User SID holding the grant.
    pub user_sid: String,
    /// PIDs of elevated process trees started under this grant.
    pub target_pids: Vec<u32>,
    /// Whether elevated trees must be killed upon expiry or revocation.
    pub kill_on_expiry: bool,
}

/// Seam for terminating elevated process trees on JIT revocation.
pub trait ProcessTerminator: Send + Sync {
    /// Terminates the process tree rooted at `pid`.
    fn terminate_tree(&self, pid: u32) -> Result<(), String>;
}

/// Recording [`ProcessTerminator`] for deterministic tests and simulation.
#[derive(Debug, Default)]
pub struct RecordingTerminator {
    pids: Mutex<Vec<u32>>,
    fail_on_pid: Option<u32>,
}

impl RecordingTerminator {
    /// Creates a terminator that records all killed PIDs and succeeds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a terminator that injects an error when asked to terminate `pid`.
    #[must_use]
    pub fn failing_on(pid: u32) -> Self {
        Self {
            pids: Mutex::new(Vec::new()),
            fail_on_pid: Some(pid),
        }
    }

    /// Returns all PIDs whose termination was requested.
    #[must_use]
    pub fn terminated_pids(&self) -> Vec<u32> {
        self.pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl ProcessTerminator for RecordingTerminator {
    fn terminate_tree(&self, pid: u32) -> Result<(), String> {
        if self.fail_on_pid == Some(pid) {
            return Err(format!("access denied terminating pid {pid}"));
        }
        self.pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(pid);
        Ok(())
    }
}

/// Summary of revoking active JIT grants after a high-risk device transition.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitRevocationReport {
    /// Identifiers of every revoked JIT grant.
    pub revoked_grant_ids: Vec<String>,
    /// Elevated process tree root PIDs terminated because `kill_on_expiry` was set.
    pub terminated_pids: Vec<u32>,
    /// Non-fatal errors encountered while terminating trees.
    pub termination_errors: Vec<String>,
}

/// In-memory registry of active JIT grants on the endpoint.
#[derive(Debug, Default)]
pub struct JitGrantRegistry {
    grants: Mutex<Vec<ActiveJitGrant>>,
}

impl JitGrantRegistry {
    /// Registers an active JIT elevation grant.
    pub fn register(&self, grant: ActiveJitGrant) {
        self.grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(grant);
    }

    /// Number of currently active JIT grants.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Revokes all active JIT grants, terminating process trees for grants with
    /// `kill_on_expiry == true`.
    #[must_use]
    pub fn revoke_all(&self, terminator: &dyn ProcessTerminator) -> JitRevocationReport {
        let active: Vec<ActiveJitGrant> = {
            let mut guard = self
                .grants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };

        let mut report = JitRevocationReport::default();
        for grant in active {
            report.revoked_grant_ids.push(grant.grant_id);
            if grant.kill_on_expiry {
                for pid in grant.target_pids {
                    match terminator.terminate_tree(pid) {
                        Ok(()) => report.terminated_pids.push(pid),
                        Err(err) => report.termination_errors.push(err),
                    }
                }
            }
        }
        report
    }
}

/// Telemetry event emitted for a pre-elevation risk evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationRiskEvent {
    /// Rule identifier.
    pub rule_id: String,
    /// Effective elevation action from the risk-check chain.
    pub effective_action: ElevationAction,
    /// Final hook outcome (after clamping/fallback, or derived from chain when no hook ran).
    pub final_outcome: HookOutcome,
    /// Ordered per-check results (`risk_results[]`).
    pub risk_results: Vec<RiskCheckResult>,
    /// Hook audit event, when a decision hook ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_event: Option<HookEvent>,
    /// Revoked JIT grant IDs, if high risk triggered immediate revocation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_jit_grants: Vec<String>,
    /// UTC timestamp in seconds from the agent clock.
    pub at_unix_secs: i64,
}

/// Sink for [`ElevationRiskEvent`] audit records.
pub trait RiskEventSink: Send + Sync {
    /// Emits one risk evaluation event.
    fn emit(&self, event: ElevationRiskEvent);
}

/// In-memory [`RiskEventSink`] for tests and simulation.
#[derive(Debug, Default)]
pub struct MemoryRiskEventSink {
    events: Mutex<Vec<ElevationRiskEvent>>,
}

impl MemoryRiskEventSink {
    /// Returns every recorded event in emission order.
    #[must_use]
    pub fn events(&self) -> Vec<ElevationRiskEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl RiskEventSink for MemoryRiskEventSink {
    fn emit(&self, event: ElevationRiskEvent) {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }
}

/// Combined outcome returned by [`ElevationRiskCoordinator::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevationEvaluationOutcome {
    /// Ordered risk-check chain outcome.
    pub chain: ChainOutcome,
    /// Decision hook execution result, if a hook ran.
    pub hook_result: Option<HookRunResult>,
    /// JIT revocation report, if high device risk revoked active grants.
    pub revocation: Option<JitRevocationReport>,
    /// Final effective outcome combining risk checks and hook (never widening).
    pub final_outcome: HookOutcome,
}

/// Agent coordinator combining the device-risk TTL cache, active JIT grant
/// revocation, risk-check chain evaluation, and sandboxed hook execution.
pub struct ElevationRiskCoordinator {
    clock: Arc<dyn Clock>,
    device_risk: Mutex<DeviceRiskCache>,
    jit_grants: JitGrantRegistry,
    runner: HookRunner,
}

impl ElevationRiskCoordinator {
    /// Creates a new coordinator backed by `clock` and `device_risk_ttl_secs`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, device_risk_ttl_secs: u64) -> Self {
        let runner = HookRunner::new(Arc::clone(&clock));
        Self {
            clock,
            device_risk: Mutex::new(DeviceRiskCache::new(device_risk_ttl_secs)),
            jit_grants: JitGrantRegistry::default(),
            runner,
        }
    }

    /// Registers an active JIT elevation grant on this endpoint.
    pub fn register_jit_grant(&self, grant: ActiveJitGrant) {
        self.jit_grants.register(grant);
    }

    /// Number of currently active JIT grants.
    #[must_use]
    pub fn active_jit_grants(&self) -> usize {
        self.jit_grants.active_count()
    }

    /// Reads the current cached device risk snapshot.
    #[must_use]
    pub fn device_risk_snapshot(&self) -> DeviceRiskSnapshot {
        let now = self.now_unix_secs();
        self.device_risk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read(now)
    }

    /// Applies a server-pushed device risk level update (from check-in or API).
    ///
    /// If `level == DeviceRiskLevel::High`, immediately revokes all active JIT
    /// grants and terminates elevated process trees with `kill_on_expiry`.
    #[must_use]
    pub fn apply_device_risk_update(
        &self,
        level: DeviceRiskLevel,
        source: impl Into<String>,
        terminator: &dyn ProcessTerminator,
    ) -> Option<JitRevocationReport> {
        let now = self.now_unix_secs();
        self.device_risk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .update(level, source, now);

        if level == DeviceRiskLevel::High {
            Some(self.jit_grants.revoke_all(terminator))
        } else {
            None
        }
    }

    /// Runs the pre-elevation risk-check chain and optional decision hook,
    /// revokes active JIT grants on high device risk, and emits an audit event.
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate(
        &self,
        rule: &ElevationRiskRule,
        ctx: &mut ElevationContext,
        hook_input: Option<HookInput>,
        runtime: Option<&dyn HookRuntime>,
        host_services: &dyn HookHostServices,
        terminator: &dyn ProcessTerminator,
        sink: &dyn RiskEventSink,
    ) -> ElevationEvaluationOutcome {
        let cached = self.device_risk_snapshot();
        if cached.level > ctx.device_risk {
            ctx.device_risk = cached.level;
        }

        let chain = rule.evaluate_risk_checks(ctx);
        let revocation = if chain.revoke_active_jit {
            Some(self.jit_grants.revoke_all(terminator))
        } else {
            None
        };

        let mut hook_result = None;
        let mut final_outcome = HookOutcome::from_elevation_action(&chain.effective_action);

        if chain.effective_action != ElevationAction::Deny
            && let (Some(hook_cfg), Some(rt), Some(mut input)) =
                (rule.decision_hook.as_ref(), runtime, hook_input)
        {
            input.risk_results = chain.risk_results.clone();
            let res = self
                .runner
                .execute(rt, hook_cfg, &chain.effective_action, &input, host_services)
                .await;
            final_outcome = res.output.outcome.clone();
            hook_result = Some(res);
        }

        let event = ElevationRiskEvent {
            rule_id: rule.rule_id.clone(),
            effective_action: chain.effective_action.clone(),
            final_outcome: final_outcome.clone(),
            risk_results: chain.risk_results.clone(),
            hook_event: hook_result.as_ref().map(|r| r.event.clone()),
            revoked_jit_grants: revocation
                .as_ref()
                .map(|r| r.revoked_grant_ids.clone())
                .unwrap_or_default(),
            at_unix_secs: self.now_unix_secs(),
        };
        sink.emit(event);

        ElevationEvaluationOutcome {
            chain,
            hook_result,
            revocation,
            final_outcome,
        }
    }

    fn now_unix_secs(&self) -> i64 {
        self.clock.now_utc().0 / 1_000_000
    }
}
