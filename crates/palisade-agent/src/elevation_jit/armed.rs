//! Agent-side per-process JIT grant cache, arm-and-trigger firing, delayed-start
//! `StartNow` countdown, local use-counter enforcement, and revocation handling
//! (#158).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::pki::PublicKey;

use super::{
    AgentGrant, ExpiryWarningNotice, ExplicitRuleVerdict, GrantCacheError, GrantScopeDevice,
    GrantStatus, GrantUseReport, GrantUses, LaunchCandidate, LaunchDecision, NoGrantReason,
    ProcessTreeKiller, verify_grant_signature,
};

#[derive(Clone, Debug)]
struct RunningProcess {
    pid: u32,
    launched_at: i64,
}

/// Summary of actions performed during a periodic [`GrantCacheRuntime::tick`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantTickReport {
    /// Grant IDs that transitioned to `Expired` or `ExpiredUnused`.
    pub expired_grants: Vec<String>,
    /// T-5m / T-1m expiry warnings emitted during this tick.
    pub warnings: Vec<ExpiryWarningNotice>,
    /// Process IDs terminated because their `run_duration_limit_secs` elapsed.
    pub killed_pids: Vec<u32>,
}

/// Verified per-process JIT grant runtime cache on the endpoint agent (#158).
#[derive(Debug)]
pub struct GrantCacheRuntime {
    signing_key: PublicKey,
    grants: BTreeMap<String, AgentGrant>,
    running: BTreeMap<String, Vec<RunningProcess>>,
    emitted_warnings: BTreeSet<(String, u64)>,
    pending_reports: Vec<GrantUseReport>,
}

impl GrantCacheRuntime {
    /// Creates an empty grant cache trusting `signing_key` (the server's
    /// policy-signing Ed25519 public key).
    #[must_use]
    pub fn new(signing_key: PublicKey) -> Self {
        Self {
            signing_key,
            grants: BTreeMap::new(),
            running: BTreeMap::new(),
            emitted_warnings: BTreeSet::new(),
            pending_reports: Vec::new(),
        }
    }

    /// Verifies and admits a signed grant record from a policy bundle or server
    /// push into the local cache.
    ///
    /// Rejects unsigned or tampered records with
    /// [`GrantCacheError::InvalidSignature`], and rejects path-only matchers
    /// with [`GrantCacheError::PathOnlyTargetDisallowed`].
    ///
    /// # Errors
    ///
    /// Returns [`GrantCacheError::InvalidSignature`] or
    /// [`GrantCacheError::PathOnlyTargetDisallowed`].
    pub fn ingest_signed_grant(&mut self, mut grant: AgentGrant) -> Result<(), GrantCacheError> {
        if grant.target.contains_path_only() {
            return Err(GrantCacheError::PathOnlyTargetDisallowed);
        }
        if !verify_grant_signature(&grant, &self.signing_key) {
            return Err(GrantCacheError::InvalidSignature);
        }
        // Preserve monotonic local state if the same grant is re-delivered
        // before check-in reconciliation finishes: never downgrade terminal
        // states or an already-Active grant back to Armed/Approved/Pending,
        // keep the higher use count, tighten the launch window, and re-derive
        // Consumed when uses are exhausted.
        if let Some(existing) = self.grants.get(&grant.id).cloned() {
            if existing.status.is_terminal() {
                if grant.status == GrantStatus::Revoked && existing.status != GrantStatus::Revoked {
                    let mut revoked = existing;
                    revoked.status = GrantStatus::Revoked;
                    revoked.use_count = revoked.use_count.max(grant.use_count);
                    self.grants.insert(revoked.id.clone(), revoked);
                }
                return Ok(());
            }
            if existing.status == GrantStatus::Active
                && matches!(
                    grant.status,
                    GrantStatus::Pending | GrantStatus::Approved | GrantStatus::Armed
                )
            {
                let mut preserved = existing;
                preserved.use_count = preserved.use_count.max(grant.use_count);
                if is_uses_exhausted(preserved.uses, preserved.use_count) {
                    preserved.status = GrantStatus::Consumed;
                }
                self.grants.insert(preserved.id.clone(), preserved);
                return Ok(());
            }

            grant.use_count = existing.use_count.max(grant.use_count);
            if existing.status == grant.status
                || (existing.status == GrantStatus::Active && grant.status.is_terminal())
            {
                grant.expiry.launch_window_not_before = existing
                    .expiry
                    .launch_window_not_before
                    .max(grant.expiry.launch_window_not_before);
                grant.expiry.launch_window_not_after = existing
                    .expiry
                    .launch_window_not_after
                    .min(grant.expiry.launch_window_not_after);
                grant.expiry.execution_not_after = match (
                    existing.expiry.execution_not_after,
                    grant.expiry.execution_not_after,
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                };
            }
            if let (Some(old_arm), Some(new_arm)) = (&existing.arm, &mut grant.arm)
                && new_arm.triggered_at.is_none()
            {
                new_arm.triggered_at = old_arm.triggered_at;
            }
            if let (Some(old_ds), Some(new_ds)) =
                (&existing.delayed_start, &mut grant.delayed_start)
                && new_ds.started_at.is_none()
            {
                new_ds.started_at = old_ds.started_at;
            }
        }
        if !grant.status.is_terminal() && is_uses_exhausted(grant.uses, grant.use_count) {
            grant.status = GrantStatus::Consumed;
        }
        self.grants.insert(grant.id.clone(), grant);
        Ok(())
    }

    /// Returns a cached grant by ID.
    #[must_use]
    pub fn get(&self, grant_id: &str) -> Option<&AgentGrant> {
        self.grants.get(grant_id)
    }

    /// Evaluates a candidate launch with explicit deny precedence:
    /// `BlockElevation` / `DropAdmin` rules **always win** over JIT grants.
    ///
    /// For `Armed` grants, a matching hash-pinned launch fires the grant
    /// (`Armed -> Active`, setting `launch_window_not_after = now +
    /// active_duration_secs`). For `Once` grants, the first launch marks the
    /// grant `Consumed` locally so a second launch is not elevated.
    pub fn evaluate_launch(
        &mut self,
        candidate: &LaunchCandidate,
        explicit_verdict: ExplicitRuleVerdict,
        now_secs: i64,
    ) -> LaunchDecision {
        // Explicit deny rules ALWAYS take precedence over JIT grants (#158).
        if matches!(
            explicit_verdict,
            ExplicitRuleVerdict::BlockElevation | ExplicitRuleVerdict::DropAdmin
        ) {
            return LaunchDecision::DeniedByExplicitRule {
                rule: explicit_verdict,
            };
        }

        let mut best_denial: Option<(NoGrantReason, bool)> = None;
        let matching_ids: Vec<String> = self
            .grants
            .values()
            .filter(|g| scope_matches(g, candidate) && g.target.matches(candidate))
            .map(|g| g.id.clone())
            .collect();

        for grant_id in matching_ids {
            let Some(grant) = self.grants.get_mut(&grant_id) else {
                continue;
            };
            let exec_permitted = grant
                .expiry
                .execution_not_after
                .is_some_and(|exp| now_secs <= exp);

            match grant.status {
                GrantStatus::Armed => {
                    let Some(arm) = grant.arm.as_mut() else {
                        continue;
                    };
                    if now_secs > arm.arm_expires_at {
                        grant.status = GrantStatus::ExpiredUnused;
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: grant.use_count,
                            status: grant.status,
                            reported_at: now_secs,
                        });
                        best_denial = Some((NoGrantReason::Expired, exec_permitted));
                        continue;
                    }
                    if !arm
                        .pinned_sha256
                        .eq_ignore_ascii_case(&candidate.file_sha256)
                    {
                        continue;
                    }
                    if is_uses_exhausted(grant.uses, grant.use_count) {
                        grant.status = GrantStatus::Consumed;
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: grant.use_count,
                            status: GrantStatus::Consumed,
                            reported_at: now_secs,
                        });
                        best_denial = Some((NoGrantReason::Consumed, exec_permitted));
                        continue;
                    }
                    // Arm-and-trigger fires! Set launch window to now + active_duration_secs.
                    let active_secs = i64::try_from(arm.active_duration_secs).unwrap_or(3_600);
                    arm.triggered_at = Some(now_secs);
                    grant.status = GrantStatus::Active;
                    grant.expiry.launch_window_not_before = now_secs;
                    grant.expiry.launch_window_not_after = now_secs.saturating_add(active_secs);

                    let token_profile = grant.token_profile;
                    let children = grant.children;
                    let exec_ok = grant
                        .expiry
                        .execution_not_after
                        .is_none_or(|exp| now_secs <= exp);
                    consume_one_use(grant, now_secs, &mut self.pending_reports);
                    self.running
                        .entry(grant_id.clone())
                        .or_default()
                        .push(RunningProcess {
                            pid: candidate.pid,
                            launched_at: now_secs,
                        });
                    return LaunchDecision::Elevate {
                        grant_id,
                        token_profile,
                        children,
                        launch_source: "jit_grant",
                        triggered_armed: true,
                        execution_permitted: exec_ok,
                    };
                }
                GrantStatus::Active => {
                    if now_secs < grant.expiry.launch_window_not_before {
                        continue;
                    }
                    if now_secs > grant.expiry.launch_window_not_after {
                        grant.status = if grant.use_count == 0 {
                            GrantStatus::ExpiredUnused
                        } else {
                            GrantStatus::Expired
                        };
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: grant.use_count,
                            status: grant.status,
                            reported_at: now_secs,
                        });
                        best_denial = Some((NoGrantReason::Expired, exec_permitted));
                        continue;
                    }
                    if is_uses_exhausted(grant.uses, grant.use_count) {
                        grant.status = GrantStatus::Consumed;
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: grant.use_count,
                            status: GrantStatus::Consumed,
                            reported_at: now_secs,
                        });
                        best_denial = Some((NoGrantReason::Consumed, exec_permitted));
                        continue;
                    }
                    let token_profile = grant.token_profile;
                    let children = grant.children;
                    let exec_ok = grant
                        .expiry
                        .execution_not_after
                        .is_none_or(|exp| now_secs <= exp);
                    consume_one_use(grant, now_secs, &mut self.pending_reports);
                    self.running
                        .entry(grant_id.clone())
                        .or_default()
                        .push(RunningProcess {
                            pid: candidate.pid,
                            launched_at: now_secs,
                        });
                    return LaunchDecision::Elevate {
                        grant_id,
                        token_profile,
                        children,
                        launch_source: "jit_grant",
                        triggered_armed: false,
                        execution_permitted: exec_ok,
                    };
                }
                GrantStatus::Approved => {
                    if let Some(ds) = &grant.delayed_start
                        && now_secs > ds.start_deadline
                    {
                        grant.status = GrantStatus::ExpiredUnused;
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: 0,
                            status: GrantStatus::ExpiredUnused,
                            reported_at: now_secs,
                        });
                        best_denial = Some((NoGrantReason::Expired, exec_permitted));
                    } else {
                        best_denial = Some((NoGrantReason::DelayedStartNotStarted, exec_permitted));
                    }
                }
                GrantStatus::Consumed => {
                    best_denial = Some((NoGrantReason::Consumed, exec_permitted));
                }
                GrantStatus::Revoked => {
                    best_denial = Some((NoGrantReason::Revoked, exec_permitted));
                }
                GrantStatus::Expired | GrantStatus::ExpiredUnused => {
                    best_denial = Some((NoGrantReason::Expired, exec_permitted));
                }
                GrantStatus::Pending | GrantStatus::Rejected => {}
            }
        }

        let (reason, execution_permitted) =
            best_denial.unwrap_or((NoGrantReason::NoMatchingGrant, false));
        LaunchDecision::NotElevated {
            reason,
            execution_permitted,
        }
    }

    /// Starts a delayed-start `Approved` grant immediately (`StartNow`).
    ///
    /// # Errors
    ///
    /// Returns [`GrantCacheError::NotFound`], [`GrantCacheError::InvalidState`],
    /// or [`GrantCacheError::WindowExpired`].
    pub fn start_now(&mut self, grant_id: &str, now_secs: i64) -> Result<(), GrantCacheError> {
        let Some(grant) = self.grants.get_mut(grant_id) else {
            return Err(GrantCacheError::NotFound);
        };
        if grant.status != GrantStatus::Approved {
            return Err(GrantCacheError::InvalidState(grant.status));
        }
        let Some(ds) = grant.delayed_start.as_mut() else {
            return Err(GrantCacheError::InvalidState(grant.status));
        };
        if now_secs > ds.start_deadline {
            grant.status = GrantStatus::ExpiredUnused;
            self.pending_reports.push(GrantUseReport {
                grant_id: grant.id.clone(),
                use_count: 0,
                status: GrantStatus::ExpiredUnused,
                reported_at: now_secs,
            });
            return Err(GrantCacheError::WindowExpired);
        }
        let active_secs = i64::try_from(ds.active_duration_secs).unwrap_or(3_600);
        ds.started_at = Some(now_secs);
        grant.status = GrantStatus::Active;
        grant.expiry.launch_window_not_before = now_secs;
        grant.expiry.launch_window_not_after = now_secs.saturating_add(active_secs);
        self.pending_reports.push(GrantUseReport {
            grant_id: grant.id.clone(),
            use_count: grant.use_count,
            status: GrantStatus::Active,
            reported_at: now_secs,
        });
        Ok(())
    }

    /// Returns the remaining delayed-start countdown in seconds for an
    /// `Approved` grant, or `None` if not in delayed-start mode.
    #[must_use]
    pub fn delayed_start_countdown(&self, grant_id: &str, now_secs: i64) -> Option<u64> {
        let grant = self.grants.get(grant_id)?;
        if grant.status != GrantStatus::Approved {
            return None;
        }
        let ds = grant.delayed_start.as_ref()?;
        if now_secs >= ds.start_deadline {
            Some(0)
        } else {
            u64::try_from(ds.start_deadline - now_secs).ok()
        }
    }

    /// Handles the user clicking `"End now"` from an expiry warning toast,
    /// expiring the grant early and optionally terminating its tracked trees.
    ///
    /// # Errors
    ///
    /// Returns [`GrantCacheError::NotFound`] if the grant is unknown.
    pub fn end_now(
        &mut self,
        grant_id: &str,
        now_secs: i64,
        kill_running: bool,
        killer: &dyn ProcessTreeKiller,
    ) -> Result<Vec<u32>, GrantCacheError> {
        let Some(grant) = self.grants.get_mut(grant_id) else {
            return Err(GrantCacheError::NotFound);
        };
        if !grant.status.is_terminal() {
            grant.status = if grant.use_count == 0 {
                GrantStatus::ExpiredUnused
            } else {
                GrantStatus::Expired
            };
            self.pending_reports.push(GrantUseReport {
                grant_id: grant.id.clone(),
                use_count: grant.use_count,
                status: grant.status,
                reported_at: now_secs,
            });
        }
        let mut killed = Vec::new();
        if kill_running && let Some(procs) = self.running.remove(grant_id) {
            for proc in procs {
                if killer.kill_tree(proc.pid, "user clicked End now") {
                    killed.push(proc.pid);
                }
            }
        }
        Ok(killed)
    }

    /// Revokes a cached grant immediately (triggered on check-in or push
    /// channel) and terminates running elevated process trees when
    /// `kill_on_revoke` is enabled.
    pub fn revoke_grant(
        &mut self,
        grant_id: &str,
        reason: &str,
        override_kill_on_revoke: Option<bool>,
        now_secs: i64,
        killer: &dyn ProcessTreeKiller,
    ) -> Vec<u32> {
        let mut killed = Vec::new();
        let Some(grant) = self.grants.get_mut(grant_id) else {
            return killed;
        };
        let should_kill = override_kill_on_revoke.unwrap_or(grant.kill_on_revoke);
        grant.status = GrantStatus::Revoked;
        self.pending_reports.push(GrantUseReport {
            grant_id: grant.id.clone(),
            use_count: grant.use_count,
            status: GrantStatus::Revoked,
            reported_at: now_secs,
        });
        if should_kill && let Some(procs) = self.running.remove(grant_id) {
            for proc in procs {
                if killer.kill_tree(proc.pid, reason) {
                    killed.push(proc.pid);
                }
            }
        }
        killed
    }

    /// Immediately revokes every non-terminal grant when device risk escalates
    /// to `High`, terminating running elevated process trees where
    /// `kill_on_revoke` is set.
    pub fn on_device_risk_high(
        &mut self,
        now_secs: i64,
        killer: &dyn ProcessTreeKiller,
    ) -> Vec<u32> {
        let ids: Vec<String> = self
            .grants
            .values()
            .filter(|g| !g.status.is_terminal())
            .map(|g| g.id.clone())
            .collect();
        let mut killed = Vec::new();
        for id in ids {
            killed.extend(self.revoke_grant(
                &id,
                "device risk escalated to high",
                None,
                now_secs,
                killer,
            ));
        }
        killed
    }

    /// Periodic tick using deterministic clock `now_secs`:
    /// 1. Transitions expired `Approved`/`Armed`/`Active` grants (`ExpiredUnused`
    ///    when `use_count == 0`, else `Expired`). Already-running processes are
    ///    NOT killed on launch-window expiry (launch window vs process lifetime).
    /// 2. Terminates running process trees whose explicit
    ///    `run_duration_limit_secs` has elapsed.
    /// 3. Emits T-5m / T-1m expiry warnings once per threshold.
    pub fn tick(&mut self, now_secs: i64, killer: &dyn ProcessTreeKiller) -> GrantTickReport {
        let mut report = GrantTickReport::default();

        for grant in self.grants.values_mut() {
            match grant.status {
                GrantStatus::Approved => {
                    if let Some(ds) = &grant.delayed_start
                        && now_secs > ds.start_deadline
                    {
                        grant.status = GrantStatus::ExpiredUnused;
                        report.expired_grants.push(grant.id.clone());
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: 0,
                            status: GrantStatus::ExpiredUnused,
                            reported_at: now_secs,
                        });
                    }
                }
                GrantStatus::Armed => {
                    if let Some(arm) = &grant.arm
                        && now_secs > arm.arm_expires_at
                    {
                        grant.status = GrantStatus::ExpiredUnused;
                        report.expired_grants.push(grant.id.clone());
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: 0,
                            status: GrantStatus::ExpiredUnused,
                            reported_at: now_secs,
                        });
                    }
                }
                GrantStatus::Active => {
                    if now_secs > grant.expiry.launch_window_not_after {
                        grant.status = if grant.use_count == 0 {
                            GrantStatus::ExpiredUnused
                        } else {
                            GrantStatus::Expired
                        };
                        report.expired_grants.push(grant.id.clone());
                        self.pending_reports.push(GrantUseReport {
                            grant_id: grant.id.clone(),
                            use_count: grant.use_count,
                            status: grant.status,
                            reported_at: now_secs,
                        });
                    } else {
                        let remaining =
                            u64::try_from((grant.expiry.launch_window_not_after - now_secs).max(0))
                                .unwrap_or(0);
                        for &threshold in &grant.expiry.warn_before_expiry_secs {
                            if remaining <= threshold
                                && self.emitted_warnings.insert((grant.id.clone(), threshold))
                            {
                                report.warnings.push(ExpiryWarningNotice {
                                    grant_id: grant.id.clone(),
                                    user_sid: grant.scope_user.clone(),
                                    threshold_secs: threshold,
                                    remaining_secs: remaining,
                                    end_now_available: true,
                                    emitted_at: now_secs,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }

            // Enforce optional hard process-tree run_duration_limit_secs
            // independently of the launch window.
            if let Some(limit_secs) = grant.expiry.run_duration_limit_secs
                && let Some(procs) = self.running.get_mut(&grant.id)
            {
                let limit_i64 = i64::try_from(limit_secs).unwrap_or(i64::MAX);
                procs.retain(|p| {
                    if now_secs >= p.launched_at.saturating_add(limit_i64) {
                        if killer.kill_tree(p.pid, "run_duration_limit exceeded") {
                            report.killed_pids.push(p.pid);
                        }
                        false
                    } else {
                        true
                    }
                });
            }
        }

        report
    }

    /// Drains queued use-counter and status reports for the next server
    /// check-in.
    pub fn drain_use_reports(&mut self) -> Vec<GrantUseReport> {
        std::mem::take(&mut self.pending_reports)
    }

    /// Returns PIDs currently tracked as launched under `grant_id`.
    #[must_use]
    pub fn tracked_pids(&self, grant_id: &str) -> Vec<u32> {
        self.running
            .get(grant_id)
            .map(|v| v.iter().map(|p| p.pid).collect())
            .unwrap_or_default()
    }
}

fn scope_matches(grant: &AgentGrant, candidate: &LaunchCandidate) -> bool {
    if !grant.scope_user.eq_ignore_ascii_case(&candidate.user_sid) {
        return false;
    }
    match &grant.scope_device {
        GrantScopeDevice::Device { device_id } => device_id == &candidate.device_id,
        GrantScopeDevice::DeviceGroup { group_id } => {
            candidate.group_ids.iter().any(|g| g == group_id)
        }
        GrantScopeDevice::Tenant => true,
    }
}

const fn is_uses_exhausted(uses: GrantUses, use_count: u32) -> bool {
    match uses {
        GrantUses::Once => use_count >= 1,
        GrantUses::Limited { max_uses } => use_count >= max_uses,
        GrantUses::Unlimited => false,
    }
}

fn consume_one_use(grant: &mut AgentGrant, now_secs: i64, reports: &mut Vec<GrantUseReport>) {
    grant.use_count = grant.use_count.saturating_add(1);
    if is_uses_exhausted(grant.uses, grant.use_count) {
        grant.status = GrantStatus::Consumed;
    }
    reports.push(GrantUseReport {
        grant_id: grant.id.clone(),
        use_count: grant.use_count,
        status: grant.status,
        reported_at: now_secs,
    });
}
