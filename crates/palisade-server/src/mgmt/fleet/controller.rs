//! What the server does on its own: moves deployments along as computers
//! report, and applies assignment rules.

use std::collections::BTreeMap;
use std::time::Duration;

use palisade_proto::events::{TenantId, Uuid7};
use sqlx::types::Uuid;

use super::routes::place;
use crate::db::DbError;
use crate::mgmt::deploy::{PolicyDeployment, RingMetrics, canary_bucket};
use crate::mgmt::groups::{ManagedComputer, PLACED_BY_RULE};
use crate::mgmt::persist::{change_tx, change_tx_to_read};
use crate::mgmt::{MgmtState, pql};

const INTERVAL: Duration = Duration::from_secs(10);
/// Check-in intervals that computers get to apply a ring's policy before
/// those that have not are counted as failures.
const GRACE_INTERVALS: i64 = 4;

/// The computers of the ring that is active, and what they report.
struct Ring {
    metrics: RingMetrics,
    /// Every computer that is reachable runs what it should.
    settled: bool,
    /// Every computer it is for has a later deployment's revisions.
    taken_over: bool,
}

fn blocks_per_hour(
    state: &MgmtState,
    tenant: &str,
    computers: &[&ManagedComputer],
    since: i64,
) -> u32 {
    let hosts: std::collections::BTreeSet<&str> = computers.iter().map(|c| c.id.as_str()).collect();
    let now = state.now_secs();
    let blocked = state
        .events
        .records_for_tenant(tenant)
        .iter()
        .filter(|e| {
            let text = |k: &str| e.get(k).and_then(serde_json::Value::as_str);
            text("decision") == Some("block")
                && text("device_id").is_some_and(|d| hosts.contains(d))
                && text("occurred_at")
                    .and_then(pql::parse_timestamp_secs)
                    .is_some_and(|at| at >= since)
        })
        .count();
    // Counted over at least an hour, so one early block is not a storm.
    let hours = u64::try_from((now - since).max(3600)).unwrap_or(3600);
    let per_hour = u64::try_from(blocked)
        .unwrap_or(u64::MAX)
        .saturating_mul(100 * 3600)
        / (hours.saturating_mul(u64::try_from(computers.len().max(1)).unwrap_or(1)));
    u32::try_from(per_hour).unwrap_or(u32::MAX)
}

impl MgmtState {
    /// What the active ring's computers report about the revisions in `dep`.
    fn active_ring(&self, dep: &PolicyDeployment) -> Option<Ring> {
        let ring = dep.rings.get(dep.current_ring)?;
        let groups = super::publish::rollout_groups(self, &dep.tenant_id);
        let all = self.groups.list_computers(&dep.tenant_id);
        // The revisions of this deployment that a computer should have.
        let wanted = |c: &ManagedComputer| -> Vec<(&str, i64)> {
            let group = groups.iter().find(|g| g.id == c.primary_group_id);
            dep.items
                .iter()
                .filter(|i| group.is_some_and(|g| g.policies.contains(&i.policy_id)))
                .map(|i| (i.policy_id.as_str(), i.revision_no))
                .collect()
        };
        // A later deployment of the same policy may have taken a computer over.
        let has = |given: &BTreeMap<String, i64>, c: &ManagedComputer| {
            wanted(c).iter().all(|(p, n)| given.get(*p) == Some(n))
        };
        let (targets, taken_over): (Vec<&ManagedComputer>, Vec<&ManagedComputer>) = all
            .iter()
            .filter(|c| c.device.as_ref().is_some_and(|d| !d.quarantined))
            .filter(|c| {
                groups.iter().any(|g| {
                    g.id == c.primary_group_id
                        && dep.targets(dep.current_ring, g)
                        && dep.items.iter().any(|i| g.policies.contains(&i.policy_id))
                }) && ring.percent.is_none_or(|p| {
                    p >= 100 || canary_bucket(&c.id, &dep.tenant_id) < u16::from(p) * 100
                })
            })
            .partition(|c| has(&c.desired_revisions, c));
        let online: Vec<&ManagedComputer> = targets
            .iter()
            .copied()
            .filter(|c| {
                c.device
                    .as_ref()
                    .is_some_and(|d| matches!(d.connectivity.as_str(), "online" | "polling"))
            })
            .collect();
        let applied = online
            .iter()
            .filter(|c| {
                c.device.as_ref().is_some_and(|d| d.policy_current) && has(&c.applied_revisions, c)
            })
            .count();
        let unhealthy = online
            .iter()
            .filter(|c| {
                c.device
                    .as_ref()
                    .is_some_and(|d| d.health.as_deref() == Some("unhealthy"))
            })
            .count();
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let since = ring.activated_at_secs.unwrap_or(dep.started_at_secs);
        Some(Ring {
            settled: applied == online.len(),
            taken_over: targets.is_empty() && !taken_over.is_empty(),
            metrics: RingMetrics {
                online_targets: count(online.len()),
                applied_targets: count(applied),
                failed_targets: count(online.len() - applied),
                health_regressions: count(unhealthy),
                block_delta_x100: blocks_per_hour(self, &dep.tenant_id, &online, since),
                elapsed_soak_secs: 0,
                manual_approved: ring.metrics.manual_approved,
                cohort_known_empty: targets.is_empty(),
            },
        })
    }

    /// The metrics of a deployment's active ring, from its computers.
    pub(crate) fn ring_metrics(&self, dep: &PolicyDeployment) -> Option<RingMetrics> {
        self.fleet.get()?;
        self.active_ring(dep).map(|r| r.metrics)
    }

    /// Evaluates the active ring of every deployment whose computers have
    /// reported, or have had time to.
    fn evaluate_rings(&self) {
        let Some(link) = self.fleet.get() else {
            return;
        };
        let now = self.now_secs();
        let grace = i64::from(link.service.checkin_interval_s()).saturating_mul(GRACE_INTERVALS);
        for dep in self.deploy.in_progress() {
            let (Some(ring), Some(active)) =
                (self.active_ring(&dep), dep.rings.get(dep.current_ring))
            else {
                continue;
            };
            let waited =
                now.saturating_sub(active.activated_at_secs.unwrap_or(dep.started_at_secs));
            if ring.taken_over {
                // The list of computers can be older than the deployment.
                if waited >= grace && self.deploy.abort(&dep.tenant_id, &dep.id, now).is_ok() {
                    tracing::info!(event = "deployment.superseded", deployment = %dep.id,
                        "a later deployment replaced this one on every computer");
                }
                continue;
            }
            // An empty ring waits for somebody to say it may be.
            let nobody = ring.metrics.online_targets == 0
                && !(ring.metrics.cohort_known_empty && active.gate.allow_empty_cohort);
            // Nothing new to say while the ring soaks or waits for approval.
            let same = RingMetrics {
                elapsed_soak_secs: active.metrics.elapsed_soak_secs,
                ..ring.metrics.clone()
            } == active.metrics;
            let holds = waited < i64::from(active.soak_secs)
                || (active.gate.require_manual_approval && !ring.metrics.manual_approved);
            let told = same && holds && active.last_evaluation.as_ref().is_some_and(|e| e.waiting);
            if nobody || told || (!ring.settled && waited < grace) {
                continue;
            }
            match self.deploy.evaluate_ring_checked(
                &dep.tenant_id,
                &dep.id,
                Some(dep.current_ring),
                ring.metrics,
                now,
            ) {
                Ok((after, verdict)) => {
                    if after.state != dep.state || after.current_ring != dep.current_ring {
                        tracing::info!(
                            event = "deployment.advanced",
                            deployment = %dep.id, state = ?after.state, ring = after.current_ring,
                            reasons = verdict.reasons.join("; "),
                            "a deployment moved on"
                        );
                        self.publish_live_event(
                            &dep.tenant_id,
                            "deployment.updated",
                            serde_json::json!({
                                "deployment_id": dep.id, "state": after.state,
                                "current_ring": after.current_ring,
                            }),
                        );
                    }
                }
                Err(e) => tracing::warn!(deployment = %dep.id, error = %e,
                    "a deployment could not be evaluated"),
            }
        }
    }

    /// Computers that assignment rules want elsewhere, by tenant and group.
    fn rule_moves(&self) -> BTreeMap<(TenantId, Uuid7, String), Vec<Uuid>> {
        let mut moves: BTreeMap<_, Vec<Uuid>> = BTreeMap::new();
        for tenant in self.tenants.list_all() {
            let rules = self.groups.list_assignment_rules(&tenant.id);
            let Ok(tenant_id) = tenant.id.parse().map(TenantId) else {
                continue;
            };
            let Ok(found) =
                self.groups
                    .preview_assignment_rules(&tenant.id, &rules, self.now_secs())
            else {
                continue;
            };
            for m in found {
                if let (Ok(group), Ok(computer)) = (m.to_group_id.parse(), m.computer_id.parse()) {
                    moves
                        .entry((tenant_id, group, m.matched_rule))
                        .or_default()
                        .push(computer);
                }
            }
        }
        moves
    }

    /// Moves computers to the groups that the assignment rules say. Must run
    /// inside a change.
    pub(crate) async fn apply_assignment_rules(&self) -> Result<u64, DbError> {
        let Some(link) = self.fleet.get() else {
            return Ok(0);
        };
        {
            let mut change = change_tx_to_read().await?;
            let computers =
                super::computers::read(change.tx()?, &link.service, link.service.now()).await?;
            self.groups.set_enrolled(computers);
        }
        let moves = self.rule_moves();
        let mut moved = 0;
        if moves.is_empty() {
            return Ok(moved);
        }
        let mut change = change_tx().await?;
        for ((tenant, group, rule), computers) in moves {
            moved += place(
                change.tx()?,
                tenant,
                &computers,
                group,
                &format!("{PLACED_BY_RULE}{rule}"),
                None,
            )
            .await?;
            tracing::info!(event = "computers.assigned", tenant = %tenant.0, %group, rule,
                computers = computers.len(), "an assignment rule moved computers");
        }
        Ok(moved)
    }

    async fn fleet_tick(&self) -> Result<(), DbError> {
        let Some(link) = self.fleet.get() else {
            return Ok(());
        };
        link.refresh(self, true).await?;
        link.refresh_events(self).await?;
        self.sync_fleet(async {
            self.evaluate_rings();
            self.apply_assignment_rules().await.map(|_| ())
        })
        .await
    }

    /// One round of [`MgmtState::run_fleet_controller`], for tests.
    #[doc(hidden)]
    pub async fn fleet_tick_for_tests(&self) -> Result<(), DbError> {
        self.fleet_tick().await
    }

    /// Reads the devices again now, for tests.
    #[doc(hidden)]
    pub async fn refresh_fleet_for_tests(&self) {
        if let Some(link) = self.fleet.get()
            && let Err(e) = link.refresh(self, true).await
        {
            tracing::error!(error = %e, "the devices could not be read");
        }
    }

    /// Runs until the task is stopped.
    pub async fn run_fleet_controller(self) {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = self.fleet_tick().await {
                tracing::warn!(error = %e, "deployments and assignments were not updated; retrying");
            }
        }
    }
}
