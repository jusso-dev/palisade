//! Automated response actions and their safety guardrails (#201).
//!
//! Actions are a closed, typed set ([`ActionSpec`]). There is deliberately
//! **no arbitrary remote script or command execution**: the agent action
//! is the whitelisted [`AgentAction`] enum, and unknown action types or
//! fields fail to deserialize.
//!
//! Every action an alert would run becomes an [`ActionRecord`] on the
//! alert (its action log). [`Guardrails`] decide before dispatch whether
//! it runs now, needs a human to confirm it, or is rate limited:
//!
//! - host isolation is capped per tenant per hour (default 10); beyond the
//!   cap isolation waits for confirmation;
//! - every rule and every host has an hourly action budget; a disruptive
//!   action beyond it waits for confirmation and any other action is
//!   recorded as rate limited;
//! - `block_hash` waits for confirmation unless the rule sets
//!   `require_confirmation: false`.
//!
//! Dispatch goes through an [`ActionDispatcher`] (the notification,
//! ticketing, webhook, syslog and agent command integrations implement it).
//! Failures are retried with exponential backoff up to
//! [`GuardrailConfig::max_attempts`], and the status stays visible on the
//! alert. Every dispatch, confirmation and refusal produces an
//! [`AutomationAudit`] that the service writes to the admin audit log as
//! `admin.automation.*` under the automation service identity.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::Duration;
use crate::mgmt::tracked::{Part, TouchMap, Tracked, key_text, lock_tracked};

/// The service identity automated actions run as.
pub const SERVICE_IDENTITY: &str = "service:alert-automation";
/// Longest policy enable/disable expiry (30 days).
pub const MAX_POLICY_EXPIRY_SECS: u64 = 30 * 24 * 60 * 60;
/// Most entries kept in the dispatch outbox across all tenants.
pub const MAX_OUTBOX: usize = 10_000;
/// Most entries kept in the dispatch outbox for one tenant.
pub const MAX_OUTBOX_PER_TENANT: usize = 2_000;

/// A built-in agent action. This is the whole list: the agent never runs
/// administrator-supplied scripts or commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentAction {
    /// Collect the agent's diagnostic bundle.
    CollectDiagnosticBundle,
    /// Fetch and apply the current policy now.
    RefreshPolicy,
    /// Rescan the software inventory.
    RescanInventory,
}

const fn yes() -> bool {
    true
}

/// One action a rule runs when it fires in active mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionSpec {
    /// Send a notification through the notification centre channels.
    Notify {
        /// Channel IDs (empty: the tenant's default alert routing).
        #[serde(default)]
        channels: Vec<String>,
        /// Template ID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template: Option<String>,
    },
    /// Open a ticket.
    CreateTicket {
        /// Ticketing connection ID (empty: the tenant default).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection: Option<String>,
        /// Queue or project.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        queue: Option<String>,
    },
    /// Comment on, or change the state of, the alert's ticket.
    UpdateTicket {
        /// Comment text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        /// New ticket state.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<String>,
    },
    /// Call a configured outbound webhook subscription.
    Webhook {
        /// Webhook subscription ID (URLs are configured there, behind the
        /// egress guard, not in rules).
        subscription: String,
    },
    /// Send the alert itself to syslog destinations.
    SyslogForwardAlert {
        /// Destination names (empty: every destination).
        #[serde(default)]
        destinations: Vec<String>,
    },
    /// Enable a policy.
    EnablePolicy {
        /// The policy.
        policy_id: String,
        /// Revert after this long.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_after: Option<Duration>,
    },
    /// Disable a policy.
    DisablePolicy {
        /// The policy.
        policy_id: String,
        /// Revert after this long.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_after: Option<Duration>,
    },
    /// Network-isolate the event's host.
    IsolateHost,
    /// Release the event's host from isolation.
    ReleaseIsolation,
    /// Put the event's host into lockdown.
    LockdownHost {
        /// Lift the lockdown after this long.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration: Option<Duration>,
    },
    /// Kill the matching process (by process key) on the source host.
    KillProcess,
    /// Propose a tenant blocklist rule for the event's file hash.
    BlockHash {
        /// Wait for a human to confirm (the default).
        #[serde(default = "yes")]
        require_confirmation: bool,
    },
    /// Run a whitelisted built-in agent action on the source host.
    RunAgentAction {
        /// The action.
        action: AgentAction,
    },
}

impl ActionSpec {
    /// The stable action name, used in audit verbs and rate limits.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Notify { .. } => "notify",
            Self::CreateTicket { .. } => "create_ticket",
            Self::UpdateTicket { .. } => "update_ticket",
            Self::Webhook { .. } => "webhook",
            Self::SyslogForwardAlert { .. } => "syslog_forward_alert",
            Self::EnablePolicy { .. } => "enable_policy",
            Self::DisablePolicy { .. } => "disable_policy",
            Self::IsolateHost => "isolate_host",
            Self::ReleaseIsolation => "release_isolation",
            Self::LockdownHost { .. } => "lockdown_host",
            Self::KillProcess => "kill_process",
            Self::BlockHash { .. } => "block_hash",
            Self::RunAgentAction { .. } => "run_agent_action",
        }
    }

    /// Whether the action changes endpoint or policy state, rather than
    /// only telling someone.
    #[must_use]
    pub const fn is_disruptive(&self) -> bool {
        matches!(
            self,
            Self::EnablePolicy { .. }
                | Self::DisablePolicy { .. }
                | Self::IsolateHost
                | Self::LockdownHost { .. }
                | Self::KillProcess
                | Self::BlockHash { .. }
        )
    }

    /// Whether the action needs the event's host.
    #[must_use]
    pub const fn needs_host(&self) -> bool {
        matches!(
            self,
            Self::IsolateHost
                | Self::ReleaseIsolation
                | Self::LockdownHost { .. }
                | Self::KillProcess
                | Self::RunAgentAction { .. }
        )
    }

    /// Checks the action's own fields.
    ///
    /// # Errors
    ///
    /// Returns a message for an empty ID or an out-of-range duration.
    pub fn validate(&self) -> Result<(), String> {
        let id_ok = |s: &str| !s.trim().is_empty() && s.len() <= 128;
        match self {
            Self::Webhook { subscription } if !id_ok(subscription) => {
                Err("webhook subscription must be 1-128 bytes".to_owned())
            }
            Self::EnablePolicy {
                policy_id,
                expires_after,
            }
            | Self::DisablePolicy {
                policy_id,
                expires_after,
            } => {
                if !id_ok(policy_id) {
                    return Err("policy_id must be 1-128 bytes".to_owned());
                }
                if expires_after.is_some_and(|d| d.secs() == 0 || d.secs() > MAX_POLICY_EXPIRY_SECS)
                {
                    return Err("expires_after must be between 1s and 30d".to_owned());
                }
                Ok(())
            }
            Self::LockdownHost { duration: Some(d) } if d.secs() == 0 || d.secs() > 86_400 * 7 => {
                Err("lockdown duration must be between 1s and 7d".to_owned())
            }
            Self::Notify { channels, .. } if channels.len() > 16 => {
                Err("at most 16 channels".to_owned())
            }
            Self::SyslogForwardAlert { destinations } if destinations.len() > 16 => {
                Err("at most 16 destinations".to_owned())
            }
            _ => Ok(()),
        }
    }
}

/// Where an action stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    /// Not run because the rule is in monitor mode (`would_act`).
    WouldAct,
    /// Waiting for dispatch or a retry.
    Pending,
    /// Dispatched successfully.
    Succeeded,
    /// Failed; retried until attempts run out.
    Failed,
    /// Waiting for a human to confirm it.
    AwaitingConfirmation,
    /// Refused by a rate limit.
    RateLimited,
    /// Skipped because the event lacks what the action needs.
    Skipped,
    /// A human declined it.
    Declined,
}

/// One entry in an alert's action log.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    /// Unique ID within the alert.
    pub id: String,
    /// The action.
    pub spec: ActionSpec,
    /// Where it stands.
    pub status: ActionStatus,
    /// Attempts made.
    pub attempts: u32,
    /// The last error or the reason it did not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The dispatcher's reference (ticket ID, command ID, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Next retry, seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_secs: Option<i64>,
    /// The host the action targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// The process key, for `kill_process`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<String>,
    /// The file SHA-256, for `block_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Who confirmed or declined it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Last change, seconds since the epoch.
    pub updated_secs: i64,
}

impl ActionRecord {
    /// Whether it failed and may be tried again now.
    pub(super) fn is_due(&self, now_secs: i64) -> bool {
        self.status == ActionStatus::Failed && self.next_attempt_secs.is_some_and(|n| n <= now_secs)
    }
}

const fn service_identity() -> &'static str {
    SERVICE_IDENTITY
}

/// What a dispatcher is asked to do.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// The tenant.
    pub tenant_id: String,
    /// The alert.
    pub alert_id: String,
    /// The rule.
    pub rule_id: String,
    /// The action record ID.
    pub action_id: String,
    /// The action.
    pub spec: ActionSpec,
    /// The target host.
    pub host_id: Option<String>,
    /// The process key, for `kill_process`.
    pub process_key: Option<String>,
    /// The file SHA-256, for `block_hash`.
    pub sha256: Option<String>,
    /// The service identity it runs as.
    #[serde(skip_deserializing, default = "service_identity")]
    pub identity: &'static str,
    /// A compact alert summary for messages.
    pub summary: Value,
}

/// Sends actions to the integrations that carry them out.
pub trait ActionDispatcher: Send + Sync + std::fmt::Debug {
    /// Dispatches one action. Returns a reference on success.
    ///
    /// # Errors
    ///
    /// Returns a message on failure; the action is retried.
    fn dispatch(&self, request: &ActionRequest) -> Result<String, String>;

    /// Whether [`Self::dispatch`] queues the action for asynchronous delivery
    /// rather than completing it synchronously. Asynchronous dispatchers leave
    /// the parent alert's [`ActionRecord`] in [`ActionStatus::Pending`] until
    /// the background worker reports delivery via
    /// [`super::AlertingService::record_outbox_outcome`].
    fn is_async(&self) -> bool {
        false
    }

    /// What it stores (ADR 0023).
    fn parts(&self) -> Vec<Part<'_>> {
        Vec::new()
    }
}

/// Lifecycle status of an entry in [`OutboxDispatcher`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    /// Queued and waiting for its first delivery attempt.
    #[default]
    Pending,
    /// Claimed by a worker under a bounded lease.
    InFlight,
    /// Delivered to its downstream sink.
    Dispatched,
    /// Delivery failed; waiting for its next retry window.
    Failed,
    /// Delivery exhausted all retries or failed permanently.
    DeadLettered,
}

impl OutboxStatus {
    /// Whether this entry has finished processing and will not be claimed again.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Dispatched | Self::DeadLettered)
    }
}

/// One persisted entry in [`OutboxDispatcher`].
///
/// The underlying [`ActionRequest`] is flattened so legacy bare `ActionRequest`
/// rows persisted under `"alert_action"` deserialize cleanly as [`OutboxStatus::Pending`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OutboxEntry {
    /// The action request to execute.
    #[serde(flatten)]
    pub request: ActionRequest,
    /// Current delivery status.
    #[serde(default)]
    pub status: OutboxStatus,
    /// Number of downstream delivery attempts completed.
    #[serde(default)]
    pub attempts: u32,
    /// Earliest Unix timestamp (seconds) when the next attempt may run.
    #[serde(default)]
    pub next_attempt_secs: i64,
    /// Lease expiry (Unix seconds) while [`OutboxStatus::InFlight`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until_secs: Option<i64>,
    /// Reference returned by the downstream sink on [`OutboxStatus::Dispatched`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Last error returned by the downstream sink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Timestamp (Unix seconds) of the most recent status transition.
    #[serde(default)]
    pub updated_secs: i64,
}

impl OutboxEntry {
    /// Creates a new pending outbox entry for `request`.
    #[must_use]
    pub fn pending(request: ActionRequest) -> Self {
        Self {
            request,
            status: OutboxStatus::Pending,
            attempts: 0,
            next_attempt_secs: 0,
            lease_until_secs: None,
            reference: None,
            last_error: None,
            updated_secs: 0,
        }
    }

    fn matches_idempotency_key(&self, req: &ActionRequest) -> bool {
        self.request.tenant_id == req.tenant_id
            && self.request.alert_id == req.alert_id
            && self.request.action_id == req.action_id
    }

    fn is_claimable(&self, now_secs: i64) -> bool {
        match self.status {
            OutboxStatus::Pending | OutboxStatus::Failed => self.next_attempt_secs <= now_secs,
            OutboxStatus::InFlight => self.lease_until_secs.is_none_or(|until| until <= now_secs),
            OutboxStatus::Dispatched | OutboxStatus::DeadLettered => false,
        }
    }
}

/// Snapshot counts of entries in [`OutboxDispatcher`] by status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboxCounts {
    /// Pending entries.
    pub pending: usize,
    /// Currently leased in-flight entries.
    pub in_flight: usize,
    /// Successfully dispatched entries.
    pub dispatched: usize,
    /// Failed entries awaiting retry.
    pub failed: usize,
    /// Dead-lettered entries.
    pub dead_lettered: usize,
}

/// The default dispatcher: queues requests in a bounded, stored outbox that
/// the action dispatcher worker drains into downstream sinks.
#[derive(Debug, Default)]
pub struct OutboxDispatcher {
    /// In the order they were queued.
    queue: Tracked<TouchMap<u64, OutboxEntry>>,
}

impl OutboxDispatcher {
    /// Takes every queued request. Call it in a change, so that two servers
    /// do not both take one.
    pub fn drain(&self) -> Vec<ActionRequest> {
        let mut queue = lock_tracked(&self.queue);
        let keys: Vec<u64> = queue.keys().copied().collect();
        keys.iter()
            .filter_map(|k| queue.remove(k))
            .filter(|e| !e.status.is_terminal())
            .map(|e| e.request)
            .collect()
    }

    /// Claims up to `max_batch` due entries under a lease of `lease_secs`,
    /// scheduling round-robin across tenants ordered by each tenant's oldest
    /// due sequence number so more than `max_batch` active tenants all make
    /// progress without alphabetical starvation. Drops the queue lock before
    /// returning.
    pub fn claim_due(
        &self,
        now_secs: i64,
        max_batch: usize,
        lease_secs: i64,
    ) -> Vec<(u64, OutboxEntry)> {
        if max_batch == 0 {
            return Vec::new();
        }
        let mut queue = lock_tracked(&self.queue);
        let mut by_tenant: BTreeMap<String, VecDeque<u64>> = BTreeMap::new();
        for (&seq, entry) in queue.iter() {
            if entry.is_claimable(now_secs) {
                by_tenant
                    .entry(entry.request.tenant_id.clone())
                    .or_default()
                    .push_back(seq);
            }
        }
        let mut queues: Vec<(u64, String, VecDeque<u64>)> = by_tenant
            .into_iter()
            .filter_map(|(tenant, seqs)| {
                let head = *seqs.front()?;
                Some((head, tenant, seqs))
            })
            .collect();
        queues.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut picked = Vec::with_capacity(max_batch.min(queue.len()));
        while picked.len() < max_batch && !queues.is_empty() {
            for (_, _, seqs) in &mut queues {
                if picked.len() >= max_batch {
                    break;
                }
                if let Some(seq) = seqs.pop_front() {
                    picked.push(seq);
                }
            }
            queues.retain(|(_, _, seqs)| !seqs.is_empty());
        }
        let lease_until = now_secs.saturating_add(lease_secs.max(1));
        let mut claimed = Vec::with_capacity(picked.len());
        for seq in picked {
            if let Some(entry) = queue.get_mut(&seq) {
                entry.status = OutboxStatus::InFlight;
                entry.lease_until_secs = Some(lease_until);
                entry.updated_secs = now_secs;
                claimed.push((seq, entry.clone()));
            }
        }
        claimed
    }

    /// Releases an [`OutboxStatus::InFlight`] lease back to a claimable state
    /// (for example when graceful shutdown interrupts a batch) so the next
    /// worker does not have to wait for `lease_until_secs` to expire.
    pub fn release_lease(&self, seq: u64, now_secs: i64) -> bool {
        let mut queue = lock_tracked(&self.queue);
        let Some(entry) = queue.get_mut(&seq) else {
            return false;
        };
        if entry.status != OutboxStatus::InFlight {
            return false;
        }
        entry.status = if entry.attempts == 0 {
            OutboxStatus::Pending
        } else {
            OutboxStatus::Failed
        };
        entry.lease_until_secs = None;
        entry.next_attempt_secs = now_secs;
        entry.updated_secs = now_secs;
        true
    }

    /// Explicitly re-queues a [`OutboxStatus::DeadLettered`] entry for another
    /// delivery cycle. Duplicate `dispatch` calls never resurrect dead-lettered
    /// entries automatically.
    pub fn replay_dead_letter(&self, seq: u64, now_secs: i64) -> Option<OutboxEntry> {
        let mut queue = lock_tracked(&self.queue);
        let entry = queue.get_mut(&seq)?;
        if entry.status != OutboxStatus::DeadLettered {
            return None;
        }
        entry.status = OutboxStatus::Pending;
        entry.attempts = 0;
        entry.next_attempt_secs = now_secs;
        entry.lease_until_secs = None;
        entry.last_error = None;
        entry.updated_secs = now_secs;
        Some(entry.clone())
    }

    /// Marks claimed entry `seq` as [`OutboxStatus::Dispatched`]. Returns `None`
    /// if the entry is missing or was already dispatched (idempotency guard).
    pub fn mark_dispatched(
        &self,
        seq: u64,
        reference: String,
        now_secs: i64,
    ) -> Option<OutboxEntry> {
        let mut queue = lock_tracked(&self.queue);
        let entry = queue.get_mut(&seq)?;
        if entry.status != OutboxStatus::InFlight {
            return None;
        }
        entry.attempts = entry.attempts.saturating_add(1);
        entry.status = OutboxStatus::Dispatched;
        entry.reference = Some(reference);
        entry.last_error = None;
        entry.lease_until_secs = None;
        entry.next_attempt_secs = 0;
        entry.updated_secs = now_secs;
        Some(entry.clone())
    }

    /// Records a failed delivery attempt on `seq`, either scheduling an
    /// exponential backoff retry ([`OutboxStatus::Failed`]) or transitioning to
    /// [`OutboxStatus::DeadLettered`] when `retryable` is `false` or attempts
    /// reach `max_attempts`. Returns `None` if `seq` is missing or already terminal.
    pub fn mark_failed(
        &self,
        seq: u64,
        error: String,
        retryable: bool,
        max_attempts: u32,
        retry_base_secs: u32,
        now_secs: i64,
    ) -> Option<OutboxEntry> {
        let mut queue = lock_tracked(&self.queue);
        let entry = queue.get_mut(&seq)?;
        if entry.status != OutboxStatus::InFlight {
            return None;
        }
        entry.attempts = entry.attempts.saturating_add(1);
        entry.lease_until_secs = None;
        entry.last_error = Some(error);
        entry.updated_secs = now_secs;
        if !retryable || entry.attempts >= max_attempts.max(1) {
            entry.status = OutboxStatus::DeadLettered;
            entry.next_attempt_secs = 0;
        } else {
            let shift = entry.attempts.saturating_sub(1).min(10);
            let delay = i64::from(retry_base_secs) << shift;
            entry.status = OutboxStatus::Failed;
            entry.next_attempt_secs = now_secs.saturating_add(delay);
        }
        Some(entry.clone())
    }

    /// Removes terminal (`Dispatched` / `DeadLettered`) entries whose last
    /// update is at or before `older_than_secs`. Returns how many were removed.
    pub fn prune_terminal(&self, older_than_secs: i64) -> usize {
        let mut queue = lock_tracked(&self.queue);
        let before = queue.len();
        queue.retain(|_, e| !e.status.is_terminal() || e.updated_secs > older_than_secs);
        before.saturating_sub(queue.len())
    }

    /// Returns one entry by sequence number.
    #[must_use]
    pub fn entry(&self, seq: u64) -> Option<OutboxEntry> {
        lock_tracked(&self.queue).get(&seq).cloned()
    }

    /// Lists entries belonging to `tenant_id` in queue order.
    #[must_use]
    pub fn entries_for_tenant(&self, tenant_id: &str) -> Vec<(u64, OutboxEntry)> {
        lock_tracked(&self.queue)
            .iter()
            .filter(|(_, e)| e.request.tenant_id == tenant_id)
            .map(|(&seq, e)| (seq, e.clone()))
            .collect()
    }

    /// Returns counts of entries by lifecycle status.
    #[must_use]
    pub fn counts(&self) -> OutboxCounts {
        let mut c = OutboxCounts::default();
        for e in lock_tracked(&self.queue).values() {
            match e.status {
                OutboxStatus::Pending => c.pending += 1,
                OutboxStatus::InFlight => c.in_flight += 1,
                OutboxStatus::Dispatched => c.dispatched += 1,
                OutboxStatus::Failed => c.failed += 1,
                OutboxStatus::DeadLettered => c.dead_lettered += 1,
            }
        }
        c
    }

    /// Total stored entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        lock_tracked(&self.queue).len()
    }

    /// Whether nothing is stored in the outbox.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ActionDispatcher for OutboxDispatcher {
    fn is_async(&self) -> bool {
        true
    }

    fn dispatch(&self, request: &ActionRequest) -> Result<String, String> {
        let mut q = lock_tracked(&self.queue);
        // Idempotency: do not duplicate an action for the same (tenant, alert, action_id).
        if let Some((_, existing)) = q.iter().find(|(_, e)| e.matches_idempotency_key(request)) {
            return match existing.status {
                OutboxStatus::Dispatched => Ok(existing
                    .reference
                    .clone()
                    .unwrap_or_else(|| format!("outbox:{}", request.action_id))),
                OutboxStatus::Pending | OutboxStatus::InFlight | OutboxStatus::Failed => {
                    Ok(format!("outbox:{}", request.action_id))
                }
                OutboxStatus::DeadLettered => Err(existing
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "action dead-lettered after exhausting retries".to_owned())),
            };
        }
        // Per-tenant cap: reclaim this tenant's oldest terminal entries first.
        let mut tenant_count = q
            .values()
            .filter(|e| e.request.tenant_id == request.tenant_id)
            .count();
        while tenant_count >= MAX_OUTBOX_PER_TENANT {
            let victim = q
                .iter()
                .find(|(_, e)| e.request.tenant_id == request.tenant_id && e.status.is_terminal())
                .map(|(&k, _)| k);
            let Some(seq) = victim else {
                return Err("tenant automation outbox full".to_owned());
            };
            q.remove(&seq);
            tenant_count = tenant_count.saturating_sub(1);
        }
        // Global cap: reclaim caller's terminal entries first, then oldest global terminal entry.
        while q.len() >= MAX_OUTBOX {
            let victim = q
                .iter()
                .find(|(_, e)| e.request.tenant_id == request.tenant_id && e.status.is_terminal())
                .or_else(|| q.iter().find(|(_, e)| e.status.is_terminal()))
                .map(|(&k, _)| k);
            let Some(seq) = victim else {
                return Err("automation outbox full".to_owned());
            };
            q.remove(&seq);
        }
        let next = q
            .keys()
            .next_back()
            .map_or(1, |last| last.saturating_add(1));
        q.insert(next, OutboxEntry::pending(request.clone()));
        Ok(format!("outbox:{}", request.action_id))
    }

    fn parts(&self) -> Vec<Part<'_>> {
        vec![Part::touched(
            "alert_action",
            &self.queue,
            |s| s,
            |s| s,
            |_, v| Some(v.request.tenant_id.clone()),
        )]
    }
}

/// Guardrail limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailConfig {
    /// Host isolations per tenant per hour before confirmation is needed.
    pub max_isolations_per_hour: u32,
    /// Actions per rule per hour.
    pub max_actions_per_rule_per_hour: u32,
    /// Actions per host per hour.
    pub max_actions_per_host_per_hour: u32,
    /// Dispatch attempts before an action stays failed.
    pub max_attempts: u32,
    /// First retry delay, doubled for each further attempt.
    pub retry_base_secs: u32,
}

impl Default for GuardrailConfig {
    fn default() -> Self {
        Self {
            max_isolations_per_hour: 10,
            max_actions_per_rule_per_hour: 100,
            max_actions_per_host_per_hour: 20,
            max_attempts: 3,
            retry_base_secs: 30,
        }
    }
}

/// The guardrail's verdict on one action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Run it now.
    Run,
    /// Wait for confirmation.
    Confirm(&'static str),
    /// Do not run it.
    Limited(&'static str),
}

/// Sliding one-hour counters for one tenant.
#[derive(Clone, Debug, Default)]
pub struct Guardrails {
    /// The limits.
    pub config: GuardrailConfig,
    /// When actions ran, for [`ISOLATIONS`], each rule and each host.
    pub(super) counters: TouchMap<String, VecDeque<i64>>,
}

const ISOLATIONS: &str = "isolations";

fn rule_counter(rule_id: &str) -> String {
    format!("rule:{rule_id}")
}

fn host_counter(host: &str) -> String {
    format!("host:{}", key_text(host))
}

fn recent(t: i64, now: i64) -> bool {
    now.saturating_sub(t) < 3_600
}

impl Guardrails {
    /// New counters with `config`.
    #[must_use]
    pub fn new(config: GuardrailConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    /// Decides whether `spec` may run for `rule_id` on `host` at `now`.
    /// Does not count it; call [`Self::record`] once it runs.
    pub fn check(&self, spec: &ActionSpec, rule_id: &str, host: Option<&str>, now: i64) -> Verdict {
        if let ActionSpec::BlockHash {
            require_confirmation: true,
        } = spec
        {
            return Verdict::Confirm("block_hash requires confirmation");
        }
        if matches!(spec, ActionSpec::IsolateHost)
            && self.count(ISOLATIONS, now) >= self.config.max_isolations_per_hour
        {
            return Verdict::Confirm("tenant isolation limit reached for this hour");
        }
        let over_rule =
            self.count(&rule_counter(rule_id), now) >= self.config.max_actions_per_rule_per_hour;
        let over_host = host.is_some_and(|h| {
            self.count(&host_counter(h), now) >= self.config.max_actions_per_host_per_hour
        });
        match (over_rule || over_host, spec.is_disruptive()) {
            (false, _) => Verdict::Run,
            (true, true) => Verdict::Confirm("rule or host action limit reached for this hour"),
            (true, false) => Verdict::Limited("rule or host action limit reached for this hour"),
        }
    }

    /// Counts an action that ran.
    pub fn record(&mut self, spec: &ActionSpec, rule_id: &str, host: Option<&str>, now: i64) {
        let isolation = matches!(spec, ActionSpec::IsolateHost).then(|| ISOLATIONS.to_owned());
        let counters = isolation
            .into_iter()
            .chain([rule_counter(rule_id)])
            .chain(host.map(host_counter));
        for counter in counters {
            let q = self.counters.or_default(counter);
            q.retain(|t| recent(*t, now));
            q.push_back(now);
        }
        if self.counters.len() > 100_000 {
            self.sweep(now);
        }
    }

    fn count(&self, counter: &str, now: i64) -> u32 {
        self.counters.get(counter).map_or(0, |q| {
            u32::try_from(q.iter().filter(|t| recent(**t, now)).count()).unwrap_or(u32::MAX)
        })
    }

    /// Drops the counters of everything that did not act for an hour.
    pub(super) fn sweep(&mut self, now: i64) {
        self.counters
            .retain(|_, q| q.back().is_some_and(|t| recent(*t, now)));
    }

    /// The delay before attempt `attempts + 1`.
    #[must_use]
    pub fn backoff_secs(&self, attempts: u32) -> i64 {
        let shift = attempts.saturating_sub(1).min(10);
        i64::from(self.config.retry_base_secs) << shift
    }
}

/// An `admin.automation.*` audit entry waiting to be written.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AutomationAudit {
    /// The tenant.
    pub tenant_id: String,
    /// The verb, `admin.automation.<what>`.
    pub action: String,
    /// Whether it succeeded.
    pub success: bool,
    /// The target type (`alert`, `alert_rule`, `host`).
    pub target_type: &'static str,
    /// The target ID.
    pub target_id: String,
    /// Details.
    pub detail: Value,
    /// The human who confirmed, when one did.
    pub actor: Option<String>,
}

impl AutomationAudit {
    /// The audit entry for one action record.
    #[must_use]
    pub fn for_action(tenant_id: &str, alert_id: &str, rule_id: &str, rec: &ActionRecord) -> Self {
        Self {
            tenant_id: tenant_id.to_owned(),
            action: format!("admin.automation.{}", rec.spec.kind()),
            success: matches!(
                rec.status,
                ActionStatus::Succeeded
                    | ActionStatus::AwaitingConfirmation
                    | ActionStatus::Pending
            ),
            target_type: "alert",
            target_id: alert_id.to_owned(),
            detail: json!({
                "rule_id": rule_id,
                "action_id": rec.id,
                "status": rec.status,
                "attempts": rec.attempts,
                "host_id": rec.host_id,
                "detail": rec.detail,
                "reference": rec.reference,
                "identity": SERVICE_IDENTITY,
            }),
            actor: rec.decided_by.clone(),
        }
    }
}

/// Runs one action record through the dispatcher, updating it in place.
pub fn attempt(
    rec: &mut ActionRecord,
    request: &ActionRequest,
    dispatcher: &dyn ActionDispatcher,
    guard: &Guardrails,
    now: i64,
) {
    rec.updated_secs = now;
    match dispatcher.dispatch(request) {
        Ok(reference) => {
            if dispatcher.is_async() {
                rec.status = ActionStatus::Pending;
            } else {
                rec.attempts = rec.attempts.saturating_add(1);
                rec.status = ActionStatus::Succeeded;
            }
            rec.reference = Some(reference);
            rec.detail = None;
            rec.next_attempt_secs = None;
        }
        Err(e) => {
            rec.attempts = rec.attempts.saturating_add(1);
            rec.status = ActionStatus::Failed;
            rec.detail = Some(e);
            rec.next_attempt_secs = (rec.attempts < guard.config.max_attempts)
                .then(|| now.saturating_add(guard.backoff_secs(rec.attempts)));
        }
    }
}
