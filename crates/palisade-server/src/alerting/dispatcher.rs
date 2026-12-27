//! Background outbox action dispatcher worker (#201).
//!
//! Drains queued [`ActionRequest`] entries from [`OutboxDispatcher`] into real
//! downstream sinks (targeted webhooks, notification channels, device
//! quarantine / signed commands, syslog, and policy/ticketing hooks) with:
//!
//! - per-tenant round-robin fairness ordered by oldest due entry and bounded
//!   batch sizes per tick;
//! - bounded concurrent per-batch execution with strict per-action timeouts
//!   shorter than the lease duration so one slow downstream never blocks other
//!   tenants or outlives its lease;
//! - idempotent delivery tracking (`Pending` -> `InFlight` -> `Dispatched` /
//!   `Failed` -> `DeadLettered`) with bounded retries and exponential backoff;
//! - zero locks held across `.await`;
//! - graceful cancellation via `tokio::sync::watch::Receiver<bool>` with clean
//!   lease release;
//! - structured `admin.automation.*` audit recording for every outcome.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use palisade_proto::comms::commands::CommandAction;
use palisade_proto::events::{HostId, TenantId, Uuid7};
use serde_json::json;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use super::AlertingService;
use super::actions::{
    ActionRequest, ActionSpec, AgentAction, AutomationAudit, OutboxDispatcher, OutboxEntry,
    OutboxStatus, SERVICE_IDENTITY,
};
use super::routes::flush_automation_audits;
use crate::enrol::EnrolService;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditEntry, GENESIS_PREV_HASH};
use crate::webhooks::delivery::{
    Delivery, DeliveryStatus, WebhookEvent, envelope as webhook_envelope,
    render_body as render_webhook_body,
};
use crate::webhooks::model::Webhook;

/// Default maximum outbox entries claimed per worker tick.
pub const DEFAULT_MAX_BATCH: usize = 32;
/// Default maximum delivery attempts before dead-lettering.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base exponential retry delay in seconds.
pub const DEFAULT_RETRY_BASE_SECS: u32 = 30;
/// Default in-flight lease duration in seconds.
pub const DEFAULT_LEASE_SECS: i64 = 120;
/// Default per-action sink execution timeout (strictly less than [`DEFAULT_LEASE_SECS`]).
pub const DEFAULT_ACTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Default maximum concurrent sink executions per batch.
pub const DEFAULT_MAX_CONCURRENCY: usize = 8;
/// Default maximum consecutive full-batch drain rounds per timer tick.
pub const DEFAULT_MAX_ROUNDS_PER_TICK: usize = 16;
/// Default retention for terminal (`Dispatched` / `DeadLettered`) entries (24 h).
pub const DEFAULT_TERMINAL_RETENTION_SECS: i64 = 24 * 60 * 60;
/// Default TTL for signed agent commands dispatched from alerts (1 h).
const SIGNED_COMMAND_TTL: Duration = Duration::from_secs(3_600);

/// Boxed sendable future returned by [`ActionSink`] and hook traits.
pub type SinkFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured failure returned by an [`ActionSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkError {
    /// Human-readable error detail (must not include secret values).
    pub message: String,
    /// Whether the worker should retry with backoff (`true`) or dead-letter immediately (`false`).
    pub retryable: bool,
}

impl SinkError {
    /// A transient failure that should be retried with backoff.
    #[must_use]
    pub fn retryable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }

    /// A permanent failure that should dead-letter immediately without retry.
    #[must_use]
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }
}

impl std::fmt::Display for SinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SinkError {}

/// Downstream executor invoked by [`LiveActionDispatcher`] for each claimed
/// [`ActionRequest`].
pub trait ActionSink: Send + Sync + std::fmt::Debug {
    /// Executes `request`, returning an integration reference on success or a
    /// [`SinkError`] describing whether the failure is retryable.
    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
    ) -> SinkFuture<'a, Result<String, SinkError>>;
}

/// Optional notification delivery hook plugged into [`MgmtActionSink`].
pub trait NotificationSinkHook: Send + Sync + std::fmt::Debug {
    /// Delivers a `Notify` alert action.
    fn notify<'a>(
        &'a self,
        request: &'a ActionRequest,
        channels: &'a [String],
        template: Option<&'a str>,
    ) -> SinkFuture<'a, Result<String, SinkError>>;
}

/// Optional endpoint containment/command hook plugged into [`MgmtActionSink`].
pub trait EndpointSinkHook: Send + Sync + std::fmt::Debug {
    /// Executes a host-scoped action (`IsolateHost`, `ReleaseIsolation`,
    /// `LockdownHost`, `KillProcess`, or `RunAgentAction`) on `host_id`.
    fn execute_on_host<'a>(
        &'a self,
        request: &'a ActionRequest,
        host_id: &'a str,
    ) -> SinkFuture<'a, Result<String, SinkError>>;
}

/// Optional audit callback invoked after each dispatched/failed/dead-lettered
/// outbox action.
pub trait AuditCallback: Send + Sync + std::fmt::Debug {
    /// Receives the structured [`AutomationAudit`] produced for an outbox transition.
    fn on_audit(&self, audit: &AutomationAudit);
}

/// Configuration for [`LiveActionDispatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxWorkerConfig {
    /// Maximum actions claimed and dispatched per tick.
    pub max_batch: usize,
    /// Maximum delivery attempts before an action transitions to `DeadLettered`.
    pub max_attempts: u32,
    /// Base exponential retry delay in seconds.
    pub retry_base_secs: u32,
    /// Lease duration in seconds while an action is `InFlight`.
    pub lease_secs: i64,
    /// Per-action execution timeout; automatically clamped strictly below `lease_secs`.
    pub action_timeout: Duration,
    /// Maximum concurrent sink executions within a batch.
    pub max_concurrency: usize,
    /// Maximum consecutive full-batch drain rounds executed per timer tick.
    pub max_rounds_per_tick: usize,
    /// How long terminal entries stay in the outbox before pruning.
    pub terminal_retention_secs: i64,
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            max_batch: DEFAULT_MAX_BATCH,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_base_secs: DEFAULT_RETRY_BASE_SECS,
            lease_secs: DEFAULT_LEASE_SECS,
            action_timeout: DEFAULT_ACTION_TIMEOUT,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_rounds_per_tick: DEFAULT_MAX_ROUNDS_PER_TICK,
            terminal_retention_secs: DEFAULT_TERMINAL_RETENTION_SECS,
        }
    }
}

/// Summary of one [`LiveActionDispatcher::process_once`] tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DispatchBatchReport {
    /// Number of due entries claimed in this tick.
    pub claimed: usize,
    /// Number of entries delivered successfully.
    pub dispatched: usize,
    /// Number of entries that failed and were scheduled for retry.
    pub failed: usize,
    /// Number of entries that transitioned to dead-letter.
    pub dead_lettered: usize,
    /// Number of expired terminal entries pruned.
    pub pruned: usize,
}

enum TaskOutcome {
    Skipped,
    Cancelled,
    Completed(Result<String, SinkError>),
}

async fn wait_for_shutdown(rx: Option<watch::Receiver<bool>>) {
    let Some(mut rx) = rx else {
        std::future::pending::<()>().await;
        return;
    };
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// Drains queued actions from [`OutboxDispatcher`] through an [`ActionSink`],
/// updating alert action logs and emitting structured [`AutomationAudit`] records.
#[derive(Debug)]
pub struct LiveActionDispatcher {
    alerting: Arc<AlertingService>,
    outbox: Arc<OutboxDispatcher>,
    sink: Arc<dyn ActionSink>,
    config: OutboxWorkerConfig,
    audit_callback: Option<Arc<dyn AuditCallback>>,
}

impl LiveActionDispatcher {
    /// Builds a dispatcher wired to `alerting`, `outbox`, and `sink`.
    #[must_use]
    pub fn new(
        alerting: Arc<AlertingService>,
        outbox: Arc<OutboxDispatcher>,
        sink: Arc<dyn ActionSink>,
        config: OutboxWorkerConfig,
    ) -> Self {
        Self {
            alerting,
            outbox,
            sink,
            config,
            audit_callback: None,
        }
    }

    /// Attaches a structured audit callback notified for every action outcome.
    #[must_use]
    pub fn with_audit_callback(mut self, callback: Arc<dyn AuditCallback>) -> Self {
        self.audit_callback = Some(callback);
        self
    }

    /// Returns the worker configuration.
    #[must_use]
    pub const fn config(&self) -> OutboxWorkerConfig {
        self.config
    }

    /// Computes the effective per-action timeout, clamped strictly below `lease_secs`
    /// so a timed-out call cannot outlive its lease and trigger concurrent duplicate
    /// delivery.
    #[must_use]
    pub fn effective_action_timeout(&self) -> Duration {
        let lease_ms = u64::try_from(self.config.lease_secs.max(1))
            .unwrap_or(1)
            .saturating_mul(1_000);
        let max_allowed = Duration::from_millis(lease_ms.saturating_sub(100).max(1));
        self.config.action_timeout.min(max_allowed)
    }

    /// Claims up to `config.max_batch` due outbox entries, executes them with
    /// bounded concurrency and strict per-action timeouts (zero locks held
    /// across `.await`), updates status/audit records, and prunes expired
    /// terminal rows.
    pub async fn process_once(&self, now_secs: i64) -> DispatchBatchReport {
        self.process_once_with_shutdown(now_secs, None).await
    }

    /// Same as [`Self::process_once`], additionally honouring graceful
    /// `shutdown` cancellation and releasing cancelled in-flight leases cleanly.
    pub async fn process_once_with_shutdown(
        &self,
        now_secs: i64,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> DispatchBatchReport {
        if shutdown.is_some_and(|rx| *rx.borrow()) {
            return DispatchBatchReport::default();
        }
        let batch = self
            .outbox
            .claim_due(now_secs, self.config.max_batch, self.config.lease_secs);
        let mut report = DispatchBatchReport {
            claimed: batch.len(),
            ..DispatchBatchReport::default()
        };

        let timeout = self.effective_action_timeout();
        let permits = Arc::new(Semaphore::new(self.config.max_concurrency.max(1)));
        let mut tasks = JoinSet::new();

        for (seq, entry) in batch {
            let outbox = Arc::clone(&self.outbox);
            let sink = Arc::clone(&self.sink);
            let sem = Arc::clone(&permits);
            let task_shutdown = shutdown.cloned();
            tasks.spawn(async move {
                let permit = tokio::select! {
                    biased;
                    () = wait_for_shutdown(task_shutdown.clone()) => {
                        return (seq, TaskOutcome::Cancelled);
                    }
                    acquired = sem.acquire_owned() => match acquired {
                        Ok(p) => p,
                        Err(_) => return (seq, TaskOutcome::Cancelled),
                    }
                };
                if task_shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
                    drop(permit);
                    return (seq, TaskOutcome::Cancelled);
                }
                // Defensive idempotency check in case another worker already completed `seq`.
                if outbox
                    .entry(seq)
                    .is_none_or(|cur| cur.status == OutboxStatus::Dispatched)
                {
                    drop(permit);
                    return (seq, TaskOutcome::Skipped);
                }
                let outcome = tokio::select! {
                    biased;
                    () = wait_for_shutdown(task_shutdown) => TaskOutcome::Cancelled,
                    res = tokio::time::timeout(timeout, sink.execute(&entry.request)) => {
                        match res {
                            Ok(inner) => TaskOutcome::Completed(inner),
                            Err(_) => TaskOutcome::Completed(Err(SinkError::retryable(format!(
                                "action sink timed out after {}ms",
                                timeout.as_millis()
                            )))),
                        }
                    }
                };
                drop(permit);
                (seq, outcome)
            });
        }

        while let Some(joined) = tasks.join_next().await {
            let Ok((seq, task_outcome)) = joined else {
                continue;
            };
            let outcome = match task_outcome {
                TaskOutcome::Skipped => continue,
                TaskOutcome::Cancelled => {
                    self.outbox.release_lease(seq, now_secs);
                    continue;
                }
                TaskOutcome::Completed(res) => res,
            };
            let updated: Option<OutboxEntry> = match outcome {
                Ok(reference) => {
                    let res = self.outbox.mark_dispatched(seq, reference, now_secs);
                    if res.is_some() {
                        report.dispatched += 1;
                    }
                    res
                }
                Err(err) => {
                    let res = self.outbox.mark_failed(
                        seq,
                        err.message,
                        err.retryable,
                        self.config.max_attempts,
                        self.config.retry_base_secs,
                        now_secs,
                    );
                    if let Some(ref u) = res {
                        match u.status {
                            OutboxStatus::DeadLettered => report.dead_lettered += 1,
                            OutboxStatus::Failed => report.failed += 1,
                            _ => {}
                        }
                    }
                    res
                }
            };
            if let Some(updated) = updated {
                let audit = self.alerting.record_outbox_outcome(&updated, now_secs);
                if let Some(cb) = &self.audit_callback {
                    cb.on_audit(&audit);
                }
            }
        }

        let cutoff = now_secs.saturating_sub(self.config.terminal_retention_secs.max(0));
        report.pruned = self.outbox.prune_terminal(cutoff);
        report
    }
}

/// Selects an alert webhook event type accepted by `hook`, returning `None` if
/// the subscription does not subscribe to alert events.
fn select_webhook_event_type(hook: &Webhook) -> Option<&'static str> {
    if hook.wants_type("alert.triggered") {
        Some("alert.triggered")
    } else if hook.wants_type("computer.tamper_alert") {
        Some("computer.tamper_alert")
    } else if hook.wants_type("execution.blocked") {
        Some("execution.blocked")
    } else {
        None
    }
}

fn syslog_severity(summary: &serde_json::Value) -> &'static str {
    match summary.get("severity").and_then(serde_json::Value::as_str) {
        Some("critical" | "high") => "critical",
        Some("medium") => "warning",
        _ => "notice",
    }
}

/// Production [`ActionSink`] backed by [`MgmtState`] (targeted webhooks, live
/// notification events, syslog forwarding, optional [`EnrolService`] signed
/// commands, and pluggable hooks for notification channels and endpoint
/// containment).
#[derive(Clone, Debug)]
pub struct MgmtActionSink {
    state: MgmtState,
    enrol: Option<Arc<EnrolService>>,
    notify_hook: Option<Arc<dyn NotificationSinkHook>>,
    endpoint_hook: Option<Arc<dyn EndpointSinkHook>>,
}

impl MgmtActionSink {
    /// Creates a sink backed by `state`.
    #[must_use]
    pub fn new(state: MgmtState) -> Self {
        Self {
            state,
            enrol: None,
            notify_hook: None,
            endpoint_hook: None,
        }
    }

    /// Wires [`EnrolService`] for signed device command dispatch (`RunAgentAction`).
    #[must_use]
    pub fn with_enrol(mut self, enrol: Arc<EnrolService>) -> Self {
        self.enrol = Some(enrol);
        self
    }

    /// Wires a custom notification channel hook for `ActionSpec::Notify`.
    #[must_use]
    pub fn with_notify_hook(mut self, hook: Arc<dyn NotificationSinkHook>) -> Self {
        self.notify_hook = Some(hook);
        self
    }

    /// Wires a custom endpoint containment/command hook for host actions.
    #[must_use]
    pub fn with_endpoint_hook(mut self, hook: Arc<dyn EndpointSinkHook>) -> Self {
        self.endpoint_hook = Some(hook);
        self
    }

    async fn dispatch_targeted_webhook(
        &self,
        request: &ActionRequest,
        subscription: &str,
        now_secs: i64,
    ) -> Result<String, SinkError> {
        let hook = self
            .state
            .webhooks
            .store
            .get(&request.tenant_id, subscription)
            .ok_or_else(|| {
                SinkError::permanent(format!(
                    "webhook subscription `{subscription}` not found in tenant"
                ))
            })?;
        if !hook.enabled {
            return Err(SinkError::permanent(format!(
                "webhook subscription `{subscription}` is disabled"
            )));
        }
        let Some(event_type) = select_webhook_event_type(&hook) else {
            return Err(SinkError::permanent(format!(
                "webhook subscription `{subscription}` does not subscribe to alert events"
            )));
        };
        if !hook.in_scope(request.host_id.as_deref(), &[]) {
            return Err(SinkError::permanent(format!(
                "webhook subscription `{subscription}` scope excludes target host"
            )));
        }
        let payload = json!({
            "alert_id": request.alert_id,
            "rule_id": request.rule_id,
            "action_id": request.action_id,
            "subscription": subscription,
            "summary": request.summary,
        });
        if !hook.filter_accepts(event_type, &request.tenant_id, &payload, now_secs) {
            return Err(SinkError::permanent(format!(
                "webhook subscription `{subscription}` filter rejected alert event"
            )));
        }
        let mut links = BTreeMap::new();
        links.insert(
            "api".to_owned(),
            format!("/api/v1/alerts/{}", request.alert_id),
        );
        let event = WebhookEvent {
            event_type: event_type.to_owned(),
            tenant_id: request.tenant_id.clone(),
            occurred_at: now_secs,
            computer_id: request.host_id.clone(),
            group_ids: Vec::new(),
            data: payload.clone(),
            links,
        };
        let sequence = self
            .state
            .webhooks
            .store
            .next_sequence(&hook.tenant_id, &hook.id)
            .ok_or_else(|| {
                SinkError::permanent(format!(
                    "webhook subscription `{subscription}` no longer exists"
                ))
            })?;
        let event_id = self
            .state
            .try_next_id()
            .map(|id| id.to_string())
            .map_err(|e| SinkError::retryable(e.to_owned()))?;
        let delivery_id = self
            .state
            .try_next_id()
            .map(|id| id.to_string())
            .map_err(|e| SinkError::retryable(e.to_owned()))?;
        let env = webhook_envelope(&event_id, &event, sequence);
        let body = render_webhook_body(&hook, &env).map_err(|e| {
            SinkError::permanent(format!(
                "webhook subscription `{subscription}` body render failed: {e}"
            ))
        })?;
        let delivery = Delivery {
            id: delivery_id.clone(),
            tenant_id: hook.tenant_id.clone(),
            webhook_id: hook.id.clone(),
            event_id,
            event_type: event.event_type,
            sequence,
            body,
            status: DeliveryStatus::Pending,
            attempts: 0,
            created_at: now_secs,
            next_attempt_at: now_secs,
            first_attempt_at: None,
            completed_at: None,
            replay_of: None,
            test: false,
            history: Vec::new(),
        };
        if self.state.persistence.is_some() {
            let queued = delivery.clone();
            self.state
                .change(async move {
                    if let Some(unhandled) = crate::mgmt::persist::defer_delivery(queued) {
                        return Err(crate::db::DbError(format!(
                            "failed to queue persisted delivery `{}`",
                            unhandled.id
                        )));
                    }
                    Ok(())
                })
                .await
                .map_err(|e| {
                    SinkError::retryable(format!("failed to persist webhook delivery: {e}"))
                })?;
        } else {
            self.state.webhooks.deliveries.insert(delivery);
        }
        self.state
            .publish_live_event(&request.tenant_id, "alert.webhook_dispatched", payload);
        Ok(format!("webhook:{delivery_id}"))
    }

    fn forward_to_syslog(
        &self,
        request: &ActionRequest,
        destinations: &[String],
    ) -> Result<String, SinkError> {
        let Some(fwd) = self.state.syslog_output.get() else {
            return Err(SinkError::permanent("syslog output is not configured"));
        };
        let statuses = fwd.status();
        let enabled: Vec<&str> = statuses
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.name.as_str())
            .collect();
        if enabled.is_empty() {
            return Err(SinkError::permanent(
                "no enabled syslog destinations are configured",
            ));
        }
        if !destinations.is_empty() {
            for name in destinations {
                if !enabled.iter().any(|e| *e == name) {
                    return Err(SinkError::permanent(format!(
                        "syslog destination `{name}` is missing or disabled"
                    )));
                }
            }
            if enabled.iter().any(|e| !destinations.iter().any(|d| d == e)) {
                return Err(SinkError::permanent(
                    "targeted syslog destination subset cannot be isolated from other enabled destinations",
                ));
            }
        }
        let tenant_uuid: Uuid7 = request
            .tenant_id
            .parse()
            .map_err(|_| SinkError::permanent("invalid tenant_id UUID for syslog forwarding"))?;
        let event_id = self
            .state
            .try_next_id()
            .map(|id| id.to_string())
            .map_err(|e| SinkError::retryable(e.to_owned()))?;
        let host_id = request
            .host_id
            .as_deref()
            .and_then(|h| h.parse::<Uuid7>().ok())
            .map_or(HostId(self.state.root_tenant_id), HostId);
        let entry = AuditEntry {
            id: event_id.clone(),
            seq: 1,
            occurred_at: self.state.now_rfc3339(),
            tenant_id: tenant_uuid.to_string(),
            on_behalf_of_tenant: None,
            actor_id: SERVICE_IDENTITY.to_owned(),
            actor_kind: "system_job".to_owned(),
            actor_display: SERVICE_IDENTITY.to_owned(),
            auth_method: "service".to_owned(),
            session_id: None,
            source_ip: String::new(),
            user_agent: String::new(),
            channel: "job".to_owned(),
            action: "admin.automation.syslog_forward_alert".to_owned(),
            category: "system".to_owned(),
            outcome: "success".to_owned(),
            severity: syslog_severity(&request.summary).to_owned(),
            target_type: "alert".to_owned(),
            target_id: request.alert_id.clone(),
            target_display: request.rule_id.clone(),
            before: None,
            after: Some(request.summary.clone()),
            diff: None,
            reason: None,
            ticket_ref: None,
            request_id: request.action_id.clone(),
            correlation_id: Some(request.alert_id.clone()),
            prev_hash: GENESIS_PREV_HASH.to_owned(),
            entry_hash: String::new(),
        };
        let event =
            crate::forward::audit::to_event(&entry, host_id, None).map_err(SinkError::permanent)?;
        fwd.offer(&event);
        Ok(format!("syslog:{event_id}"))
    }

    async fn execute_inner(&self, request: &ActionRequest) -> Result<String, SinkError> {
        let now_secs = self.state.now_secs();
        match &request.spec {
            ActionSpec::Webhook { subscription } => {
                self.dispatch_targeted_webhook(request, subscription, now_secs)
                    .await
            }
            ActionSpec::Notify { channels, template } => {
                if let Some(hook) = &self.notify_hook {
                    return hook.notify(request, channels, template.as_deref()).await;
                }
                let payload = json!({
                    "alert_id": request.alert_id,
                    "rule_id": request.rule_id,
                    "action_id": request.action_id,
                    "channels": channels,
                    "template": template,
                    "summary": request.summary,
                });
                self.state
                    .publish_live_event(&request.tenant_id, "alert.notified", payload);
                Ok(format!("notify:{}:{}", request.alert_id, request.action_id))
            }
            ActionSpec::IsolateHost
            | ActionSpec::ReleaseIsolation
            | ActionSpec::LockdownHost { .. }
            | ActionSpec::KillProcess => {
                let host_id = request
                    .host_id
                    .as_deref()
                    .filter(|h| !h.is_empty())
                    .ok_or_else(|| SinkError::permanent("host action missing target host_id"))?;
                if let Some(hook) = &self.endpoint_hook {
                    return hook.execute_on_host(request, host_id).await;
                }
                Err(SinkError::retryable(format!(
                    "no endpoint containment sink attached for `{}` on host `{host_id}`",
                    request.spec.kind()
                )))
            }
            ActionSpec::RunAgentAction { action } => {
                let host_id = request
                    .host_id
                    .as_deref()
                    .filter(|h| !h.is_empty())
                    .ok_or_else(|| SinkError::permanent("agent action missing target host_id"))?;
                if let Some(hook) = &self.endpoint_hook {
                    return hook.execute_on_host(request, host_id).await;
                }
                let Some(enrol) = &self.enrol else {
                    return Err(SinkError::retryable(format!(
                        "enrolment service not attached for agent action on host `{host_id}`"
                    )));
                };
                let tenant = request
                    .tenant_id
                    .parse::<Uuid7>()
                    .map(TenantId)
                    .map_err(|_| SinkError::permanent("invalid tenant_id UUID"))?;
                let device = host_id
                    .parse::<Uuid7>()
                    .map(HostId)
                    .map_err(|_| SinkError::permanent("invalid host_id UUID"))?;
                let cmd = match action {
                    AgentAction::CollectDiagnosticBundle => CommandAction::CollectDiagnostics,
                    AgentAction::RefreshPolicy => CommandAction::RefreshPolicy { emergency: true },
                    AgentAction::RescanInventory => CommandAction::RescanInventory,
                };
                let cmd_id = enrol
                    .queue_signed_command(tenant, device, cmd, SIGNED_COMMAND_TTL)
                    .await
                    .map_err(|e| SinkError::retryable(e.to_string()))?;
                Ok(format!("command:{cmd_id}"))
            }
            ActionSpec::SyslogForwardAlert { destinations } => {
                self.forward_to_syslog(request, destinations)
            }
            ActionSpec::CreateTicket { .. }
            | ActionSpec::UpdateTicket { .. }
            | ActionSpec::EnablePolicy { .. }
            | ActionSpec::DisablePolicy { .. }
            | ActionSpec::BlockHash { .. } => Err(SinkError::retryable(format!(
                "no downstream integration attached for `{}` action",
                request.spec.kind()
            ))),
        }
    }
}

impl ActionSink for MgmtActionSink {
    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
    ) -> SinkFuture<'a, Result<String, SinkError>> {
        Box::pin(self.execute_inner(request))
    }
}

/// Runs [`LiveActionDispatcher`] on `interval` until `shutdown` signals `true`
/// (or the watch sender is dropped).
pub async fn run_outbox_worker<F>(
    dispatcher: Arc<LiveActionDispatcher>,
    interval: Duration,
    now: F,
    mut shutdown: watch::Receiver<bool>,
) where
    F: Fn() -> i64 + Send + Sync,
{
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let max_batch = dispatcher.config().max_batch.max(1);
    let max_rounds = dispatcher.config().max_rounds_per_tick.max(1);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = timer.tick() => {
                for _ in 0..max_rounds {
                    if *shutdown.borrow() {
                        return;
                    }
                    let report = dispatcher
                        .process_once_with_shutdown(now(), Some(&shutdown))
                        .await;
                    if report.claimed < max_batch {
                        break;
                    }
                }
            }
        }
    }
}

/// Ready-to-spawn background worker that drains `state.alerting`'s outbox
/// through [`MgmtActionSink`] (with optional [`EnrolService`] wiring for
/// signed agent commands) and flushes `admin.automation.*` audit records.
pub async fn run_mgmt_outbox_worker_with_enrol(
    state: MgmtState,
    enrol: Option<Arc<EnrolService>>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(outbox) = state.alerting.outbox() else {
        return;
    };
    let mut sink = MgmtActionSink::new(state.clone());
    if let Some(enrol) = enrol {
        sink = sink.with_enrol(enrol);
    }
    let dispatcher = Arc::new(LiveActionDispatcher::new(
        Arc::clone(&state.alerting),
        outbox,
        Arc::new(sink),
        OutboxWorkerConfig::default(),
    ));
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let max_batch = dispatcher.config().max_batch.max(1);
    let max_rounds = dispatcher.config().max_rounds_per_tick.max(1);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = timer.tick() => {
                for _ in 0..max_rounds {
                    if *shutdown.borrow() {
                        return;
                    }
                    let report = dispatcher
                        .process_once_with_shutdown(state.now_secs(), Some(&shutdown))
                        .await;
                    if report.dispatched > 0 || report.failed > 0 || report.dead_lettered > 0 {
                        flush_automation_audits(&state).await;
                    }
                    if report.claimed < max_batch {
                        break;
                    }
                }
            }
        }
    }
}

/// Ready-to-spawn background worker that drains `state.alerting`'s outbox
/// through [`MgmtActionSink`] and flushes `admin.automation.*` audit records.
pub async fn run_mgmt_outbox_worker(
    state: MgmtState,
    interval: Duration,
    shutdown: watch::Receiver<bool>,
) {
    run_mgmt_outbox_worker_with_enrol(state, None, interval, shutdown).await;
}
