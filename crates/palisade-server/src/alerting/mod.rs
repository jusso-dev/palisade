//! Alert and response rules engine with automated actions (#201).
//!
//! - [`expr`]: the bounded match expression language (`= != > >= < <= in
//!   contains startswith endswith matches exists cidr_match`, `AND`/`OR`/
//!   `NOT`, parentheses).
//! - [`model`]: [`AlertRule`] with aggregation, correlation, suppression,
//!   actions and threat score, and its YAML import/export.
//! - [`builtin`]: the built-in detection pack, shipped in monitor mode.
//! - [`engine`]: streaming evaluation with windows, correlation state
//!   machines and host threat scores, and [`engine::backtest`] over the
//!   same code path.
//! - [`actions`]: typed automated actions (no arbitrary remote script
//!   execution), rate limits, confirmation, retries and
//!   `admin.automation.*` audit records.
//! - [`incidents`]: alert lifecycle, deduplication, auto-resolve,
//!   reminders and incidents with JSON export (ISM-0123, ISM-0140).
//! - [`routes`]: `/api/v1/alerts`, `/api/v1/alert-rules` and
//!   `/api/v1/incidents`.
//!
//! [`AlertingService`] keeps each tenant's rules, engine and alert book in
//! its own partition, so tenants never see each other's state and the
//! service can be sharded by tenant.
//!
//! ISM-1228, ISM-1906, ISM-1907, ISM-0109: events are analysed as they
//! arrive to identify incidents.

#![forbid(unsafe_code)]

pub mod actions;
pub mod builtin;
pub mod dispatcher;
pub mod engine;
pub mod expr;
pub mod incidents;
pub mod model;
pub mod routes;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

pub use actions::{
    ActionSpec, ActionStatus, AgentAction, AutomationAudit, GuardrailConfig, OutboxCounts,
    OutboxEntry, OutboxStatus,
};
pub use dispatcher::{
    ActionSink, AuditCallback, DEFAULT_ACTION_TIMEOUT, DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_ROUNDS_PER_TICK, DispatchBatchReport, EndpointSinkHook, LiveActionDispatcher,
    MgmtActionSink, NotificationSinkHook, OutboxWorkerConfig, SinkError, SinkFuture,
    run_mgmt_outbox_worker, run_mgmt_outbox_worker_with_enrol, run_outbox_worker,
};
pub use engine::{BacktestReport, Detection, Engine, EngineConfig, ThreatLevel};
pub use incidents::{Alert, AlertBook, AlertStatus, Incident, IncidentStatus};
pub use model::{AlertRule, RuleError, RuleMode, Severity};

use actions::{
    ActionDispatcher, ActionRecord, ActionRequest, Guardrails, OutboxDispatcher, Verdict,
};
use incidents::IdSource;
use model::CompiledRule;

use crate::mgmt::tracked::{Part, Tenants, TouchMap, Tracked};

/// Most pending automation audit records kept before the oldest are
/// dropped (they are normally flushed after every request).
pub const MAX_PENDING_AUDITS: usize = 10_000;
/// How often unacknowledged high and critical alerts are re-notified.
pub const REMINDER_INTERVAL_SECS: i64 = 4 * 60 * 60;

/// What one ingested event produced.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct IngestSummary {
    /// Rule firings.
    pub detections: usize,
    /// Alerts created.
    pub alerts_created: Vec<String>,
    /// Alerts that gained an occurrence.
    pub alerts_updated: Vec<String>,
    /// Actions dispatched.
    pub actions_dispatched: usize,
}

/// One tenant's partition.
#[derive(Debug)]
struct Tenant {
    /// The rules in effect: the built-in ones with `changed` applied.
    rules: BTreeMap<String, AlertRule>,
    /// What the tenant changed: its own rules, its versions of built-in ones,
    /// and `None` for a built-in rule it deleted.
    changed: TouchMap<String, Option<AlertRule>>,
    engine: Engine,
    book: AlertBook,
    guard: Guardrails,
}

impl Tenant {
    fn new(engine_config: EngineConfig, guard: GuardrailConfig) -> Self {
        let mut t = Self {
            rules: BTreeMap::new(),
            changed: TouchMap::default(),
            engine: Engine::new(engine_config),
            book: AlertBook::new(IdSource::Uuid7),
            guard: Guardrails::new(guard),
        };
        t.recompile();
        t
    }

    fn put_rule(&mut self, rule: AlertRule) {
        self.changed.insert(rule.id.clone(), Some(rule));
    }

    fn compile(&mut self) -> Vec<CompiledRule> {
        self.rules = builtin::builtin_rules()
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        for (id, rule) in &self.changed {
            match rule {
                Some(r) => self.rules.insert(id.clone(), r.clone()),
                None => self.rules.remove(id),
            };
        }
        self.rules
            .values()
            .filter_map(|r| r.compile().ok())
            .collect()
    }

    fn recompile(&mut self) {
        let compiled = self.compile();
        self.engine.set_rules(compiled);
    }

    /// Rebuilds what is derived after a load from the database.
    fn loaded(&mut self) {
        let compiled = self.compile();
        self.engine.loaded(compiled);
        self.book.loaded();
    }

    fn compiled(&self, rule_id: &str) -> Option<&CompiledRule> {
        self.engine.rules().iter().find(|r| r.rule.id == rule_id)
    }
}

/// The alerting service: per-tenant rules, engines, alerts and incidents.
#[derive(Debug)]
pub struct AlertingService {
    tenants: Tracked<BTreeMap<String, Tenant>>,
    engine_config: EngineConfig,
    guard_config: GuardrailConfig,
    dispatcher: Arc<dyn ActionDispatcher>,
    /// Handle to the default [`OutboxDispatcher`] when active, so background
    /// workers can drain queued actions without downcasting.
    outbox: Option<Arc<OutboxDispatcher>>,
    /// Written to the audit log before the request that made them ends.
    pending_audits: Mutex<Vec<AutomationAudit>>,
}

impl Default for AlertingService {
    fn default() -> Self {
        let outbox = Arc::new(OutboxDispatcher::default());
        Self::with_outbox(EngineConfig::default(), GuardrailConfig::default(), outbox)
    }
}

impl AlertingService {
    /// A service with explicit settings and dispatcher.
    #[must_use]
    pub fn new(
        engine_config: EngineConfig,
        guard_config: GuardrailConfig,
        dispatcher: Arc<dyn ActionDispatcher>,
    ) -> Self {
        Self {
            tenants: Tracked::default(),
            engine_config,
            guard_config,
            dispatcher,
            outbox: None,
            pending_audits: Mutex::new(Vec::new()),
        }
    }

    /// A service backed by an explicit [`OutboxDispatcher`] that a background
    /// [`LiveActionDispatcher`] worker can drain.
    #[must_use]
    pub fn with_outbox(
        engine_config: EngineConfig,
        guard_config: GuardrailConfig,
        outbox: Arc<OutboxDispatcher>,
    ) -> Self {
        let dispatcher: Arc<dyn ActionDispatcher> =
            Arc::clone(&outbox) as Arc<dyn ActionDispatcher>;
        Self {
            tenants: Tracked::default(),
            engine_config,
            guard_config,
            dispatcher,
            outbox: Some(outbox),
            pending_audits: Mutex::new(Vec::new()),
        }
    }

    /// Returns the attached [`OutboxDispatcher`], if this service uses one.
    #[must_use]
    pub fn outbox(&self) -> Option<Arc<OutboxDispatcher>> {
        self.outbox.as_ref().map(Arc::clone)
    }

    /// Reflects a downstream outbox delivery outcome (`Dispatched`, `Failed`,
    /// or `DeadLettered`) onto the parent alert's [`ActionRecord`] and queues
    /// a structured `admin.automation.*` [`AutomationAudit`] record.
    pub fn record_outbox_outcome(&self, entry: &OutboxEntry, now_secs: i64) -> AutomationAudit {
        let req = &entry.request;
        // While the outbox worker is scheduling retries (`OutboxStatus::Failed`),
        // keep the alert's ActionRecord `Pending` with `next_attempt_secs = None`
        // so `AlertingService::tick` does not re-invoke `OutboxDispatcher::dispatch`
        // and falsely mark it `Succeeded` before downstream delivery completes.
        let status = match entry.status {
            OutboxStatus::Dispatched => ActionStatus::Succeeded,
            OutboxStatus::DeadLettered => ActionStatus::Failed,
            OutboxStatus::Pending | OutboxStatus::InFlight | OutboxStatus::Failed => {
                ActionStatus::Pending
            }
        };
        // Look up the tenant without materialising empty state for stale or unknown tenants.
        let decided_by = {
            let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
            tenants.get_mut(&req.tenant_id).and_then(|t| {
                let alert = t.book.alert_mut(&req.alert_id)?;
                let rec = alert.actions.iter_mut().find(|r| r.id == req.action_id)?;
                rec.status = status;
                rec.attempts = entry.attempts;
                rec.reference.clone_from(&entry.reference);
                rec.detail.clone_from(&entry.last_error);
                rec.next_attempt_secs = None;
                rec.updated_secs = now_secs;
                rec.decided_by.clone()
            })
        };
        let audit = AutomationAudit {
            tenant_id: req.tenant_id.clone(),
            action: format!("admin.automation.{}", req.spec.kind()),
            success: entry.status == OutboxStatus::Dispatched,
            target_type: "alert",
            target_id: req.alert_id.clone(),
            detail: json!({
                "rule_id": req.rule_id,
                "action_id": req.action_id,
                "status": status,
                "outbox_status": entry.status,
                "attempts": entry.attempts,
                "host_id": req.host_id,
                "detail": entry.last_error,
                "reference": entry.reference,
                "identity": actions::SERVICE_IDENTITY,
            }),
            actor: decided_by,
        };
        self.push_audits(vec![audit.clone()]);
        audit
    }

    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        let tenants = || Tenants {
            store: &self.tenants,
            make: Box::new(|| Tenant::new(self.engine_config, self.guard_config)),
            loaded: Tenant::loaded,
        };
        let mut parts = vec![
            Part::per_tenant("alert_rule", tenants(), |t| &t.changed, |t| &mut t.changed),
            Part::per_tenant(
                "alert",
                tenants(),
                |t| &t.book.alerts,
                |t| &mut t.book.alerts,
            ),
            Part::per_tenant(
                "incident",
                tenants(),
                |t| &t.book.incidents,
                |t| &mut t.book.incidents,
            ),
            Part::per_tenant(
                "alert_window",
                tenants(),
                |t| &t.engine.windows,
                |t| &mut t.engine.windows,
            ),
            Part::per_tenant(
                "alert_sequence",
                tenants(),
                |t| &t.engine.sequences,
                |t| &mut t.engine.sequences,
            ),
            Part::per_tenant(
                "threat_score",
                tenants(),
                |t| &t.engine.scores,
                |t| &mut t.engine.scores,
            ),
            Part::per_tenant(
                "alert_action_limit",
                tenants(),
                |t| &t.guard.counters,
                |t| &mut t.guard.counters,
            ),
        ];
        parts.extend(self.dispatcher.parts());
        parts
    }

    fn with_tenant<R>(&self, tenant_id: &str, f: impl FnOnce(&mut Tenant) -> R) -> R {
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let t = tenants
            .entry(tenant_id.to_owned())
            .or_insert_with(|| Tenant::new(self.engine_config, self.guard_config));
        f(t)
    }

    fn push_audits(&self, audits: Vec<AutomationAudit>) {
        if audits.is_empty() {
            return;
        }
        let mut q = self
            .pending_audits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.extend(audits);
        let excess = q.len().saturating_sub(MAX_PENDING_AUDITS);
        q.drain(..excess);
    }

    /// Takes the `admin.automation.*` records waiting to be written.
    pub fn drain_audits(&self) -> Vec<AutomationAudit> {
        std::mem::take(
            &mut *self
                .pending_audits
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    // ----- rules ---------------------------------------------------------

    /// Every rule of the tenant, by ID.
    #[must_use]
    pub fn rules(&self, tenant_id: &str) -> Vec<AlertRule> {
        self.with_tenant(tenant_id, |t| t.rules.values().cloned().collect())
    }

    /// One rule.
    #[must_use]
    pub fn rule(&self, tenant_id: &str, id: &str) -> Option<AlertRule> {
        self.with_tenant(tenant_id, |t| t.rules.get(id).cloned())
    }

    /// Creates or replaces a rule. Returns the previous version.
    ///
    /// # Errors
    ///
    /// Returns the [`RuleError`] if the rule does not compile.
    pub fn upsert_rule(
        &self,
        tenant_id: &str,
        rule: AlertRule,
    ) -> Result<Option<AlertRule>, RuleError> {
        rule.compile()?;
        Ok(self.with_tenant(tenant_id, |t| {
            let prev = t.rules.get(&rule.id).cloned();
            t.put_rule(rule);
            t.recompile();
            prev
        }))
    }

    /// Deletes a rule. Returns it.
    pub fn delete_rule(&self, tenant_id: &str, id: &str) -> Option<AlertRule> {
        self.with_tenant(tenant_id, |t| {
            let rule = t.rules.get(id).cloned()?;
            if builtin::builtin_rules().iter().any(|b| b.id == id) {
                t.changed.insert(id.to_owned(), None);
            } else {
                t.changed.remove(id);
            }
            t.recompile();
            Some(rule)
        })
    }

    /// Imports rules from YAML, replacing rules with the same ID. Returns
    /// the imported IDs.
    ///
    /// # Errors
    ///
    /// Returns the first [`RuleError`]; nothing is imported then.
    pub fn import_yaml(&self, tenant_id: &str, yaml: &str) -> Result<Vec<String>, RuleError> {
        let rules = model::rules_from_yaml(yaml)?;
        Ok(self.with_tenant(tenant_id, |t| {
            let ids = rules.iter().map(|r| r.id.clone()).collect();
            for r in rules {
                t.put_rule(r);
            }
            t.recompile();
            ids
        }))
    }

    /// Exports every rule as YAML.
    #[must_use]
    pub fn export_yaml(&self, tenant_id: &str) -> String {
        model::rules_to_yaml(&self.rules(tenant_id))
    }

    // ----- evaluation ----------------------------------------------------

    /// Evaluates one canonical event for the tenant: raises or updates
    /// alerts and runs (or, in monitor mode, records) their actions.
    pub fn ingest(&self, tenant_id: &str, event: &Value, now_secs: i64) -> IngestSummary {
        let dispatcher = Arc::clone(&self.dispatcher);
        let (summary, audits) = self.with_tenant(tenant_id, |t| {
            let mut summary = IngestSummary::default();
            let mut audits = Vec::new();
            let detections = t.engine.process(event, now_secs);
            summary.detections = detections.len();
            for d in detections {
                let Some(rule) = t.compiled(&d.rule_id).map(|r| r.rule.clone()) else {
                    continue;
                };
                let outcome = t
                    .book
                    .record(&d, rule.suppression.quiet_period.secs(), now_secs);
                if !outcome.created {
                    summary.alerts_updated.push(outcome.alert_id);
                    continue;
                }
                summary.alerts_created.push(outcome.alert_id.clone());
                if let Some(g) = rule.incident_group_by {
                    t.book.auto_group(&outcome.alert_id, g, now_secs);
                }
                let records = plan_actions(
                    &rule,
                    &d,
                    &outcome.alert_id,
                    &mut t.guard,
                    dispatcher.as_ref(),
                    tenant_id,
                    now_secs,
                );
                summary.actions_dispatched += records
                    .iter()
                    .filter(|r| r.status == ActionStatus::Succeeded)
                    .count();
                for rec in &records {
                    if rec.status != ActionStatus::WouldAct {
                        audits.push(AutomationAudit::for_action(
                            tenant_id,
                            &outcome.alert_id,
                            &rule.id,
                            rec,
                        ));
                    }
                }
                if let Some(alert) = t.book.alert_mut(&outcome.alert_id) {
                    alert.actions = records;
                }
            }
            (summary, audits)
        });
        self.push_audits(audits);
        summary
    }

    /// Whether [`Self::tick`] has anything to do that others would see.
    #[must_use]
    pub(crate) fn tick_due(&self, tenant_id: &str, now_secs: i64) -> bool {
        self.with_tenant(tenant_id, |t| {
            t.book.is_due(now_secs, REMINDER_INTERVAL_SECS)
        })
    }

    /// Drops windows, sequences, scores and counters whose time is over.
    pub fn sweep(&self, tenant_id: &str, now_secs: i64) {
        self.with_tenant(tenant_id, |t| {
            t.engine.sweep();
            t.guard.sweep(now_secs);
        });
    }

    /// Periodic work: auto-resolve quiet alerts, retry failed actions, drop
    /// expired engine state, and return alerts due a reminder.
    pub fn tick(&self, tenant_id: &str, now_secs: i64) -> Vec<String> {
        let dispatcher = Arc::clone(&self.dispatcher);
        let (due, audits) = self.with_tenant(tenant_id, |t| {
            t.book.auto_resolve(now_secs);
            t.engine.sweep();
            t.guard.sweep(now_secs);
            let mut audits = Vec::new();
            let ids: Vec<String> = t
                .book
                .alerts()
                .filter(|a| a.has_retry_due(now_secs))
                .map(|a| a.id.clone())
                .collect();
            for id in ids {
                let Some(alert) = t.book.alert(&id) else {
                    continue;
                };
                let detection = detection_of(alert);
                let rule_id = alert.rule_id.clone();
                let Some(alert) = t.book.alert_mut(&id) else {
                    continue;
                };
                for rec in &mut alert.actions {
                    if rec.is_due(now_secs) {
                        let req = request(tenant_id, &id, &rule_id, rec, &detection);
                        actions::attempt(rec, &req, dispatcher.as_ref(), &t.guard, now_secs);
                        audits.push(AutomationAudit::for_action(tenant_id, &id, &rule_id, rec));
                    }
                }
            }
            (
                t.book.due_reminders(now_secs, REMINDER_INTERVAL_SECS),
                audits,
            )
        });
        self.push_audits(audits);
        due
    }

    /// Confirms (runs) or declines an action waiting for confirmation.
    ///
    /// # Errors
    ///
    /// Returns a message for an unknown alert or action, or an action that
    /// is not waiting for confirmation.
    pub fn decide_action(
        &self,
        tenant_id: &str,
        alert_id: &str,
        action_id: &str,
        approve: bool,
        actor: &str,
        now_secs: i64,
    ) -> Result<ActionRecord, String> {
        let dispatcher = Arc::clone(&self.dispatcher);
        let (rec, audit) = self.with_tenant(tenant_id, |t| {
            let alert = t.book.alert(alert_id).ok_or("alert not found")?;
            let detection = detection_of(alert);
            let rule_id = alert.rule_id.clone();
            let alert = t.book.alert_mut(alert_id).ok_or("alert not found")?;
            let rec = alert
                .actions
                .iter_mut()
                .find(|r| r.id == action_id)
                .ok_or("action not found")?;
            if rec.status != ActionStatus::AwaitingConfirmation {
                return Err("the action is not waiting for confirmation".to_owned());
            }
            rec.decided_by = Some(actor.to_owned());
            if approve {
                let req = request(tenant_id, alert_id, &rule_id, rec, &detection);
                actions::attempt(rec, &req, dispatcher.as_ref(), &t.guard, now_secs);
                t.guard
                    .record(&rec.spec, &rule_id, rec.host_id.as_deref(), now_secs);
            } else {
                rec.status = ActionStatus::Declined;
                rec.updated_secs = now_secs;
            }
            let audit = AutomationAudit::for_action(tenant_id, alert_id, &rule_id, rec);
            Ok((rec.clone(), audit))
        })?;
        self.push_audits(vec![audit]);
        Ok(rec)
    }

    /// Back-tests rules over historic events without touching live state.
    ///
    /// # Errors
    ///
    /// Returns the [`RuleError`] of the first rule that does not compile.
    pub fn backtest(
        &self,
        rules: &[AlertRule],
        events: &[Value],
    ) -> Result<BacktestReport, RuleError> {
        let compiled = rules
            .iter()
            .map(AlertRule::compile)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(engine::backtest(&compiled, events, self.engine_config))
    }

    /// Hosts with a threat score, highest first.
    #[must_use]
    pub fn threat_scores(&self, tenant_id: &str, now_secs: i64) -> Vec<Value> {
        self.with_tenant(tenant_id, |t| {
            t.engine
                .threat_scores(now_secs)
                .into_iter()
                .map(|(h, s, l)| json!({ "host_id": h, "score": s, "level": l }))
                .collect()
        })
    }

    // ----- alerts and incidents -------------------------------------------

    /// Runs `f` with the tenant's alert book.
    pub fn with_book<R>(&self, tenant_id: &str, f: impl FnOnce(&mut AlertBook) -> R) -> R {
        self.with_tenant(tenant_id, |t| f(&mut t.book))
    }
}

/// The detection fields actions need, rebuilt from an alert.
fn detection_of(alert: &Alert) -> Detection {
    Detection {
        rule_id: alert.rule_id.clone(),
        rule_name: alert.rule_name.clone(),
        severity: alert.severity,
        mode: alert.mode,
        event_secs: alert.last_seen_secs,
        dedup_key: alert.dedup_key.clone(),
        group_key: None,
        host_id: alert.hosts.iter().next().cloned(),
        host_name: None,
        user: alert.users.iter().next().cloned(),
        process_key: None,
        sha256: None,
        evidence: alert.evidence.event_ids.clone(),
        count: alert.occurrences,
        threat_score: alert.threat_score,
    }
}

fn request(
    tenant_id: &str,
    alert_id: &str,
    rule_id: &str,
    rec: &ActionRecord,
    d: &Detection,
) -> ActionRequest {
    ActionRequest {
        tenant_id: tenant_id.to_owned(),
        alert_id: alert_id.to_owned(),
        rule_id: rule_id.to_owned(),
        action_id: rec.id.clone(),
        spec: rec.spec.clone(),
        host_id: rec.host_id.clone(),
        process_key: rec.process_key.clone().or_else(|| d.process_key.clone()),
        sha256: rec.sha256.clone().or_else(|| d.sha256.clone()),
        identity: actions::SERVICE_IDENTITY,
        summary: json!({
            "rule_id": rule_id,
            "rule_name": d.rule_name,
            "severity": d.severity,
            "host_id": d.host_id,
            "user": d.user,
            "occurrences": d.count,
            "evidence": d.evidence,
        }),
    }
}

/// Builds the action log for a new alert and dispatches what may run.
fn plan_actions(
    rule: &AlertRule,
    d: &Detection,
    alert_id: &str,
    guard: &mut Guardrails,
    dispatcher: &dyn ActionDispatcher,
    tenant_id: &str,
    now: i64,
) -> Vec<ActionRecord> {
    let mut out = Vec::with_capacity(rule.actions.len());
    for (i, spec) in rule.actions.iter().enumerate() {
        let mut rec = ActionRecord {
            id: format!("a{}", i + 1),
            spec: spec.clone(),
            status: ActionStatus::Pending,
            attempts: 0,
            detail: None,
            reference: None,
            next_attempt_secs: None,
            host_id: d.host_id.clone(),
            process_key: matches!(spec, ActionSpec::KillProcess)
                .then(|| d.process_key.clone())
                .flatten(),
            sha256: matches!(spec, ActionSpec::BlockHash { .. })
                .then(|| d.sha256.clone())
                .flatten(),
            decided_by: None,
            updated_secs: now,
        };
        if d.mode == RuleMode::Monitor {
            rec.status = ActionStatus::WouldAct;
            out.push(rec);
            continue;
        }
        let missing = (spec.needs_host() && d.host_id.is_none())
            .then_some("the event has no host")
            .or_else(|| {
                (matches!(spec, ActionSpec::KillProcess) && d.process_key.is_none())
                    .then_some("the event has no process key")
            })
            .or_else(|| {
                (matches!(spec, ActionSpec::BlockHash { .. }) && d.sha256.is_none())
                    .then_some("the event has no SHA-256")
            });
        if let Some(why) = missing {
            rec.status = ActionStatus::Skipped;
            rec.detail = Some(why.to_owned());
            out.push(rec);
            continue;
        }
        match guard.check(spec, &rule.id, d.host_id.as_deref(), now) {
            Verdict::Run => {
                let req = request(tenant_id, alert_id, &rule.id, &rec, d);
                actions::attempt(&mut rec, &req, dispatcher, guard, now);
                guard.record(spec, &rule.id, d.host_id.as_deref(), now);
            }
            Verdict::Confirm(why) => {
                rec.status = ActionStatus::AwaitingConfirmation;
                rec.detail = Some(why.to_owned());
            }
            Verdict::Limited(why) => {
                rec.status = ActionStatus::RateLimited;
                rec.detail = Some(why.to_owned());
            }
        }
        out.push(rec);
    }
    out
}
