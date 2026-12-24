//! Elevation audit trail, analytics and reporting (#162).
//!
//! - [`store`]: per-tenant, hash-chained, append-only elevation event log
//!   with monthly partitions, a 365-day minimum retention (ISM-1988), an
//!   audited retention job and CSV export.
//! - [`analytics`]: the console panels (volume by outcome, top apps and
//!   users, de-elevation, user friction, risk denials, grant funnel and
//!   time to approve, challenge/response, non-compliant session admin,
//!   logons by user type, inheritance filters) and "Add to policy from
//!   event" draft rules.
//! - [`reports`]: the scheduled reports (privileged access summary, local
//!   admin inventory, non-compliant usage, unused rules for ISM-1582) and
//!   the E17 "Restrict administrative privileges" dataset.
//! - [`routes`]: the REST API under `/api/v1/elevation/audit/...`.
//!
//! The event schema itself lives in `palisade_proto::elevation_events`.
//!
//! ISM-1509 and ISM-1650: privileged access and privileged group management
//! events are logged centrally. ISM-1815: the log is protected from
//! modification.

#![forbid(unsafe_code)]

pub mod analytics;
pub mod reports;
pub mod routes;
pub mod store;
mod stored;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

pub use store::{
    AppendError, ChainReport, DEFAULT_RETENTION_DAYS, ElevationAuditStore, RetentionDropRecord,
    RetentionError, StoredEvent,
};

pub use stored::EventRange;

use palisade_proto::elevation_events::ElevationEvent;

use crate::db::DbError;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::tracked::{Part, Tracked, lock_tracked, part};

/// The identity the scheduled retention job acts as.
pub const RETENTION_JOB_IDENTITY: &str = "system:elevation-retention";

/// The elevation audit service: the event log and each tenant's
/// preserve list of accounts allowed to stay local admins.
///
/// The functions that take a [`MgmtState`] use the log in the database when
/// there is one ([`stored`]), and `store` otherwise.
#[derive(Debug, Default)]
pub struct ElevationAuditService {
    /// The event log of a server without a database.
    pub(crate) store: ElevationAuditStore,
    preserve: Tracked<BTreeMap<String, BTreeSet<String>>>,
}

/// A tenant's retention setting and what it did.
#[derive(Clone, Debug)]
pub struct RetentionState {
    /// The retention in days.
    pub days: u32,
    /// The months in the log, oldest first.
    pub partitions: Vec<store::PartitionInfo>,
    /// Every retention run that removed events.
    pub drops: Vec<RetentionDropRecord>,
}

/// Validates and pseudonymises an event and appends it to the tenant's chain.
///
/// # Errors
///
/// [`DbError`] when the database fails, and [`AppendError`] for an event that
/// was refused.
pub async fn append(
    state: &MgmtState,
    tenant_id: &str,
    event: ElevationEvent,
    received_at: i64,
) -> Result<Result<StoredEvent, AppendError>, DbError> {
    match state.vault() {
        Some(v) => stored::append(state, v, tenant_id, event, received_at).await,
        None => Ok(state
            .elevation_audit
            .store
            .append(tenant_id, event, received_at)),
    }
}

/// The tenant's events in `range`, oldest first.
///
/// # Errors
///
/// When the database cannot be read.
pub async fn events(
    state: &MgmtState,
    tenant_id: &str,
    range: EventRange,
) -> Result<Vec<StoredEvent>, DbError> {
    if let Some(v) = state.vault() {
        return stored::events(state, v, tenant_id, range).await;
    }
    Ok(state.elevation_audit.store.with_events(tenant_id, |all| {
        all.iter()
            .filter(|e| {
                e.seq > range.after_seq
                    && range.from.is_none_or(|t| e.ts_secs >= t)
                    && range.to.is_none_or(|t| e.ts_secs <= t)
            })
            .take(range.limit.unwrap_or(usize::MAX))
            .cloned()
            .collect()
    }))
}

/// The tenant's events with these sequence numbers, oldest first.
///
/// # Errors
///
/// When the database cannot be read.
pub async fn events_by_seq(
    state: &MgmtState,
    tenant_id: &str,
    seqs: &[u64],
) -> Result<Vec<StoredEvent>, DbError> {
    if let Some(v) = state.vault() {
        return stored::events_by_seq(state, v, tenant_id, seqs).await;
    }
    Ok(state.elevation_audit.store.with_events(tenant_id, |all| {
        all.iter()
            .filter(|e| seqs.contains(&e.seq))
            .cloned()
            .collect()
    }))
}

/// Verifies the tenant's chain from its anchor to its head.
///
/// # Errors
///
/// When the database cannot be read.
pub async fn verify(state: &MgmtState, tenant_id: &str) -> Result<ChainReport, DbError> {
    match state.vault() {
        Some(v) => stored::verify(v, tenant_id).await,
        None => Ok(state.elevation_audit.store.verify(tenant_id)),
    }
}

/// The tenant's retention setting, months and past removals.
///
/// # Errors
///
/// When the database cannot be read.
pub async fn retention(state: &MgmtState, tenant_id: &str) -> Result<RetentionState, DbError> {
    if let Some(v) = state.vault() {
        return stored::retention(state, v, tenant_id).await;
    }
    let store = &state.elevation_audit.store;
    Ok(RetentionState {
        days: store.retention_days(tenant_id),
        partitions: store.partitions(tenant_id),
        drops: store.retention_log(tenant_id),
    })
}

/// Sets the tenant's retention. Returns the previous value.
///
/// # Errors
///
/// [`DbError`] when the database fails, and [`RetentionError`] for a value
/// that is too short or too long.
pub async fn set_retention_days(
    state: &MgmtState,
    tenant_id: &str,
    days: u32,
) -> Result<Result<u32, RetentionError>, DbError> {
    let Some(v) = state.vault() else {
        return Ok(state
            .elevation_audit
            .store
            .set_retention_days(tenant_id, days));
    };
    if let Err(e) = store::check_retention(days) {
        return Ok(Err(e));
    }
    stored::set_retention_days(state, v, tenant_id, days)
        .await
        .map(Ok)
}

impl ElevationAuditService {
    /// The stored state (ADR 0023). The events are in their own table.
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.preserve, "elevation_preserve", self, |k, _| Some(
                k.clone()
            ))
            .readable(),
        ]
    }

    /// The tenant's preserve list.
    #[must_use]
    pub fn preserve_list(&self, tenant_id: &str) -> BTreeSet<String> {
        lock_tracked(&self.preserve)
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replaces the tenant's preserve list. Returns the previous one.
    pub fn set_preserve_list(&self, tenant_id: &str, sids: BTreeSet<String>) -> BTreeSet<String> {
        lock_tracked(&self.preserve)
            .insert(tenant_id.to_owned(), sids)
            .unwrap_or_default()
    }
}

/// Builds the admin audit record for a retention drop.
#[must_use]
pub fn retention_audit_record(
    state: &MgmtState,
    tenant_id: &str,
    record: &RetentionDropRecord,
) -> NewAuditRecord {
    NewAuditRecord {
        tenant_id: tenant_id.parse().unwrap_or(state.root_tenant_id),
        on_behalf_of_tenant: None,
        actor_id: record.actor.clone(),
        actor_kind: ActorKind::SystemJob,
        actor_display: "Elevation event retention".to_owned(),
        auth_method: AuthMethod::System,
        session_id: None,
        source_ip: "127.0.0.1".to_owned(),
        user_agent: "palisade-elevation-retention".to_owned(),
        channel: AuditChannel::Job,
        action: "elevation_audit.retention.drop".to_owned(),
        category: AuditCategory::Audit,
        outcome: AuditOutcome::Success,
        severity: AuditSeverity::Warning,
        target_type: "elevation_event_partition".to_owned(),
        target_id: record.partitions.join(","),
        target_display: format!("{} partition(s)", record.partitions.len()),
        before: None,
        after: serde_json::to_value(record).ok(),
        reason: Some(format!(
            "older than the {}-day retention (ISM-1988)",
            record.retention_days
        )),
        ticket_ref: None,
        request_id: "elevation-retention".to_owned(),
        correlation_id: None,
    }
}

/// The scheduled retention job: drops expired partitions for each tenant
/// and writes an admin audit record for every drop. Returns the drops.
///
/// # Errors
///
/// When the database fails. With a database, nothing is dropped then.
pub async fn run_retention_job(
    state: &MgmtState,
    tenant_ids: &[String],
    now: i64,
) -> Result<Vec<(String, RetentionDropRecord)>, DbError> {
    state
        .change(async {
            let mut out = Vec::new();
            for tenant in tenant_ids {
                let actor = RETENTION_JOB_IDENTITY;
                let dropped = match state.vault() {
                    Some(v) => stored::run_retention(state, v, tenant, now, actor).await?,
                    None => state
                        .elevation_audit
                        .store
                        .run_retention(tenant, now, actor),
                };
                let Some(record) = dropped else {
                    continue;
                };
                state
                    .record_audit(retention_audit_record(state, tenant, &record))
                    .await?;
                out.push((tenant.clone(), record));
            }
            Ok(out)
        })
        .await
}
