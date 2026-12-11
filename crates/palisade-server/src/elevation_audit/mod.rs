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

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

pub use store::{
    AppendError, ChainReport, DEFAULT_RETENTION_DAYS, ElevationAuditStore, RetentionDropRecord,
    RetentionError, StoredEvent,
};

use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};

/// The identity the scheduled retention job acts as.
pub const RETENTION_JOB_IDENTITY: &str = "system:elevation-retention";

/// The elevation audit service: the event store and each tenant's
/// preserve list of accounts allowed to stay local admins.
#[derive(Debug, Default)]
pub struct ElevationAuditService {
    /// The event store.
    pub store: ElevationAuditStore,
    preserve: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

impl ElevationAuditService {
    /// The tenant's preserve list.
    #[must_use]
    pub fn preserve_list(&self, tenant_id: &str) -> BTreeSet<String> {
        self.preserve
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replaces the tenant's preserve list. Returns the previous one.
    pub fn set_preserve_list(&self, tenant_id: &str, sids: BTreeSet<String>) -> BTreeSet<String> {
        self.preserve
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
pub async fn run_retention_job(
    state: &MgmtState,
    tenant_ids: &[String],
    now: i64,
) -> Vec<(String, RetentionDropRecord)> {
    let mut out = Vec::new();
    for tenant in tenant_ids {
        let Some(record) =
            state
                .elevation_audit
                .store
                .run_retention(tenant, now, RETENTION_JOB_IDENTITY)
        else {
            continue;
        };
        if let Err(e) = state
            .record_audit(retention_audit_record(state, tenant, &record))
            .await
        {
            tracing::warn!(error = %e.0, tenant = %tenant, "elevation retention audit write failed");
        }
        out.push((tenant.clone(), record));
    }
    out
}
