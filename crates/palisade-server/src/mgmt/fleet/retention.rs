//! Deletes the events that agents uploaded once they are older than their
//! tenant keeps them (`retention_days_events`).
//!
//! Every server runs this. Each batch is a change of its own, so a legal hold
//! or a longer retention applies from the next batch on, whichever server it
//! was made on, and the release of a hold counts only once it is committed.
//! The lock that orders changes is held for one batch at a time. The database
//! keeps the last 90 days whatever is asked of it (`keep_recent`, migration
//! 0054).

use std::time::Duration;

use sqlx::types::Uuid;

use crate::db::DbError;
use crate::mgmt::MgmtState;
use crate::mgmt::api::LegalHoldTargetKind;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::persist::change_tx_to_read;
use crate::mgmt::tenants::MIN_EVENT_RETENTION_DAYS;

const INTERVAL: Duration = Duration::from_secs(3600);
/// Events deleted in one transaction, which holds up other changes and one
/// device's uploads.
const BATCH: i64 = 1000;
/// Leaves room for other changes between batches.
const PAUSE: Duration = Duration::from_millis(20);
const DAY_MICROS: i64 = 86_400_000_000;
const IDENTITY: &str = "system:event-retention";

/// What active legal holds keep in one tenant.
enum Held {
    Everything,
    Only {
        devices: Vec<Uuid>,
        groups: Vec<Uuid>,
    },
}

impl MgmtState {
    /// Deletes expired events until the task is stopped.
    pub async fn run_event_retention(self) {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = self.delete_expired_events().await {
                tracing::warn!(error = %e, "expired events were not all deleted; retrying");
            }
        }
    }

    /// Deletes every expired event, and returns how many there were.
    ///
    /// # Errors
    ///
    /// The database fails. What was deleted until then stays deleted, and is
    /// in the audit log.
    pub async fn delete_expired_events(&self) -> Result<u64, DbError> {
        if self.event_db().is_none() {
            return Ok(0);
        }
        let mut total = 0;
        let mut first_err: Option<DbError> = None;
        for tenant in self.tenants.list_all() {
            let Ok(id) = tenant.id.parse::<Uuid>() else {
                continue;
            };
            let mut deleted = 0;
            let ended = loop {
                match self.change(self.delete_expired_batch(id)).await {
                    Ok(0) => break Ok(()),
                    Ok(n) => deleted += n,
                    Err(e) => break Err(e),
                }
                tokio::time::sleep(PAUSE).await;
            };
            if deleted > 0 {
                tracing::info!(tenant = %id, deleted, "deleted events past their retention");
                let record = self.event_retention_record(&tenant.id, deleted);
                if let Err(e) = self.change(async { self.record_audit(record).await }).await {
                    tracing::warn!(tenant = %id, error = %e, "event retention audit record failed");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            total += deleted;
            if let Err(e) = ended {
                tracing::warn!(tenant = %id, error = %e, "expired event deletion failed for tenant; continuing");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(total)
    }

    /// Deletes one batch in the transaction of the running change, so the
    /// holds it goes by are committed with it or not at all.
    async fn delete_expired_batch(&self, tenant: Uuid) -> Result<u64, DbError> {
        let id = tenant.to_string();
        // Read again for every batch: this is where a new hold takes effect.
        let Some(days) = self.event_retention_days(&id) else {
            return Ok(0);
        };
        let cutoff = self
            .now_secs()
            .saturating_mul(1_000_000)
            .saturating_sub(i64::from(days) * DAY_MICROS);
        // Policy does not depend on events, so nothing needs publishing.
        let mut change = change_tx_to_read().await?;
        let tx = change.tx()?;
        let Held::Only { devices, groups } = self.held(tx, tenant).await? else {
            return Ok(0);
        };
        // The lock that uploads take. A device that is uploading now is left
        // for the next run.
        let device: Option<Uuid> = sqlx::query_scalar(
            "SELECT d.id FROM palisade.device d
             WHERE d.tenant_id = $1 AND d.id <> ALL ($3) AND d.group_id <> ALL ($4)
               AND EXISTS (SELECT FROM palisade.agent_event e
                   WHERE e.tenant_id = d.tenant_id AND e.device_id = d.id AND e.received_micros < $2
                     AND (e.group_id IS NULL OR e.group_id <> ALL ($4))
                     AND NOT EXISTS (SELECT FROM palisade.device_learning_expiry p
                         WHERE (p.tenant_id, p.device_id, p.seq) = (e.tenant_id, e.device_id, e.seq)))
             ORDER BY d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED",
        )
        .bind(tenant)
        .bind(cutoff)
        .bind(&devices)
        .bind(&groups)
        .fetch_optional(tx.conn())
        .await?;
        let Some(device) = device else {
            return Ok(0);
        };
        // An event that proves when a learning window ended is kept with it.
        let deleted = sqlx::query(
            "DELETE FROM palisade.agent_event
             WHERE tenant_id = $1 AND device_id = $2 AND seq IN (
                 SELECT e.seq FROM palisade.agent_event e
                 WHERE e.tenant_id = $1 AND e.device_id = $2 AND e.received_micros < $3
                   AND (e.group_id IS NULL OR e.group_id <> ALL ($4))
                   AND NOT EXISTS (SELECT FROM palisade.device_learning_expiry p
                       WHERE (p.tenant_id, p.device_id, p.seq) = (e.tenant_id, e.device_id, e.seq))
                 ORDER BY e.received_micros LIMIT $5)",
        )
        .bind(tenant)
        .bind(device)
        .bind(cutoff)
        .bind(&groups)
        .bind(BATCH)
        .execute(tx.conn())
        .await?
        .rows_affected();
        Ok(deleted)
    }

    /// How long `tenant` keeps events, or `None` without such a tenant. A
    /// shorter time stored by an earlier release, which nothing applied,
    /// counts as the shortest one allowed.
    fn event_retention_days(&self, tenant: &str) -> Option<u32> {
        let settings = self.tenants.get(tenant)?.settings;
        Some(settings.retention_days_events.max(MIN_EVENT_RETENTION_DAYS))
    }

    async fn held(&self, tx: &mut crate::db::TenantTx, tenant: Uuid) -> Result<Held, DbError> {
        let (mut devices, mut groups) = (Vec::new(), Vec::new());
        for hold in self.legal_holds.list(&tenant.to_string()) {
            if !hold.active {
                continue;
            }
            let (query, found) = match hold.target_kind {
                LegalHoldTargetKind::Device => (
                    "SELECT id FROM palisade.device
                     WHERE tenant_id = $1 AND lower($2) IN (id::text, lower(hostname))",
                    &mut devices,
                ),
                LegalHoldTargetKind::Group => (
                    "WITH RECURSIVE tree AS (
                         SELECT id FROM palisade.computer_group
                         WHERE tenant_id = $1 AND lower($2) IN (id::text, lower(name))
                         UNION ALL
                         SELECT c.id FROM palisade.computer_group c
                         JOIN tree t ON c.parent_id = t.id
                         WHERE c.tenant_id = $1
                     )
                     SELECT id FROM tree",
                    &mut groups,
                ),
                // Events can name a user by a pseudonym only, so which ones
                // are about this user is not certain.
                LegalHoldTargetKind::Tenant | LegalHoldTargetKind::User => {
                    return Ok(Held::Everything);
                }
            };
            let ids: Vec<Uuid> = sqlx::query_scalar(query)
                .bind(tenant)
                .bind(hold.target_id.trim())
                .fetch_all(tx.conn())
                .await?;
            if ids.is_empty() {
                // Renamed or removed since. Its events may still be here.
                return Ok(Held::Everything);
            }
            found.extend(ids);
        }
        Ok(Held::Only { devices, groups })
    }

    fn event_retention_record(&self, tenant: &str, deleted: u64) -> NewAuditRecord {
        let days = self.event_retention_days(tenant).unwrap_or_default();
        NewAuditRecord {
            tenant_id: tenant.parse().unwrap_or(self.root_tenant_id),
            on_behalf_of_tenant: None,
            actor_id: IDENTITY.to_owned(),
            actor_kind: ActorKind::SystemJob,
            actor_display: "Event retention".to_owned(),
            auth_method: AuthMethod::System,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "palisade-event-retention".to_owned(),
            channel: AuditChannel::Job,
            action: "event.retention.delete".to_owned(),
            category: AuditCategory::Audit,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "agent_event".to_owned(),
            target_id: tenant.to_owned(),
            target_display: format!("{deleted} event(s)"),
            before: None,
            after: Some(serde_json::json!({
                "events_deleted": deleted,
                "retention_days": days,
            })),
            reason: Some(format!("older than the {days}-day retention")),
            ticket_ref: None,
            request_id: "event-retention".to_owned(),
            correlation_id: None,
        }
    }
}
