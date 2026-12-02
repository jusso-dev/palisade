//! Fixed-window decision evidence for production readiness. Policy, current
//! membership, inbox evidence and the event stream share an MVCC snapshot.
use std::collections::BTreeSet;

mod live;
pub(crate) use live::{LiveEvidence, MAX_LIVE_BYTES};

use palisade_policy::bundle::{BundleSets, PolicyBundle};
use palisade_proto::comms::ingest::MAX_EVENTS_BODY;
use palisade_proto::events::{Event, HostId, TenantId, Uuid7};
use sqlx::types::Uuid;
use tokio_stream::{Stream, StreamExt};

use super::{AnalysisError, PAGE_SIZE, ReadinessParams, Report, Request, analyse_pages};
use crate::db::{Database, DbError, TenantScope, TenantTx};
use crate::enrol::{PgEnrolStore, Published};

/// A repeatable snapshot of the active group and its authenticated decision events.
pub struct DecisionWindow {
    pub(crate) tx: TenantTx,
    tenant: TenantId,
    group: Uuid7,
    members: BTreeSet<HostId>,
    until: i64,
    params: ReadinessParams,
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

/// Read the selected group's promotion settings inside the caller's snapshot or lock.
pub(crate) async fn group_gate_params(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
) -> Result<ReadinessParams, DbError> {
    let (days, blocks): (i32, i32) = sqlx::query_as(
        "SELECT enforce_period_days, enforce_max_would_blocks_per_device_per_day
         FROM palisade.computer_group WHERE tenant_id = $1 AND id = $2",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .fetch_one(tx.conn())
    .await?;
    Ok(ReadinessParams {
        period_days: u32::try_from(days).map_err(|e| DbError(e.to_string()))?,
        max_would_blocks_per_device_per_day: u32::try_from(blocks)
            .map_err(|e| DbError(e.to_string()))?,
        max_unresolved_triage_items: Some(0),
        ..ReadinessParams::default()
    })
}

impl DecisionWindow {
    pub(crate) async fn use_group_gate(&mut self) -> Result<(), DbError> {
        self.params = group_gate_params(&mut self.tx, self.tenant, self.group).await?;
        Ok(())
    }

    /// Open a fixed lookback ending at the exclusive Unix second `until`.
    ///
    /// # Errors
    /// Invalid window parameters or a failed database read.
    pub async fn open(
        db: &Database,
        tenant: TenantId,
        group: Uuid7,
        until: i64,
        params: ReadinessParams,
    ) -> Result<Self, AnalysisError> {
        Self::for_request(db, tenant, group, until, params, false).await
    }

    pub(crate) async fn for_request(
        db: &Database,
        tenant: TenantId,
        group: Uuid7,
        until: i64,
        params: ReadinessParams,
        save: bool,
    ) -> Result<Self, AnalysisError> {
        params.check()?;
        let scope = TenantScope::one(uuid(tenant.0));
        let tx = if save {
            db.report_snapshot(&scope).await
        } else {
            db.tenant_snapshot(&scope).await
        }
        .map_err(storage)?;
        Self::in_transaction(tx, tenant, group, until, params).await
    }

    pub(crate) async fn in_transaction(
        mut tx: TenantTx,
        tenant: TenantId,
        group: Uuid7,
        until: i64,
        params: ReadinessParams,
    ) -> Result<Self, AnalysisError> {
        let members = PgEnrolStore::group_members(&mut tx, tenant, group)
            .await
            .map_err(storage)?;
        Ok(Self {
            tx,
            tenant,
            group,
            members,
            until,
            params,
        })
    }

    /// Active devices at the snapshot, including devices without decision evidence.
    pub fn members(&self) -> &BTreeSet<HostId> {
        &self.members
    }

    /// Count active members with a completed inventory generation in this
    /// snapshot. Staging-only uploads provide no inventory evidence yet.
    ///
    /// # Errors
    /// A failed inventory state read.
    pub async fn devices_with_inventory(&mut self) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM palisade.device d
             JOIN palisade.device_inventory_state i ON (i.tenant_id,i.device_id)=(d.tenant_id,d.id)
             WHERE d.tenant_id=$1 AND d.group_id=$2 AND NOT d.revoked AND i.complete",
        )
        .bind(uuid(self.tenant.0))
        .bind(uuid(self.group))
        .fetch_one(self.tx.conn())
        .await?)
    }

    /// Published policy as of the same snapshot.
    ///
    /// # Errors
    /// A database or deserialization error.
    pub async fn published(&mut self) -> Result<Option<Published>, DbError> {
        PgEnrolStore::published_in(&mut self.tx, self.tenant, self.group).await
    }

    /// Stream canonical decision envelopes in device and sequence order, matching
    /// the local journal's tie-break for repeated event IDs. Consumers must
    /// discard partial collections on a database error.
    pub fn envelopes(&mut self) -> impl Stream<Item = Result<String, AnalysisError>> + Unpin + '_ {
        let (from, until) = self.params.window(self.until);
        sqlx::query_scalar::<_, String>(
            "SELECT e.envelope FROM palisade.agent_event e
             JOIN palisade.device d ON (d.tenant_id,d.id,d.group_id)=(e.tenant_id,e.device_id,e.group_id)
             WHERE e.tenant_id=$1 AND e.group_id=$2 AND NOT d.revoked AND e.replayable
               AND e.event_micros >= $3 AND e.event_micros < $4
             ORDER BY e.device_id, e.seq",
        )
        .bind(uuid(self.tenant.0))
        .bind(uuid(self.group))
        .bind(from.saturating_mul(1_000_000))
        .bind(until.saturating_mul(1_000_000))
        .fetch(self.tx.conn())
        .map(|row| row.map_err(storage))
    }

    /// Replay decisions using the optional inbox evidence collected in this window.
    pub(crate) async fn analyse(
        &mut self,
        bundle: PolicyBundle,
        live: Option<&LiveEvidence>,
    ) -> Result<Report, AnalysisError> {
        let inbox_coverage = live.map(|e| e.coverage.clone());
        let unresolved_triage_by_device = live.map(|e| e.unresolved.clone()).unwrap_or_default();
        let policy = bundle
            .validate()
            .map_err(|_| AnalysisError::Policy("invalid replay policy".into()))?;
        let library = BundleSets::new(&bundle);
        let until = self.until;
        let devices = self.members.clone();
        let params = self.params;
        let (pages, mut rx) = tokio::sync::mpsc::channel::<Vec<String>>(1);
        let worker = tokio::task::spawn_blocking(move || {
            let request = Request {
                policy: &policy,
                library: Some(&library),
                candidate: None,
                devices,
                until,
                params,
                unresolved_triage_by_device,
                inbox_coverage,
            };
            let pages = std::iter::from_fn(|| rx.blocking_recv()).map(|page| {
                let mut events = Vec::with_capacity(page.len());
                for raw in page {
                    let event = Event::from_json(&raw).map_err(|_| {
                        AnalysisError::Journal("invalid stored decision envelope".into())
                    })?;
                    if !palisade_proto::discovery::is_forwarded_event(&event) {
                        events.push(event);
                    }
                }
                Ok(events)
            });
            analyse_pages(&request, pages)
        });
        let mut rows = self.envelopes();
        let mut page = Vec::new();
        let mut bytes = 0;
        while let Some(row) = rows.try_next().await? {
            bytes += row.len();
            page.push(row);
            if bytes >= MAX_EVENTS_BODY || page.len() == PAGE_SIZE.get() {
                if pages.send(std::mem::take(&mut page)).await.is_err() {
                    break;
                }
                bytes = 0;
            }
        }
        drop(rows);
        if !page.is_empty() {
            let _ = pages.send(page).await;
        }
        drop(pages);
        worker.await.map_err(storage)?
    }

    pub(crate) async fn finish(
        mut self,
        stored: Option<&mut super::store::StoredReport>,
    ) -> Result<(), DbError> {
        if let Some(report) = stored {
            report.created_at =
                super::store::PgReports::insert(&mut self.tx, self.tenant, report).await?;
        }
        self.tx.commit().await
    }
}

fn storage(e: impl std::fmt::Display) -> AnalysisError {
    AnalysisError::Storage(e.to_string())
}
