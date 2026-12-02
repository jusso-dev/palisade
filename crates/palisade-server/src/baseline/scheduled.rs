//! Production timer for explicitly scheduled group assignments. Each run holds
//! the assignment row until its snapshot, result, cursor and audit commit.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use palisade_proto::events::{Event, HostId, TenantId, Uuid7};
use palisade_proto::pki::Clock;
use sqlx::types::{Json, Uuid};
use tokio_stream::StreamExt;

use super::{
    Baseline, device_inventory, drift, full_device_inventory,
    routes::new_id,
    store::{get_in, save_run_in, time, uuid, uuid7},
};
use crate::{
    apps::Evidence,
    db::{Database, DbError, TenantScope, TenantTx},
    enrol::{PgEnrolStore, inventory::snapshot_in},
};

pub(crate) struct Worker {
    pub(crate) db: Database,
    pub(crate) clock: Arc<dyn Clock + Send + Sync>,
}

impl Worker {
    pub(crate) async fn run(self, tenants: &[TenantId]) {
        let mut timer = tokio::time::interval(Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            for &tenant in tenants {
                if let Err(e) = self.tick(tenant).await {
                    tracing::error!(tenant = %tenant.0, error = %e, "could not list drift schedules");
                }
            }
        }
    }

    async fn tick(&self, tenant: TenantId) -> Result<(), DbError> {
        let mut tx = self.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
        let groups: Vec<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM palisade.group_baseline WHERE tenant_id=$1 AND report_id IS NOT NULL ORDER BY group_id"
        )
        .bind(uuid(tenant.0))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        for group in groups {
            if let Err(e) = self.run_group(tenant, uuid7(group)?).await {
                tracing::error!(tenant = %tenant.0, %group, error = %e, "scheduled drift failed; retry on next tick");
            }
        }
        Ok(())
    }

    async fn run_group(&self, tenant: TenantId, group: Uuid7) -> Result<(), DbError> {
        let mut tx = self
            .db
            .report_snapshot(&TenantScope::one(uuid(tenant.0)))
            .await?;
        let row: Option<(Uuid, Uuid, Json<drift::Definition>, Option<i64>)> = sqlx::query_as(
            "SELECT a.baseline_id,r.id,r.definition,a.last_run_micros FROM palisade.group_baseline a
             JOIN palisade.drift_report r ON (r.tenant_id,r.id)=(a.tenant_id,a.report_id)
             JOIN palisade.tenant t ON t.id=a.tenant_id
             WHERE a.tenant_id=$1 AND a.group_id=$2 AND a.mode='reference_only'
               AND r.assignment_managed AND t.status='active' FOR UPDATE OF a SKIP LOCKED"
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_optional(tx.conn())
        .await?;
        let Some((baseline, report, Json(def), last)) = row else {
            return Ok(());
        };
        if uuid(def.id) != report
            || def.target != (drift::Target::Group { group })
            || def.reference
                != (drift::ReferenceSpec::Baseline {
                    id: uuid7(baseline)?,
                })
        {
            return Err(DbError(
                "scheduled report does not match the group's pin".into(),
            ));
        }
        let now = self.clock.now();
        let mut last_run = BTreeMap::new();
        if let Some(micros) = last {
            last_run.insert(def.id, time(micros)?);
        }
        if drift::due(std::slice::from_ref(&def), &last_run, now).is_empty() {
            return Ok(());
        }
        let baseline = Arc::new(
            get_in(tx.conn(), uuid7(baseline)?)
                .await?
                .ok_or_else(|| DbError("missing pinned capture".into()))?,
        );
        let members: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id,hostname FROM palisade.device WHERE tenant_id=$1 AND group_id=$2 AND NOT revoked ORDER BY id"
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_all(tx.conn())
        .await?;
        let mut devices = Vec::with_capacity(members.len());
        for (device, name) in members {
            devices.push(
                compare_member(
                    &mut tx,
                    tenant,
                    group,
                    HostId(uuid7(device)?),
                    name,
                    baseline.clone(),
                    def.options.clone(),
                )
                .await?,
            );
        }
        let id = new_id(now).ok_or_else(|| DbError("drift run ID unavailable".into()))?;
        let run = drift::finish_run(
            &def,
            baseline.entries.len(),
            baseline.partial,
            devices,
            id,
            now,
        );
        save_run_in(tx.conn(), tenant, &run, true).await?;
        // Updating the claimed row also invalidates an overlapping worker's older
        // REPEATABLE READ snapshot if it reaches the lock after our commit.
        sqlx::query("UPDATE palisade.group_baseline SET last_run_micros=$3 WHERE tenant_id=$1 AND group_id=$2")
            .bind(uuid(tenant.0))
            .bind(uuid(group))
            .bind(now.unix_micros())
            .execute(tx.conn())
            .await?;
        sqlx::query("INSERT INTO palisade.group_baseline_audit (tenant_id,group_id,baseline_id,report_id,run_id,action,actor)
                     VALUES ($1,$2,$3,$4,$5,'run','scheduler')")
            .bind(uuid(tenant.0))
            .bind(uuid(group))
            .bind(uuid(baseline.id))
            .bind(report)
            .bind(uuid(id))
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        if !run.alerts.is_empty() {
            tracing::warn!(tenant = %tenant.0, %group, %report, run = %id, alerts = run.alerts.len(), "scheduled drift thresholds exceeded");
        }
        Ok(())
    }
}

async fn compare_member(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    device: HostId,
    name: String,
    baseline: Arc<Baseline>,
    options: drift::Options,
) -> Result<drift::DeviceDrift, DbError> {
    let snapshot = snapshot_in(tx, tenant, device).await?;
    let mut evidence = Evidence::default();
    let mut events = sqlx::query_scalar::<_, String>(
        "SELECT envelope FROM palisade.agent_event
        WHERE tenant_id=$1 AND group_id=$2 AND device_id=$3 ORDER BY seq",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(uuid(device.0))
    .fetch(tx.conn());
    while let Some(raw) = events.try_next().await? {
        let event = Event::from_json(&raw).map_err(|e| DbError(e.to_string()))?;
        evidence.add_event(&event);
    }
    drop(events);
    let hashes: BTreeSet<_> = snapshot
        .iter()
        .flat_map(|s| s.files.iter().map(|f| f.sha256))
        .chain(evidence.files.keys().copied())
        .collect();
    let hashes: Vec<_> = hashes.iter().map(|h| h.as_bytes().to_vec()).collect();
    let mut rows = PgEnrolStore::file_identities_in(tx, tenant, &hashes);
    let mut identities = BTreeMap::new();
    while let Some(row) = rows.try_next().await? {
        if let Some((hash, content)) = row {
            identities.insert(hash, content);
        }
    }
    drop(rows);
    tokio::task::spawn_blocking(move || {
        let identity = |h: &_| identities.get(h).cloned();
        let inventory = match snapshot {
            Some(s) => {
                full_device_inventory(device, Some(name), Some(group), &s, &evidence, &identity)
            }
            None => device_inventory(device, Some(name), Some(group), &[], &evidence, &identity),
        };
        drift::compare_checked(&baseline, &inventory, &options).map_err(|e| DbError(e.to_string()))
    })
    .await
    .map_err(|e| DbError(e.to_string()))?
}
