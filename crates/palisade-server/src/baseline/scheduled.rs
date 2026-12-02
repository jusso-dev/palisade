//! Production timer for explicitly scheduled group assignments. Each run holds
//! the assignment row until its snapshot, result, cursor and audit commit.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use palisade_proto::events::{Event, HostId, TenantId, Uuid7};
use palisade_proto::pki::Clock;
use sha2::{Digest, Sha256};
use sqlx::types::{Json, Uuid};
use tokio_stream::StreamExt;

use super::{
    Baseline, device_inventory, drift, full_device_inventory,
    live::{EvidenceRevision, Key, LiveDrift, MAX_ENTRIES, Slot},
    routes::new_id,
    store::{get_in, save_run_in, time, uuid, uuid7},
};
use crate::{
    apps::Evidence,
    db::{Database, DbError, TenantScope, TenantTx},
    enrol::{
        PgEnrolStore,
        inventory::{changes_in, snapshot_in},
    },
};

pub(crate) struct Worker {
    pub(crate) db: Database,
    pub(crate) clock: Arc<dyn Clock + Send + Sync>,
}

// The scheduler visits groups serially. Keep only the most recent immutable
// capture, plus the same bounded set of comparison slots as live reports.
#[derive(Default)]
struct Reports {
    baseline: Option<(TenantId, Arc<Baseline>)>,
    devices: Arc<LiveDrift>,
}

#[derive(sqlx::FromRow)]
struct Assignment {
    baseline_id: Uuid,
    report_id: Uuid,
    definition: Json<drift::Definition>,
    last_run_micros: Option<i64>,
    identity_revision: i64,
}

impl Worker {
    pub(crate) async fn run(self, tenants: &[TenantId]) {
        let mut reports = Reports::default();
        let mut timer = tokio::time::interval(Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            for &tenant in tenants {
                if let Err(e) = self.tick(tenant, &mut reports).await {
                    tracing::error!(tenant = %tenant.0, error = %e, "could not list drift schedules");
                }
            }
        }
    }

    async fn tick(&self, tenant: TenantId, reports: &mut Reports) -> Result<(), DbError> {
        let mut tx = self.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
        let groups: Vec<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM palisade.group_baseline WHERE tenant_id=$1 AND report_id IS NOT NULL ORDER BY group_id"
        )
        .bind(uuid(tenant.0))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        for group in groups {
            if let Err(e) = self.run_group(tenant, uuid7(group)?, reports).await {
                tracing::error!(tenant = %tenant.0, %group, error = %e, "scheduled drift failed; retry on next tick");
            }
        }
        Ok(())
    }

    async fn run_group(
        &self,
        tenant: TenantId,
        group: Uuid7,
        reports: &mut Reports,
    ) -> Result<(), DbError> {
        let mut tx = self
            .db
            .report_snapshot(&TenantScope::one(uuid(tenant.0)))
            .await?;
        let row: Option<Assignment> = sqlx::query_as(
            "SELECT a.baseline_id,a.report_id,r.definition,a.last_run_micros,coalesce(i.revision,0) AS identity_revision
             FROM palisade.group_baseline a
             JOIN palisade.drift_report r ON (r.tenant_id,r.id)=(a.tenant_id,a.report_id)
             JOIN palisade.tenant t ON t.id=a.tenant_id
             LEFT JOIN palisade.drift_identity_revision i ON i.tenant_id=a.tenant_id
             WHERE a.tenant_id=$1 AND a.group_id=$2 AND a.mode='reference_only'
               AND r.assignment_managed AND t.status='active' FOR UPDATE OF a SKIP LOCKED"
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_optional(tx.conn())
        .await?;
        let Some(assignment) = row else {
            return Ok(());
        };
        let report = assignment.report_id;
        let baseline_id = uuid7(assignment.baseline_id)?;
        let Json(def) = assignment.definition;
        if uuid(def.id) != report
            || def.target != (drift::Target::Group { group })
            || def.reference != (drift::ReferenceSpec::Baseline { id: baseline_id })
        {
            return Err(DbError(
                "scheduled report does not match the group's pin".into(),
            ));
        }
        let now = self.clock.now();
        let mut last_run = BTreeMap::new();
        if let Some(micros) = assignment.last_run_micros {
            last_run.insert(def.id, time(micros)?);
        }
        if drift::due(std::slice::from_ref(&def), &last_run, now).is_empty() {
            return Ok(());
        }
        let baseline = if let Some((_, cached)) = reports
            .baseline
            .as_ref()
            .filter(|(t, b)| *t == tenant && b.id == baseline_id)
        {
            cached.clone()
        } else {
            let b = Arc::new(
                get_in(tx.conn(), baseline_id)
                    .await?
                    .ok_or_else(|| DbError("missing pinned capture".into()))?,
            );
            reports.baseline = (b.entries.len() <= MAX_ENTRIES).then(|| (tenant, b.clone()));
            b
        };
        let members: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id,hostname FROM palisade.device WHERE tenant_id=$1 AND group_id=$2 AND NOT revoked ORDER BY id"
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_all(tx.conn())
        .await?;
        let mut devices = Vec::with_capacity(members.len());
        for (device, name) in members {
            let device = HostId(uuid7(device)?);
            let (evidence, events) = member_evidence(&mut tx, tenant, group, device).await?;
            devices.push(
                compare_member(
                    &mut tx,
                    Key {
                        tenant,
                        group,
                        device,
                        name,
                        baseline: baseline.id,
                        options: def.options.clone(),
                        evidence: EvidenceRevision::Postgres {
                            events,
                            identities: assignment.identity_revision,
                        },
                    },
                    evidence,
                    baseline.clone(),
                    reports.devices.clone(),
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

async fn member_evidence(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    device: HostId,
) -> Result<(Evidence, [u8; 32]), DbError> {
    let mut digest = Sha256::new();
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
        digest.update((raw.len() as u64).to_be_bytes());
        digest.update(raw.as_bytes());
        let event = Event::from_json(&raw).map_err(|e| DbError(e.to_string()))?;
        evidence.add_event(&event);
    }
    drop(events);
    Ok((evidence, digest.finalize().into()))
}

async fn compare_member(
    tx: &mut TenantTx,
    key: Key,
    evidence: Evidence,
    baseline: Arc<Baseline>,
    cache: Arc<LiveDrift>,
) -> Result<drift::DeviceDrift, DbError> {
    let (tenant, device, group) = (key.tenant, key.device, key.group);
    let warm = if let Some(slot) = cache.take(&key)
        && let Some(update) = changes_in(tx, tenant, device, slot.generation, slot.seq).await?
        && baseline.entries.len() + update.live_count <= MAX_ENTRIES
    {
        Some((slot, update))
    } else {
        None
    };
    let snapshot = if warm.is_none() {
        snapshot_in(tx, tenant, device).await?
    } else {
        None
    };
    let mut hashes = BTreeSet::new();
    if let Some((_, update)) = &warm {
        hashes.extend(update.present.iter().map(|f| f.sha256));
    } else if let Some(s) = &snapshot {
        hashes.extend(s.files.iter().map(|f| f.sha256));
    } else {
        hashes.extend(evidence.files.keys().copied());
    }
    let hashes: Vec<_> = hashes.iter().map(|h| h.as_bytes().to_vec()).collect();
    let mut rows = PgEnrolStore::file_identities_in(tx, tenant, &hashes);
    let mut identities = BTreeMap::new();
    while let Some(row) = rows.try_next().await? {
        if let Some((hash, content, _)) = row {
            identities.insert(hash, content);
        }
    }
    drop(rows);
    tokio::task::spawn_blocking(move || {
        let identity = |h: &_| identities.get(h).cloned();
        let slot = if let Some((mut slot, update)) = warm {
            slot.update(update, baseline.entries.len(), &evidence, &identity);
            slot
        } else {
            let inventory = match &snapshot {
                Some(s) => full_device_inventory(
                    device,
                    Some(key.name.clone()),
                    Some(group),
                    s,
                    &evidence,
                    &identity,
                ),
                None => device_inventory(
                    device,
                    Some(key.name.clone()),
                    Some(group),
                    &[],
                    &evidence,
                    &identity,
                ),
            };
            let entries = baseline.entries.len() + inventory.files.len();
            let Some(s) = snapshot.filter(|s| s.complete && entries <= MAX_ENTRIES) else {
                return drift::compare_checked(&baseline, &inventory, &key.options)
                    .map_err(|e| DbError(e.to_string()));
            };
            baseline
                .validate_arch(inventory.arch.as_deref())
                .map_err(|e| DbError(e.to_string()))?;
            Slot::seed(key, &baseline, &inventory, s.generation, s.acked_seq)
        };
        let result = slot
            .cache
            .device_drift(device)
            .ok_or_else(|| DbError("missing seeded drift state".into()))?;
        cache.put(slot);
        Ok(result)
    })
    .await
    .map_err(|e| DbError(e.to_string()))?
}
