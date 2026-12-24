//! Transactional inventory crossings. Agent events have their own sequence space
//! and never contribute inventory copies or carry server-generated alerts.
use super::{
    PropagationParams,
    alerts::{PropagationAlert, PropagationSource},
    inventory_alerts::classification,
};
use crate::{
    apps::FileFacts,
    db::{Database, DbError, TenantScope, TenantTx},
    enrol::{
        Authority, PgEnrolStore,
        inventory::device_path_key,
        publication::{require_current, verified_group},
    },
    inbox::scan::SightingDecision,
};
use palisade_policy::{
    bundle::{BundleSets, PolicyBundle},
    evaluate::Evaluator,
};
use palisade_proto::{
    comms::{
        inventory::{InventoryBatch, path_key_hash},
        repo::IdentityContent,
    },
    events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7},
};
use sqlx::types::{Json, Uuid};
use std::collections::HashMap;
use tokio_stream::StreamExt;

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn id(raw: Uuid) -> Result<Uuid7, DbError> {
    Uuid7::from_bytes(*raw.as_bytes())
        .ok_or_else(|| DbError("invalid propagation device or group ID".into()))
}

/// Serialize final inventory updates with concurrent crossings and late identity
/// uploads, using the lock already held by PgEnrolStore::identity_tx.
pub(crate) async fn lock_group(
    tx: &mut TenantTx,
    tenant: Uuid,
    device: Uuid,
) -> Result<Option<Uuid7>, DbError> {
    let group: Option<Uuid> = sqlx::query_scalar(
        "SELECT group_id FROM palisade.device WHERE tenant_id=$1 AND id=$2 AND NOT revoked FOR SHARE",
    )
    .bind(tenant)
    .bind(device)
    .fetch_optional(tx.conn())
    .await?;
    if group.is_some() {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 64))")
            .bind(tenant)
            .execute(tx.conn())
            .await?;
    }
    group.map(id).transpose()
}

/// Include the digest displaced by each touched path as well as its incoming digest.
pub(crate) async fn delta_hashes(
    tx: &mut TenantTx,
    t: Uuid,
    d: Uuid,
    generation: i64,
    batch: &InventoryBatch,
) -> Result<Vec<Vec<u8>>, DbError> {
    let paths: Vec<_> = batch
        .entries
        .iter()
        .map(|e| path_key_hash(&device_path_key(e.path.as_str())).to_vec())
        .collect();
    let mut hashes: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT DISTINCT sha256 FROM palisade.device_inventory_file
        WHERE tenant_id=$1 AND device_id=$2 AND generation=$3 AND path_hash=ANY($4) AND removed_at IS NULL",
    )
    .bind(t)
    .bind(d)
    .bind(generation)
    .bind(paths)
    .fetch_all(tx.conn())
    .await?;
    hashes.extend(
        batch
            .entries
            .iter()
            .filter_map(|e| e.sha256.map(|h| h.as_bytes().to_vec())),
    );
    hashes.sort_unstable();
    hashes.dedup();
    Ok(hashes)
}

async fn policy(
    tx: &mut TenantTx,
    authority: &Authority,
    tenant: TenantId,
    group: Uuid7,
    now: Timestamp,
) -> Result<Option<PolicyBundle>, DbError> {
    // Membership writers take a key-share lock on the group, including for
    // departures. Keep the cohort and the signed assignment stable together.
    let assigned = sqlx::query(
        "SELECT g.id FROM palisade.computer_group g JOIN palisade.published_policy p
         ON (g.tenant_id,g.id)=(p.tenant_id,p.group_id)
         WHERE g.tenant_id=$1 AND g.id=$2 FOR UPDATE OF g FOR SHARE OF p",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .fetch_optional(tx.conn())
    .await?;
    if assigned.is_none() {
        return Ok(None);
    }
    let Some(row) = PgEnrolStore::published_in(tx, tenant, group).await? else {
        return Ok(None);
    };
    Ok(verified_group(authority, &row, tenant, group, now)
        .ok()
        .filter(|p| require_current(p, now).is_ok()))
}

async fn threshold(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    now: Timestamp,
) -> Result<i64, DbError> {
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM palisade.device WHERE tenant_id=$1 AND group_id=$2 AND NOT revoked
        AND coalesce(last_seen,enrolled_at) > ('epoch'::timestamptz + $3::bigint * interval '1 microsecond') - interval '720 hours'
        AND coalesce(last_seen,enrolled_at) <= 'epoch'::timestamptz + $3::bigint * interval '1 microsecond'",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(now.unix_micros())
    .fetch_one(tx.conn())
    .await?;
    i64::try_from(
        PropagationParams::default().threshold(usize::try_from(active).unwrap_or(usize::MAX)),
    )
    .map_err(|_| DbError("invalid propagation threshold".into()))
}

fn window_start(now: Timestamp) -> i64 {
    now.unix_micros()
        .saturating_sub(i64::from(PropagationParams::default().window_hours) * 3_600_000_000)
}

pub(crate) async fn committed(
    tx: &mut TenantTx,
    authority: Option<&Authority>,
    tenant: TenantId,
    group: Uuid7,
    device: Uuid,
    affected: Option<&[Vec<u8>]>,
    now: Timestamp,
) -> Result<(), DbError> {
    // Compare the final state of every affected digest once per device commit.
    // An atomic alias move or new generation never restarts continuous presence.
    let added: Vec<Vec<u8>> = sqlx::query_scalar(
        "WITH live AS MATERIALIZED (
            SELECT f.sha256,(extract(epoch FROM min(f.observed_at))*1000000)::bigint AS since
            FROM palisade.device_inventory_state s JOIN palisade.device_inventory_file f
              ON (s.tenant_id,s.device_id,s.active_generation)=(f.tenant_id,f.device_id,f.generation)
            WHERE s.tenant_id=$1 AND s.device_id=$2 AND s.complete AND f.directly_reported AND f.removed_at IS NULL
              AND ($3::bytea[] IS NULL OR f.sha256=ANY($3)) GROUP BY f.sha256
         ), gone AS (
            DELETE FROM palisade.propagation_presence p WHERE p.tenant_id=$1 AND p.device_id=$2
              AND ($3::bytea[] IS NULL OR p.sha256=ANY($3)) AND NOT EXISTS (SELECT FROM live WHERE sha256=p.sha256)
            RETURNING p.sha256
         ), cancel AS (
            DELETE FROM palisade.propagation_pending p USING gone WHERE p.tenant_id=$1 AND p.sha256=gone.sha256 AND $2=ANY(p.cohort)
         ), earlier AS (
            UPDATE palisade.propagation_presence p SET since_micros=live.since FROM live
            WHERE p.tenant_id=$1 AND p.device_id=$2 AND p.sha256=live.sha256 AND live.since<p.since_micros
         )
         INSERT INTO palisade.propagation_presence SELECT $1,$2,sha256,since FROM live
         ON CONFLICT DO NOTHING RETURNING sha256",
    )
    .bind(uuid(tenant.0))
    .bind(device)
    .bind(affected)
    .fetch_all(tx.conn())
    .await?;
    let Some(authority) = authority.filter(|_| !added.is_empty()) else {
        return Ok(());
    };
    let Some(bundle) = policy(tx, authority, tenant, group, now).await? else {
        return Ok(());
    };
    let needed = threshold(tx, tenant, group, now).await?;
    // Exactly the first crossing, including the newly present device. A pending
    // cohort keeps its original members if more copies arrive before classification.
    // The order makes the planner use `propagation_digest`. The rows of a first
    // inventory are new, so it has no statistics about them, and would otherwise
    // read all of the tenant's rows in the primary key for every file.
    let crossings: Vec<Vec<u8>> = sqlx::query_scalar(
        "INSERT INTO palisade.propagation_pending (tenant_id,group_id,sha256,cohort)
         SELECT $1,$2,h.sha256,array_agg(c.device_id) FROM unnest($3::bytea[]) h(sha256)
         CROSS JOIN LATERAL (
           SELECT p.device_id FROM palisade.propagation_presence p JOIN palisade.device d
            ON (p.tenant_id,p.device_id)=(d.tenant_id,d.id)
           WHERE p.tenant_id=$1 AND p.sha256=h.sha256 AND d.group_id=$2 AND NOT d.revoked
             AND p.since_micros BETWEEN $4 AND $5 ORDER BY p.since_micros LIMIT ($6::bigint+1)
         ) c GROUP BY h.sha256 HAVING count(*)=$6 AND bool_or(c.device_id=$7)
         ON CONFLICT (tenant_id,sha256,group_id) DO UPDATE SET cohort=EXCLUDED.cohort RETURNING sha256",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(&added)
    .bind(window_start(now))
    .bind(now.unix_micros())
    .bind(needed)
    .bind(device)
    .fetch_all(tx.conn())
    .await?;
    if !crossings.is_empty() {
        resolve(tx, tenant, group, &bundle, &crossings, needed, now).await?;
    }
    Ok(())
}

pub(crate) async fn identities(
    tx: &mut TenantTx,
    authority: &Authority,
    tenant: TenantId,
    hashes: &[Vec<u8>],
    now: Timestamp,
) -> Result<(), DbError> {
    let groups: Vec<(Uuid, Vec<Vec<u8>>)> = sqlx::query_as(
        "SELECT group_id, array_agg(sha256) FROM palisade.propagation_pending
         WHERE tenant_id=$1 AND sha256=ANY($2) GROUP BY group_id",
    )
    .bind(uuid(tenant.0))
    .bind(hashes)
    .fetch_all(tx.conn())
    .await?;
    for (raw, pending) in groups {
        let group = id(raw)?;
        if let Some(bundle) = policy(tx, authority, tenant, group, now).await? {
            let needed = threshold(tx, tenant, group, now).await?;
            resolve(tx, tenant, group, &bundle, &pending, needed, now).await?;
        } else {
            sqlx::query(
                "DELETE FROM palisade.propagation_pending WHERE tenant_id=$1 AND group_id=$2 AND sha256=ANY($3)",
            )
            .bind(uuid(tenant.0))
            .bind(raw)
            .bind(&pending)
            .execute(tx.conn())
            .await?;
        }
    }
    Ok(())
}

async fn resolve(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    bundle: &PolicyBundle,
    hashes: &[Vec<u8>],
    needed: i64,
    now: Timestamp,
) -> Result<(), DbError> {
    let Ok(policy) = bundle.validate() else {
        return Ok(());
    };
    let sets = BundleSets::new(bundle);
    let Ok(eval) = Evaluator::with_library(&policy, &sets) else {
        return Ok(());
    };
    let mut resolved: Vec<Vec<u8>> = Vec::new();
    // A first inventory can bring tens of thousands of files here at once, in
    // one transaction, so nothing below asks the database per file. The queries
    // look each file up in the order of an index by hash, for the reason given
    // in `committed`: a plain join may read every file for each batch.
    for chunk in hashes.chunks(128) {
        let mut files = Vec::new();
        for row in crossed(tx, tenant, group, chunk, now).await? {
            let digest = Sha256Hex::from_bytes(
                row.sha256
                    .as_slice()
                    .try_into()
                    .map_err(|_| DbError("invalid inventory digest".into()))?,
            );
            let content: IdentityContent =
                serde_json::from_str(&row.content).map_err(|e| DbError(e.to_string()))?;
            let mut facts = FileFacts::from_content(&content);
            if content.sha256() != Some(digest)
                || crate::recommend::draft::object_type(&facts).is_none()
            {
                continue;
            }
            facts.sha256 = Some(digest);
            files.push((row, digest, facts));
        }
        resolved.extend(files.iter().map(|(row, ..)| row.sha256.clone()));
        let mut spread = Vec::new();
        for (row, digest, facts) in files {
            if row.devices.len() != row.cohort.len()
                || row.devices.len() < usize::try_from(needed).unwrap_or(usize::MAX)
            {
                continue;
            }
            let timeline = row
                .since
                .into_iter()
                .zip(row.devices)
                .map(|(at, d)| {
                    Ok((
                        Timestamp::from_unix_micros(at)
                            .ok_or_else(|| DbError("invalid propagation timestamp".into()))?,
                        HostId(id(d)?),
                    ))
                })
                .collect::<Result<Vec<_>, DbError>>()?;
            let decision = SightingDecision::new(&eval, &facts);
            spread.push((row.sha256, digest, facts, timeline, decision));
        }
        let open: Vec<Vec<u8>> = spread
            .iter()
            .filter(|(.., decision)| !decision.complete)
            .map(|(raw, ..)| raw.clone())
            .collect();
        if !open.is_empty() {
            let at: HashMap<Vec<u8>, usize> = spread
                .iter()
                .enumerate()
                .map(|(i, (raw, ..))| (raw.clone(), i))
                .collect();
            let mut paths = sqlx::query_as::<_, (Vec<u8>, String, Option<bool>, Option<bool>)>(
                "SELECT DISTINCT h.sha256,f.path,f.fixed_volume,f.user_writable FROM unnest($3::bytea[]) h(sha256)
                 CROSS JOIN LATERAL (
                    SELECT p.device_id FROM palisade.propagation_presence p
                    WHERE p.tenant_id=$1 AND p.sha256=h.sha256 ORDER BY p.since_micros
                 ) p
                 JOIN palisade.device d ON d.tenant_id=$1 AND d.id=p.device_id
                 JOIN palisade.device_inventory_state s ON s.tenant_id=$1 AND s.device_id=d.id
                 CROSS JOIN LATERAL (
                    SELECT i.path,i.fixed_volume,i.user_writable FROM palisade.device_inventory_file i
                    WHERE i.tenant_id=$1 AND i.device_id=d.id AND i.generation=s.active_generation
                      AND i.sha256>=h.sha256 AND i.sha256<=h.sha256
                      AND i.directly_reported AND i.removed_at IS NULL ORDER BY i.sha256
                 ) f
                 WHERE d.group_id=$2 AND NOT d.revoked AND s.complete",
            )
            .bind(uuid(tenant.0))
            .bind(uuid(group))
            .bind(&open)
            .fetch(tx.conn());
            while let Some((raw, path, fixed, writable)) = paths.try_next().await? {
                if let Some((.., facts, _, decision)) =
                    at.get(&raw).and_then(|&i| spread.get_mut(i))
                    && !decision.complete
                {
                    decision.observe(&eval, facts, Some(&path), fixed, writable);
                }
            }
        }
        let alerts: Vec<Json<PropagationAlert>> = spread
            .into_iter()
            .filter_map(|(_, sha256, _, timeline, decision)| {
                Some(Json(PropagationAlert {
                    source: PropagationSource::CurrentInventory,
                    group,
                    sha256,
                    emitted_at: now,
                    blocked: classification(&eval, decision.result())?,
                    timeline,
                }))
            })
            .collect();
        if !alerts.is_empty() {
            sqlx::query(
                "INSERT INTO palisade.propagation_alert (tenant_id,group_id,alert)
                 SELECT $1,$2,a.alert FROM unnest($3::jsonb[]) WITH ORDINALITY a(alert,n) ORDER BY a.n",
            )
            .bind(uuid(tenant.0))
            .bind(uuid(group))
            .bind(alerts)
            .execute(tx.conn())
            .await?;
        }
    }
    if !resolved.is_empty() {
        sqlx::query(
            "DELETE FROM palisade.propagation_pending WHERE tenant_id=$1 AND group_id=$2 AND sha256=ANY($3)",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(resolved)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

/// A pending file whose identity is known, and which of its cohort still have
/// it, oldest first.
#[derive(sqlx::FromRow)]
struct Crossed {
    sha256: Vec<u8>,
    cohort: Vec<Uuid>,
    content: String,
    since: Vec<i64>,
    devices: Vec<Uuid>,
}

async fn crossed(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    hashes: &[Vec<u8>],
    now: Timestamp,
) -> Result<Vec<Crossed>, DbError> {
    Ok(sqlx::query_as(
        "SELECT h.sha256,p.cohort,i.content,m.since,m.devices FROM unnest($3::bytea[]) h(sha256)
         CROSS JOIN LATERAL (
            SELECT n.cohort FROM palisade.propagation_pending n
            WHERE n.tenant_id=$1 AND n.sha256=h.sha256 AND n.group_id=$2 LIMIT 1
         ) p
         CROSS JOIN LATERAL (
            SELECT n.content FROM palisade.file_identity n
            WHERE n.tenant_id=$1 AND n.sha256=h.sha256 LIMIT 1
         ) i
         CROSS JOIN LATERAL (
            SELECT coalesce(array_agg(q.since_micros ORDER BY q.since_micros,q.device_id),'{}') AS since,
                   coalesce(array_agg(q.device_id ORDER BY q.since_micros,q.device_id),'{}') AS devices
            FROM (
                SELECT o.since_micros,o.device_id FROM palisade.propagation_presence o
                WHERE o.tenant_id=$1 AND o.sha256=h.sha256 AND o.since_micros BETWEEN $4 AND $5
                ORDER BY o.since_micros
            ) q JOIN palisade.device d ON d.tenant_id=$1 AND d.id=q.device_id
            WHERE q.device_id=ANY(p.cohort) AND d.group_id=$2 AND NOT d.revoked
         ) m",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(hashes)
    .bind(window_start(now))
    .bind(now.unix_micros())
    .fetch_all(tx.conn())
    .await?)
}

pub(super) async fn latest(
    db: &Database,
    tenant: TenantId,
    group: Option<Uuid7>,
    limit: u16,
) -> Result<Vec<serde_json::Value>, DbError> {
    let tenant = uuid(tenant.0);
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
    let rows = sqlx::query_scalar(
        "SELECT alert FROM palisade.propagation_alert
         WHERE tenant_id=$1 AND ($2::uuid IS NULL OR group_id=$2) ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant)
    .bind(group.map(uuid))
    .bind(i64::from(limit))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(rows)
}
