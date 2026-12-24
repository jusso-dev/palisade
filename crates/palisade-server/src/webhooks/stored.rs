//! The delivery queue in Postgres (ADR 0023), shared by every server.
//!
//! A delivery is written in the transaction of the change it reports. A
//! server claims due deliveries under a lease with `FOR UPDATE SKIP LOCKED`,
//! so no two servers send the same one at the same time. If a server stops
//! between sending a delivery and recording it, the lease runs out and
//! another sends it again: delivery is at least once, and receivers
//! recognise a repeat by its event ID (`Palisade-Webhook-Id`).

use std::collections::BTreeSet;

use sqlx::types::Uuid;

use super::delivery::{Delivery, DeliveryStatus, LEASE_SECS};
use crate::db::{DbError, TenantScope, TenantTx};
use crate::mgmt::MgmtState;
use crate::mgmt::persist::StateTx;
use crate::mgmt::vault::{Place, Vault, tenant_uuid};

const TABLE: &str = "webhook_delivery";

/// A delivery this server may send until the lease ends.
#[derive(Clone, Debug)]
pub(crate) struct Claimed {
    pub delivery: Delivery,
    lease: Uuid,
}

const fn status_name(s: DeliveryStatus) -> &'static str {
    match s {
        DeliveryStatus::Pending => "pending",
        DeliveryStatus::InFlight => "in_flight",
        DeliveryStatus::Succeeded => "succeeded",
        DeliveryStatus::Failed => "failed",
        DeliveryStatus::DeadLettered => "dead_lettered",
    }
}

fn delivery_uuid(id: &str) -> Result<Uuid, DbError> {
    id.parse()
        .map_err(|_| DbError("a delivery ID is not a UUID".to_owned()))
}

fn seal(vault: &Vault, tenant: Uuid, d: &Delivery) -> Result<Vec<u8>, DbError> {
    let body = serde_json::to_vec(d).map_err(|e| DbError(e.to_string()))?;
    vault.seal(place(tenant, &d.id), &body)
}

const fn place(tenant: Uuid, id: &str) -> Place<'_> {
    Place {
        tenant,
        table: TABLE,
        column: "delivery",
        row: id,
    }
}

#[derive(sqlx::FromRow)]
struct StoredRow {
    tenant_id: Uuid,
    id: Uuid,
    in_flight: bool,
    sealed: Vec<u8>,
}

impl StoredRow {
    fn open(&self, vault: &Vault) -> Result<Delivery, DbError> {
        let body = vault.open(place(self.tenant_id, &self.id.to_string()), &self.sealed)?;
        let mut d: Delivery = serde_json::from_slice(&body)
            .map_err(|_| DbError("a stored webhook delivery does not parse".to_owned()))?;
        if self.in_flight {
            d.status = DeliveryStatus::InFlight;
        }
        Ok(d)
    }
}

/// Adds deliveries to the queue in `tx`. Those of a tenant that is not in
/// `tenants` cannot be stored.
pub(crate) async fn insert_all(
    vault: &Vault,
    tx: &mut TenantTx,
    tenants: &BTreeSet<Uuid>,
    deliveries: &[Delivery],
) -> Result<(), DbError> {
    for d in deliveries {
        let tenant = tenant_uuid(&d.tenant_id)?;
        if !tenants.contains(&tenant) {
            continue;
        }
        // The same row again means that a commit whose answer was lost did
        // happen.
        sqlx::query(
            "INSERT INTO palisade.webhook_delivery
                 (tenant_id, id, webhook_id, status, test, created_at, next_attempt_at, sealed, kek)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (tenant_id, id) DO NOTHING",
        )
        .bind(tenant)
        .bind(delivery_uuid(&d.id)?)
        .bind(&d.webhook_id)
        .bind(status_name(d.status))
        .bind(d.test)
        .bind(d.created_at)
        .bind(d.next_attempt_at)
        .bind(seal(vault, tenant, d)?)
        .bind(vault.kek())
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

/// Claims up to `limit` due deliveries, oldest first. For webhooks in
/// `ordered`, only the oldest unfinished delivery is eligible.
pub(crate) async fn claim_due(
    vault: &Vault,
    scope: &TenantScope,
    now: i64,
    limit: usize,
    ordered: &BTreeSet<String>,
) -> Result<Vec<Claimed>, DbError> {
    #[derive(sqlx::FromRow)]
    struct ClaimedRow {
        position: i64,
        lease: Uuid,
        #[sqlx(flatten)]
        row: StoredRow,
    }
    let mut tx = vault.db.read_committed_tx(scope).await?;
    let mut rows: Vec<ClaimedRow> = sqlx::query_as(
        "WITH due AS (
             SELECT d.tenant_id, d.id FROM palisade.webhook_delivery d
             WHERE ((d.status = 'pending' AND d.next_attempt_at <= $1)
                    OR (d.status = 'in_flight' AND d.leased_until <= now()))
               AND (d.test OR d.webhook_id <> ALL ($2) OR NOT EXISTS (
                   SELECT 1 FROM palisade.webhook_delivery e
                   WHERE e.tenant_id = d.tenant_id AND e.webhook_id = d.webhook_id
                     AND e.status IN ('pending', 'in_flight') AND NOT e.test
                     AND e.position < d.position))
             ORDER BY d.position
             LIMIT $3
             FOR UPDATE OF d SKIP LOCKED
         )
         UPDATE palisade.webhook_delivery w
         SET status = 'in_flight', lease = gen_random_uuid(),
             leased_until = now() + make_interval(secs => $4)
         FROM due
         WHERE w.tenant_id = due.tenant_id AND w.id = due.id
         RETURNING w.tenant_id, w.id, w.position, w.lease, w.sealed, true AS in_flight",
    )
    .bind(now)
    .bind(ordered.iter().cloned().collect::<Vec<_>>())
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .bind(f64::from(LEASE_SECS))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.sort_by_key(|r| r.position);
    Ok(rows
        .into_iter()
        .filter_map(|r| match r.row.open(vault) {
            Ok(delivery) => Some(Claimed {
                delivery,
                lease: r.lease,
            }),
            // It must not keep the others from being sent.
            Err(e) => {
                tracing::error!(delivery = %r.row.id, error = %e, "a webhook delivery cannot be read");
                None
            }
        })
        .collect())
}

/// Records what came of a claimed delivery, in the running change. Returns
/// `false`, changing nothing, if the lease ran out and another server
/// claimed the delivery meanwhile.
pub(crate) async fn finish(
    state: &MgmtState,
    vault: &Vault,
    claimed: &Claimed,
) -> Result<bool, DbError> {
    let d = &claimed.delivery;
    let tenant = tenant_uuid(&d.tenant_id)?;
    let sealed = seal(vault, tenant, d)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let done = sqlx::query(
        "UPDATE palisade.webhook_delivery
         SET status = $4, next_attempt_at = $5, sealed = $6, kek = $7,
             lease = NULL, leased_until = NULL
         WHERE tenant_id = $1 AND id = $2 AND lease = $3",
    )
    .bind(tenant)
    .bind(delivery_uuid(&d.id)?)
    .bind(claimed.lease)
    .bind(status_name(d.status))
    .bind(d.next_attempt_at)
    .bind(sealed)
    .bind(vault.kek())
    .execute(tx.conn()?)
    .await?
    .rows_affected();
    tx.done().await?;
    Ok(done == 1)
}

/// One delivery.
pub(crate) async fn get(
    state: &MgmtState,
    vault: &Vault,
    tenant: &str,
    id: &str,
) -> Result<Option<Delivery>, DbError> {
    let Ok(id) = delivery_uuid(id) else {
        return Ok(None);
    };
    let tenant = tenant_uuid(tenant)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let row: Option<StoredRow> = sqlx::query_as(
        "SELECT tenant_id, id, status = 'in_flight' AS in_flight, sealed
         FROM palisade.webhook_delivery WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(tx.conn()?)
    .await?;
    tx.done().await?;
    row.map(|r| r.open(vault)).transpose()
}

/// A webhook's deliveries, newest first.
pub(crate) async fn list_for_webhook(
    state: &MgmtState,
    vault: &Vault,
    tenant: &str,
    webhook_id: &str,
    limit: usize,
) -> Result<Vec<Delivery>, DbError> {
    let tenant = tenant_uuid(tenant)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let rows: Vec<StoredRow> = sqlx::query_as(
        "SELECT tenant_id, id, status = 'in_flight' AS in_flight, sealed
         FROM palisade.webhook_delivery
         WHERE tenant_id = $1 AND webhook_id = $2
         ORDER BY position DESC LIMIT $3",
    )
    .bind(tenant)
    .bind(webhook_id)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(tx.conn()?)
    .await?;
    tx.done().await?;
    rows.iter().map(|r| r.open(vault)).collect()
}

/// Drops deliveries created before `cutoff`. Returns how many.
pub(crate) async fn purge_before(
    vault: &Vault,
    scope: &TenantScope,
    cutoff: i64,
) -> Result<u64, DbError> {
    let mut tx = vault.db.tenant_tx(scope).await?;
    let gone = sqlx::query("DELETE FROM palisade.webhook_delivery WHERE created_at < $1")
        .bind(cutoff)
        .execute(tx.conn())
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(gone)
}
