//! The elevation event log in Postgres (ADR 0023), one chain per tenant that
//! every server continues.
//!
//! `palisade.elevation_log` holds the head of the chain. Appending takes its
//! row lock, so events are chained in one order whichever server receives
//! them. The events are read from the table when asked for; no server keeps a
//! copy. The content is encrypted, and its hash is part of the chain.

use palisade_proto::elevation_events::ElevationEvent;
use sqlx::types::Uuid;

use super::store::{
    AppendError, ChainAnchor, ChainReport, DEFAULT_RETENTION_DAYS, GENESIS_HASH, PartitionInfo,
    RetentionDropRecord, StoredEvent, check_link, link, month_key, prepare, retention_cutoff,
};
use crate::db::DbError;
use crate::mgmt::MgmtState;
use crate::mgmt::persist::StateTx;
use crate::mgmt::vault::{Place, Vault, tenant_uuid};

/// Events read at a time while verifying.
const VERIFY_BATCH: i64 = 1_000;

/// Which events to read.
#[derive(Clone, Copy, Debug, Default)]
pub struct EventRange {
    /// Only events that say they happened at or after this.
    pub from: Option<i64>,
    /// Only events that say they happened at or before this.
    pub to: Option<i64>,
    /// Only events after this sequence number.
    pub after_seq: u64,
    /// At most this many, oldest first.
    pub limit: Option<usize>,
}

#[derive(sqlx::FromRow)]
struct Head {
    next_seq: i64,
    head_hash: String,
    anchor_seq: i64,
    anchor_hash: String,
    retention_days: i32,
    drops: String,
    sealed: Option<Vec<u8>>,
}

impl Head {
    fn anchor(&self) -> ChainAnchor {
        ChainAnchor {
            seq: number(self.anchor_seq),
            hash: self.anchor_hash.clone(),
        }
    }

    fn drops(&self) -> Result<Vec<RetentionDropRecord>, DbError> {
        serde_json::from_str(&self.drops)
            .map_err(|_| DbError("the elevation log's retention record does not parse".to_owned()))
    }

    fn retention_days(&self) -> u32 {
        u32::try_from(self.retention_days).unwrap_or(DEFAULT_RETENTION_DAYS)
    }
}

const HEAD: &str = "SELECT next_seq, head_hash, anchor_seq, anchor_hash, retention_days,
                           drops::text AS drops, sealed
                    FROM palisade.elevation_log WHERE tenant_id = $1";
const HEAD_LOCKED: &str = "SELECT next_seq, head_hash, anchor_seq, anchor_hash, retention_days,
                                  drops::text AS drops, sealed
                           FROM palisade.elevation_log WHERE tenant_id = $1 FOR UPDATE";

fn number(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

const fn key_place(tenant: Uuid) -> Place<'static> {
    Place {
        tenant,
        table: "elevation_log",
        column: "pseudonym_key",
        row: "key",
    }
}

const fn event_place(tenant: Uuid, seq: &str) -> Place<'_> {
    Place {
        tenant,
        table: "elevation_event",
        column: "event",
        row: seq,
    }
}

async fn head(tx: &mut StateTx, tenant: Uuid) -> Result<Option<Head>, DbError> {
    Ok(sqlx::query_as(HEAD)
        .bind(tenant)
        .fetch_optional(tx.conn()?)
        .await?)
}

/// Locks the head of the tenant's chain, starting the chain if there is none.
async fn lock_head(tx: &mut StateTx, tenant: Uuid) -> Result<Head, DbError> {
    sqlx::query(
        "INSERT INTO palisade.elevation_log (tenant_id, head_hash, anchor_hash)
         VALUES ($1, $2, $2) ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant)
    .bind(GENESIS_HASH)
    .execute(tx.conn()?)
    .await?;
    Ok(sqlx::query_as(HEAD_LOCKED)
        .bind(tenant)
        .fetch_one(tx.conn()?)
        .await?)
}

#[derive(sqlx::FromRow)]
struct EventRow {
    seq: i64,
    received_at: i64,
    ts: i64,
    month: String,
    prev_hash: String,
    hash: String,
    sealed: Vec<u8>,
}

impl EventRow {
    fn open(self, vault: &Vault, tenant: Uuid) -> Result<StoredEvent, DbError> {
        let body = vault.open(event_place(tenant, &self.seq.to_string()), &self.sealed)?;
        let event: ElevationEvent = serde_json::from_slice(&body)
            .map_err(|_| DbError("a stored elevation event does not parse".to_owned()))?;
        Ok(StoredEvent {
            seq: number(self.seq),
            received_at: self.received_at,
            ts_secs: self.ts,
            partition: self.month,
            prev_hash: self.prev_hash,
            hash: self.hash,
            event,
        })
    }
}

pub(super) async fn append(
    state: &MgmtState,
    vault: &Vault,
    tenant_id: &str,
    event: ElevationEvent,
    received_at: i64,
) -> Result<Result<StoredEvent, AppendError>, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let head = lock_head(&mut tx, tenant).await?;
    let secret = head
        .sealed
        .as_deref()
        .map(|s| {
            vault
                .open(key_place(tenant), s)
                .map(zeroize::Zeroizing::new)
        })
        .transpose()?;
    let prepared = match prepare(tenant_id, event, secret) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let stored = link(
        tenant_id,
        number(head.next_seq),
        &head.head_hash,
        received_at,
        prepared.event,
    );
    let body = serde_json::to_vec(&stored.event).map_err(|e| DbError(e.to_string()))?;
    let seq = signed(stored.seq);
    let sealed = vault.seal(event_place(tenant, &seq.to_string()), &body)?;
    sqlx::query(
        "INSERT INTO palisade.elevation_event
             (tenant_id, seq, received_at, ts, month, prev_hash, hash, sealed, kek)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(tenant)
    .bind(seq)
    .bind(received_at)
    .bind(stored.ts_secs)
    .bind(&stored.partition)
    .bind(&stored.prev_hash)
    .bind(&stored.hash)
    .bind(sealed)
    .bind(vault.kek())
    .execute(tx.conn()?)
    .await?;
    sqlx::query(
        "UPDATE palisade.elevation_log SET next_seq = $2, head_hash = $3 WHERE tenant_id = $1",
    )
    .bind(tenant)
    .bind(seq + 1)
    .bind(&stored.hash)
    .execute(tx.conn()?)
    .await?;
    if let Some(new_key) = prepared.new_key {
        sqlx::query("UPDATE palisade.elevation_log SET sealed = $2, kek = $3 WHERE tenant_id = $1")
            .bind(tenant)
            .bind(vault.seal(key_place(tenant), &new_key)?)
            .bind(vault.kek())
            .execute(tx.conn()?)
            .await?;
    }
    tx.done().await?;
    Ok(Ok(stored))
}

pub(super) async fn events(
    state: &MgmtState,
    vault: &Vault,
    tenant_id: &str,
    range: EventRange,
) -> Result<Vec<StoredEvent>, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT seq, received_at, ts, month, prev_hash, hash, sealed
         FROM palisade.elevation_event
         WHERE tenant_id = $1 AND seq > $2
           AND ts >= coalesce($3, ts) AND ts <= coalesce($4, ts)
         ORDER BY seq LIMIT $5",
    )
    .bind(tenant)
    .bind(signed(range.after_seq))
    .bind(range.from)
    .bind(range.to)
    .bind(range.limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX)))
    .fetch_all(tx.conn()?)
    .await?;
    tx.done().await?;
    rows.into_iter().map(|r| r.open(vault, tenant)).collect()
}

/// The events with these sequence numbers.
pub(super) async fn events_by_seq(
    state: &MgmtState,
    vault: &Vault,
    tenant_id: &str,
    seqs: &[u64],
) -> Result<Vec<StoredEvent>, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT seq, received_at, ts, month, prev_hash, hash, sealed
         FROM palisade.elevation_event
         WHERE tenant_id = $1 AND seq = ANY ($2) ORDER BY seq",
    )
    .bind(tenant)
    .bind(seqs.iter().map(|s| signed(*s)).collect::<Vec<_>>())
    .fetch_all(tx.conn()?)
    .await?;
    tx.done().await?;
    rows.into_iter().map(|r| r.open(vault, tenant)).collect()
}

/// What the retention page shows.
pub(super) async fn retention(
    state: &MgmtState,
    vault: &Vault,
    tenant_id: &str,
) -> Result<super::RetentionState, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let head = head(&mut tx, tenant).await?;
    let months: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT month, count(*), min(seq), max(seq) FROM palisade.elevation_event
         WHERE tenant_id = $1 GROUP BY month ORDER BY min(seq)",
    )
    .bind(tenant)
    .fetch_all(tx.conn()?)
    .await?;
    tx.done().await?;
    Ok(super::RetentionState {
        days: head
            .as_ref()
            .map_or(DEFAULT_RETENTION_DAYS, Head::retention_days),
        partitions: months
            .into_iter()
            .map(|(month, events, first, last)| PartitionInfo {
                month,
                events: number(events),
                first_seq: number(first),
                last_seq: number(last),
            })
            .collect(),
        drops: head.map(|h| h.drops()).transpose()?.unwrap_or_default(),
    })
}

/// Sets the retention, already validated. Returns the previous value.
pub(super) async fn set_retention_days(
    state: &MgmtState,
    vault: &Vault,
    tenant_id: &str,
    days: u32,
) -> Result<u32, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let before = lock_head(&mut tx, tenant).await?.retention_days();
    sqlx::query("UPDATE palisade.elevation_log SET retention_days = $2 WHERE tenant_id = $1")
        .bind(tenant)
        .bind(i32::try_from(days).map_err(|e| DbError(e.to_string()))?)
        .execute(tx.conn()?)
        .await?;
    tx.done().await?;
    Ok(before)
}

pub(super) async fn run_retention(
    state: &MgmtState,
    vault: &Vault,
    tenant_id: &str,
    now: i64,
    actor: &str,
) -> Result<Option<RetentionDropRecord>, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let mut tx = StateTx::open(state, vault, tenant).await?;
    let head = lock_head(&mut tx, tenant).await?;
    let days = head.retention_days();
    let cutoff = retention_cutoff(now, days);
    // The chain can only lose its beginning, so stop at the first event of a
    // month that stays.
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, hash FROM palisade.elevation_event
         WHERE tenant_id = $1 AND seq < coalesce(
             (SELECT min(seq) FROM palisade.elevation_event
              WHERE tenant_id = $1 AND month >= $2), $3)
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(tenant)
    .bind(month_key(cutoff))
    .bind(head.next_seq)
    .fetch_optional(tx.conn()?)
    .await?;
    let Some((seq, hash)) = last else {
        tx.done().await?;
        return Ok(None);
    };
    let partitions: Vec<(String,)> = sqlx::query_as(
        "SELECT month FROM palisade.elevation_event
         WHERE tenant_id = $1 AND seq <= $2 GROUP BY month ORDER BY min(seq)",
    )
    .bind(tenant)
    .bind(seq)
    .fetch_all(tx.conn()?)
    .await?;
    let mut drops = head.drops()?;
    let record = RetentionDropRecord {
        actor: actor.to_owned(),
        run_at: now,
        retention_days: days,
        cutoff,
        partitions: partitions.into_iter().map(|(m,)| m).collect(),
        events_dropped: number(seq - head.anchor_seq),
        anchor: ChainAnchor {
            seq: number(seq),
            hash: hash.clone(),
        },
    };
    drops.push(record.clone());
    // The table lets go of events only up to the recorded anchor.
    sqlx::query(
        "UPDATE palisade.elevation_log
         SET anchor_seq = $2, anchor_hash = $3, drops = $4::text::json WHERE tenant_id = $1",
    )
    .bind(tenant)
    .bind(seq)
    .bind(&hash)
    .bind(serde_json::to_string(&drops).map_err(|e| DbError(e.to_string()))?)
    .execute(tx.conn()?)
    .await?;
    sqlx::query("DELETE FROM palisade.elevation_event WHERE tenant_id = $1 AND seq <= $2")
        .bind(tenant)
        .bind(seq)
        .execute(tx.conn()?)
        .await?;
    tx.done().await?;
    Ok(Some(record))
}

pub(super) async fn verify(vault: &Vault, tenant_id: &str) -> Result<ChainReport, DbError> {
    let tenant = tenant_uuid(tenant_id)?;
    let scope = crate::db::TenantScope::one(tenant);
    // One snapshot, so events appended meanwhile do not look like damage.
    let mut tx = StateTx::Own(vault.db.tenant_snapshot(&scope).await?);
    let Some(head) = head(&mut tx, tenant).await? else {
        return Ok(ChainReport::start(
            tenant_id,
            ChainAnchor::default(),
            GENESIS_HASH,
        ));
    };
    let mut report = ChainReport::start(tenant_id, head.anchor(), &head.head_hash);
    if head
        .drops()?
        .last()
        .is_some_and(|d| d.anchor != report.anchor)
    {
        report.fail(
            report.anchor.seq,
            "chain anchor does not match the last retention drop".to_owned(),
        );
        return Ok(report);
    }
    let mut prev = report.anchor.hash.clone();
    let mut last = report.anchor.seq;
    loop {
        let rows: Vec<EventRow> = sqlx::query_as(
            "SELECT seq, received_at, ts, month, prev_hash, hash, sealed
             FROM palisade.elevation_event
             WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
        )
        .bind(tenant)
        .bind(signed(last))
        .bind(VERIFY_BATCH)
        .fetch_all(tx.conn()?)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let seq = number(row.seq);
            let Ok(event) = row.open(vault, tenant) else {
                report.fail(seq, format!("seq {seq} does not decrypt or parse"));
                return Ok(report);
            };
            if let Err(why) = check_link(tenant_id, last + 1, &prev, &event) {
                report.fail(seq.min(last + 1), why);
                return Ok(report);
            }
            prev = event.hash;
            last = seq;
            report.checked += 1;
        }
    }
    tx.done().await?;
    if prev != head.head_hash || last + 1 != number(head.next_seq) {
        report.fail(
            last + 1,
            "newest event does not match the chain head".to_owned(),
        );
    }
    Ok(report)
}
