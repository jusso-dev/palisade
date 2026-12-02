//! Where imports are kept (#73): [`ImportStore`], in memory for the
//! development server and tests ([`MemoryImports`]) and in Postgres
//! ([`PgImports`], migration `0006_discovery_import.sql`, tenant-scoped
//! with row-level security, ADR 0016). Every call names the tenant, and
//! the Postgres store makes it the transaction's scope, so another
//! tenant's imports are never seen. Imports are written once and never
//! updated.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::discovery::{DiscoveryItem, DiscoverySource};
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use sqlx::types::Uuid;

use super::{Import, ImportSummary};
use crate::db::{Database, DbError, TenantScope};

/// The most imports one list returns.
pub const MAX_LIST: usize = 200;

/// A boxed future, so the store can be used as `dyn ImportStore`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Imports, per tenant. Implementations make each call atomic.
pub trait ImportStore: Send + Sync + std::fmt::Debug {
    /// Stores `import` for `tenant`. An ID already stored is refused.
    fn save<'a>(
        &'a self,
        tenant: TenantId,
        import: &'a Import,
    ) -> BoxFuture<'a, Result<(), DbError>>;

    /// One import, items and all.
    fn get(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Import>, DbError>>;

    /// The newest imports' audit lines, newest first, at most `limit` (and
    /// at most [`MAX_LIST`]).
    fn list(
        &self,
        tenant: TenantId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<ImportSummary>, DbError>>;

    /// Groups with scoped uploads, including groups without enrolled devices.
    fn groups(&self, tenant: TenantId) -> BoxFuture<'_, Result<BTreeSet<Uuid7>, DbError>>;

    /// Observations explicitly uploaded for this tenant and group.
    fn group_items(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<DiscoveryItem>, DbError>>;

    /// Every item of every import of `tenant`, for the evidence.
    fn items(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<DiscoveryItem>, DbError>>;
}

/// Imports in memory. Everything is lost on restart.
#[derive(Debug, Default)]
pub struct MemoryImports(Mutex<BTreeMap<(TenantId, Uuid7), Import>>);

impl MemoryImports {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<(TenantId, Uuid7), Import>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ImportStore for MemoryImports {
    fn save<'a>(
        &'a self,
        tenant: TenantId,
        import: &'a Import,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut m = self.lock();
            if m.contains_key(&(tenant, import.id)) {
                return Err(DbError(format!("import {} already exists", import.id)));
            }
            m.insert((tenant, import.id), import.clone());
            Ok(())
        })
    }

    fn get(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Import>, DbError>> {
        Box::pin(async move { Ok(self.lock().get(&(tenant, id)).cloned()) })
    }

    fn list(
        &self,
        tenant: TenantId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<ImportSummary>, DbError>> {
        Box::pin(async move {
            let m = self.lock();
            let mut out: Vec<ImportSummary> = m
                .iter()
                .filter(|((t, _), _)| *t == tenant)
                .map(|(_, i)| i.summary())
                .collect();
            out.sort_by(|a, b| {
                b.uploaded_at
                    .cmp(&a.uploaded_at)
                    .then_with(|| b.id.cmp(&a.id))
            });
            out.truncate(limit.min(MAX_LIST));
            Ok(out)
        })
    }

    fn groups(&self, tenant: TenantId) -> BoxFuture<'_, Result<BTreeSet<Uuid7>, DbError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .iter()
                .filter(|((t, _), _)| *t == tenant)
                .filter_map(|(_, import)| import.group)
                .collect())
        })
    }

    fn group_items(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<DiscoveryItem>, DbError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .iter()
                .filter(|((t, _), import)| *t == tenant && import.group == Some(group))
                .flat_map(|(_, import)| import.items.iter().cloned())
                .collect())
        })
    }

    fn items(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<DiscoveryItem>, DbError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .iter()
                .filter(|((t, _), _)| *t == tenant)
                .flat_map(|(_, i)| i.items.iter().cloned())
                .collect())
        })
    }
}

/// Imports in Postgres.
#[derive(Debug, Clone)]
pub struct PgImports {
    db: Database,
}

impl PgImports {
    pub(crate) async fn group_items_in(
        tx: &mut crate::db::TenantTx,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<Vec<DiscoveryItem>, DbError> {
        let items = sqlx::query_scalar(
            "SELECT i.item FROM palisade.discovery_item i JOIN palisade.discovery_import d
                 ON (i.tenant_id, i.import_id) = (d.tenant_id, d.id)
                 WHERE d.tenant_id = $1 AND d.group_id = $2 ORDER BY i.import_id, i.ordinal",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_all(tx.conn())
        .await?;
        items.into_iter().map(from_json).collect()
    }

    /// A store over `db`, which must be migrated to `0016` or later.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn uuid7(id: Uuid) -> Result<Uuid7, DbError> {
    Uuid7::from_bytes(*id.as_bytes())
        .ok_or_else(|| DbError(format!("{id} in the database is not a UUIDv7")))
}

fn scope(tenant: TenantId) -> TenantScope {
    TenantScope::one(uuid(tenant.0))
}

fn int(v: u64) -> Result<i64, DbError> {
    i64::try_from(v).map_err(|_| DbError(format!("{v} is too large to store")))
}

fn uint(v: i64) -> Result<u64, DbError> {
    u64::try_from(v).map_err(|_| DbError(format!("{v} in the database is negative")))
}

fn sha(b: &[u8]) -> Result<Sha256Hex, DbError> {
    let a: [u8; 32] = b
        .try_into()
        .map_err(|_| DbError("a SHA-256 in the database is not 32 bytes".to_owned()))?;
    Ok(Sha256Hex::from_bytes(a))
}

fn time(micros: i64) -> Result<Timestamp, DbError> {
    Timestamp::from_unix_micros(micros)
        .ok_or_else(|| DbError(format!("timestamp {micros} is out of range")))
}

fn json<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, DbError> {
    serde_json::to_value(v).map_err(|e| DbError(e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, DbError> {
    serde_json::from_value(v).map_err(|e| DbError(format!("a stored import does not read: {e}")))
}

#[derive(sqlx::FromRow)]
struct Row {
    group_id: Option<Uuid>,
    id: Uuid,
    source: String,
    file_name: String,
    uploaded_by: String,
    uploaded_at: i64,
    bytes: i64,
    sha256: Vec<u8>,
    device_name: Option<String>,
    item_count: i64,
    rejected_count: i64,
    skipped_count: i64,
    truncated: bool,
    partial: bool,
    rejected: serde_json::Value,
    programs: serde_json::Value,
}

const SELECT: &str = "SELECT id, group_id, source::text AS source, file_name, uploaded_by,
        (extract(epoch FROM uploaded_at) * 1000000)::bigint AS uploaded_at, bytes, sha256,
        device_name, item_count, rejected_count, skipped_count, truncated, partial, rejected, programs
    FROM palisade.discovery_import";

fn summary(r: &Row) -> Result<ImportSummary, DbError> {
    Ok(ImportSummary {
        group: r.group_id.map(uuid7).transpose()?,
        id: uuid7(r.id)?,
        source: DiscoverySource::parse(&r.source)
            .ok_or_else(|| DbError(format!("unknown source {:?}", r.source)))?,
        file_name: r.file_name.clone(),
        uploaded_by: r.uploaded_by.clone(),
        uploaded_at: time(r.uploaded_at)?,
        bytes: uint(r.bytes)?,
        sha256: sha(&r.sha256)?,
        device_name: r.device_name.clone(),
        items: uint(r.item_count)?,
        rejected: uint(r.rejected_count)?,
        skipped: uint(r.skipped_count)?,
        truncated: r.truncated,
        partial: r.partial,
    })
}

impl ImportStore for PgImports {
    fn save<'a>(
        &'a self,
        tenant: TenantId,
        import: &'a Import,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let t = uuid(tenant.0);
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            sqlx::query(
                "INSERT INTO palisade.discovery_import (id, tenant_id, source, file_name,
                    uploaded_by, uploaded_at, bytes, sha256, device_name, item_count,
                    rejected_count, skipped_count, truncated, partial, rejected, programs, group_id)
                 VALUES ($1, $2, $3::palisade.discovery_source, $4, $5,
                    'epoch'::timestamptz + $6 * interval '1 microsecond', $7, $8, $9, $10, $11,
                    $12, $13, $14, $15, $16, $17)",
            )
            .bind(uuid(import.id))
            .bind(t)
            .bind(import.source.as_str())
            .bind(&import.file_name)
            .bind(&import.uploaded_by)
            .bind(import.uploaded_at.unix_micros())
            .bind(int(import.bytes)?)
            .bind(import.sha256.as_bytes().to_vec())
            .bind(&import.device_name)
            .bind(int(import.items.len() as u64)?)
            .bind(int(import.rejected_total)?)
            .bind(int(import.skipped)?)
            .bind(import.truncated)
            .bind(import.partial)
            .bind(json(&import.rejected)?)
            .bind(json(&import.programs)?)
            .bind(import.group.map(uuid))
            .execute(tx.conn())
            .await?;
            // In batches, so a large import is a few statements.
            for (b, batch) in import.items.chunks(1000).enumerate() {
                let mut ords: Vec<i32> = Vec::with_capacity(batch.len());
                let mut shas: Vec<Vec<u8>> = Vec::with_capacity(batch.len());
                let mut items: Vec<serde_json::Value> = Vec::with_capacity(batch.len());
                for (i, it) in batch.iter().enumerate() {
                    let Some(key) = it.key() else {
                        return Err(DbError("an item names no SHA-256".to_owned()));
                    };
                    let ord = b
                        .checked_mul(1000)
                        .and_then(|o| o.checked_add(i))
                        .and_then(|o| i32::try_from(o).ok())
                        .ok_or_else(|| DbError("too many items".to_owned()))?;
                    ords.push(ord);
                    shas.push(key.as_bytes().to_vec());
                    items.push(json(it)?);
                }
                sqlx::query(
                    "INSERT INTO palisade.discovery_item (tenant_id, import_id, ordinal,
                        file_sha256, item)
                     SELECT $1, $2, o, s, i
                     FROM unnest($3::int4[], $4::bytea[], $5::jsonb[]) AS x(o, s, i)",
                )
                .bind(t)
                .bind(uuid(import.id))
                .bind(&ords)
                .bind(&shas)
                .bind(&items)
                .execute(tx.conn())
                .await?;
            }
            tx.commit().await
        })
    }

    fn get(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Import>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let row: Option<Row> =
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE id = $1")))
                    .bind(uuid(id))
                    .fetch_optional(tx.conn())
                    .await?;
            let Some(row) = row else {
                tx.commit().await?;
                return Ok(None);
            };
            let items: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT item FROM palisade.discovery_item WHERE import_id = $1 ORDER BY ordinal",
            )
            .bind(uuid(id))
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            let s = summary(&row)?;
            Ok(Some(Import {
                group: s.group,
                id: s.id,
                source: s.source,
                file_name: s.file_name,
                uploaded_by: s.uploaded_by,
                uploaded_at: s.uploaded_at,
                bytes: s.bytes,
                sha256: s.sha256,
                device_name: s.device_name,
                items: items.into_iter().map(from_json).collect::<Result<_, _>>()?,
                programs: from_json(row.programs)?,
                rejected: from_json(row.rejected)?,
                rejected_total: s.rejected,
                skipped: s.skipped,
                truncated: s.truncated,
                partial: s.partial,
            }))
        })
    }

    fn list(
        &self,
        tenant: TenantId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<ImportSummary>, DbError>> {
        Box::pin(async move {
            let limit = i64::try_from(limit.min(MAX_LIST)).unwrap_or(0);
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT} ORDER BY uploaded_at DESC, id DESC LIMIT $1"
            )))
            .bind(limit)
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            rows.iter().map(summary).collect()
        })
    }

    fn groups(&self, tenant: TenantId) -> BoxFuture<'_, Result<BTreeSet<Uuid7>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let groups = sqlx::query_scalar(
                "SELECT DISTINCT group_id FROM palisade.discovery_import WHERE tenant_id = $1 AND group_id IS NOT NULL"
            ).bind(uuid(tenant.0)).fetch_all(tx.conn()).await?;
            tx.commit().await?;
            groups.into_iter().map(uuid7).collect()
        })
    }

    fn group_items(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<DiscoveryItem>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let items = Self::group_items_in(&mut tx, tenant, group).await?;
            tx.commit().await?;
            Ok(items)
        })
    }

    fn items(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<DiscoveryItem>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let items: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT item FROM palisade.discovery_item ORDER BY import_id, ordinal",
            )
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            items.into_iter().map(from_json).collect()
        })
    }
}
