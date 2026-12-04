//! Where inbox items and their history are kept: [`InboxStore`], in memory
//! for development and tests, and in Postgres ([`PgInbox`], migration
//! `0007_application_inbox.sql`, row-level security per tenant, ADR 0016).
//!
//! [`InboxStore::commit`] writes items and history entries at once. An
//! item is saved only if its stored revision is still the one it was read
//! at, so a refresh and a person acting on one item cannot both win.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::events::{TenantId, Uuid7};
use sqlx::types::Uuid;

use super::{AuditEntry, Item};
use crate::db::{Database, DbError, TenantScope};
use crate::lookback::store::BoxFuture;

/// The most items one list returns. A refresh refuses a group with more.
pub const MAX_LIST: usize = 10_000;

/// Why a store call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// An item changed since it was read, or its key is taken; read again.
    Stale(Uuid7),
    /// The database failed, or returned a row this version cannot read.
    Database(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale(id) => write!(f, "inbox item {id} changed since it was read"),
            Self::Database(m) => write!(f, "inbox store: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<DbError> for StoreError {
    fn from(e: DbError) -> Self {
        Self::Database(e.0)
    }
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        Self::from(DbError::from(e))
    }
}

/// Which group's items to list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupFilter {
    /// Every group's.
    Any,
    /// One group's, or the tenant-wide items with `None`.
    Is(Option<Uuid7>),
}

impl GroupFilter {
    fn has(self, g: Option<Uuid7>) -> bool {
        match self {
            Self::Any => true,
            Self::Is(x) => x == g,
        }
    }
}

/// Inbox state, per tenant. Each call is atomic.
pub trait InboxStore: Send + Sync + std::fmt::Debug {
    /// The items of `tenant` in `group`, by key, at most [`MAX_LIST`].
    fn items(
        &self,
        tenant: TenantId,
        group: GroupFilter,
    ) -> BoxFuture<'_, Result<Vec<Item>, StoreError>>;

    /// One item.
    fn item(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Item>, StoreError>>;

    /// An item's history, oldest first.
    fn history(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<AuditEntry>, StoreError>>;

    /// Writes `items` (each with the revision it was read at, 0 for new)
    /// and `entries`. Saved items come back with their new revisions.
    fn commit(
        &self,
        tenant: TenantId,
        items: Vec<Item>,
        entries: Vec<AuditEntry>,
    ) -> BoxFuture<'_, Result<Vec<Item>, StoreError>>;
}

#[derive(Debug, Default)]
struct Tenant {
    items: BTreeMap<Uuid7, Item>,
    history: Vec<AuditEntry>,
}

/// Inbox state in memory.
#[derive(Debug, Default)]
pub struct MemoryInbox {
    tenants: Mutex<BTreeMap<TenantId, Tenant>>,
}

impl MemoryInbox {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<TenantId, Tenant>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl InboxStore for MemoryInbox {
    fn items(
        &self,
        tenant: TenantId,
        group: GroupFilter,
    ) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        let mut out: Vec<Item> = self
            .lock()
            .get(&tenant)
            .map(|t| {
                t.items
                    .values()
                    .filter(|i| group.has(i.group))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| (a.group, &a.key).cmp(&(b.group, &b.key)));
        out.truncate(MAX_LIST);
        Box::pin(async move { Ok(out) })
    }

    fn item(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Item>, StoreError>> {
        let out = self
            .lock()
            .get(&tenant)
            .and_then(|t| t.items.get(&id).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn history(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<AuditEntry>, StoreError>> {
        let out = self
            .lock()
            .get(&tenant)
            .map(|t| t.history.iter().filter(|e| e.item == id).cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn commit(
        &self,
        tenant: TenantId,
        items: Vec<Item>,
        entries: Vec<AuditEntry>,
    ) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        let result = (|| {
            let mut all = self.lock();
            let t = all.entry(tenant).or_default();
            for i in &items {
                let stored = t.items.get(&i.id).map_or(0, |s| s.revision);
                let key_taken = t
                    .items
                    .values()
                    .any(|s| s.id != i.id && s.group == i.group && s.key == i.key);
                if stored != i.revision || key_taken {
                    return Err(StoreError::Stale(i.id));
                }
            }
            let mut saved = Vec::new();
            for mut i in items {
                i.revision += 1;
                t.items.insert(i.id, i.clone());
                saved.push(i);
            }
            t.history.extend(entries);
            Ok(saved)
        })();
        Box::pin(async move { result })
    }
}

/// Inbox state in Postgres.
#[derive(Debug, Clone)]
pub struct PgInbox {
    db: Database,
}

impl PgInbox {
    /// A store over `db`, which must be migrated to `0007` or later.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    /// A missing or foreign group is distinct from a visible group with no triage rows.
    pub(crate) async fn group_items(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<Option<Vec<Item>>, StoreError> {
        let mut tx = self.db.tenant_snapshot(&scope(tenant)).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2)",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_one(tx.conn())
        .await?;
        let items = if exists {
            Some(Self::items_in(&mut tx, GroupFilter::Is(Some(group)), MAX_LIST + 1).await?)
        } else {
            None
        };
        tx.commit().await?;
        Ok(items)
    }

    async fn items_in(
        tx: &mut crate::db::TenantTx,
        group: GroupFilter,
        limit: usize,
    ) -> Result<Vec<Item>, StoreError> {
        let (any, g) = match group {
            GroupFilter::Any => (true, None),
            GroupFilter::Is(g) => (false, g.map(uuid)),
        };
        let rows: Vec<(serde_json::Value, i64)> = sqlx::query_as(
            "SELECT item, revision FROM palisade.inbox_item
             WHERE $1 OR group_id IS NOT DISTINCT FROM $2
             ORDER BY group_id NULLS FIRST, key LIMIT $3",
        )
        .bind(any)
        .bind(g)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(tx.conn())
        .await?;
        rows.into_iter().map(|(v, r)| item_of(v, r)).collect()
    }

    /// Write triage and audit in the same transaction as the inventory projection.
    pub(crate) async fn commit_in(
        tx: &mut crate::db::TenantTx,
        tenant: TenantId,
        items: Vec<Item>,
        entries: Vec<AuditEntry>,
    ) -> Result<Vec<Item>, StoreError> {
        let t = uuid(tenant.0);
        let mut saved = Vec::new();
        for i in items {
            let mut stored = i.clone();
            stored.revision = 0;
            let body = json(&stored)?;
            let revision: Option<i64> = if i.revision == 0 {
                sqlx::query_scalar(
                    "INSERT INTO palisade.inbox_item
                        (id, tenant_id, group_id, key, status, score, opened_at, escalated_at,
                         assignee, item)
                     VALUES ($1, $2, $3, $4, $5::palisade.inbox_status, $6,
                             'epoch'::timestamptz + $7 * interval '1 microsecond',
                             'epoch'::timestamptz + $8 * interval '1 microsecond', $9, $10)
                     ON CONFLICT DO NOTHING RETURNING revision",
                )
                .bind(uuid(i.id))
                .bind(t)
                .bind(i.group.map(uuid))
                .bind(&i.key)
                .bind(i.status.as_str())
                .bind(i64::try_from(i.score).unwrap_or(i64::MAX))
                .bind(i.opened_at.unix_micros())
                .bind(micros(i.escalated_at))
                .bind(&i.assignee)
                .bind(&body)
                .fetch_optional(tx.conn())
                .await?
            } else {
                sqlx::query_scalar(
                    "UPDATE palisade.inbox_item
                     SET status = $3::palisade.inbox_status, score = $4,
                         opened_at = 'epoch'::timestamptz + $5 * interval '1 microsecond',
                         escalated_at = 'epoch'::timestamptz + $6 * interval '1 microsecond',
                         assignee = $7, item = $8
                     WHERE id = $1 AND revision = $2 RETURNING revision",
                )
                .bind(uuid(i.id))
                .bind(i64::try_from(i.revision).unwrap_or(-1))
                .bind(i.status.as_str())
                .bind(i64::try_from(i.score).unwrap_or(i64::MAX))
                .bind(i.opened_at.unix_micros())
                .bind(micros(i.escalated_at))
                .bind(&i.assignee)
                .bind(&body)
                .fetch_optional(tx.conn())
                .await?
            };
            let Some(rev) = revision else {
                return Err(StoreError::Stale(i.id));
            };
            stored.revision = u64::try_from(rev).unwrap_or(0);
            saved.push(stored);
        }
        for e in &entries {
            sqlx::query(
                "INSERT INTO palisade.inbox_audit (tenant_id, item_id, at, actor, entry)
                 VALUES ($1, $2, 'epoch'::timestamptz + $3 * interval '1 microsecond', $4, $5)",
            )
            .bind(t)
            .bind(uuid(e.item))
            .bind(e.at.unix_micros())
            .bind(&e.actor)
            .bind(json(e)?)
            .execute(tx.conn())
            .await?;
        }
        Ok(saved)
    }
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn scope(tenant: TenantId) -> TenantScope {
    TenantScope::one(uuid(tenant.0))
}

fn json<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, StoreError> {
    serde_json::to_value(v).map_err(|e| StoreError::Database(e.to_string()))
}

fn item_of(v: serde_json::Value, revision: i64) -> Result<Item, StoreError> {
    let mut i: Item = serde_json::from_value(v)
        .map_err(|e| StoreError::Database(format!("an inbox item: {e}")))?;
    i.revision = u64::try_from(revision).unwrap_or(0);
    Ok(i)
}

fn micros(t: Option<palisade_proto::events::Timestamp>) -> Option<i64> {
    t.map(palisade_proto::events::Timestamp::unix_micros)
}

impl InboxStore for PgInbox {
    fn items(
        &self,
        tenant: TenantId,
        group: GroupFilter,
    ) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let items = Self::items_in(&mut tx, group, MAX_LIST).await?;
            tx.commit().await?;
            Ok(items)
        })
    }

    fn item(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Item>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let row: Option<(serde_json::Value, i64)> =
                sqlx::query_as("SELECT item, revision FROM palisade.inbox_item WHERE id = $1")
                    .bind(uuid(id))
                    .fetch_optional(tx.conn())
                    .await?;
            tx.commit().await?;
            row.map(|(v, r)| item_of(v, r)).transpose()
        })
    }

    fn history(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<AuditEntry>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
                "SELECT entry FROM palisade.inbox_audit WHERE item_id = $1 ORDER BY id",
            )
            .bind(uuid(id))
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            rows.into_iter()
                .map(|(v,)| {
                    serde_json::from_value(v)
                        .map_err(|e| StoreError::Database(format!("an inbox history entry: {e}")))
                })
                .collect()
        })
    }

    fn commit(
        &self,
        tenant: TenantId,
        items: Vec<Item>,
        entries: Vec<AuditEntry>,
    ) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let saved = Self::commit_in(&mut tx, tenant, items, entries).await?;
            tx.commit().await?;
            Ok(saved)
        })
    }
}
