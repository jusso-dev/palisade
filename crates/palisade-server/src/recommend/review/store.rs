//! Where review items, their history and applied changes are kept:
//! [`ReviewStore`], in memory for development and tests, and in Postgres
//! ([`PgReview`], migration `0005_recommendation_review.sql`, with
//! row-level security per tenant like every tenant table, ADR 0016).
//!
//! [`ReviewStore::commit`] writes one review step at once: the items it
//! changed, their history entries and the changes it made or updated. An
//! item is saved only if its stored revision is still the one it was read
//! at, so two reviewers acting on one item cannot both win.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::events::{TenantId, Timestamp, Uuid7};
use sqlx::types::Uuid;

use super::{AUTO_ACTOR, AuditEntry, ChangeRecord, Item, Status};
use crate::db::{Database, DbError, TenantScope};
use crate::lookback::store::BoxFuture;
use crate::recommend::profile::GroupProfile;

/// The most items one list returns.
pub const MAX_LIST: usize = 1000;

/// Why a store call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// An item changed since it was read; read it again.
    Stale(Uuid7),
    /// The current daily budget cannot cover this auto-apply step.
    AutoApplyLimit,
    /// The database failed, or returned a row this version cannot read.
    Database(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale(id) => write!(f, "item {id} changed since it was read"),
            Self::AutoApplyLimit => f.write_str("auto-apply daily limit exceeded or missing"),
            Self::Database(m) => write!(f, "review store: {m}"),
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

/// One review step to write.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Step {
    /// Rolling daily item limit for a new automatic draft, rechecked atomically at commit.
    pub max_per_day: Option<usize>,
    /// Changes made or updated (a reverted change's `reverted_by`).
    pub changes: Vec<ChangeRecord>,
    /// Items changed, each with the revision it was read at (0 for new).
    pub items: Vec<Item>,
    /// History entries.
    pub entries: Vec<AuditEntry>,
}

impl Step {
    // A forward revert updates the original auto record but consumes no new budget.
    fn auto_budget(&self) -> Result<Option<(Timestamp, usize)>, StoreError> {
        let mut applying = self
            .changes
            .iter()
            .filter(|c| c.actor == AUTO_ACTOR && c.reverted_by.is_none());
        let Some(change) = applying.next() else {
            return Ok(None);
        };
        let remaining = self
            .max_per_day
            .and_then(|n| n.checked_sub(change.items.len()))
            .ok_or(StoreError::AutoApplyLimit)?;
        if applying.next().is_some() {
            return Err(StoreError::AutoApplyLimit);
        }
        let since = Timestamp::from_unix_micros(change.at.unix_micros() - 86_400_000_000)
            .unwrap_or(Timestamp::MIN);
        Ok(Some((since, remaining)))
    }
}

/// Review state, per tenant. Each call is atomic.
pub trait ReviewStore: Send + Sync + std::fmt::Debug {
    /// The items of `tenant` with one of `statuses` (every status when
    /// empty), oldest first, at most [`MAX_LIST`].
    fn items<'a>(
        &'a self,
        tenant: TenantId,
        statuses: &'a [Status],
    ) -> BoxFuture<'a, Result<Vec<Item>, StoreError>>;

    /// Every review item of `tenant` across all statuses without the
    /// [`MAX_LIST`] UI cap, oldest first, so recommendation intake sees all
    /// dismissals and decided keys.
    fn all_items(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<Item>, StoreError>>;

    /// One item.
    fn item(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Item>, StoreError>>;

    /// An item's history, oldest first.
    fn history(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<AuditEntry>, StoreError>>;

    /// One change.
    fn change(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<ChangeRecord>, StoreError>>;

    /// How many items auto-apply applied since `since`, by each change's
    /// own time.
    fn auto_applied_since(
        &self,
        tenant: TenantId,
        since: Timestamp,
    ) -> BoxFuture<'_, Result<usize, StoreError>>;

    /// Writes `step`. Saved items come back with their new revisions.
    fn commit(&self, tenant: TenantId, step: Step) -> BoxFuture<'_, Result<Vec<Item>, StoreError>>;

    /// Reads the saved recommendation profile for `group` (#74, #75), or
    /// `None` when the group uses defaults.
    fn group_profile(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BoxFuture<'_, Result<Option<GroupProfile>, StoreError>>;

    /// Saves the recommendation profile for `group` (#74, #75) after
    /// validating guardrails, auto-apply and schedule settings.
    fn save_group_profile(
        &self,
        tenant: TenantId,
        group: Uuid7,
        profile: GroupProfile,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
}

#[derive(Debug, Default)]
struct Tenant {
    items: BTreeMap<Uuid7, Item>,
    history: Vec<AuditEntry>,
    changes: BTreeMap<Uuid7, ChangeRecord>,
    profiles: BTreeMap<Uuid7, GroupProfile>,
}

impl Tenant {
    fn auto_applied_since(&self, since: Timestamp) -> usize {
        self.changes
            .values()
            .filter(|c| c.actor == AUTO_ACTOR && c.at >= since)
            .map(|c| c.items.len())
            .sum()
    }
}

/// Review state in memory.
#[derive(Debug, Default)]
pub struct MemoryReview {
    tenants: Mutex<BTreeMap<TenantId, Tenant>>,
}

impl MemoryReview {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<TenantId, Tenant>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn wanted(statuses: &[Status], s: Status) -> bool {
    statuses.is_empty() || statuses.contains(&s)
}

impl ReviewStore for MemoryReview {
    fn items<'a>(
        &'a self,
        tenant: TenantId,
        statuses: &'a [Status],
    ) -> BoxFuture<'a, Result<Vec<Item>, StoreError>> {
        Box::pin(async move {
            let t = self.lock();
            let mut v: Vec<Item> = t
                .get(&tenant)
                .map(|t| {
                    t.items
                        .values()
                        .filter(|i| wanted(statuses, i.status))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            v.sort_by_key(|i| (i.created_at, i.id));
            v.truncate(MAX_LIST);
            Ok(v)
        })
    }

    fn all_items(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        Box::pin(async move {
            let t = self.lock();
            let mut v: Vec<Item> = t
                .get(&tenant)
                .map(|t| t.items.values().cloned().collect())
                .unwrap_or_default();
            v.sort_by_key(|i| (i.created_at, i.id));
            Ok(v)
        })
    }

    fn item(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Item>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .get(&tenant)
                .and_then(|t| t.items.get(&id).cloned()))
        })
    }

    fn history(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Vec<AuditEntry>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .get(&tenant)
                .map(|t| t.history.iter().filter(|e| e.item == id).cloned().collect())
                .unwrap_or_default())
        })
    }

    fn change(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<ChangeRecord>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .get(&tenant)
                .and_then(|t| t.changes.get(&id).cloned()))
        })
    }

    fn auto_applied_since(
        &self,
        tenant: TenantId,
        since: Timestamp,
    ) -> BoxFuture<'_, Result<usize, StoreError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .get(&tenant)
                .map(|t| t.auto_applied_since(since))
                .unwrap_or(0))
        })
    }

    fn commit(&self, tenant: TenantId, step: Step) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        Box::pin(async move {
            let mut all = self.lock();
            let t = all.entry(tenant).or_default();
            if let Some((since, available)) = step.auto_budget()?
                && t.auto_applied_since(since) > available
            {
                return Err(StoreError::AutoApplyLimit);
            }
            // Concurrent intake of one stable key must have one winner, as in Postgres.
            let mut keys: BTreeSet<_> = t.items.values().map(|i| i.key.as_str()).collect();
            for i in &step.items {
                if i.revision == 0 && !keys.insert(&i.key) {
                    return Err(StoreError::Stale(i.id));
                }
                let stored = t.items.get(&i.id).map_or(0, |s| s.revision);
                if stored != i.revision {
                    return Err(StoreError::Stale(i.id));
                }
            }
            for c in step.changes {
                t.changes.insert(c.id, c);
            }
            let mut saved = Vec::new();
            for mut i in step.items {
                i.revision += 1;
                t.items.insert(i.id, i.clone());
                saved.push(i);
            }
            t.history.extend(step.entries);
            Ok(saved)
        })
    }

    fn group_profile(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BoxFuture<'_, Result<Option<GroupProfile>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .get(&tenant)
                .and_then(|t| t.profiles.get(&group).cloned()))
        })
    }

    fn save_group_profile(
        &self,
        tenant: TenantId,
        group: Uuid7,
        profile: GroupProfile,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            profile.check().map_err(StoreError::Database)?;
            self.lock()
                .entry(tenant)
                .or_default()
                .profiles
                .insert(group, profile);
            Ok(())
        })
    }
}

/// Review state in Postgres.
#[derive(Debug, Clone)]
pub struct PgReview {
    db: Database,
}

impl PgReview {
    /// A store over `db`, which must be migrated to `0006` or later.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    pub(crate) async fn group_profile_in(
        tx: &mut crate::db::TenantTx,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<Option<GroupProfile>, StoreError> {
        let row: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
            "SELECT settings->'recommend_groups'->$2
                 FROM palisade.tenant
                 WHERE id = $1",
        )
        .bind(uuid(tenant.0))
        .bind(group.to_string())
        .fetch_optional(tx.conn())
        .await?;
        match row.and_then(|(v,)| v) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => {
                let profile: GroupProfile = serde_json::from_value(v)
                    .map_err(|e| StoreError::Database(format!("a group profile: {e}")))?;
                profile.check().map_err(StoreError::Database)?;
                Ok(Some(profile))
            }
        }
    }

    pub(in crate::recommend) async fn group_item(
        &self,
        tenant: TenantId,
        group: Uuid7,
        id: Uuid7,
    ) -> Result<Option<Item>, StoreError> {
        Ok(self
            .read_items(tenant, Some(id), &[], None, Some(group))
            .await?
            .pop())
    }

    /// Read a legacy item and its hold history in the same snapshot. Every
    /// review step writes its audit entries in the transaction that updates
    /// the item. A hold entry proves a manual hold even with partial history.
    /// An untouched intake has direct evidence of its original status. Later
    /// revisions have no audit-to-revision link to prove a history complete.
    async fn read_items(
        &self,
        tenant: TenantId,
        id: Option<Uuid7>,
        statuses: &[Status],
        limit: Option<i64>,
        group: Option<Uuid7>,
    ) -> Result<Vec<Item>, StoreError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let items = Self::read_items_in(&mut tx, id, statuses, limit, group).await?;
        tx.commit().await?;
        Ok(items)
    }

    pub(crate) async fn read_items_in(
        tx: &mut crate::db::TenantTx,
        id: Option<Uuid7>,
        statuses: &[Status],
        limit: Option<i64>,
        group: Option<Uuid7>,
    ) -> Result<Vec<Item>, StoreError> {
        let names: Vec<_> = statuses.iter().map(|s| s.as_str()).collect();
        let rows: Vec<(serde_json::Value, i64, Option<bool>)> = sqlx::query_as(
            "SELECT i.item, i.revision,
                    CASE WHEN i.item->>'reviewer_hold' IS NULL THEN (
                        SELECT bool_or(a.entry->'action'->>'type' = 'hold')
                        FROM palisade.recommendation_audit a
                        WHERE a.tenant_id = i.tenant_id AND a.item_id = i.id
                          AND (a.entry->'action'->>'type' = 'hold'
                               OR (i.revision = 1 AND a.created_at = i.created_at
                                   AND a.actor = 'engine' AND a.entry->'action'->>'type' = 'proposed'
                                   AND a.entry->>'to' = i.status::text))
                    ) END
             FROM palisade.recommendation_item i
             WHERE ($1::uuid IS NULL OR i.id = $1)
               AND (cardinality($2::text[]) = 0 OR i.status::text = ANY ($2))
               AND ($4::uuid IS NULL OR (
                    i.item->'destination'->>'group' = $4::uuid::text
                    AND EXISTS (SELECT 1 FROM palisade.computer_group g
                                WHERE g.tenant_id=i.tenant_id AND g.id=$4)))
             ORDER BY i.created_at, i.id LIMIT $3",
        )
        .bind(id.map(uuid))
        .bind(&names)
        .bind(limit)
        .bind(group.map(uuid))
        .fetch_all(tx.conn())
        .await?;
        rows.into_iter()
            .map(|(v, revision, historical_hold)| item_of(v, revision, historical_hold))
            .collect()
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

fn item_of(
    v: serde_json::Value,
    revision: i64,
    historical_hold: Option<bool>,
) -> Result<Item, StoreError> {
    let mut i: Item =
        serde_json::from_value(v).map_err(|e| StoreError::Database(format!("an item: {e}")))?;
    i.reviewer_hold = i.reviewer_hold.or(historical_hold);
    i.revision = u64::try_from(revision).unwrap_or(0);
    Ok(i)
}

async fn pg_auto_applied_since(
    conn: &mut sqlx::PgConnection,
    since: Timestamp,
) -> Result<usize, StoreError> {
    let n: Option<i64> = sqlx::query_scalar(
        "SELECT sum(jsonb_array_length(record->'items'))::bigint
                 FROM palisade.recommendation_change
                 WHERE auto AND (record->>'at')::timestamptz
                       >= 'epoch'::timestamptz + $1 * interval '1 microsecond'",
    )
    .bind(since.unix_micros())
    .fetch_one(conn)
    .await?;
    usize::try_from(n.unwrap_or(0)).map_err(|e| StoreError::Database(e.to_string()))
}

/// Insert the immutable draft document before linking its review items in the same transaction.
pub(in crate::recommend) async fn insert_change_in(
    tx: &mut crate::db::TenantTx,
    tenant: TenantId,
    change: &ChangeRecord,
    record: &serde_json::Value,
) -> Result<bool, StoreError> {
    let result = sqlx::query(
        "INSERT INTO palisade.recommendation_change (id, tenant_id, actor, auto, record)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING",
    )
    .bind(uuid(change.id))
    .bind(uuid(tenant.0))
    .bind(&change.actor)
    .bind(change.actor == AUTO_ACTOR)
    .bind(record)
    .execute(tx.conn())
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Save item revisions and their append-only audit entries on the caller's transaction.
pub(crate) async fn save_items_in(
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
                "INSERT INTO palisade.recommendation_item
                    (id, tenant_id, key, status, change_id, item)
                 VALUES ($1, $2, $3, $4::palisade.review_status, $5, $6)
                 ON CONFLICT DO NOTHING RETURNING revision",
            )
            .bind(uuid(i.id))
            .bind(t)
            .bind(&i.key)
            .bind(i.status.as_str())
            .bind(i.change.map(uuid))
            .bind(&body)
            .fetch_optional(tx.conn())
            .await?
        } else {
            sqlx::query_scalar(
                "UPDATE palisade.recommendation_item
                 SET status = $3::palisade.review_status, change_id = $4, item = $5
                 WHERE id = $1 AND revision = $2 RETURNING revision",
            )
            .bind(uuid(i.id))
            .bind(i64::try_from(i.revision).unwrap_or(-1))
            .bind(i.status.as_str())
            .bind(i.change.map(uuid))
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
            "INSERT INTO palisade.recommendation_audit (tenant_id, item_id, at, actor, entry)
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

impl ReviewStore for PgReview {
    fn items<'a>(
        &'a self,
        tenant: TenantId,
        statuses: &'a [Status],
    ) -> BoxFuture<'a, Result<Vec<Item>, StoreError>> {
        Box::pin(self.read_items(
            tenant,
            None,
            statuses,
            Some(i64::try_from(MAX_LIST).unwrap_or(i64::MAX)),
            None,
        ))
    }

    fn all_items(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        Box::pin(self.read_items(tenant, None, &[], None, None))
    }

    fn item(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Item>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .read_items(tenant, Some(id), &[], None, None)
                .await?
                .pop())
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
                "SELECT entry FROM palisade.recommendation_audit WHERE item_id = $1 ORDER BY id",
            )
            .bind(uuid(id))
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            rows.into_iter()
                .map(|(v,)| {
                    serde_json::from_value(v)
                        .map_err(|e| StoreError::Database(format!("a history entry: {e}")))
                })
                .collect()
        })
    }

    fn change(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<ChangeRecord>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let row: Option<(serde_json::Value, Option<Uuid>)> = sqlx::query_as(
                "SELECT record, reverted_by FROM palisade.recommendation_change WHERE id = $1",
            )
            .bind(uuid(id))
            .fetch_optional(tx.conn())
            .await?;
            tx.commit().await?;
            row.map(|(v, reverted)| {
                let mut c: ChangeRecord = serde_json::from_value(v)
                    .map_err(|e| StoreError::Database(format!("a change: {e}")))?;
                c.reverted_by = reverted
                    .map(|u| {
                        Uuid7::from_bytes(*u.as_bytes())
                            .ok_or_else(|| StoreError::Database(format!("{u} is not a UUIDv7")))
                    })
                    .transpose()?;
                Ok(c)
            })
            .transpose()
        })
    }

    fn auto_applied_since(
        &self,
        tenant: TenantId,
        since: Timestamp,
    ) -> BoxFuture<'_, Result<usize, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let n = pg_auto_applied_since(tx.conn(), since).await?;
            tx.commit().await?;
            Ok(n)
        })
    }

    fn commit(&self, tenant: TenantId, step: Step) -> BoxFuture<'_, Result<Vec<Item>, StoreError>> {
        Box::pin(async move {
            let t = uuid(tenant.0);
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            if let Some((since, available)) = step.auto_budget()? {
                // Serialize the count and insert even when runs select disjoint items.
                sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 75))")
                    .bind(t)
                    .execute(tx.conn())
                    .await?;
                if pg_auto_applied_since(tx.conn(), since).await? > available {
                    return Err(StoreError::AutoApplyLimit);
                }
            }
            for c in &step.changes {
                let mut record = c.clone();
                let reverted = record.reverted_by.take();
                insert_change_in(&mut tx, tenant, c, &json(&record)?).await?;
                if let Some(r) = reverted {
                    // The forward change is in the same step, inserted
                    // first when it is listed first.
                    let done = sqlx::query(
                        "UPDATE palisade.recommendation_change SET reverted_by = $2
                         WHERE id = $1 AND reverted_by IS NULL",
                    )
                    .bind(uuid(c.id))
                    .bind(uuid(r))
                    .execute(tx.conn())
                    .await?;
                    if done.rows_affected() != 1 {
                        tx.rollback().await?;
                        return Err(StoreError::Stale(c.id));
                    }
                }
            }
            let saved = save_items_in(&mut tx, tenant, step.items, step.entries).await?;
            tx.commit().await?;
            Ok(saved)
        })
    }

    fn group_profile(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BoxFuture<'_, Result<Option<GroupProfile>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let profile = Self::group_profile_in(&mut tx, tenant, group).await?;
            tx.commit().await?;
            Ok(profile)
        })
    }

    fn save_group_profile(
        &self,
        tenant: TenantId,
        group: Uuid7,
        profile: GroupProfile,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            profile.check().map_err(StoreError::Database)?;
            let body = json(&profile)?;
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let done = sqlx::query(
                "UPDATE palisade.tenant
                 SET settings = jsonb_set(
                     CASE
                         WHEN jsonb_typeof(settings->'recommend_groups') = 'object' THEN settings
                         ELSE jsonb_set(settings, '{recommend_groups}', '{}'::jsonb, true)
                     END,
                     ARRAY['recommend_groups', $2],
                     $3,
                     true
                 )
                 WHERE id = $1",
            )
            .bind(uuid(tenant.0))
            .bind(group.to_string())
            .bind(body)
            .execute(tx.conn())
            .await?;
            if done.rows_affected() != 1 {
                tx.rollback().await?;
                return Err(StoreError::Database(
                    "tenant row not found for group profile".to_owned(),
                ));
            }
            tx.commit().await?;
            Ok(())
        })
    }
}
