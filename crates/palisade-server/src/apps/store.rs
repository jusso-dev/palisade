//! Where applications live: [`ApplicationStore`], with an in-memory
//! implementation for development and tests and a Postgres one on the
//! `application` and `application_member` tables (migration 0003, ADR 0006
//! and ADR 0016: every row carries `tenant_id`, and row-level security
//! confines each transaction to its tenant).
//!
//! Both keep the same invariant: a file is a member of at most one
//! application per tenant. [`ApplicationStore::save`] applies a whole
//! grouping run or edit at once, so a reader never sees a file in two
//! applications or in none half-way through a move.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use sqlx::types::Uuid;

use super::model::{Application, Member, Role, Source};
use crate::db::{Database, DbError, TenantScope};

/// Why a store call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The save would put a file in two applications.
    Conflict(Sha256Hex),
    /// The database failed, or returned a row this version cannot read.
    Database(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(s) => write!(f, "file {s} would be in two applications"),
            Self::Database(m) => write!(f, "application store: {m}"),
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

/// The applications of each tenant.
pub trait ApplicationStore: Send + Sync + std::fmt::Debug {
    /// Every application of `tenant`, by ID. Members come in role order,
    /// then by hash, as [`super::grouping::describe`] sorts them.
    fn list(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = Result<Vec<Application>, StoreError>> + Send;

    /// One application.
    fn get(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> impl Future<Output = Result<Option<Application>, StoreError>> + Send;

    /// Writes `apps` (inserted or replaced, members and all) and deletes
    /// `removed`, atomically.
    ///
    /// # Errors
    ///
    /// [`StoreError::Conflict`] if a file would end up in two applications;
    /// nothing is changed.
    fn save(
        &self,
        tenant: TenantId,
        apps: &[Application],
        removed: &[Uuid7],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// The in-memory store. Everything is lost on restart.
#[derive(Debug, Default)]
pub struct MemoryApplications(Mutex<BTreeMap<TenantId, BTreeMap<Uuid7, Application>>>);

impl MemoryApplications {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<TenantId, BTreeMap<Uuid7, Application>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ApplicationStore for MemoryApplications {
    fn list(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = Result<Vec<Application>, StoreError>> + Send {
        let out = self
            .lock()
            .get(&tenant)
            .map(|apps| apps.values().cloned().collect())
            .unwrap_or_default();
        std::future::ready(Ok(out))
    }

    fn get(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> impl Future<Output = Result<Option<Application>, StoreError>> + Send {
        let out = self.lock().get(&tenant).and_then(|a| a.get(&id)).cloned();
        std::future::ready(Ok(out))
    }

    fn save(
        &self,
        tenant: TenantId,
        apps: &[Application],
        removed: &[Uuid7],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut s = self.lock();
        let mut next = s.get(&tenant).cloned().unwrap_or_default();
        for id in removed {
            next.remove(id);
        }
        for a in apps {
            next.insert(a.id, a.clone());
        }
        let mut seen = BTreeSet::new();
        let conflict = next
            .values()
            .flat_map(|a| a.members.iter().map(|m| m.sha256))
            .find(|sha| !seen.insert(*sha));
        let result = match conflict {
            Some(sha) => Err(StoreError::Conflict(sha)),
            None => {
                s.insert(tenant, next);
                Ok(())
            }
        };
        std::future::ready(result)
    }
}

/// The Postgres store.
#[derive(Debug, Clone)]
pub struct PgApplications {
    db: Database,
}

impl PgApplications {
    pub(crate) async fn list_in(
        tx: &mut crate::db::TenantTx,
        tenant: TenantId,
        observed: Option<&[Vec<u8>]>,
    ) -> Result<Vec<Application>, StoreError> {
        let apps: Vec<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{SELECT_APPS} WHERE tenant_id = $1 AND ($2::bytea[] IS NULL OR id IN (
                SELECT application_id FROM palisade.application_member WHERE tenant_id=$1 AND sha256=ANY($2)
            )) ORDER BY id"
        )))
        .bind(uuid(tenant.0))
        .bind(observed)
        .fetch_all(tx.conn())
        .await?;
        let members: Vec<MemberRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{SELECT_MEMBERS} WHERE tenant_id = $1 AND ($2::bytea[] IS NULL OR sha256=ANY($2)) ORDER BY application_id, role, sha256"
        )))
        .bind(uuid(tenant.0))
        .bind(observed)
        .fetch_all(tx.conn())
        .await?;
        assemble(apps, members)
    }

    /// A store on the runtime pool.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn uuid7(u: Uuid) -> Result<Uuid7, StoreError> {
    Uuid7::from_bytes(*u.as_bytes())
        .ok_or_else(|| StoreError::Database(format!("{u} is not a UUIDv7")))
}

fn scope(tenant: TenantId) -> TenantScope {
    TenantScope::one(uuid(tenant.0))
}

fn micros(t: Option<Timestamp>) -> Option<i64> {
    t.map(Timestamp::unix_micros)
}

fn timestamp(m: Option<i64>) -> Result<Option<Timestamp>, StoreError> {
    m.map(|m| {
        Timestamp::from_unix_micros(m)
            .ok_or_else(|| StoreError::Database(format!("timestamp {m} is out of range")))
    })
    .transpose()
}

fn hashes(v: &[Sha256Hex]) -> Vec<String> {
    v.iter().map(ToString::to_string).collect()
}

fn parse_hashes(v: Vec<String>) -> Result<Vec<Sha256Hex>, StoreError> {
    v.iter()
        .map(|s| {
            s.parse()
                .map_err(|_| StoreError::Database(format!("{s:?} is not a SHA-256")))
        })
        .collect()
}

/// An `application` row, as read.
#[derive(sqlx::FromRow)]
struct AppRow {
    id: Uuid,
    name: String,
    custom_name: bool,
    vendor: Option<String>,
    version_min: Option<String>,
    version_max: Option<String>,
    source: String,
    confidence: i16,
    shared_component: bool,
    keys: Vec<String>,
    publishers: Vec<String>,
    install_locations: Vec<String>,
    product_codes: Vec<String>,
    pfns: Vec<String>,
    tags: Vec<String>,
    excluded: Vec<String>,
    category: Option<String>,
    first_seen: Option<i64>,
    last_active: Option<i64>,
    last_seen: Option<i64>,
    device_count: i32,
    user_count: i32,
}

#[derive(sqlx::FromRow)]
struct MemberRow {
    application_id: Uuid,
    sha256: Vec<u8>,
    role: String,
    confidence: i16,
    version: Option<String>,
    pinned: bool,
}

const SELECT_APPS: &str = "SELECT id, name, custom_name, vendor, version_min, version_max,
        source::text AS source, confidence, shared_component, keys, publishers,
        install_locations, product_codes, pfns, tags, excluded, category,
        (extract(epoch FROM first_seen) * 1000000)::bigint AS first_seen,
        (extract(epoch FROM last_active) * 1000000)::bigint AS last_active,
        (extract(epoch FROM last_seen) * 1000000)::bigint AS last_seen,
        device_count, user_count
    FROM palisade.application";

const SELECT_MEMBERS: &str = "SELECT application_id, sha256, role::text AS role, confidence,
        version, pinned
    FROM palisade.application_member";

fn confidence(c: i16) -> Result<u8, StoreError> {
    u8::try_from(c)
        .ok()
        .filter(|c| *c <= 100)
        .ok_or_else(|| StoreError::Database(format!("confidence {c} is out of range")))
}

fn read_app(r: AppRow, members: Vec<Member>) -> Result<Application, StoreError> {
    Ok(Application {
        id: uuid7(r.id)?,
        keys: r.keys,
        name: r.name,
        custom_name: r.custom_name,
        vendor: r.vendor,
        version_range: r.version_min.zip(r.version_max),
        members,
        publishers: r.publishers,
        install_locations: r.install_locations,
        product_codes: r.product_codes,
        pfns: r.pfns,
        source: Source::parse(&r.source)
            .ok_or_else(|| StoreError::Database(format!("unknown source {:?}", r.source)))?,
        confidence: confidence(r.confidence)?,
        shared_component: r.shared_component,
        first_seen: timestamp(r.first_seen)?,
        last_active: timestamp(r.last_active)?,
        last_seen: timestamp(r.last_seen)?,
        device_count: u32::try_from(r.device_count).unwrap_or(0),
        user_count: u32::try_from(r.user_count).unwrap_or(0),
        tags: r.tags,
        category: r.category,
        excluded: parse_hashes(r.excluded)?,
    })
}

fn read_member(r: MemberRow) -> Result<(Uuid, Member), StoreError> {
    let bytes: [u8; 32] = r
        .sha256
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Database("a member hash is not 32 bytes".to_owned()))?;
    Ok((
        r.application_id,
        Member {
            sha256: Sha256Hex::from_bytes(bytes),
            role: Role::parse(&r.role)
                .ok_or_else(|| StoreError::Database(format!("unknown role {:?}", r.role)))?,
            confidence: confidence(r.confidence)?,
            version: r.version,
            pinned: r.pinned,
        },
    ))
}

fn assemble(apps: Vec<AppRow>, members: Vec<MemberRow>) -> Result<Vec<Application>, StoreError> {
    let mut by: BTreeMap<Uuid, Vec<Member>> = BTreeMap::new();
    for m in members {
        let (app, m) = read_member(m)?;
        by.entry(app).or_default().push(m);
    }
    apps.into_iter()
        .map(|a| {
            let members = by.remove(&a.id).unwrap_or_default();
            read_app(a, members)
        })
        .collect()
}

impl ApplicationStore for PgApplications {
    async fn list(&self, tenant: TenantId) -> Result<Vec<Application>, StoreError> {
        {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let apps = Self::list_in(&mut tx, tenant, None).await?;
            tx.commit().await?;
            Ok(apps)
        }
    }

    async fn get(&self, tenant: TenantId, id: Uuid7) -> Result<Option<Application>, StoreError> {
        {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let apps: Vec<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_APPS} WHERE tenant_id = $1 AND id = $2"
            )))
            .bind(uuid(tenant.0))
            .bind(uuid(id))
            .fetch_all(tx.conn())
            .await?;
            let members: Vec<MemberRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_MEMBERS} WHERE tenant_id = $1 AND application_id = $2 ORDER BY role, sha256"
            )))
            .bind(uuid(tenant.0))
            .bind(uuid(id))
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            Ok(assemble(apps, members)?.into_iter().next())
        }
    }

    fn save(
        &self,
        tenant: TenantId,
        apps: &[Application],
        removed: &[Uuid7],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let apps = apps.to_vec();
        let removed: Vec<Uuid> = removed.iter().map(|id| uuid(*id)).collect();
        async move {
            let t = uuid(tenant.0);
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            // Members of every touched application go first, so a file can
            // move between two of them in one save.
            let touched: Vec<Uuid> = apps
                .iter()
                .map(|a| uuid(a.id))
                .chain(removed.iter().copied())
                .collect();
            sqlx::query(
                "DELETE FROM palisade.application_member
                 WHERE tenant_id = $1 AND application_id = ANY ($2)",
            )
            .bind(t)
            .bind(&touched)
            .execute(tx.conn())
            .await?;
            // A file of the save that is also saved twice, or that an
            // application outside the save holds, is a conflict. The unique
            // constraint is the backstop for a concurrent writer.
            let mut seen = BTreeSet::new();
            if let Some(m) = apps
                .iter()
                .flat_map(|a| &a.members)
                .find(|m| !seen.insert(m.sha256))
            {
                return Err(StoreError::Conflict(m.sha256));
            }
            let saving: Vec<Vec<u8>> = seen.iter().map(|s| s.as_bytes().to_vec()).collect();
            let held: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT sha256 FROM palisade.application_member
                 WHERE tenant_id = $1 AND sha256 = ANY ($2) AND application_id <> ALL ($3)
                 ORDER BY sha256 LIMIT 1",
            )
            .bind(t)
            .bind(&saving)
            .bind(&touched)
            .fetch_optional(tx.conn())
            .await?;
            if let Some(h) = held {
                let bytes: [u8; 32] = h.as_slice().try_into().map_err(|_| {
                    StoreError::Database("a member hash is not 32 bytes".to_owned())
                })?;
                return Err(StoreError::Conflict(Sha256Hex::from_bytes(bytes)));
            }
            sqlx::query("DELETE FROM palisade.application WHERE tenant_id = $1 AND id = ANY ($2)")
                .bind(t)
                .bind(&removed)
                .execute(tx.conn())
                .await?;
            for a in &apps {
                let (vmin, vmax) = a.version_range.clone().unzip();
                sqlx::query(
                    "INSERT INTO palisade.application (id, tenant_id, name, custom_name, vendor,
                        version_min, version_max, source, confidence, shared_component, keys,
                        publishers, install_locations, product_codes, pfns, tags, excluded,
                        category, first_seen, last_active, last_seen, device_count, user_count)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::palisade.application_source, $9, $10,
                        $11, $12, $13, $14, $15, $16, $17, $18,
                        'epoch'::timestamptz + $19 * interval '1 microsecond',
                        'epoch'::timestamptz + $20 * interval '1 microsecond',
                        'epoch'::timestamptz + $21 * interval '1 microsecond', $22, $23)
                     ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name,
                        custom_name = EXCLUDED.custom_name, vendor = EXCLUDED.vendor,
                        version_min = EXCLUDED.version_min, version_max = EXCLUDED.version_max,
                        source = EXCLUDED.source, confidence = EXCLUDED.confidence,
                        shared_component = EXCLUDED.shared_component, keys = EXCLUDED.keys,
                        publishers = EXCLUDED.publishers,
                        install_locations = EXCLUDED.install_locations,
                        product_codes = EXCLUDED.product_codes, pfns = EXCLUDED.pfns,
                        tags = EXCLUDED.tags, excluded = EXCLUDED.excluded,
                        category = EXCLUDED.category, first_seen = EXCLUDED.first_seen,
                        last_active = EXCLUDED.last_active, last_seen = EXCLUDED.last_seen,
                        device_count = EXCLUDED.device_count, user_count = EXCLUDED.user_count",
                )
                .bind(uuid(a.id))
                .bind(t)
                .bind(&a.name)
                .bind(a.custom_name)
                .bind(&a.vendor)
                .bind(vmin)
                .bind(vmax)
                .bind(a.source.as_str())
                .bind(i16::from(a.confidence))
                .bind(a.shared_component)
                .bind(&a.keys)
                .bind(&a.publishers)
                .bind(&a.install_locations)
                .bind(&a.product_codes)
                .bind(&a.pfns)
                .bind(&a.tags)
                .bind(hashes(&a.excluded))
                .bind(&a.category)
                .bind(micros(a.first_seen))
                .bind(micros(a.last_active))
                .bind(micros(a.last_seen))
                .bind(i32::try_from(a.device_count).unwrap_or(i32::MAX))
                .bind(i32::try_from(a.user_count).unwrap_or(i32::MAX))
                .execute(tx.conn())
                .await?;
                let n = a.members.len();
                let mut shas: Vec<Vec<u8>> = Vec::with_capacity(n);
                let mut roles: Vec<String> = Vec::with_capacity(n);
                let mut confs: Vec<i16> = Vec::with_capacity(n);
                let mut versions: Vec<Option<String>> = Vec::with_capacity(n);
                let mut pins: Vec<bool> = Vec::with_capacity(n);
                for m in &a.members {
                    shas.push(m.sha256.as_bytes().to_vec());
                    roles.push(m.role.as_str().to_owned());
                    confs.push(i16::from(m.confidence));
                    versions.push(m.version.clone());
                    pins.push(m.pinned);
                }
                let inserted = sqlx::query(
                    "INSERT INTO palisade.application_member
                        (tenant_id, application_id, sha256, role, confidence, version, pinned)
                     SELECT $1, $2, s, r::palisade.application_role, c, v, p
                     FROM unnest($3::bytea[], $4::text[], $5::int2[], $6::text[], $7::bool[])
                        AS m(s, r, c, v, p)",
                )
                .bind(t)
                .bind(uuid(a.id))
                .bind(&shas)
                .bind(&roles)
                .bind(&confs)
                .bind(&versions)
                .bind(&pins)
                .execute(tx.conn())
                .await;
                if let Err(e) = inserted {
                    let conflict = e.as_database_error().is_some_and(|d| {
                        d.code().as_deref() == Some("23505")
                            && d.constraint() == Some("application_member_one_app")
                    });
                    if conflict {
                        return Err(StoreError::Database(
                            "a file was placed in another application concurrently; retry"
                                .to_owned(),
                        ));
                    }
                    return Err(e.into());
                }
            }
            tx.commit().await?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
