//! Where baselines, drift reports and their runs are kept (#77):
//! [`BaselineStore`], in memory for the development server and tests
//! ([`MemoryBaselines`]) and in Postgres ([`PgBaselines`], migration
//! `0008_baseline.sql`, tenant-scoped with row-level security, ADR 0016).
//! Every call names the tenant, and the Postgres store makes it the
//! transaction's scope.
//!
//! Baselines and runs are written once and never updated (the runtime
//! role has no `UPDATE` on them); a new capture is a new version. Report
//! definitions may be replaced and removed, and their runs go with them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use sqlx::types::Uuid;

use super::drift::{Definition, Run};
use super::{Baseline, BaselineSource, BaselineSummary, Entry, Filter};
use crate::db::{Database, DbError, TenantScope, TenantTx};
use crate::discovery::store::BoxFuture;

/// The most runs one list returns.
pub const MAX_RUNS: usize = 100;

/// Baselines, drift reports and runs, per tenant. Implementations make
/// each call atomic.
pub trait BaselineStore: Send + Sync + std::fmt::Debug {
    /// Stores a baseline and the reports made for it together: all of them
    /// or nothing. `Ok(false)`, with nothing written, when the name and
    /// version are already taken (another capture got there first: take
    /// the next version and retry). An ID already stored is an error.
    fn save_capture<'a>(
        &'a self,
        tenant: TenantId,
        b: &'a Baseline,
        reports: &'a [Definition],
    ) -> BoxFuture<'a, Result<bool, DbError>>;

    /// Stores a baseline on its own. An ID, or a name and version, already
    /// stored is refused.
    fn save<'a>(&'a self, tenant: TenantId, b: &'a Baseline) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            if self.save_capture(tenant, b, &[]).await? {
                Ok(())
            } else {
                Err(DbError(format!(
                    "baseline {} v{} already exists",
                    b.name, b.version
                )))
            }
        })
    }

    /// One baseline, entries and all.
    fn get(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Baseline>, DbError>>;

    /// Every baseline, without entries, by name then newest version first.
    fn list(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<BaselineSummary>, DbError>>;

    /// The newest version stored under `name`, or 0.
    fn latest_version<'a>(
        &'a self,
        tenant: TenantId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<u32, DbError>>;

    /// Stores or replaces a report definition.
    fn save_report<'a>(
        &'a self,
        tenant: TenantId,
        d: &'a Definition,
    ) -> BoxFuture<'a, Result<(), DbError>>;

    /// One report definition.
    fn report(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<Definition>, DbError>>;

    /// Every report definition, by name.
    fn reports(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<Definition>, DbError>>;

    /// Removes a report and its runs. Returns whether it existed.
    fn remove_report(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<bool, DbError>>;

    /// Stores a run of a stored report.
    fn save_run<'a>(&'a self, tenant: TenantId, run: &'a Run)
    -> BoxFuture<'a, Result<(), DbError>>;

    /// A report's runs, newest first, at most `limit` (and [`MAX_RUNS`]).
    fn runs(
        &self,
        tenant: TenantId,
        report: Uuid7,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<Run>, DbError>>;

    /// When each report last ran.
    fn last_runs(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<BTreeMap<Uuid7, Timestamp>, DbError>>;
}

#[derive(Debug, Default)]
struct State {
    baselines: BTreeMap<(TenantId, Uuid7), Baseline>,
    reports: BTreeMap<(TenantId, Uuid7), Definition>,
    runs: BTreeMap<(TenantId, Uuid7), Run>,
}

/// Everything in memory. Lost on restart.
#[derive(Debug, Default)]
pub struct MemoryBaselines(Mutex<State>);

impl MemoryBaselines {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn sort_summaries(v: &mut [BaselineSummary]) {
    v.sort_by(|a, b| a.name.cmp(&b.name).then(b.version.cmp(&a.version)));
}

/// A report ID another tenant holds: like the Postgres primary key, IDs
/// are unique across tenants.
fn foreign_report(s: &State, tenant: TenantId, id: Uuid7) -> Result<(), DbError> {
    if s.reports.keys().any(|(t, r)| *r == id && *t != tenant) {
        return Err(DbError(format!("report {id} belongs to another tenant")));
    }
    Ok(())
}

impl BaselineStore for MemoryBaselines {
    fn save_capture<'a>(
        &'a self,
        tenant: TenantId,
        b: &'a Baseline,
        reports: &'a [Definition],
    ) -> BoxFuture<'a, Result<bool, DbError>> {
        Box::pin(async move {
            let mut s = self.lock();
            // Everything is checked before anything is written.
            if s.baselines.keys().any(|(_, id)| *id == b.id) {
                return Err(DbError(format!("baseline {} already exists", b.id)));
            }
            for d in reports {
                foreign_report(&s, tenant, d.id)?;
            }
            let taken = s
                .baselines
                .iter()
                .any(|((t, _), x)| *t == tenant && x.name == b.name && x.version == b.version);
            if taken {
                return Ok(false);
            }
            s.baselines.insert((tenant, b.id), b.clone());
            for d in reports {
                s.reports.insert((tenant, d.id), d.clone());
            }
            Ok(true)
        })
    }

    fn get(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Baseline>, DbError>> {
        Box::pin(async move { Ok(self.lock().baselines.get(&(tenant, id)).cloned()) })
    }

    fn list(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<BaselineSummary>, DbError>> {
        Box::pin(async move {
            let mut v: Vec<BaselineSummary> = self
                .lock()
                .baselines
                .iter()
                .filter(|((t, _), _)| *t == tenant)
                .map(|(_, b)| b.summary())
                .collect();
            sort_summaries(&mut v);
            Ok(v)
        })
    }

    fn latest_version<'a>(
        &'a self,
        tenant: TenantId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<u32, DbError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .baselines
                .iter()
                .filter(|((t, _), b)| *t == tenant && b.name == name)
                .map(|(_, b)| b.version)
                .max()
                .unwrap_or(0))
        })
    }

    fn save_report<'a>(
        &'a self,
        tenant: TenantId,
        d: &'a Definition,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut s = self.lock();
            foreign_report(&s, tenant, d.id)?;
            s.reports.insert((tenant, d.id), d.clone());
            Ok(())
        })
    }

    fn report(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<Definition>, DbError>> {
        Box::pin(async move { Ok(self.lock().reports.get(&(tenant, id)).cloned()) })
    }

    fn reports(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<Definition>, DbError>> {
        Box::pin(async move {
            let mut v: Vec<Definition> = self
                .lock()
                .reports
                .iter()
                .filter(|((t, _), _)| *t == tenant)
                .map(|(_, d)| d.clone())
                .collect();
            v.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
            Ok(v)
        })
    }

    fn remove_report(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<bool, DbError>> {
        Box::pin(async move {
            let mut s = self.lock();
            let had = s.reports.remove(&(tenant, id)).is_some();
            s.runs.retain(|(t, _), r| !(*t == tenant && r.report == id));
            Ok(had)
        })
    }

    fn save_run<'a>(
        &'a self,
        tenant: TenantId,
        run: &'a Run,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut s = self.lock();
            if !s.reports.contains_key(&(tenant, run.report)) {
                return Err(DbError(format!("report {} does not exist", run.report)));
            }
            if s.runs.contains_key(&(tenant, run.id)) {
                return Err(DbError(format!("run {} already exists", run.id)));
            }
            s.runs.insert((tenant, run.id), run.clone());
            Ok(())
        })
    }

    fn runs(
        &self,
        tenant: TenantId,
        report: Uuid7,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<Run>, DbError>> {
        Box::pin(async move {
            let s = self.lock();
            // Chosen by time and ID first; only those are copied.
            let mut v: Vec<&Run> = s
                .runs
                .iter()
                .filter(|((t, _), r)| *t == tenant && r.report == report)
                .map(|(_, r)| r)
                .collect();
            v.sort_unstable_by(|a, b| b.at.cmp(&a.at).then(b.id.cmp(&a.id)));
            v.truncate(limit.min(MAX_RUNS));
            Ok(v.into_iter().cloned().collect())
        })
    }

    fn last_runs(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<BTreeMap<Uuid7, Timestamp>, DbError>> {
        Box::pin(async move {
            let mut m: BTreeMap<Uuid7, Timestamp> = BTreeMap::new();
            for ((t, _), r) in &self.lock().runs {
                if *t == tenant {
                    let e = m.entry(r.report).or_insert(r.at);
                    *e = (*e).max(r.at);
                }
            }
            Ok(m)
        })
    }
}

/// Everything in Postgres.
#[derive(Debug, Clone)]
pub struct PgBaselines {
    db: Database,
}

impl PgBaselines {
    /// A store over `db`, which must be migrated to `0008` or later.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }
}

pub(super) fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

pub(super) fn uuid7(id: Uuid) -> Result<Uuid7, DbError> {
    Uuid7::from_bytes(*id.as_bytes())
        .ok_or_else(|| DbError(format!("{id} in the database is not a UUIDv7")))
}

fn scope(tenant: TenantId) -> TenantScope {
    TenantScope::one(uuid(tenant.0))
}

pub(super) fn time(micros: i64) -> Result<Timestamp, DbError> {
    Timestamp::from_unix_micros(micros)
        .ok_or_else(|| DbError(format!("timestamp {micros} is out of range")))
}

fn json<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, DbError> {
    serde_json::to_value(v).map_err(|e| DbError(e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, DbError> {
    serde_json::from_value(v)
        .map_err(|e| DbError(format!("a stored baseline row does not read: {e}")))
}

fn version(v: i32) -> Result<u32, DbError> {
    u32::try_from(v).map_err(|_| DbError(format!("version {v} in the database is negative")))
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    version: i32,
    description: Option<String>,
    source: String,
    source_ref: String,
    os: Option<String>,
    os_build: Option<String>,
    arch: Option<String>,
    tags: Vec<String>,
    created_at: i64,
    created_by: String,
    digest: Vec<u8>,
    confidence: i16,
    partial: bool,
    filter: serde_json::Value,
    entry_count: i64,
}

const SELECT: &str =
    "SELECT id, name, version, description, source::text AS source, source_ref, os, os_build,
        arch, tags, (extract(epoch FROM created_at) * 1000000)::bigint AS created_at,
        created_by, digest, confidence, partial, filter, entry_count
    FROM palisade.baseline";

fn summary(r: Row) -> Result<(BaselineSummary, Filter), DbError> {
    let digest: [u8; 32] = r
        .digest
        .as_slice()
        .try_into()
        .map_err(|_| DbError("a baseline digest is not 32 bytes".to_owned()))?;
    Ok((
        BaselineSummary {
            id: uuid7(r.id)?,
            name: r.name,
            version: version(r.version)?,
            description: r.description,
            source: BaselineSource::parse(&r.source)
                .ok_or_else(|| DbError(format!("unknown baseline source {:?}", r.source)))?,
            source_ref: r.source_ref,
            os: r.os,
            os_build: r.os_build,
            arch: r.arch,
            tags: r.tags,
            created_at: time(r.created_at)?,
            created_by: r.created_by,
            digest: Sha256Hex::from_bytes(digest),
            confidence: u8::try_from(r.confidence)
                .map_err(|_| DbError("a baseline confidence is out of range".to_owned()))?,
            partial: r.partial,
            entries: u64::try_from(r.entry_count)
                .map_err(|_| DbError("a baseline entry count is negative".to_owned()))?,
        },
        from_json(r.filter)?,
    ))
}

/// Stores or replaces a report definition, in `conn`'s transaction.
async fn put_report(
    conn: &mut sqlx::PgConnection,
    tenant: TenantId,
    d: &Definition,
) -> Result<(), DbError> {
    let written = sqlx::query(
        "INSERT INTO palisade.drift_report (id, tenant_id, name, definition)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name,
            definition = EXCLUDED.definition
         WHERE drift_report.tenant_id = EXCLUDED.tenant_id AND NOT drift_report.assignment_managed",
    )
    .bind(uuid(d.id))
    .bind(uuid(tenant.0))
    .bind(&d.name)
    .bind(json(d)?)
    .execute(conn)
    .await?;
    if written.rows_affected() == 0 {
        return Err(DbError(
            "assignment-managed report cannot be replaced here".into(),
        ));
    }
    Ok(())
}

impl BaselineStore for PgBaselines {
    fn save_capture<'a>(
        &'a self,
        tenant: TenantId,
        b: &'a Baseline,
        reports: &'a [Definition],
    ) -> BoxFuture<'a, Result<bool, DbError>> {
        Box::pin(async move {
            let t = uuid(tenant.0);
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            // A taken name and version inserts nothing; any other conflict
            // (the ID) is an error.
            let inserted = sqlx::query(
                "INSERT INTO palisade.baseline (id, tenant_id, name, version, description, source,
                    source_ref, os, os_build, arch, tags, created_at, created_by, digest,
                    confidence, partial, filter, entry_count)
                 VALUES ($1, $2, $3, $4, $5, $6::palisade.baseline_source, $7, $8, $9, $10, $11,
                    'epoch'::timestamptz + $12 * interval '1 microsecond', $13, $14, $15, $16,
                    $17, $18)
                 ON CONFLICT ON CONSTRAINT baseline_tenant_name_version_key DO NOTHING",
            )
            .bind(uuid(b.id))
            .bind(t)
            .bind(&b.name)
            .bind(i32::try_from(b.version).map_err(|_| DbError("version too large".to_owned()))?)
            .bind(&b.description)
            .bind(b.source.as_str())
            .bind(&b.source_ref)
            .bind(&b.os)
            .bind(&b.os_build)
            .bind(&b.arch)
            .bind(&b.tags)
            .bind(b.created_at.unix_micros())
            .bind(&b.created_by)
            .bind(b.digest.as_bytes().to_vec())
            .bind(i16::from(b.confidence))
            .bind(b.partial)
            .bind(json(&b.filter)?)
            .bind(
                i64::try_from(b.entries.len())
                    .map_err(|_| DbError("too many entries".to_owned()))?,
            )
            .execute(tx.conn())
            .await?
            .rows_affected();
            if inserted == 0 {
                tx.rollback().await?;
                return Ok(false);
            }
            for (n, batch) in b.entries.chunks(1000).enumerate() {
                let mut ords: Vec<i32> = Vec::with_capacity(batch.len());
                let mut shas: Vec<Vec<u8>> = Vec::with_capacity(batch.len());
                let mut paths: Vec<Option<String>> = Vec::with_capacity(batch.len());
                let mut entries: Vec<serde_json::Value> = Vec::with_capacity(batch.len());
                for (i, e) in batch.iter().enumerate() {
                    let ord = n
                        .checked_mul(1000)
                        .and_then(|o| o.checked_add(i))
                        .and_then(|o| i32::try_from(o).ok())
                        .ok_or_else(|| DbError("too many entries".to_owned()))?;
                    ords.push(ord);
                    shas.push(e.sha256.as_bytes().to_vec());
                    paths.push(e.path.clone());
                    entries.push(json(e)?);
                }
                sqlx::query(
                    "INSERT INTO palisade.baseline_entry (tenant_id, baseline_id, ordinal, sha256,
                        path, entry)
                     SELECT $1, $2, o, s, p, e
                     FROM unnest($3::int4[], $4::bytea[], $5::text[], $6::jsonb[]) AS x(o, s, p, e)",
                )
                .bind(t)
                .bind(uuid(b.id))
                .bind(&ords)
                .bind(&shas)
                .bind(&paths)
                .bind(&entries)
                .execute(tx.conn())
                .await?;
            }
            for d in reports {
                put_report(tx.conn(), tenant, d).await?;
            }
            tx.commit().await?;
            Ok(true)
        })
    }

    fn get(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<Option<Baseline>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let result = get_in(tx.conn(), id).await?;
            tx.commit().await?;
            Ok(result)
        })
    }

    fn list(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<BaselineSummary>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT} ORDER BY name, version DESC"
            )))
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            let mut v = rows
                .into_iter()
                .map(|r| summary(r).map(|(s, _)| s))
                .collect::<Result<Vec<_>, _>>()?;
            // Postgres collation may order names differently; keep one order.
            sort_summaries(&mut v);
            Ok(v)
        })
    }

    fn latest_version<'a>(
        &'a self,
        tenant: TenantId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<u32, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let v: Option<i32> =
                sqlx::query_scalar("SELECT max(version) FROM palisade.baseline WHERE name = $1")
                    .bind(name)
                    .fetch_one(tx.conn())
                    .await?;
            tx.commit().await?;
            v.map_or(Ok(0), version)
        })
    }

    fn save_report<'a>(
        &'a self,
        tenant: TenantId,
        d: &'a Definition,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            put_report(tx.conn(), tenant, d).await?;
            tx.commit().await
        })
    }

    fn report(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<Definition>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let v: Option<serde_json::Value> =
                sqlx::query_scalar("SELECT definition FROM palisade.drift_report WHERE id = $1 AND NOT assignment_managed")
                    .bind(uuid(id))
                    .fetch_optional(tx.conn())
                    .await?;
            tx.commit().await?;
            v.map(from_json).transpose()
        })
    }

    fn reports(&self, tenant: TenantId) -> BoxFuture<'_, Result<Vec<Definition>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let v: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT definition FROM palisade.drift_report WHERE NOT assignment_managed",
            )
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            let mut v: Vec<Definition> = v.into_iter().map(from_json).collect::<Result<_, _>>()?;
            v.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
            Ok(v)
        })
    }

    fn remove_report(&self, tenant: TenantId, id: Uuid7) -> BoxFuture<'_, Result<bool, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let n = sqlx::query(
                "DELETE FROM palisade.drift_report WHERE id = $1 AND NOT assignment_managed",
            )
            .bind(uuid(id))
            .execute(tx.conn())
            .await?
            .rows_affected();
            tx.commit().await?;
            Ok(n > 0)
        })
    }

    fn save_run<'a>(
        &'a self,
        tenant: TenantId,
        run: &'a Run,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            save_run_in(tx.conn(), tenant, run, false).await?;
            tx.commit().await
        })
    }

    fn runs(
        &self,
        tenant: TenantId,
        report: Uuid7,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<Run>, DbError>> {
        Box::pin(async move {
            let limit = i64::try_from(limit.min(MAX_RUNS)).unwrap_or(0);
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let v: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT r.run FROM palisade.drift_run r JOIN palisade.drift_report d
                    ON (d.tenant_id,d.id)=(r.tenant_id,r.report_id)
                 WHERE r.report_id=$1 AND NOT d.assignment_managed ORDER BY r.ran_at DESC,r.id DESC LIMIT $2",
            )
            .bind(uuid(report))
            .bind(limit)
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            v.into_iter().map(from_json).collect()
        })
    }

    fn last_runs(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<BTreeMap<Uuid7, Timestamp>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let rows: Vec<(Uuid, i64)> = sqlx::query_as(
                "SELECT report_id, (extract(epoch FROM max(ran_at)) * 1000000)::bigint
                 FROM palisade.drift_run r JOIN palisade.drift_report d
                   ON (d.tenant_id,d.id)=(r.tenant_id,r.report_id)
                 WHERE NOT d.assignment_managed GROUP BY report_id",
            )
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            rows.into_iter()
                .map(|(r, t)| Ok((uuid7(r)?, time(t)?)))
                .collect()
        })
    }
}

/// Read the group's pinned reference on the same snapshot as review evidence.
/// The immutable capture must pass the normal entry-count and digest checks.
pub(crate) async fn review_reference_in(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
) -> Result<Option<(Uuid7, BTreeSet<Sha256Hex>)>, DbError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT a.baseline_id FROM palisade.group_baseline a
         JOIN palisade.baseline b ON (b.tenant_id,b.id)=(a.tenant_id,a.baseline_id)
         WHERE a.tenant_id=$1 AND a.group_id=$2 AND a.mode='reference_only'
           AND NOT b.partial AND b.source IN ('device_snapshot','template_image')
           AND NOT EXISTS (SELECT FROM palisade.device d WHERE d.tenant_id=a.tenant_id
               AND d.group_id=a.group_id AND NOT d.revoked AND d.arch <> a.target_arch)",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .fetch_optional(tx.conn())
    .await?;
    let Some(id) = id else {
        return Ok(None);
    };
    let id = uuid7(id)?;
    let capture = get_in(tx.conn(), id)
        .await?
        .ok_or_else(|| DbError("assigned reference disappeared".into()))?;
    Ok(capture.known_good_hashes().map(|hashes| (id, hashes)))
}

pub(super) async fn get_in(
    conn: &mut sqlx::PgConnection,
    id: Uuid7,
) -> Result<Option<Baseline>, DbError> {
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE id = $1")))
        .bind(uuid(id))
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let entries: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT entry FROM palisade.baseline_entry WHERE baseline_id = $1 ORDER BY ordinal",
    )
    .bind(uuid(id))
    .fetch_all(&mut *conn)
    .await?;
    let (s, filter) = summary(row)?;
    let entries: Vec<Entry> = entries
        .into_iter()
        .map(from_json)
        .collect::<Result<_, _>>()?;
    // Written once: the entries must be the ones the header counted
    // and digested.
    if entries.len() as u64 != s.entries || super::digest(&entries) != s.digest {
        return Err(DbError(format!(
            "baseline {} does not match its recorded entry count and digest",
            s.id
        )));
    }
    Ok(Some(Baseline {
        id: s.id,
        name: s.name,
        version: s.version,
        description: s.description,
        source: s.source,
        source_ref: s.source_ref,
        os: s.os,
        os_build: s.os_build,
        arch: s.arch,
        tags: s.tags,
        created_at: s.created_at,
        created_by: s.created_by,
        digest: s.digest,
        confidence: s.confidence,
        partial: s.partial,
        filter,
        entries,
    }))
}

pub(super) async fn save_run_in(
    conn: &mut sqlx::PgConnection,
    tenant: TenantId,
    run: &Run,
    assignment_managed: bool,
) -> Result<(), DbError> {
    let written = sqlx::query(
        "INSERT INTO palisade.drift_run (id, tenant_id, report_id, ran_at, alerts, run)
         SELECT $1, tenant_id, id, 'epoch'::timestamptz + $4 * interval '1 microsecond', $5, $6
         FROM palisade.drift_report WHERE tenant_id=$2 AND id=$3 AND assignment_managed=$7",
    )
    .bind(uuid(run.id))
    .bind(uuid(tenant.0))
    .bind(uuid(run.report))
    .bind(run.at.unix_micros())
    .bind(i32::try_from(run.alerts.len()).unwrap_or(i32::MAX))
    .bind(json(run)?)
    .bind(assignment_managed)
    .execute(conn)
    .await?;
    if written.rows_affected() == 0 {
        return Err(DbError("no matching drift report".into()));
    }
    Ok(())
}
