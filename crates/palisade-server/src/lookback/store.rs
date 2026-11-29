//! Where readiness reports are kept (#71).
//!
//! A report is computed once ([`super::analyse`]) and then read many
//! times: by the console's simulated-deny view, by the readiness gate of
//! #69, and as an export. [`ReportStore`] keeps them per tenant:
//! [`MemoryReports`] for the development server and tests, and
//! [`PgReports`] in the `palisade.readiness_report` table (migration
//! `0003`), which has row-level security like every tenant table (ADR
//! 0016). Every call names the tenant, and the Postgres store sets it as
//! the transaction's scope, so a report of another tenant is never seen.
//! Reports are never updated: a new analysis is a new report.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use palisade_proto::events::{TenantId, Timestamp, Uuid7};
use serde::Serialize;
use sqlx::types::Uuid;

use crate::db::{Database, DbError, TenantScope};

/// The most reports one list returns.
pub const MAX_LIST: usize = 200;

/// A boxed future, so the store can be used as `dyn ReportStore`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A stored report.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct StoredReport {
    /// The report's ID.
    pub id: Uuid7,
    /// The group it was run for, if it was run for one.
    pub group: Option<Uuid7>,
    /// When it was stored, in seconds since the Unix epoch. The Postgres
    /// store records the database's own time, not this value.
    pub created_at: i64,
    /// The policy's ID and revision.
    pub policy: (String, u64),
    /// The window, in seconds: `[from, until)`.
    pub window: (i64, i64),
    /// Devices in scope.
    pub devices: u64,
    /// Ready devices.
    pub devices_ready: u64,
    /// Would-blocks.
    pub would_block: u64,
    /// The whole report, as [`super::Report`] serialises it.
    pub report: serde_json::Value,
}

impl StoredReport {
    /// A record of `report`, to store under `id`.
    ///
    /// # Errors
    ///
    /// A message if the report does not serialise.
    pub fn new(
        id: Uuid7,
        group: Option<Uuid7>,
        created_at: i64,
        report: &super::Report,
    ) -> Result<Self, String> {
        Ok(Self {
            id,
            group,
            created_at,
            policy: report.policy.clone(),
            window: report.window,
            devices: (report.devices.len() + report.devices_without_events.len()) as u64,
            devices_ready: report.devices_ready,
            would_block: report.totals.would_block,
            report: serde_json::to_value(report).map_err(|e| e.to_string())?,
        })
    }

    /// The record without the full report, for lists.
    #[must_use]
    pub fn summary(&self) -> Self {
        Self {
            report: serde_json::Value::Null,
            ..self.clone()
        }
    }
}

/// Readiness reports, per tenant. Implementations must make each call
/// atomic.
pub trait ReportStore: Send + Sync + std::fmt::Debug {
    /// Stores `report` for `tenant`.
    fn save<'a>(
        &'a self,
        tenant: TenantId,
        report: StoredReport,
    ) -> BoxFuture<'a, Result<(), DbError>>;

    /// The report with this ID, if `tenant` has it.
    fn get(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<StoredReport>, DbError>>;

    /// The newest reports of `tenant`, newest first, at most `limit` (and
    /// at most [`MAX_LIST`]), for `group` only if one is given. Lists hold
    /// summaries ([`StoredReport::summary`]).
    fn list(
        &self,
        tenant: TenantId,
        group: Option<Uuid7>,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<StoredReport>, DbError>>;
}

/// Reports in memory.
#[derive(Debug, Default)]
pub struct MemoryReports {
    reports: Mutex<BTreeMap<(TenantId, Uuid7), StoredReport>>,
}

impl MemoryReports {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, Uuid7), StoredReport>> {
        self.reports.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ReportStore for MemoryReports {
    fn save<'a>(
        &'a self,
        tenant: TenantId,
        report: StoredReport,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut reports = self.lock();
            if reports.contains_key(&(tenant, report.id)) {
                return Err(DbError(format!("report {} already exists", report.id)));
            }
            reports.insert((tenant, report.id), report);
            Ok(())
        })
    }

    fn get(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<StoredReport>, DbError>> {
        Box::pin(async move { Ok(self.lock().get(&(tenant, id)).cloned()) })
    }

    fn list(
        &self,
        tenant: TenantId,
        group: Option<Uuid7>,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<StoredReport>, DbError>> {
        Box::pin(async move {
            let reports = self.lock();
            let mut out: Vec<StoredReport> = reports
                .iter()
                .filter(|((t, _), r)| *t == tenant && (group.is_none() || r.group == group))
                .map(|(_, r)| r.summary())
                .collect();
            out.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| b.id.cmp(&a.id))
            });
            out.truncate(limit.min(MAX_LIST));
            Ok(out)
        })
    }
}

/// Reports in Postgres, in `palisade.readiness_report`.
#[derive(Debug, Clone)]
pub struct PgReports {
    db: Database,
}

impl PgReports {
    /// A store over `db`, which must be migrated to `0003` or later.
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

fn int(v: u64) -> Result<i64, DbError> {
    i64::try_from(v).map_err(|_| DbError(format!("{v} is too large to store")))
}

fn uint(v: i64) -> Result<u64, DbError> {
    u64::try_from(v).map_err(|_| DbError(format!("{v} in the database is negative")))
}

/// A row: id, group, created, policy, revision, from, until, devices,
/// ready, would-block, report.
type Row = (
    Uuid,
    Option<Uuid>,
    i64,
    Uuid,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    serde_json::Value,
);

fn from_row(r: Row) -> Result<StoredReport, DbError> {
    Ok(StoredReport {
        id: uuid7(r.0)?,
        group: r.1.map(uuid7).transpose()?,
        created_at: r.2,
        policy: (r.3.to_string(), uint(r.4)?),
        window: (r.5, r.6),
        devices: uint(r.7)?,
        devices_ready: uint(r.8)?,
        would_block: uint(r.9)?,
        report: r.10,
    })
}

impl ReportStore for PgReports {
    fn save<'a>(
        &'a self,
        tenant: TenantId,
        report: StoredReport,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let policy: Uuid = report
                .policy
                .0
                .parse()
                .map_err(|_| DbError("the report's policy ID is not a UUID".to_owned()))?;
            let mut tx = self.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
            sqlx::query(
                "INSERT INTO palisade.readiness_report
                   (id, tenant_id, group_id, policy_id, policy_revision, window_from, window_until,
                    devices, devices_ready, would_block, report)
                 VALUES ($1, $2, $3, $4, $5, to_timestamp($6), to_timestamp($7), $8, $9, $10, $11)",
            )
            .bind(uuid(report.id))
            .bind(uuid(tenant.0))
            .bind(report.group.map(uuid))
            .bind(policy)
            .bind(int(report.policy.1)?)
            .bind(report.window.0)
            .bind(report.window.1)
            .bind(int(report.devices)?)
            .bind(int(report.devices_ready)?)
            .bind(int(report.would_block)?)
            .bind(&report.report)
            .execute(tx.conn())
            .await?;
            tx.commit().await
        })
    }

    fn get(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> BoxFuture<'_, Result<Option<StoredReport>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
            let row: Option<Row> = sqlx::query_as(
                "SELECT id, group_id, extract(epoch FROM created_at)::bigint, policy_id, policy_revision,
                        extract(epoch FROM window_from)::bigint, extract(epoch FROM window_until)::bigint,
                        devices, devices_ready, would_block, report
                 FROM palisade.readiness_report WHERE id = $1",
            )
            .bind(uuid(id))
            .fetch_optional(tx.conn())
            .await?;
            tx.commit().await?;
            row.map(from_row).transpose()
        })
    }

    fn list(
        &self,
        tenant: TenantId,
        group: Option<Uuid7>,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<StoredReport>, DbError>> {
        Box::pin(async move {
            let limit = i64::try_from(limit.min(MAX_LIST)).unwrap_or(0);
            let mut tx = self.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT id, group_id, extract(epoch FROM created_at)::bigint, policy_id, policy_revision,
                        extract(epoch FROM window_from)::bigint, extract(epoch FROM window_until)::bigint,
                        devices, devices_ready, would_block, 'null'::jsonb
                 FROM palisade.readiness_report
                 WHERE $1::uuid IS NULL OR group_id = $1
                 ORDER BY created_at DESC, id DESC LIMIT $2",
            )
            .bind(group.map(uuid))
            .bind(limit)
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            rows.into_iter().map(from_row).collect()
        })
    }
}

/// When a report is stored, for [`StoredReport::created_at`].
#[must_use]
pub fn created_at(now: Timestamp) -> i64 {
    now.unix_micros().div_euclid(1_000_000)
}
