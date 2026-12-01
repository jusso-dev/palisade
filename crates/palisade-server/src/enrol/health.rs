//! The latest authenticated health summary and last detailed check-in per device.
use super::EnrolService;
use crate::{
    db::{Database, DbError, TenantScope},
    token::TokenStore,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use palisade_proto::{
    comms::{
        HealthSummary, ModeReport,
        health::{HealthDetail, privacy},
    },
    events::{HostId, TenantId, Timestamp},
};
use serde::Serialize;
use sqlx::types::{Json as DbJson, Uuid};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};

/// Requires an explicit grant to read every group's device health in the tenant.
pub const TENANT_READ: &str = "health:tenant_read";

/// The summary and detail have independent receipt times. A heartbeat may omit detail.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Snapshot {
    /// Server receipt of the latest check-in.
    pub received_at: Timestamp,
    /// Summary reported at that check-in.
    pub summary: HealthSummary,
    /// Mode from that same check-in, or unknown when the agent omitted it.
    pub mode: Option<ModeReport>,
    /// Server receipt of the most recent detailed report, if any.
    pub detail_at: Option<Timestamp>,
    /// Scrubbed detailed diagnostics, when the endpoint has supplied them.
    pub detail: Option<HealthDetail>,
}

enum Backend {
    Memory(Mutex<BTreeMap<(TenantId, HostId), Snapshot>>),
    Postgres(Database),
}

/// Tenant-scoped storage with one bounded row per authenticated device.
pub struct Store(Backend);

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Default for Store {
    fn default() -> Self {
        Self(Backend::Memory(Mutex::default()))
    }
}

impl Store {
    /// Uses the migrated runtime database and its tenant-scoped transactions.
    pub fn postgres(db: Database) -> Self {
        Self(Backend::Postgres(db))
    }

    /// Records an authenticated report. An older or repeated receipt cannot
    /// replace a newer summary or detail.
    ///
    /// # Errors
    /// Returns an error if scrubbing or persistence fails.
    pub async fn record(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
        summary: HealthSummary,
        detail: Option<&HealthDetail>,
    ) -> Result<(), DbError> {
        self.record_with_mode(tenant, device, now, summary, detail, None)
            .await
    }

    /// Records the mode alongside the summary from the same authenticated check-in.
    ///
    /// # Errors
    /// Returns an error if scrubbing or persistence fails.
    pub async fn record_with_mode(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
        summary: HealthSummary,
        detail: Option<&HealthDetail>,
        mode: Option<&ModeReport>,
    ) -> Result<(), DbError> {
        let detail = detail
            .map(|d| privacy::health_redactor().map(|r| privacy::redact_health_detail(r, d)))
            .transpose()
            .map_err(|_| DbError("health redaction unavailable".into()))?;
        let detail_at = detail.as_ref().map(|_| now);
        match &self.0 {
            Backend::Memory(rows) => {
                let mut rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
                let row = rows.entry((tenant, device)).or_insert_with(|| Snapshot {
                    received_at: now,
                    summary,
                    mode: mode.cloned(),
                    detail_at: None,
                    detail: None,
                });
                if row.received_at < now {
                    row.received_at = now;
                    row.summary = summary;
                    row.mode = mode.cloned();
                }
                if detail_at > row.detail_at {
                    row.detail_at = detail_at;
                    row.detail = detail;
                }
            }
            Backend::Postgres(db) => {
                let tenant = Uuid::from_bytes(*tenant.0.as_bytes());
                let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
                sqlx::query(
                    "INSERT INTO palisade.device_health AS stored
                        (tenant_id, device_id, received_us, summary, detail_us, detail, mode)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (tenant_id, device_id) DO UPDATE SET
                        received_us = GREATEST(stored.received_us, EXCLUDED.received_us),
                        summary = CASE WHEN EXCLUDED.received_us > stored.received_us
                            THEN EXCLUDED.summary ELSE stored.summary END,
                        mode = CASE WHEN EXCLUDED.received_us > stored.received_us
                            THEN EXCLUDED.mode ELSE stored.mode END,
                        detail_us = GREATEST(stored.detail_us, EXCLUDED.detail_us),
                        detail = CASE WHEN stored.detail_us IS NULL OR EXCLUDED.detail_us > stored.detail_us
                            THEN EXCLUDED.detail ELSE stored.detail END",
                )
                .bind(tenant)
                .bind(Uuid::from_bytes(*device.0.as_bytes()))
                .bind(now.unix_micros())
                .bind(DbJson(summary))
                .bind(detail_at.map(|t| t.unix_micros()))
                .bind(detail.map(DbJson))
                .bind(mode.map(DbJson))
                .execute(tx.conn())
                .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    /// Reads a device only in the authenticated tenant.
    ///
    /// # Errors
    /// Returns database or persisted data errors.
    pub async fn read(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Option<Snapshot>, DbError> {
        match &self.0 {
            Backend::Memory(rows) => Ok(rows
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(tenant, device))
                .cloned()),
            Backend::Postgres(db) => {
                let tenant = Uuid::from_bytes(*tenant.0.as_bytes());
                let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
                type Stored = (
                    i64,
                    DbJson<HealthSummary>,
                    Option<i64>,
                    Option<DbJson<HealthDetail>>,
                    Option<DbJson<ModeReport>>,
                );
                let row = sqlx::query_as::<_, Stored>(
                    "SELECT received_us, summary, detail_us, detail, mode FROM palisade.device_health
                     WHERE tenant_id=$1 AND device_id=$2",
                )
                .bind(tenant)
                .bind(Uuid::from_bytes(*device.0.as_bytes()))
                .fetch_optional(tx.conn())
                .await?;
                tx.commit().await?;
                let time = |v| {
                    Timestamp::from_unix_micros(v)
                        .ok_or_else(|| DbError("invalid health receipt timestamp".into()))
                };
                row.map(|(received, summary, at, detail, mode)| {
                    Ok(Snapshot {
                        received_at: time(received)?,
                        summary: summary.0,
                        mode: mode.map(|m| m.0),
                        detail_at: at.map(time).transpose()?,
                        detail: detail.map(|d| d.0),
                    })
                })
                .transpose()
            }
        }
    }
}

/// Mount only on the admin listener, with the installation's token store.
pub fn admin_routes(service: Arc<EnrolService>, tokens: Arc<dyn TokenStore>) -> Router {
    Router::new()
        .route("/api/v1/devices/{id}/health", get(read))
        .with_state((service, tokens))
}

type AdminState = (Arc<EnrolService>, Arc<dyn TokenStore>);

async fn read(
    State((service, tokens)): State<AdminState>,
    Path(id): Path<HostId>,
    headers: HeaderMap,
) -> Response {
    let Some(header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(caller) = tokens.verify_authorization_header(header, None, service.clock.now()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let tenant_read = caller.has_scope(TENANT_READ);
    if !tenant_read
        && !caller
            .scopes
            .iter()
            .any(|s| s.starts_with("health:group_read:"))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(device) = service.store.device(id).filter(|d| {
        !d.revoked
            && d.tenant == caller.tenant
            && (tenant_read || caller.has_scope(&format!("health:group_read:{}", d.group)))
    }) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match service.health().read(caller.tenant, device.device).await {
        Ok(Some(snapshot)) => {
            ([(header::CACHE_CONTROL, "no-store")], Json(snapshot)).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
