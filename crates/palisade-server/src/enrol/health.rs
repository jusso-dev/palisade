//! The latest authenticated health summary and last detailed check-in per device.
use super::EnrolService;
use crate::{
    db::{Database, DbError, TenantScope},
    token::{TokenStore, VerifiedToken},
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
        health::{HealthDelta, HealthDetail, privacy},
    },
    events::{HostId, TenantId, Timestamp, Uuid7},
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
pub struct Store {
    backend: Backend,
    /// Last applied monotonic health version per `(tenant, device)` for
    /// delta-only check-in updates (#67).
    versions: Mutex<BTreeMap<(TenantId, HostId), u64>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Default for Store {
    fn default() -> Self {
        Self {
            backend: Backend::Memory(Mutex::default()),
            versions: Mutex::default(),
        }
    }
}

impl Store {
    /// Uses the migrated runtime database and its tenant-scoped transactions.
    pub fn postgres(db: Database) -> Self {
        Self {
            backend: Backend::Postgres(db),
            versions: Mutex::default(),
        }
    }

    /// Records a check-in health payload: either a full [`HealthDetail`], a
    /// compact [`HealthDelta`], or coarse summary only (#67).
    ///
    /// Returns `Ok(true)` when the server needs a full resync on the next
    /// check-in (for example, a delta arrived with no prior baseline or a
    /// version mismatch).
    ///
    /// # Errors
    ///
    /// Returns an error if scrubbing or persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_checkin(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
        summary: HealthSummary,
        detail: Option<&HealthDetail>,
        health_version: Option<u64>,
        delta: Option<&HealthDelta>,
        mode: Option<&ModeReport>,
    ) -> Result<bool, DbError> {
        if let Some(full) = detail {
            self.record_with_mode(tenant, device, now, summary, Some(full), mode)
                .await?;
            let ver = health_version.unwrap_or(1);
            self.versions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((tenant, device), ver);
            return Ok(false);
        }
        if let Some(delta) = delta {
            let redactor = privacy::health_redactor()
                .map_err(|_| DbError("health redaction unavailable".into()))?;
            let scrubbed_delta = privacy::redact_health_delta(redactor, delta);
            let current_ver = self
                .versions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(tenant, device))
                .copied();
            let existing = self.read(tenant, device).await?;
            if let (Some(ver), Some(Some(prev_detail))) =
                (current_ver, existing.map(|snap| snap.detail))
                && let Ok(updated) = prev_detail.apply_delta(&scrubbed_delta, ver)
            {
                self.record_with_mode(tenant, device, now, summary, Some(&updated), mode)
                    .await?;
                self.versions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert((tenant, device), scrubbed_delta.version);
                return Ok(false);
            }
            // No matching baseline or version mismatch: record coarse summary and ask for resync.
            self.record_with_mode(tenant, device, now, summary, None, mode)
                .await?;
            return Ok(true);
        }
        self.record_with_mode(tenant, device, now, summary, None, mode)
            .await?;
        Ok(false)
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
        match &self.backend {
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
                let mut aggregate = mode.cloned();
                let defaults = aggregate.as_mut().and_then(|m| m.class_defaults.take());
                let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
                sqlx::query(
                    "INSERT INTO palisade.device_health AS stored
                        (tenant_id, device_id, received_us, summary, detail_us, detail, mode, class_defaults, class_received_us)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $8 IS NULL THEN NULL ELSE $3 END)
                     ON CONFLICT (tenant_id, device_id) DO UPDATE SET
                        received_us = GREATEST(stored.received_us, EXCLUDED.received_us),
                        summary = CASE WHEN EXCLUDED.received_us > stored.received_us
                            THEN EXCLUDED.summary ELSE stored.summary END,
                        mode = CASE WHEN EXCLUDED.received_us > stored.received_us
                            THEN EXCLUDED.mode ELSE stored.mode END,
                        class_defaults = CASE WHEN EXCLUDED.received_us > stored.received_us
                            THEN EXCLUDED.class_defaults ELSE stored.class_defaults END,
                        class_received_us = CASE WHEN EXCLUDED.received_us > stored.received_us
                            THEN EXCLUDED.class_received_us ELSE stored.class_received_us END,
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
                .bind(aggregate.map(DbJson))
                .bind(defaults.map(DbJson))
                .execute(tx.conn())
                .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    /// Fetch only mode observations for the list's authorised devices.
    pub(super) async fn reported_modes(
        &self,
        tenant: TenantId,
        devices: &[HostId],
    ) -> Result<BTreeMap<HostId, (Timestamp, ModeReport)>, DbError> {
        if devices.is_empty() {
            return Ok(BTreeMap::new());
        }
        match &self.backend {
            Backend::Memory(rows) => {
                let rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
                Ok(devices
                    .iter()
                    .filter_map(|id| {
                        let snapshot = rows.get(&(tenant, *id))?;
                        Some((*id, (snapshot.received_at, snapshot.mode.clone()?)))
                    })
                    .collect())
            }
            Backend::Postgres(db) => {
                let tenant = Uuid::from_bytes(*tenant.0.as_bytes());
                let ids: Vec<_> = devices
                    .iter()
                    .map(|id| Uuid::from_bytes(*id.0.as_bytes()))
                    .collect();
                let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
                let rows: Vec<(Uuid, i64, DbJson<ModeReport>)> = sqlx::query_as(
                    "SELECT device_id, received_us, CASE WHEN received_us = class_received_us
                         THEN mode || jsonb_build_object('class_defaults', class_defaults) ELSE mode END
                     FROM palisade.device_health
                     WHERE tenant_id=$1 AND device_id=ANY($2) AND mode IS NOT NULL",
                )
                .bind(tenant)
                .bind(ids)
                .fetch_all(tx.conn())
                .await?;
                tx.commit().await?;
                rows.into_iter()
                    .map(|(id, at, mode)| {
                        let device = Uuid7::from_bytes(*id.as_bytes())
                            .ok_or_else(|| DbError("invalid device health UUID".into()))?;
                        let at = Timestamp::from_unix_micros(at)
                            .ok_or_else(|| DbError("invalid health receipt timestamp".into()))?;
                        Ok((HostId(device), (at, mode.0)))
                    })
                    .collect()
            }
        }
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
        match &self.backend {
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
                    "SELECT received_us, summary, detail_us, detail, CASE WHEN received_us = class_received_us
                         THEN mode || jsonb_build_object('class_defaults', class_defaults) ELSE mode END
                     FROM palisade.device_health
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

pub(super) fn can_read(caller: &VerifiedToken, group: Uuid7) -> bool {
    caller.has_scope(TENANT_READ) || caller.has_scope(&format!("health:group_read:{group}"))
}

pub(super) fn mode_stale(
    report: &ModeReport,
    received_at: Timestamp,
    now: Timestamp,
    last_seen: Option<Timestamp>,
    marked_stale: bool,
    interval: u32,
) -> bool {
    let age = now.unix_micros().saturating_sub(received_at.unix_micros());
    let horizon = i64::from(interval)
        * i64::from(palisade_policy::model::mode::limits::DISCONNECTED_AFTER_POLLS)
        * 1_000_000;
    age < 0
        || age >= horizon
        || Some(received_at) != last_seen
        || marked_stale
        || report.until.is_some_and(|until| until <= now)
        || report
            .class_defaults
            .as_ref()
            .and_then(|c| c.next_change_at)
            .is_some_and(|at| at <= now)
}

#[derive(Serialize)]
struct HealthView {
    #[serde(flatten)]
    snapshot: Snapshot,
    mode_stale: Option<bool>,
}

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
    let permitted = |d: &super::store::DeviceRecord| {
        !d.revoked && d.tenant == caller.tenant && can_read(&caller, d.group)
    };
    let Some(mut device) =
        store_result!(service.scoped_device(caller.tenant, id).await).filter(permitted)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match service.health().read(caller.tenant, device.device).await {
        Ok(Some(snapshot)) => {
            // A check-in newer than the authorization lookup can belong to a new group.
            if Some(snapshot.received_at) > device.last_seen {
                let Some(current) =
                    store_result!(service.scoped_device(caller.tenant, id).await).filter(permitted)
                else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                device = current;
            }
            let mode_stale = snapshot.mode.as_ref().map(|mode| {
                mode_stale(
                    mode,
                    snapshot.received_at,
                    service.clock.now(),
                    device.last_seen,
                    device.stale_at.is_some(),
                    service.settings.checkin_interval_s,
                )
            });
            (
                [(header::CACHE_CONTROL, "no-store")],
                Json(HealthView {
                    snapshot,
                    mode_stale,
                }),
            )
                .into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::str::FromStr;

    use palisade_proto::comms::health::{
        AgentStatus, CheckStatus, HealthDetail, ProtectionStatus, SubsystemHealth,
    };
    use palisade_proto::events::{BoundedVec, Text, Uuid7};

    use super::*;

    fn tenant() -> TenantId {
        TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap())
    }

    fn device() -> HostId {
        HostId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000bb").unwrap())
    }

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
    }

    fn base_detail() -> HealthDetail {
        HealthDetail {
            native_policies: None,
            state: AgentStatus::Running,
            protection: ProtectionStatus::Protected,
            degraded_reasons: BoundedVec::default(),
            subsystems: BoundedVec::new(vec![SubsystemHealth {
                name: Text::new("etw").unwrap(),
                status: CheckStatus::Ok,
                message: None,
                restarts: 0,
            }])
            .unwrap(),
            selftest: None,
        }
    }

    #[tokio::test]
    async fn delta_checkin_applies_and_version_mismatch_requests_resync() {
        let store = Store::default();
        let v1 = base_detail();

        // Full check-in establishes baseline v1.
        let resync = store
            .record_checkin(
                tenant(),
                device(),
                ts(100),
                HealthSummary::Healthy,
                Some(&v1),
                Some(1),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(!resync);

        // Delta from v1 -> v2 transitions state to Degraded without sending a full report.
        let mut v2 = v1.clone();
        v2.state = AgentStatus::Degraded;
        v2.degraded_reasons =
            BoundedVec::new(vec![Text::new("ETW session lost").unwrap()]).unwrap();
        let delta = v1.diff(&v2, 1);
        let resync = store
            .record_checkin(
                tenant(),
                device(),
                ts(160),
                HealthSummary::Degraded,
                None,
                Some(2),
                Some(&delta),
                None,
            )
            .await
            .unwrap();
        assert!(!resync);

        let snap = store.read(tenant(), device()).await.unwrap().unwrap();
        assert_eq!(snap.summary, HealthSummary::Degraded);
        assert_eq!(snap.detail.as_ref().unwrap(), &v2);

        // Out-of-sync delta (wrong base version 99) triggers resync_health = true.
        let bad_delta = v2.diff(&v1, 99);
        let resync = store
            .record_checkin(
                tenant(),
                device(),
                ts(220),
                HealthSummary::Healthy,
                None,
                Some(100),
                Some(&bad_delta),
                None,
            )
            .await
            .unwrap();
        assert!(resync);
        // Stored detail stays at last consistent v2 until resync arrives.
        let snap = store.read(tenant(), device()).await.unwrap().unwrap();
        assert_eq!(snap.detail.as_ref().unwrap(), &v2);

        // Full resync restores v1 at version 101 cleanly.
        let resync = store
            .record_checkin(
                tenant(),
                device(),
                ts(230),
                HealthSummary::Healthy,
                Some(&v1),
                Some(101),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(!resync);
        let snap = store.read(tenant(), device()).await.unwrap().unwrap();
        assert_eq!(snap.detail.as_ref().unwrap(), &v1);
    }
}
