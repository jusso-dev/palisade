//! Production SHA-256 report from incremental enrolled-device observations.
use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
};
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::{Json as DbJson, Uuid};

use super::{DeviceStore, EnrolService};
use crate::{db::TenantScope, problem::Problem, token::TokenStore};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    group: Option<Uuid7>,
    sha256: Sha256Hex,
}

#[derive(sqlx::FromRow)]
struct Metrics {
    first_at: Option<i64>,
    last_at: Option<i64>,
    first_devices: DbJson<BTreeMap<String, i64>>,
    ever: i64,
    d1: i64,
    d7: i64,
    d30: i64,
    present: i64,
    active_copies: i64,
    groups: Vec<String>,
    active_devices: i64,
    users: i64,
    runs7: Option<String>,
    runs30: Option<String>,
}

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error=%e, "file metrics unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

fn timestamp(at: i64) -> Result<Timestamp, Problem> {
    Timestamp::from_unix_micros(at).ok_or_else(|| unavailable("invalid stored observation time"))
}

pub(super) async fn report(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(scope): Path<Scope>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let hash = scope.sha256;
    let now = svc.clock.now();
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(bearer, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope("analytics:tenant_read")
        && !scope
            .group
            .is_some_and(|g| caller.has_scope(&format!("analytics:group_read:{g}")))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    if query.is_some_and(|q| !q.is_empty()) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(unavailable("Postgres required"));
    };
    let tenant = Uuid::from_bytes(*caller.tenant.0.as_bytes());
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    let row: Metrics = sqlx::query_as(include_str!("file_metrics.sql"))
        .bind(tenant)
        .bind(scope.group.map(|g| Uuid::from_bytes(*g.as_bytes())))
        .bind(hash.as_bytes().as_slice())
        .bind(now.unix_micros())
        .fetch_optional(tx.conn())
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    tx.commit().await.map_err(unavailable)?;
    let first = row.first_at.map(timestamp).transpose()?;
    let first_devices = row
        .first_devices
        .0
        .into_iter()
        .map(|(id, at)| Ok((id, timestamp(at)?)))
        .collect::<Result<BTreeMap<_, _>, Problem>>()?;
    #[expect(clippy::cast_precision_loss, reason = "fleet sizes remain below 2^52")]
    let pct =
        (row.active_devices > 0).then(|| 100.0 * row.present as f64 / row.active_devices as f64);
    Ok(Json(json!({
        "sha256": hash,
        "as_of": now,
        "group": scope.group,
        "device_count_present": row.present,
        "groups_present": row.groups,
        "active_devices": row.active_devices,
        "active_devices_present": row.active_copies,
        "prevalence_pct": pct,
        "rare": scope.group.is_none().then_some(row.present <= 2),
        "singleton": scope.group.is_none().then_some(row.present == 1),
        "first_seen": first,
        "first_seen_tenant": scope.group.is_none().then_some(first).flatten(),
        "first_seen_device": first_devices,
        "last_seen": row.last_at.map(timestamp).transpose()?,
        "device_count_executed_1d": row.d1,
        "device_count_executed_7d": row.d7,
        "device_count_executed_30d": row.d30,
        "device_count_executed_all": row.ever,
        "user_count": row.users,
        "execution_count_7d": row.runs7.map(|v| v.parse::<u64>()).transpose().map_err(unavailable)?,
        "execution_count_30d": row.runs30.map(|v| v.parse::<u64>()).transpose().map_err(unavailable)?
    })))
}
