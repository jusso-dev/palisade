//! Read the receipts committed with signed group mode changes.
use super::{EnrolService, Problem, TenantScope, TokenStore, group_operator, unavailable, uuid};
use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
};
use palisade_proto::events::Uuid7;
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Serialize, sqlx::FromRow)]
struct Transition {
    version: i64,
    action: String,
    // Keep historical missing fields distinct from explicit JSON nulls.
    receipt: Value,
}

#[derive(Serialize)]
pub(in crate::enrol) struct History {
    group_id: Uuid7,
    transitions: Vec<Transition>,
}

pub(in crate::enrol) async fn get(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<History>, Problem> {
    let caller = group_operator(tokens.as_ref(), &headers, group, svc.clock.now(), "read")?;
    let max_version = match query.as_deref() {
        None | Some("") => i64::MAX,
        Some(q) => q
            .strip_prefix("before_version=")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v - 1)
            .ok_or_else(|| {
                Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail("expected a positive before_version")
            })?,
    };
    let crate::enrol::DeviceStore::Postgres(pg) = svc.policy_store() else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let tenant = uuid(caller.tenant.0);
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    sqlx::query("SELECT id FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2")
        .bind(tenant)
        .bind(uuid(group))
        .fetch_optional(tx.conn())
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;

    // Both publishers lock the same group and advance the signed version.
    let transitions = sqlx::query_as(
        "SELECT version, 'enforce' AS action, receipt FROM palisade.group_enforcement
         WHERE tenant_id=$1 AND group_id=$2 AND version <= $3
         UNION ALL
         SELECT version, 'learning_end' AS action, receipt FROM palisade.group_learning_end
         WHERE tenant_id=$1 AND group_id=$2 AND version <= $3
         ORDER BY version DESC LIMIT 100",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(max_version)
    .fetch_all(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(History {
        group_id: group,
        transitions,
    }))
}
