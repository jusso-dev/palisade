//! Operator control of the group promotion gate. Publication locks the same group row.
use super::{EnrolService, Problem, TenantScope, TenantTx, TokenStore, VerifiedToken};
use super::{conflict, group_operator, unavailable, uuid};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use palisade_proto::events::Uuid7;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

type Services = (Arc<EnrolService>, Arc<dyn TokenStore>);

#[derive(Serialize, sqlx::FromRow)]
pub(in crate::enrol) struct Gate {
    require_readiness_for_enforce: bool,
    revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::enrol) struct Change {
    require_readiness_for_enforce: bool,
    expected_revision: i64,
    reason: String,
    ticket: Option<String>,
}

async fn settings_tx(
    (svc, tokens): &Services,
    headers: &HeaderMap,
    group: Uuid7,
) -> Result<(VerifiedToken, TenantTx), Problem> {
    let caller = group_operator(
        tokens.as_ref(),
        headers,
        group,
        svc.clock.now(),
        "configure",
    )?;
    let crate::enrol::DeviceStore::Postgres(pg) = svc.policy_store() else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let tx = pg
        .db
        .tenant_tx(&TenantScope::one(uuid(caller.tenant.0)))
        .await
        .map_err(unavailable)?;
    Ok((caller, tx))
}

pub(in crate::enrol) async fn get(
    State(services): State<Services>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
) -> Result<Json<Gate>, Problem> {
    let (caller, mut tx) = settings_tx(&services, &headers, group).await?;
    let gate = sqlx::query_as(
        "SELECT require_readiness_for_enforce, COALESCE(readiness_gate_revision, 0) AS revision
         FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    Ok(Json(gate))
}

pub(in crate::enrol) async fn set(
    State(services): State<Services>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<Json<Gate>, Problem> {
    let (caller, mut tx) = settings_tx(&services, &headers, group).await?;
    if caller.created_by.trim().is_empty() {
        return Err(conflict("settings change requires an identifiable actor"));
    }
    if change.reason.trim().is_empty()
        || change.reason.chars().count() > 1024
        || change
            .ticket
            .as_ref()
            .is_some_and(|t| t.trim().is_empty() || t.chars().count() > 128)
    {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST).with_detail(
            "supply a nonblank reason (up to 1024 characters) and optional ticket (up to 128)",
        ));
    }
    let tenant = uuid(caller.tenant.0);
    let group = uuid(group);
    let current: Gate = sqlx::query_as(
        "SELECT require_readiness_for_enforce, COALESCE(readiness_gate_revision, 0) AS revision
         FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(group)
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    if current.revision != change.expected_revision {
        return Err(conflict("readiness gate revision changed"));
    }
    if current.require_readiness_for_enforce == change.require_readiness_for_enforce {
        return Ok(Json(current));
    }
    let revision: i64 = sqlx::query_scalar(
        "UPDATE palisade.computer_group SET require_readiness_for_enforce=$3,
         readiness_gate_revision=COALESCE(readiness_gate_revision, 0)+1 WHERE tenant_id=$1 AND id=$2
         RETURNING readiness_gate_revision",
    )
    .bind(tenant)
    .bind(group)
    .bind(change.require_readiness_for_enforce)
    .fetch_one(tx.conn())
    .await
    .map_err(unavailable)?;
    sqlx::query(
        "INSERT INTO palisade.group_readiness_change
         (tenant_id, group_id, revision, old_required, new_required, actor, token_id, reason, ticket)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(tenant)
    .bind(group)
    .bind(revision)
    .bind(current.require_readiness_for_enforce)
    .bind(change.require_readiness_for_enforce)
    .bind(caller.created_by)
    .bind(caller.id)
    .bind(change.reason)
    .bind(change.ticket)
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(Gate {
        require_readiness_for_enforce: change.require_readiness_for_enforce,
        revision,
    }))
}
