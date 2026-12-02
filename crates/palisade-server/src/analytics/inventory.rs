//! Indexed counts from the last completed inventories in PostgreSQL (#76).
//! These counts include enrolled, unrevoked devices' active inventory, including
//! inventories seeded from a linked template. They measure inventory copies.
//! Execution events and staged snapshots do not increment them.

use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::{Json, Router, routing::get};
use palisade_proto::events::{Sha256Hex, TenantId, Uuid7};
use palisade_proto::pki::Clock;
use serde::Serialize;
use sqlx::types::Uuid;

use crate::db::{Database, DbError, TenantScope};
use crate::problem::Problem;
use crate::token::TokenStore;

/// Largest supported top-N request.
pub const MAX_TOP: u16 = 100;

/// A file in active inventory and the number of distinct devices with a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryPrevalence {
    /// Inventory file identifier.
    pub sha256: Sha256Hex,
    /// Active inventory copies, counting at most once per device.
    pub devices_present: u64,
}

/// Reads at most `limit` files ordered by prevalence and then SHA-256. Both whole-tenant
/// and group queries use their own range of the precomputed ranking index.
///
/// # Errors
///
/// Rejects limits outside 1–100 and returns database errors to the caller.
pub async fn top_inventory_files(
    db: &Database,
    tenant: TenantId,
    group: Option<Uuid7>,
    limit: u16,
) -> Result<Vec<InventoryPrevalence>, DbError> {
    if !(1..=MAX_TOP).contains(&limit) {
        return Err(DbError(format!(
            "inventory top limit must be between 1 and {MAX_TOP}"
        )));
    }
    let tenant = Uuid::from_bytes(*tenant.0.as_bytes());
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
    let rows: Vec<(Vec<u8>, i64)> = match group {
        Some(group) => {
            sqlx::query_as(
                "SELECT sha256, devices_present FROM palisade.inventory_presence_rank
             WHERE tenant_id=$1 AND group_id=$2 AND devices_present>0
             ORDER BY devices_present DESC, sha256 LIMIT $3",
            )
            .bind(tenant)
            .bind(Uuid::from_bytes(*group.as_bytes()))
            .bind(i64::from(limit))
            .fetch_all(tx.conn())
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT sha256, devices_present FROM palisade.inventory_presence_rank
             WHERE tenant_id=$1 AND group_id IS NULL AND devices_present>0
             ORDER BY devices_present DESC, sha256 LIMIT $2",
            )
            .bind(tenant)
            .bind(i64::from(limit))
            .fetch_all(tx.conn())
            .await?
        }
    };
    tx.commit().await?;
    rows.into_iter()
        .map(|(hash, count)| {
            let hash = hash
                .try_into()
                .map_err(|_| DbError("invalid stored inventory SHA-256".into()))?;
            Ok(InventoryPrevalence {
                sha256: Sha256Hex::from_bytes(hash),
                devices_present: u64::try_from(count)
                    .map_err(|_| DbError("invalid stored inventory count".into()))?,
            })
        })
        .collect()
}

/// A read grant for active inventory across the authenticated token's tenant.
pub const TENANT_READ: &str = "inventory:tenant_read";

/// A read grant for active inventory in one group of the authenticated token's tenant.
pub fn group_read_scope(group: Uuid7) -> String {
    format!("inventory:group_read:{group}")
}

#[derive(Clone)]
struct InventoryApi {
    database: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
}

/// Serves the durable inventory ranking on the admin listener. The verified token
/// supplies the tenant; a group-only grant must name the exact requested group.
pub fn admin_routes(
    database: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    Router::new()
        .route("/api/v1/analytics/inventory/top", get(read_top))
        .route(
            "/api/v1/analytics/inventory/propagation/alerts",
            get(read_alerts),
        )
        .with_state(InventoryApi {
            database,
            tokens,
            clock,
        })
}

#[derive(Default)]
struct InventoryQuery {
    group: Option<Uuid7>,
    limit: Option<u16>,
}

impl InventoryQuery {
    fn parse(raw: &str) -> Option<Self> {
        let mut query = Self::default();
        for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
            match key.as_ref() {
                "group" if query.group.is_none() => query.group = Some(value.parse().ok()?),
                "limit" if query.limit.is_none() => query.limit = Some(value.parse().ok()?),
                _ => return None,
            }
        }
        Some(query)
    }
}

fn read_scope(
    api: &InventoryApi,
    headers: &HeaderMap,
    raw: &str,
) -> Result<(TenantId, Option<Uuid7>, u16), Problem> {
    let Some(bearer) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(Problem::for_status(StatusCode::UNAUTHORIZED));
    };
    let Ok(caller) = api
        .tokens
        .verify_authorization_header(bearer, None, api.clock.now())
    else {
        return Err(Problem::for_status(StatusCode::UNAUTHORIZED));
    };
    let Some(query) = InventoryQuery::parse(raw) else {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST));
    };
    if !caller.has_scope(TENANT_READ)
        && !query
            .group
            .is_some_and(|group| caller.has_scope(&group_read_scope(group)))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let limit = query.limit.unwrap_or(20);
    if !(1..=MAX_TOP).contains(&limit) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST));
    }
    Ok((caller.tenant, query.group, limit))
}

async fn read_alerts(
    State(api): State<InventoryApi>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Json<Vec<serde_json::Value>>, Problem> {
    let (tenant, group, limit) = read_scope(&api, &headers, raw.as_deref().unwrap_or_default())?;
    super::pg_propagation::latest(&api.database, tenant, group, limit)
        .await
        .map(Json)
        .map_err(|err| {
            tracing::error!(error = %err, "propagation alert read failed");
            Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR)
        })
}

async fn read_top(
    State(api): State<InventoryApi>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Json<Vec<InventoryPrevalence>>, Problem> {
    let (tenant, group, limit) = read_scope(&api, &headers, raw.as_deref().unwrap_or_default())?;
    top_inventory_files(&api.database, tenant, group, limit)
        .await
        .map(Json)
        .map_err(|err| {
            tracing::error!(error = %err, "inventory ranking read failed");
            Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR)
        })
}
