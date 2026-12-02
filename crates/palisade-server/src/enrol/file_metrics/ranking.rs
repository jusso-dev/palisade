//! Rank attributed targets by unique devices in the completed inventory.
use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::types::Uuid;

use super::{Certificate, ReportState, Scope, report_scope, unavailable};
use crate::{analytics::inventory::MAX_TOP, db::TenantScope, problem::Problem};

#[derive(Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::enrol) enum Ranking {
    Publisher {
        certificate: Certificate,
        #[serde(default)]
        group_by_product: bool,
        limit: Option<u16>,
    },
    Application {
        limit: Option<u16>,
    },
}

pub(in crate::enrol) async fn top(
    State(state): State<ReportState>,
    Path(scope): Path<Scope>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    Json(request): Json<Ranking>,
) -> Result<Json<Vec<Value>>, Problem> {
    let now = state.0.clock.now();
    let (tenant, db) = report_scope(&state, scope.group, query.as_deref(), &headers, now)?;
    let (dimension, products, limit) = match request {
        Ranking::Application { limit } => ("application", false, limit),
        Ranking::Publisher {
            certificate,
            group_by_product,
            limit,
        } => (certificate.dimension(), group_by_product, limit),
    };
    let limit = limit.unwrap_or(20);
    if !(1..=MAX_TOP).contains(&limit) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST));
    }
    let tenant = Uuid::from_bytes(*tenant.0.as_bytes());
    let mut tx = db
        .tenant_snapshot(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    let rows = sqlx::query_scalar(include_str!("ranking.sql"))
        .bind(tenant)
        .bind(scope.group.map(|g| Uuid::from_bytes(*g.as_bytes())))
        .bind(dimension)
        .bind(products)
        .bind(i64::from(limit))
        .fetch_all(tx.conn())
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(rows))
}
