//! Production prevalence from incremental enrolled-device and repository evidence.
mod approval;
pub(super) mod ranking;

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
};
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::{Json as DbJson, Uuid};

use super::{DeviceStore, EnrolService};
use crate::{
    db::{Database, TenantScope},
    problem::Problem,
    token::TokenStore,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileScope {
    group: Option<Uuid7>,
    sha256: Sha256Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    group: Option<Uuid7>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Certificate {
    Leaf,
    Pca,
}

impl Certificate {
    fn dimension(&self) -> &'static str {
        match self {
            Self::Leaf => "leaf",
            Self::Pca => "pca",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Target {
    File {
        sha256: Sha256Hex,
    },
    Publisher {
        certificate: Certificate,
        tbs_sha256: Sha256Hex,
        #[serde(skip_serializing_if = "Option::is_none")]
        product: Option<String>,
    },
    Application {
        id: Uuid7,
    },
}

type ReportState = (Arc<EnrolService>, Arc<dyn TokenStore>);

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
    distinct_files: i64,
    distinct_versions: i64,
    files_without_version: i64,
    versions: DbJson<BTreeMap<String, i64>>,
    devices_without_version: i64,
}

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error=%e, "file metrics unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

fn timestamp(at: i64) -> Result<Timestamp, Problem> {
    Timestamp::from_unix_micros(at).ok_or_else(|| unavailable("invalid stored observation time"))
}

pub(super) async fn report(
    State(state): State<ReportState>,
    Path(scope): Path<FileScope>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    read(
        state,
        scope.group,
        Target::File {
            sha256: scope.sha256,
        },
        query,
        headers,
    )
    .await
}

pub(super) async fn prevalence(
    State(state): State<ReportState>,
    Path(scope): Path<Scope>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    Json(target): Json<Target>,
) -> Result<Json<Value>, Problem> {
    read(state, scope.group, target, query, headers).await
}

fn report_scope<'a>(
    (svc, tokens): &'a ReportState,
    group: Option<Uuid7>,
    query: Option<&str>,
    headers: &HeaderMap,
    now: Timestamp,
) -> Result<(TenantId, &'a Database), Problem> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(bearer, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope("analytics:tenant_read")
        && !group.is_some_and(|g| caller.has_scope(&format!("analytics:group_read:{g}")))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    if query.is_some_and(|q| !q.is_empty()) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(unavailable("Postgres required"));
    };
    Ok((caller.tenant, &pg.db))
}

async fn read(
    state: ReportState,
    group: Option<Uuid7>,
    target: Target,
    query: Option<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let svc = &state.0;
    let now = svc.clock.now();
    let (tenant_id, db) = report_scope(&state, group, query.as_deref(), &headers, now)?;
    let (dimension, hash, product, application) = match &target {
        Target::File { sha256 } => ("file", Some(sha256), None, None),
        Target::Publisher {
            certificate,
            tbs_sha256,
            product,
        } => {
            if product
                .as_ref()
                .is_some_and(|p| p.trim().is_empty() || p.contains('\0'))
            {
                return Err(Problem::for_status(StatusCode::BAD_REQUEST));
            }
            (
                certificate.dimension(),
                Some(tbs_sha256),
                product.as_deref(),
                None,
            )
        }
        Target::Application { id } => (
            "application",
            None,
            None,
            Some(Uuid::from_bytes(*id.as_bytes())),
        ),
    };
    let tenant = Uuid::from_bytes(*tenant_id.0.as_bytes());
    let mut tx = db
        .tenant_snapshot(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    let row: Metrics = sqlx::query_as(include_str!("file_metrics.sql"))
        .bind(tenant)
        .bind(group.map(|g| Uuid::from_bytes(*g.as_bytes())))
        .bind(hash.map(|h| h.as_bytes().as_slice()))
        .bind(now.unix_micros())
        .bind(dimension)
        .bind(product)
        .bind(application)
        .fetch_optional(tx.conn())
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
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
    let mut rarity = crate::analytics::rarity::FileRarity::default();
    if group.is_none() {
        let complete = dimension != "file"
            || crate::analytics::rarity::inventory_complete(&mut tx, tenant_id)
                .await
                .map_err(unavailable)?;
        rarity = crate::analytics::rarity::FileRarity::from_presence(
            usize::try_from(row.present).map_err(unavailable)?,
            complete,
        );
    }
    let mut report = json!({
        "as_of": now,
        "group": group,
        "device_count_present": row.present,
        "groups_present": row.groups,
        "active_devices": row.active_devices,
        "active_devices_present": row.active_copies,
        "prevalence_pct": pct,
        "rare": rarity.rare,
        "singleton": rarity.singleton,
        "first_seen": first,
        "first_seen_tenant": group.is_none().then_some(first).flatten(),
        "first_seen_device": first_devices,
        "last_seen": row.last_at.map(timestamp).transpose()?,
        "device_count_executed_1d": row.d1,
        "device_count_executed_7d": row.d7,
        "device_count_executed_30d": row.d30,
        "device_count_executed_all": row.ever,
        "user_count": row.users,
        "execution_count_7d": row.runs7.map(|v| v.parse::<u64>()).transpose().map_err(unavailable)?,
        "execution_count_30d": row.runs30.map(|v| v.parse::<u64>()).transpose().map_err(unavailable)?
    });
    match target {
        Target::File { sha256 } => {
            report["sha256"] = json!(sha256);
            report["approval_by_group"] = json!(
                approval::by_group(&mut tx, &svc.authority, tenant_id, sha256, &row.groups, now)
                    .await
                    .map_err(unavailable)?
            );
        }
        _ => {
            report["target"] = json!(target);
            report["distinct_files"] = json!(row.distinct_files);
            report["distinct_versions"] = json!(row.distinct_versions);
            report["files_without_version"] = json!(row.files_without_version);
            report["versions"] = json!(row.versions.0);
            report["devices_without_version"] = json!(row.devices_without_version);
        }
    }
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(report))
}
