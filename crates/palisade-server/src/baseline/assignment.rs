//! Authenticated, durable group baseline assignments on the admin listener.
//! A TrustSource assignment records operator intent after a successful compilation.
//! Publishing a policy remains a separate operation.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use palisade_policy::trace::simulate::read_snapshots;
use palisade_proto::{
    events::{HostId, Uuid7},
    pki::Clock,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::{
    drift::Options,
    routes::{
        DevBaselines, check_capture_arch, compile_for_review, detailed_problem, new_id,
        parse_target_arch,
    },
    signed::BaselineUsageMode,
    store::{BaselineStore, PgBaselines},
};
use crate::{
    db::{Database, DbError, TenantScope},
    problem::Problem,
    token::{TokenStore, VerifiedToken},
};

#[derive(Clone)]
struct Api {
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
}

/// Mounts the group assignment resource. The verified bearer supplies the tenant.
pub fn admin_routes(
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    Router::new()
        .route(
            "/api/v1/groups/{group}/baseline",
            get(read).put(assign).delete(remove),
        )
        .with_state(Api { db, tokens, clock })
}

/// Read-only reports and policy drafts based on the group's pinned capture.
pub(crate) fn assigned_preview_routes(
    db: Database,
    tokens: Arc<dyn TokenStore>,
    live: DevBaselines,
) -> Router {
    let api = Api {
        db,
        tokens,
        clock: live.clock.clone(),
    };
    Router::new()
        .route(
            "/api/v1/groups/{group}/baseline/drift/{device}",
            get(assigned_drift),
        )
        .route(
            "/api/v1/groups/{group}/baseline/trust-source",
            post(assigned_trust_source),
        )
        .with_state((api, live))
}

async fn assigned_drift(
    State((api, live)): State<(Api, DevBaselines)>,
    Path((group, device)): Path<(Uuid7, Uuid7)>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let caller = api.caller(&headers, group, "read")?;
    let missing = || Problem::for_status(StatusCode::NOT_FOUND);
    if caller.tenant != live.tenant {
        return Err(missing());
    }
    let id = assigned_id(&api, &caller, group, "reference_only").await?;
    let member = live
        .active_device(HostId(device))
        .filter(|d| d.group == group)
        .ok_or_else(missing)?;
    let baseline = PgBaselines::new(api.db)
        .get(caller.tenant, id)
        .await
        .map_err(db_error)?
        .ok_or_else(missing)?;
    let baseline = Arc::new(baseline);
    let drift = live
        .report_device(
            baseline.clone(),
            member,
            live.report_evidence(Some(HostId(device))),
            &Options::default(),
        )
        .await
        .map_err(super::routes::Refusal::into_problem)?;
    let summary = baseline.summary();
    match super::routes::query(raw.as_deref())
        .get("view")
        .map(String::as_str)
    {
        Some("pdf") => super::pdf::assigned(group, summary, drift).await,
        None | Some("device") => Ok(Json(
            json!({"group_id": group, "baseline": summary, "drift": drift}),
        )
        .into_response()),
        _ => Err(detailed_problem(
            StatusCode::BAD_REQUEST,
            "`view` is device or pdf",
        )),
    }
}

async fn assigned_id(
    api: &Api,
    caller: &VerifiedToken,
    group: Uuid7,
    mode: &str,
) -> Result<Uuid7, Problem> {
    let tenant = uuid(caller.tenant.0);
    let mut tx = api
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(db_error)?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT baseline_id FROM palisade.group_baseline
         WHERE tenant_id=$1 AND group_id=$2 AND mode::text=$3",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(mode)
    .fetch_optional(tx.conn())
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let id = id.ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    Uuid7::from_bytes(*id.as_bytes())
        .ok_or_else(|| db_error(DbError("invalid assigned baseline UUID".into())))
}

async fn assigned_trust_source(
    State((api, live)): State<(Api, DevBaselines)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    snapshots: String,
) -> Result<Json<Value>, Problem> {
    let caller = api.caller(&headers, group, "read")?;
    if !caller.has_scope("policy:read") {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let missing = || Problem::for_status(StatusCode::NOT_FOUND);
    if caller.tenant != live.tenant {
        return Err(missing());
    }
    let id = assigned_id(&api, &caller, group, "trust_source").await?;
    let source = live
        .devices
        .published_source(caller.tenant, group)
        .ok_or_else(|| {
            detailed_problem(
                StatusCode::CONFLICT,
                "The group needs a published authoring document.",
            )
        })?;
    let baseline = PgBaselines::new(api.db)
        .get(caller.tenant, id)
        .await
        .map_err(db_error)?
        .ok_or_else(missing)?;
    let now = api.clock.now();
    compile_for_review(baseline, now, move |b, compilation| {
        let file = read_snapshots(&snapshots)
            .map_err(|e| detailed_problem(StatusCode::BAD_REQUEST, e.to_string()))?;
        if file.snapshots.is_empty() {
            return Err(detailed_problem(
                StatusCode::BAD_REQUEST,
                "Supply at least one recorded facts snapshot.",
            ));
        }
        let set_id =
            new_id(now).ok_or_else(|| Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR))?;
        let draft =
            crate::recommend::change::with_rules(&source, &compilation.rules, &[], &mut || set_id)
                .map_err(|e| detailed_problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
        let policy = draft
            .document
            .clone()
            .validate()
            .map_err(|_| Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR))?;
        let simulation =
            super::simulation::Coverage::replay(&policy, &compilation, [file.snapshots])
                .map_err(|e| detailed_problem(StatusCode::UNPROCESSABLE_ENTITY, e))?;
        Ok(Json(json!({
            "group_id": group,
            "baseline": b.summary(),
            "draft": draft,
            "signer_rule_count": compilation.signer_rule_count,
            "hash_rule_count": compilation.hash_rule_count,
            "hash_remainder_count": compilation.hash_remainder_count,
            "large_hash_warning": compilation.large_hash_warning,
            "bloat_warning": compilation.bloat_warning,
            "skipped_entries": compilation.skipped_entries,
            "draft_simulation": simulation,
        })))
    })
    .await
}

impl Api {
    fn caller(
        &self,
        headers: &HeaderMap,
        group: Uuid7,
        access: &str,
    ) -> Result<VerifiedToken, Problem> {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let caller = self
            .tokens
            .verify_authorization_header(bearer, None, self.clock.now())
            .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
        if caller.has_scope(&format!("baseline:tenant_{access}"))
            || caller.has_scope(&format!("baseline:group_{access}:{group}"))
        {
            Ok(caller)
        } else {
            Err(Problem::for_status(StatusCode::FORBIDDEN))
        }
    }
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn db_error(e: impl Into<DbError>) -> Problem {
    let e = e.into();
    tracing::error!(error = %e, "group baseline database operation failed");
    Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR)
}

async fn read(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let caller = api.caller(&headers, group, "read")?;
    let tenant = uuid(caller.tenant.0);
    let mut tx = api
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(db_error)?;
    let row: Option<(Uuid, String, String, String)> = sqlx::query_as(
        "SELECT baseline_id, mode::text, target_arch, assigned_by FROM palisade.group_baseline
         WHERE tenant_id=$1 AND group_id=$2",
    )
    .bind(tenant)
    .bind(uuid(group))
    .fetch_optional(tx.conn())
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let (id, mode, arch, by) = row.ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    Ok(Json(
        json!({"group_id": group, "baseline_id": id.to_string(), "mode": mode, "target_arch": arch, "assigned_by": by}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    baseline_id: Uuid7,
    target_arch: String,
    #[serde(default)]
    mode: BaselineUsageMode,
}

async fn assign(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(request): Json<Assignment>,
) -> Result<StatusCode, Problem> {
    let caller = api.caller(&headers, group, "write")?;
    let arch = parse_target_arch(&request.target_arch)?;
    let tenant = uuid(caller.tenant.0);
    // Resolve both ends in the caller's tenant before exposing any validation details.
    // ReferenceOnly needs just the immutable header, even for a large capture.
    let mut tx = api
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(db_error)?;
    let capture_arch: Option<Option<String>> = sqlx::query_scalar(
        "SELECT b.arch FROM palisade.baseline b
         JOIN palisade.computer_group g ON g.tenant_id = b.tenant_id
         WHERE b.tenant_id = $1 AND g.id = $2 AND b.id = $3",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(uuid(request.baseline_id))
    .fetch_optional(tx.conn())
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let capture_arch = capture_arch.ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    check_capture_arch(capture_arch.as_deref(), &arch)?;
    let mode = match request.mode {
        BaselineUsageMode::ReferenceOnly => "reference_only",
        BaselineUsageMode::TrustSource => {
            // Two identical free-text labels such as "unknown" cannot establish compatibility.
            if !matches!(arch.as_str(), "x64" | "arm64" | "x86") {
                let mut problem = Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY);
                problem.detail =
                    "TrustSource requires a known x64, arm64 or x86 architecture.".into();
                return Err(problem);
            }
            let baseline = PgBaselines::new(api.db.clone())
                .get(caller.tenant, request.baseline_id)
                .await
                .map_err(db_error)?
                .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
            compile_for_review(baseline, api.clock.now(), |_, _| Ok(())).await?;
            "trust_source"
        }
        BaselineUsageMode::Implicit => {
            let mut problem = Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY);
            problem.detail = "Implicit baselines are device-local.".into();
            return Err(problem);
        }
    };
    let mut tx = api
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(db_error)?;
    // A capture is immutable. Only install the validated version if the target group still exists.
    let result = sqlx::query(
        "INSERT INTO palisade.group_baseline (tenant_id, group_id, baseline_id, mode, target_arch, assigned_by)
         SELECT tenant_id, id, $3, $4::palisade.group_baseline_mode, $5, $6 FROM palisade.computer_group
         WHERE tenant_id = $1 AND id = $2
         ON CONFLICT (tenant_id, group_id) DO UPDATE SET baseline_id = EXCLUDED.baseline_id,
           mode = EXCLUDED.mode, target_arch = EXCLUDED.target_arch, assigned_by = EXCLUDED.assigned_by",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(uuid(request.baseline_id))
    .bind(mode)
    .bind(&arch)
    .bind(&caller.created_by)
    .execute(tx.conn())
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(Problem::for_status(StatusCode::NOT_FOUND));
    }
    tracing::info!(%tenant, %group, baseline = %request.baseline_id, mode, token_id = %caller.id, "group baseline assigned");
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    let caller = api.caller(&headers, group, "write")?;
    let tenant = uuid(caller.tenant.0);
    let mut tx = api
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(db_error)?;
    let result =
        sqlx::query("DELETE FROM palisade.group_baseline WHERE tenant_id=$1 AND group_id=$2")
            .bind(tenant)
            .bind(uuid(group))
            .execute(tx.conn())
            .await
            .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(Problem::for_status(StatusCode::NOT_FOUND));
    }
    tracing::info!(%tenant, %group, token_id = %caller.id, "group baseline removed");
    Ok(StatusCode::NO_CONTENT)
}
