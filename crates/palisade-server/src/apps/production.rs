//! Production Postgres-backed `/api/v1/apps/...` routes (#72).
//!
//! Uses [`PgApplications`] (`0003_application.sql`),
//! `palisade.application_capture` and `palisade.application_edit_audit`
//! (`0045_learning_and_capture.sql`), and [`crate::catalogue::store::Store::postgres`]
//! with per-request tenant scoping from verified bearer tokens (`apps:read` /
//! `apps:write`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::events::{Event, EventMode, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde_json::{Value, json};
use sqlx::types::{Json as SqlJson, Uuid};

use super::Evidence;
use super::capture::{
    CaptureFile, RescanLine, RescanStatus, application as capture_to_app, rescan, rescan_csv,
};
use super::edit::{
    EditError, EditRecord, SplitBy, confirm, is_consistent, merge, missing_dependencies,
    move_members, remove_member, rename, split, versions,
};
use super::grouping::{apply_catalogue_categories, group_incremental, group_with_catalogue};
use super::model::{Application, Source};
use super::routes::{
    AddDependenciesRequest, ApplicationView, ConfirmMembersRequest, DependencyView, MergeRequest,
    MoveMembersRequest, RegroupRequest, RemoveMemberRequest, RenameRequest, SCOPE_READ,
    SCOPE_WRITE, SplitByRequest, SplitRequest,
};
use super::store::{ApplicationStore as _, PgApplications, StoreError};
use crate::db::{Database, TenantScope};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

fn to_uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

fn store_err(e: StoreError) -> Response {
    match e {
        StoreError::Conflict(sha) => problem(
            StatusCode::CONFLICT,
            format!("file {sha} already belongs to another application"),
        ),
        StoreError::Database(msg) => {
            tracing::error!(error = %msg, "production application store failed");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The application store failed.",
            )
        }
    }
}

fn edit_err(e: EditError) -> Response {
    match e {
        EditError::UnknownApplication(_) => problem(StatusCode::NOT_FOUND, e.to_string()),
        EditError::NotAMember(_) | EditError::Name(_) => {
            problem(StatusCode::BAD_REQUEST, e.to_string())
        }
        EditError::WouldEmpty(_) | EditError::SameApplication => {
            problem(StatusCode::CONFLICT, e.to_string())
        }
    }
}

fn app_view(app: Application, now: Timestamp) -> ApplicationView {
    let effective_category = app.effective_category().to_owned();
    let status = app.status(now);
    ApplicationView {
        application: app,
        effective_category,
        status,
    }
}

fn parse_key_pin(raw_query: Option<&str>) -> Result<Option<Sha256Hex>, &'static str> {
    let params = crate::discovery::routes::query(raw_query);
    match params
        .iter()
        .find(|(k, _)| k == "key_sha256")
        .map(|(_, v)| v.as_str())
    {
        Some(raw_pin) => raw_pin
            .parse::<Sha256Hex>()
            .map(Some)
            .map_err(|_| "invalid key_sha256 parameter"),
        None => Ok(None),
    }
}

#[derive(Clone)]
struct Api {
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl Api {
    fn authorize(&self, headers: &HeaderMap, scope: &str) -> Result<VerifiedToken, StatusCode> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        self.tokens
            .verify_authorization_header(auth, Some(scope), self.clock.now())
            .map_err(|rej| match rej {
                VerifyRejection::MissingScope => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            })
    }

    fn apps(&self) -> PgApplications {
        PgApplications::new(self.db.clone())
    }

    async fn load_evidence(&self, tenant: TenantId) -> Result<Evidence, String> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| e.to_string())?;
        let mut ev = Evidence::default();

        let id_rows: Vec<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT sha256, content FROM palisade.file_identity WHERE tenant_id = $1",
        )
        .bind(tenant_uuid)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        for (sha_bytes, content_json) in id_rows {
            let Ok(arr): Result<[u8; 32], _> = sha_bytes.try_into() else {
                continue;
            };
            let sha = Sha256Hex::from_bytes(arr);
            if let Ok(content) = serde_json::from_str::<IdentityContent>(&content_json) {
                ev.add_identity(sha, &content);
            }
        }

        let raw_events: Vec<(String,)> = sqlx::query_as(
            "SELECT envelope FROM palisade.agent_event
             WHERE tenant_id = $1
             ORDER BY event_micros ASC
             LIMIT 100000",
        )
        .bind(tenant_uuid)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        for (env_json,) in raw_events {
            if let Ok(event) = Event::from_json(&env_json)
                && event.mode != Some(EventMode::Simulate)
            {
                ev.add_event(&event);
                ev.add_learning_sighting(&event);
            }
        }

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(ev)
    }

    async fn put_captured_identities(
        &self,
        tenant: TenantId,
        capture: &CaptureFile,
    ) -> Result<(), String> {
        let tenant_uuid = to_uuid(tenant.0);
        let stored_micros = capture.captured_at.unix_micros();
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| e.to_string())?;
        for f in &capture.files {
            let content = serde_json::to_string(&f.identity).map_err(|e| e.to_string())?;
            sqlx::query(
                "INSERT INTO palisade.file_identity
                    (tenant_id, sha256, lib_version, content, first_stored_micros)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (tenant_id, sha256) DO NOTHING",
            )
            .bind(tenant_uuid)
            .bind(f.sha256.as_bytes().as_slice())
            .bind("0.1.0")
            .bind(content)
            .bind(stored_micros)
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn put_capture(
        &self,
        tenant: TenantId,
        app_id: Uuid7,
        capture: &CaptureFile,
        signer_key: Option<Sha256Hex>,
        now: Timestamp,
    ) -> Result<(), String> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| e.to_string())?;
        sqlx::query(
            "INSERT INTO palisade.application_capture
                (tenant_id, application_id, capture_json, signer_key_sha256, updated_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id, application_id) DO UPDATE
                SET capture_json = EXCLUDED.capture_json,
                    signer_key_sha256 = EXCLUDED.signer_key_sha256,
                    updated_at = EXCLUDED.updated_at",
        )
        .bind(tenant_uuid)
        .bind(to_uuid(app_id))
        .bind(SqlJson(capture))
        .bind(signer_key.map(|k| k.to_string()))
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn get_capture(
        &self,
        tenant: TenantId,
        app_id: Uuid7,
    ) -> Result<Option<CaptureFile>, String> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| e.to_string())?;
        let row: Option<(SqlJson<CaptureFile>,)> = sqlx::query_as(
            "SELECT capture_json FROM palisade.application_capture
             WHERE tenant_id = $1 AND application_id = $2",
        )
        .bind(tenant_uuid)
        .bind(to_uuid(app_id))
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(row.map(|(SqlJson(c),)| c))
    }

    async fn record_edit(&self, tenant: TenantId, rec: &EditRecord) -> Result<(), String> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| e.to_string())?;
        for &app_id in &rec.applications {
            sqlx::query(
                "INSERT INTO palisade.application_edit_audit
                    (tenant_id, application_id, entry_json)
                 VALUES ($1, $2, $3)",
            )
            .bind(tenant_uuid)
            .bind(to_uuid(app_id))
            .bind(SqlJson(rec))
            .execute(tx.conn())
            .await
            .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn audit_for(&self, tenant: TenantId, app_id: Uuid7) -> Result<Vec<Value>, String> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| e.to_string())?;
        let rows: Vec<(SqlJson<Value>,)> = sqlx::query_as(
            "SELECT entry_json FROM palisade.application_edit_audit
             WHERE tenant_id = $1 AND application_id = $2
             ORDER BY sequence ASC",
        )
        .bind(tenant_uuid)
        .bind(to_uuid(app_id))
        .fetch_all(tx.conn())
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(rows.into_iter().map(|(SqlJson(r),)| r).collect())
    }
}

/// Mounts the production Postgres-backed `/api/v1/apps/...` routes (#72).
pub fn routes(
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    let api = Api { db, tokens, clock };
    Router::new()
        .route("/api/v1/apps", get(list_apps))
        .route("/api/v1/apps/regroup", post(regroup_apps))
        .route("/api/v1/apps/merge", post(merge_apps))
        .route("/api/v1/apps/move", post(move_app_members))
        .route("/api/v1/apps/captures/import", post(import_capture))
        .route("/api/v1/apps/{id}", get(get_app))
        .route("/api/v1/apps/{id}/rename", post(rename_app))
        .route("/api/v1/apps/{id}/split", post(split_app))
        .route("/api/v1/apps/{id}/members/confirm", post(confirm_members))
        .route("/api/v1/apps/{id}/members/remove", post(remove_app_member))
        .route("/api/v1/apps/{id}/dependencies", get(get_dependencies))
        .route("/api/v1/apps/{id}/dependencies/add", post(add_dependencies))
        .route("/api/v1/apps/{id}/captures/rescan", post(rescan_capture))
        .with_state(api)
}

async fn list_apps(
    State(api): State<Api>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_READ) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let apps = match api.apps().list(caller.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let params = crate::discovery::routes::query(raw.as_deref());
    let get_param = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let category_filter = get_param("category");
    let source_filter = match get_param("source") {
        Some("heuristic") => Some(Source::Heuristic),
        Some("capture") => Some(Source::Capture),
        Some("catalogue") => Some(Source::Catalogue),
        Some("manual") => Some(Source::Manual),
        Some("learning") => Some(Source::Learning),
        Some(_) => return problem(StatusCode::BAD_REQUEST, "unknown source filter"),
        None => None,
    };
    let shared_filter = get_param("shared_component").map(|v| v == "true");
    let active_filter = get_param("active_30d").map(|v| v == "true");
    let now = api.clock.now();
    let views: Vec<ApplicationView> = apps
        .into_iter()
        .map(|a| app_view(a, now))
        .filter(|v| {
            category_filter.is_none_or(|c| v.effective_category.eq_ignore_ascii_case(c))
                && source_filter.is_none_or(|src| v.application.source == src)
                && shared_filter.is_none_or(|sh| v.application.shared_component == sh)
                && active_filter.is_none_or(|act| v.status.active_30d == act)
        })
        .collect();
    Json(json!({ "applications": views })).into_response()
}

async fn regroup_apps(
    State(api): State<Api>,
    headers: HeaderMap,
    body: Option<Json<RegroupRequest>>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let existing = match api.apps().list(caller.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let catalogue_entries = crate::catalogue::store::Store::postgres(api.db.clone())
        .read(caller.tenant)
        .await
        .map(|s| s.state.effective())
        .unwrap_or_default();
    let now = api.clock.now();
    let mut id_failed = false;
    let mut next_id = || match crate::discovery::routes::new_id(now) {
        Some(id) => id,
        None => {
            id_failed = true;
            caller.tenant.0
        }
    };
    let (grouping, incremental) = if let Some(changed) = req.changed_files {
        let changed_set: BTreeSet<Sha256Hex> = changed.into_iter().collect();
        let inc = group_incremental(
            &ev,
            &existing,
            &changed_set,
            &catalogue_entries,
            &mut next_id,
        );
        let summary = json!({
            "recomputed_files": inc.recomputed_files,
            "total_files": inc.total_files,
            "recomputed_apps": inc.recomputed_apps,
            "reused_apps": inc.reused_apps,
        });
        (inc.grouping, Some(summary))
    } else {
        (
            group_with_catalogue(&ev, &existing, &catalogue_entries, &mut next_id),
            None,
        )
    };
    if id_failed {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate application ID",
        );
    }
    let kept: BTreeSet<Uuid7> = grouping.applications.iter().map(|a| a.id).collect();
    let removed: Vec<Uuid7> = existing
        .iter()
        .filter(|a| !kept.contains(&a.id))
        .map(|a| a.id)
        .collect();
    if let Err(e) = api
        .apps()
        .save(caller.tenant, &grouping.applications, &removed)
        .await
    {
        return store_err(e);
    }
    let views: Vec<ApplicationView> = grouping
        .applications
        .into_iter()
        .map(|a| app_view(a, now))
        .collect();
    Json(json!({
        "applications": views,
        "suggestions": grouping.suggestions,
        "ungrouped": grouping.ungrouped,
        "held": grouping.held,
        "removed": removed,
        "incremental": incremental,
    }))
    .into_response()
}

async fn get_app(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_READ) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let all_apps = api.apps().list(caller.tenant).await.unwrap_or_default();
    let deps: Vec<DependencyView> = missing_dependencies(&app, &all_apps, &ev)
        .into_iter()
        .map(|d| DependencyView {
            consistent: is_consistent(&d),
            dependency: d,
        })
        .collect();
    let vers = versions(&app, &ev);
    let audit = api.audit_for(caller.tenant, id).await.unwrap_or_default();
    Json(json!({
        "application": app_view(app, api.clock.now()),
        "versions": vers,
        "missing_dependencies": deps,
        "audit": audit,
    }))
    .into_response()
}

async fn rename_app(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Json(req): Json<RenameRequest>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let mut app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let now = api.clock.now();
    let rec = match rename(&mut app, &req.name, &caller.created_by, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = api
        .apps()
        .save(caller.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    let _ = api.record_edit(caller.tenant, &rec).await;
    Json(json!({
        "application": app_view(app, now),
        "audit": rec,
    }))
    .into_response()
}

async fn merge_apps(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(req): Json<MergeRequest>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let mut into = match api.apps().get(caller.tenant, req.into).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.into)),
        Err(e) => return store_err(e),
    };
    let from = match api.apps().get(caller.tenant, req.from).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.from)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let now = api.clock.now();
    let rec = match merge(&mut into, &from, &ev, &caller.created_by, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = api
        .apps()
        .save(caller.tenant, std::slice::from_ref(&into), &[from.id])
        .await
    {
        return store_err(e);
    }
    let _ = api.record_edit(caller.tenant, &rec).await;
    Json(json!({
        "application": app_view(into, now),
        "removed": from.id,
        "audit": rec,
    }))
    .into_response()
}

async fn split_app(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Json(req): Json<SplitRequest>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let mut app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let now = api.clock.now();
    let Some(new_id) = crate::discovery::routes::new_id(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate application ID",
        );
    };
    let by = match req.by {
        SplitByRequest::VersionPrefix { prefix } => SplitBy::VersionPrefix(prefix),
        SplitByRequest::Folder { folder } => SplitBy::Folder(folder),
        SplitByRequest::Files { files } => SplitBy::Files(files),
    };
    let (created, rec) = match split(
        &mut app,
        &by,
        new_id,
        &req.name,
        &ev,
        &caller.created_by,
        now,
    ) {
        Ok(v) => v,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = api
        .apps()
        .save(caller.tenant, &[app.clone(), created.clone()], &[])
        .await
    {
        return store_err(e);
    }
    let _ = api.record_edit(caller.tenant, &rec).await;
    (
        StatusCode::CREATED,
        Json(json!({
            "application": app_view(app, now),
            "created": app_view(created, now),
            "audit": rec,
        })),
    )
        .into_response()
}

async fn move_app_members(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(req): Json<MoveMembersRequest>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    if req.files.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "files must not be empty");
    }
    let mut from = match api.apps().get(caller.tenant, req.from).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.from)),
        Err(e) => return store_err(e),
    };
    let mut to = match api.apps().get(caller.tenant, req.to).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.to)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let now = api.clock.now();
    let rec = match move_members(&mut from, &mut to, &req.files, &ev, &caller.created_by, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = api
        .apps()
        .save(caller.tenant, &[from.clone(), to.clone()], &[])
        .await
    {
        return store_err(e);
    }
    let _ = api.record_edit(caller.tenant, &rec).await;
    Json(json!({
        "from": app_view(from, now),
        "to": app_view(to, now),
        "audit": rec,
    }))
    .into_response()
}

async fn confirm_members(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Json(req): Json<ConfirmMembersRequest>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    if req.files.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "files must not be empty");
    }
    let mut app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let now = api.clock.now();
    let mut audits = Vec::with_capacity(req.files.len());
    for sha in req.files {
        audits.push(confirm(&mut app, sha, &ev, &caller.created_by, now));
    }
    if let Err(e) = api
        .apps()
        .save(caller.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    for rec in &audits {
        let _ = api.record_edit(caller.tenant, rec).await;
    }
    Json(json!({
        "application": app_view(app, now),
        "audits": audits,
    }))
    .into_response()
}

async fn remove_app_member(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Json(req): Json<RemoveMemberRequest>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let mut app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let now = api.clock.now();
    let rec = match remove_member(&mut app, req.sha256, &ev, &caller.created_by, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = api
        .apps()
        .save(caller.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    let _ = api.record_edit(caller.tenant, &rec).await;
    Json(json!({
        "application": app_view(app, now),
        "audit": rec,
    }))
    .into_response()
}

async fn get_dependencies(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_READ) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let all_apps = api.apps().list(caller.tenant).await.unwrap_or_default();
    let deps: Vec<DependencyView> = missing_dependencies(&app, &all_apps, &ev)
        .into_iter()
        .map(|d| DependencyView {
            consistent: is_consistent(&d),
            dependency: d,
        })
        .collect();
    Json(json!({
        "application_id": id,
        "missing_dependencies": deps,
    }))
    .into_response()
}

async fn add_dependencies(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    body: Option<Json<AddDependenciesRequest>>,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let all_apps = match api.apps().list(caller.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let Some(mut target) = all_apps.iter().find(|a| a.id == id).cloned() else {
        return edit_err(EditError::UnknownApplication(id));
    };
    let ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let missing = missing_dependencies(&target, &all_apps, &ev);
    let to_add: Vec<Sha256Hex> = match req.files {
        Some(selected) => selected,
        None => missing
            .iter()
            .filter(|d| is_consistent(d) && (req.include_shared || d.shared_component.is_none()))
            .map(|d| d.sha256)
            .collect(),
    };
    if to_add.is_empty() {
        return Json(json!({
            "application": app_view(target, api.clock.now()),
            "added": [],
        }))
        .into_response();
    }
    let now = api.clock.now();
    let mut audits = Vec::with_capacity(to_add.len());
    for &sha in &to_add {
        audits.push(confirm(&mut target, sha, &ev, &caller.created_by, now));
    }
    if let Err(e) = api
        .apps()
        .save(caller.tenant, std::slice::from_ref(&target), &[])
        .await
    {
        return store_err(e);
    }
    for rec in &audits {
        let _ = api.record_edit(caller.tenant, rec).await;
    }
    Json(json!({
        "application": app_view(target, now),
        "added": to_add,
        "audits": audits,
    }))
    .into_response()
}

async fn import_capture(
    State(api): State<Api>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    body: axum::body::Bytes,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let key_pin = match parse_key_pin(raw.as_deref()) {
        Ok(p) => p,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let (capture, signer_key) = match CaptureFile::parse_with_key(&body, key_pin) {
        Ok(c) => c,
        Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let now = api.clock.now();
    let (Some(app_id), Some(capture_dev)) = (
        crate::discovery::routes::new_id(now),
        crate::discovery::routes::new_id(now),
    ) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate capture ID",
        );
    };
    if let Err(msg) = api.put_captured_identities(caller.tenant, &capture).await {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    let mut ev = match api.load_evidence(caller.tenant).await {
        Ok(e) => e,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    capture.add_to(&mut ev, HostId(capture_dev));
    let mut app = match capture_to_app(&capture, app_id, &ev) {
        Ok(a) => a,
        Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    if let Ok(snapshot) = crate::catalogue::store::Store::postgres(api.db.clone())
        .read(caller.tenant)
        .await
    {
        let entries = snapshot.state.effective();
        apply_catalogue_categories(std::slice::from_mut(&mut app), &entries, &ev);
    }
    if let Err(e) = api
        .apps()
        .save(caller.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    let duplicates = capture.duplicates();
    if let Err(msg) = api
        .put_capture(caller.tenant, app.id, &capture, signer_key, now)
        .await
    {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "application": app_view(app, now),
            "duplicates": duplicates,
            "signer_key_sha256": signer_key,
        })),
    )
        .into_response()
}

async fn rescan_capture(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    RawQuery(raw): RawQuery,
    body: axum::body::Bytes,
) -> Response {
    let caller = match api.authorize(&headers, SCOPE_WRITE) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let params = crate::discovery::routes::query(raw.as_deref());
    let get_param = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let csv = get_param("format") == Some("csv");
    let apply = get_param("apply") == Some("true");
    let key_pin = match parse_key_pin(raw.as_deref()) {
        Ok(p) => p,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };

    let existing_app = match api.apps().get(caller.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let before = match api.get_capture(caller.tenant, id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return problem(
                StatusCode::CONFLICT,
                format!("application {id} has no stored capture baseline to rescan against"),
            );
        }
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let (now_capture, signer_key) = match CaptureFile::parse_with_key(&body, key_pin) {
        Ok(c) => c,
        Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let changes: Vec<RescanLine> = rescan(&before, &now_capture);
    let now = api.clock.now();
    let updated_app = if apply {
        let Some(dev_id) = crate::discovery::routes::new_id(now) else {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not generate capture ID",
            );
        };
        if let Err(msg) = api
            .put_captured_identities(caller.tenant, &now_capture)
            .await
        {
            return problem(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
        let mut ev = match api.load_evidence(caller.tenant).await {
            Ok(e) => e,
            Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
        };
        now_capture.add_to(&mut ev, HostId(dev_id));
        let mut rebuilt = match capture_to_app(&now_capture, existing_app.id, &ev) {
            Ok(a) => a,
            Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        };
        if existing_app.custom_name {
            rebuilt.name = existing_app.name;
            rebuilt.custom_name = true;
        }
        if let Ok(snapshot) = crate::catalogue::store::Store::postgres(api.db.clone())
            .read(caller.tenant)
            .await
        {
            let entries = snapshot.state.effective();
            apply_catalogue_categories(std::slice::from_mut(&mut rebuilt), &entries, &ev);
        }
        if let Err(e) = api
            .apps()
            .save(caller.tenant, std::slice::from_ref(&rebuilt), &[])
            .await
        {
            return store_err(e);
        }
        if let Err(msg) = api
            .put_capture(caller.tenant, id, &now_capture, signer_key, now)
            .await
        {
            return problem(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
        Some(app_view(rebuilt, now))
    } else {
        None
    };

    if csv {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
            rescan_csv(&changes),
        )
            .into_response();
    }

    let count = |st: RescanStatus| changes.iter().filter(|c| c.status == st).count();
    let summary = json!({
        "unchanged": count(RescanStatus::Unchanged),
        "changed": count(RescanStatus::Changed),
        "missing": count(RescanStatus::Missing),
        "new": count(RescanStatus::New),
    });
    Json(json!({
        "application_id": id,
        "changes": changes,
        "summary": summary,
        "duplicates": now_capture.duplicates(),
        "application": updated_app,
        "signer_key_sha256": signer_key,
    }))
    .into_response()
}
