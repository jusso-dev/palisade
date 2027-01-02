//! HTTP route handlers closing the remaining REST resource coverage gaps (#186).
//!
//! Mounted inside [`crate::mgmt::routes::router`] before `credential_middleware`,
//! with every route declared in [`crate::mgmt::routes::ROUTE_SPECS`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::confirm::{SensitiveEndpointKind, emit_sensitive_audit, require_destructive_confirm};
use super::inventory::{build_coverage_report, render_coverage_markdown};
use super::{
    CatalogueError, CategoryRecord, CertificateRecord, DEFAULT_INVENTORY_LIMIT, HashListEntry,
    HashListKind, ImportFidelityReport, ImportFormat, ImportMode, ImportRecord, ImportStatus,
    InventoryFileRecord, MAX_HASH_BATCH, MAX_IMPORT_CATEGORIES, MAX_INVENTORY_LIMIT,
    PublisherRecord, SETTINGS_SECTIONS, ScheduledTaskKind, ScheduledTaskStatus, TrustState,
    normalize_sha256, scrub_proxy_url, sha256_hex_bytes, validate_category_fields,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::{AccountStatus, Principal};
use crate::mgmt::identity::scim;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body,
    forbidden_missing_perm, next_id_or_500, parse_query_map, problem_resp,
};

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Builds the `/api/v1/...` resource-coverage router merged into
/// [`crate::mgmt::routes::router`].
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/catalogue/coverage", get(get_catalogue_coverage))
        .route("/api/v1/hashes/query", post(post_hashes_query))
        .route("/api/v1/hashes/batch", post(post_hashes_batch))
        .route("/api/v1/inventory/search", get(get_inventory_search))
        .route("/api/v1/certificates", get(get_certificates))
        .route("/api/v1/certificates/{id}", patch(patch_certificate))
        .route("/api/v1/publishers", get(get_publishers))
        .route("/api/v1/publishers/{id}", patch(patch_publisher))
        .route(
            "/api/v1/categories",
            get(get_categories).post(post_categories),
        )
        .route(
            "/api/v1/categories/{id}",
            patch(patch_category).delete(delete_category),
        )
        .route(
            "/api/v1/scheduled-tasks",
            get(get_scheduled_tasks).post(post_scheduled_tasks),
        )
        .route(
            "/api/v1/scheduled-tasks/{id}/actions/abort",
            post(post_scheduled_task_abort),
        )
        .route(
            "/api/v1/scheduled-tasks/{id}/actions/run-now",
            post(post_scheduled_task_run_now),
        )
        .route(
            "/api/v1/settings/{section}",
            get(get_settings_section).put(put_settings_section),
        )
        .route("/api/v1/imports", post(post_imports))
        .route("/api/v1/imports/{id}", get(get_import))
        .route("/api/v1/exports/bundles", post(post_exports_bundles))
        .route("/api/v1/scim/v2/Users", get(get_scim_users))
        .route("/api/v1/scim/v2/Groups", get(get_scim_groups))
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    permission: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(permission), None).await
}

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn created(v: Value) -> Response {
    (StatusCode::CREATED, axum::Json(v)).into_response()
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn map_error(err: CatalogueError) -> Response {
    match err {
        CatalogueError::NotFound(msg) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        CatalogueError::Validation(msg) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        ),
        CatalogueError::Conflict(msg) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        CatalogueError::Internal(msg) => problem_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "service-unavailable",
            "Service unavailable",
            msg,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    category: AuditCategory,
    severity: AuditSeverity,
    action: &str,
    target_type: &str,
    target_id: &str,
    before: Option<Value>,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        category,
        AuditOutcome::Success,
        severity,
        target_type,
        target_id,
        target_id,
        before,
        after,
        None,
        None,
    )
    .await
}

// ============================================================================
// GET /api/v1/catalogue/coverage
// ============================================================================

async fn get_catalogue_coverage(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    if let Err(resp) = auth(&state, &headers, &Method::GET, "api.use").await {
        return *resp;
    }
    let q = parse_query_map(raw.as_deref());
    let format = q
        .get("format")
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let wants_markdown = format == "markdown"
        || format == "md"
        || (format.is_empty()
            && headers
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.to_ascii_lowercase().contains("text/markdown")));

    if wants_markdown {
        let md = render_coverage_markdown();
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
            md,
        )
            .into_response();
    }

    ok(to_json(&build_coverage_report()))
}

// ============================================================================
// POST /api/v1/hashes/query & POST /api/v1/hashes/batch
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HashQueryRequest {
    hashes: Vec<String>,
}

async fn post_hashes_query(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "file.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: HashQueryRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let results = match state
        .api_catalogue
        .query_hashes(&principal.acting_tenant, &req.hashes)
    {
        Ok(r) => r,
        Err(e) => return map_error(e),
    };
    let allowed = results.iter().filter(|r| r.status == "allow").count();
    let blocked = results.iter().filter(|r| r.status == "block").count();
    let unknown = results.iter().filter(|r| r.status == "unknown").count();
    ok(json!({
        "results": to_json(&results),
        "summary": {
            "queried": results.len(),
            "allowed": allowed,
            "blocked": blocked,
            "unknown": unknown,
        }
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HashBatchAction {
    Add,
    Remove,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum HashBatchItem {
    Plain(String),
    Detailed {
        sha256: String,
        #[serde(default)]
        note: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HashBatchRequest {
    action: HashBatchAction,
    list: HashListKind,
    hashes: Vec<HashBatchItem>,
    #[serde(default)]
    reason: Option<String>,
}

async fn post_hashes_batch(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "rule.manage_hash").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: HashBatchRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let is_remove = matches!(req.action, HashBatchAction::Remove);
    let confirmed_via = if is_remove {
        match require_destructive_confirm(&headers, raw.as_deref(), "bulk hash removal") {
            Ok(src) => Some(src),
            Err(r) => return *r,
        }
    } else {
        None
    };

    let entries: Vec<(String, Option<String>)> = req
        .hashes
        .into_iter()
        .map(|item| match item {
            HashBatchItem::Plain(h) => (h, None),
            HashBatchItem::Detailed { sha256, note } => (sha256, note),
        })
        .collect();

    let now = state.now_rfc3339();
    let (preview_applied, preview_unchanged, preview_total) = match state
        .api_catalogue
        .preview_batch_mutate_hashes(&principal.acting_tenant, req.list, is_remove, &entries)
    {
        Ok(res) => res,
        Err(e) => return map_error(e),
    };

    let action_name = if is_remove {
        "hashes.batch_remove"
    } else {
        "hashes.batch_add"
    };
    if let Err(r) = emit_sensitive_audit(
        &state,
        &principal,
        &headers,
        SensitiveEndpointKind::BulkHashMutation,
        action_name,
        "hash_list",
        req.list.as_str(),
        req.list.as_str(),
        None,
        Some(json!({
            "list": req.list.as_str(),
            "applied": preview_applied,
            "unchanged": preview_unchanged,
            "total_in_list": preview_total,
        })),
        confirmed_via,
        req.reason,
    )
    .await
    {
        return *r;
    }

    let (applied, unchanged, total_in_list) = match state.api_catalogue.batch_mutate_hashes(
        &principal.acting_tenant,
        req.list,
        is_remove,
        &entries,
        &principal.id,
        &now,
    ) {
        Ok(res) => res,
        Err(e) => return map_error(e),
    };

    ok(json!({
        "action": if is_remove { "remove" } else { "add" },
        "list": req.list.as_str(),
        "applied": applied,
        "unchanged": unchanged,
        "total_in_list": total_in_list,
    }))
}

// ============================================================================
// GET /api/v1/inventory/search
// ============================================================================

fn fleet_file_name(path: Option<&str>, fact_name: Option<&str>) -> String {
    path.and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .or(fact_name.filter(|s| !s.is_empty()))
        .unwrap_or("unknown")
        .to_owned()
}

async fn load_fleet_files_best_effort(
    state: &MgmtState,
    tenant_id: &str,
    exact_hash: Option<&str>,
) -> Vec<crate::mgmt::fleet::files::FleetFile> {
    match state.fleet_files(tenant_id, exact_hash).await {
        Ok(files) => files,
        Err(e) => {
            tracing::warn!(error = %e, tenant = tenant_id, "fleet file query unavailable for catalogue overlay");
            Vec::new()
        }
    }
}

async fn fleet_observed_certificates(state: &MgmtState, tenant_id: &str) -> Vec<CertificateRecord> {
    let files = load_fleet_files_best_effort(state, tenant_id, None).await;
    let mut by_thumb: BTreeMap<String, CertificateRecord> = BTreeMap::new();
    for f in files {
        let Some(raw_tbs) = f.facts.signer_tbs.as_deref() else {
            continue;
        };
        let thumb = raw_tbs.trim().to_ascii_lowercase();
        if thumb.is_empty() {
            continue;
        }
        let subject = f
            .facts
            .publisher
            .clone()
            .unwrap_or_else(|| "Observed code signer".to_owned());
        by_thumb
            .entry(thumb.clone())
            .and_modify(|rec| {
                if f.first_seen > rec.updated_at {
                    rec.updated_at.clone_from(&f.first_seen);
                }
            })
            .or_insert_with(|| CertificateRecord {
                id: format!("fleet-cert-{thumb}"),
                tenant_id: tenant_id.to_owned(),
                thumbprint: thumb,
                subject,
                issuer: "Observed fleet code-signing chain".to_owned(),
                not_before: f.first_seen.clone(),
                not_after: String::new(),
                trust_state: TrustState::Neutral,
                reason: None,
                updated_by: None,
                updated_at: f.first_seen,
                revision: 1,
            });
    }
    by_thumb.into_values().collect()
}

async fn fleet_observed_publishers(state: &MgmtState, tenant_id: &str) -> Vec<PublisherRecord> {
    let files = load_fleet_files_best_effort(state, tenant_id, None).await;
    let mut by_name: BTreeMap<String, (PublisherRecord, BTreeSet<String>)> = BTreeMap::new();
    for f in files {
        let Some(raw_pub) = f.facts.publisher.as_deref() else {
            continue;
        };
        let name = raw_pub.trim();
        if name.is_empty() {
            continue;
        }
        let key = name.to_ascii_lowercase();
        let product_key = f
            .facts
            .signer_product
            .as_deref()
            .or(f.facts.product_name.as_deref())
            .unwrap_or(&f.sha256)
            .to_ascii_lowercase();
        let thumb = f
            .facts
            .signer_tbs
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let entry = by_name.entry(key.clone()).or_insert_with(|| {
            let digest = sha256_hex_bytes(key.as_bytes());
            (
                PublisherRecord {
                    id: format!("fleet-pub-{}", &digest[..24]),
                    tenant_id: tenant_id.to_owned(),
                    name: name.to_owned(),
                    thumbprint: thumb.clone(),
                    product_count: 0,
                    trust_state: TrustState::Neutral,
                    reason: None,
                    updated_by: None,
                    updated_at: f.first_seen.clone(),
                    revision: 1,
                },
                BTreeSet::new(),
            )
        });
        entry.1.insert(product_key);
        entry.0.product_count = u64::try_from(entry.1.len()).unwrap_or(u64::MAX);
        if entry.0.thumbprint.is_empty() && !thumb.is_empty() {
            entry.0.thumbprint = thumb;
        }
        if f.first_seen > entry.0.updated_at {
            entry.0.updated_at = f.first_seen;
        }
    }
    by_name.into_values().map(|(rec, _)| rec).collect()
}

async fn get_inventory_search(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "file.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let trust_state = match q.get("trust_state") {
        None => None,
        Some(raw_ts) => match TrustState::parse(raw_ts) {
            Some(ts) => Some(ts),
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown trust_state `{raw_ts}`"),
                );
            }
        },
    };
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(DEFAULT_INVENTORY_LIMIT, |n| n.clamp(1, MAX_INVENTORY_LIMIT));
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let hash_param = q
        .get("hash")
        .or_else(|| q.get("sha256"))
        .map(String::as_str);

    let exact_hash = hash_param.filter(|h| normalize_sha256(h).is_ok());
    let fleet_files =
        load_fleet_files_best_effort(&state, &principal.acting_tenant, exact_hash).await;
    if fleet_files.is_empty() {
        let (items, total) = state.api_catalogue.search_inventory(
            &principal.acting_tenant,
            q.get("q").map(String::as_str),
            q.get("name").map(String::as_str),
            hash_param,
            q.get("path").map(String::as_str),
            q.get("publisher").map(String::as_str),
            trust_state,
            offset,
            limit,
        );
        return ok(json!({
            "items": to_json(&items),
            "total": total,
            "limit": limit,
            "offset": offset,
        }));
    }

    let hash_trust: BTreeMap<String, TrustState> = state
        .api_catalogue
        .list_hashes(&principal.acting_tenant)
        .into_iter()
        .map(|h| {
            let ts = match h.list {
                HashListKind::Allow => TrustState::Trusted,
                HashListKind::Block => TrustState::Blocked,
            };
            (h.sha256, ts)
        })
        .collect();

    let mut merged: BTreeMap<String, InventoryFileRecord> = BTreeMap::new();
    for f in fleet_files {
        let trust = hash_trust
            .get(&f.sha256)
            .copied()
            .unwrap_or(TrustState::Neutral);
        let file_name = fleet_file_name(f.path.as_deref(), f.facts.file_name.as_deref());
        merged.insert(
            f.sha256.clone(),
            InventoryFileRecord {
                id: format!("fleet-{}", f.sha256),
                tenant_id: principal.acting_tenant.clone(),
                file_name,
                path: f.path.unwrap_or_default(),
                sha256: f.sha256,
                publisher: f.facts.publisher,
                computer_count: f.computers,
                first_seen: f.first_seen.clone(),
                last_seen: f.first_seen,
                trust_state: trust,
            },
        );
    }

    let (catalogue_items, _) = state.api_catalogue.search_inventory(
        &principal.acting_tenant,
        None,
        None,
        None,
        None,
        None,
        None,
        0,
        usize::MAX,
    );
    for mut rec in catalogue_items {
        if let Some(prev) = merged.get(&rec.sha256) {
            rec.computer_count = rec.computer_count.max(prev.computer_count);
            if rec.publisher.is_none() {
                rec.publisher.clone_from(&prev.publisher);
            }
            if rec.path.is_empty() {
                rec.path.clone_from(&prev.path);
            }
        }
        merged.insert(rec.sha256.clone(), rec);
    }

    let q_lc = q.get("q").map(|s| s.to_ascii_lowercase());
    let name_lc = q.get("name").map(|s| s.to_ascii_lowercase());
    let hash_lc = hash_param.map(str::to_ascii_lowercase);
    let path_lc = q.get("path").map(|s| s.to_ascii_lowercase());
    let pub_lc = q.get("publisher").map(|s| s.to_ascii_lowercase());

    let mut matched: Vec<InventoryFileRecord> = merged
        .into_values()
        .filter(|rec| {
            if let Some(ts) = trust_state
                && rec.trust_state != ts
            {
                return false;
            }
            if let Some(ref needle) = q_lc {
                let hit = rec.file_name.to_ascii_lowercase().contains(needle)
                    || rec.path.to_ascii_lowercase().contains(needle)
                    || rec.sha256.to_ascii_lowercase().contains(needle)
                    || rec
                        .publisher
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(needle));
                if !hit {
                    return false;
                }
            }
            if let Some(ref needle) = name_lc
                && !rec.file_name.to_ascii_lowercase().contains(needle)
            {
                return false;
            }
            if let Some(ref needle) = hash_lc
                && !rec.sha256.to_ascii_lowercase().contains(needle)
            {
                return false;
            }
            if let Some(ref needle) = path_lc
                && !rec.path.to_ascii_lowercase().contains(needle)
            {
                return false;
            }
            if let Some(ref needle) = pub_lc
                && !rec
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(needle))
            {
                return false;
            }
            true
        })
        .collect();

    matched.sort_by(|a, b| a.file_name.cmp(&b.file_name).then_with(|| a.id.cmp(&b.id)));
    let total = matched.len();
    let items: Vec<InventoryFileRecord> = matched.into_iter().skip(offset).take(limit).collect();

    ok(json!({
        "items": to_json(&items),
        "total": total,
        "limit": limit,
        "offset": offset,
    }))
}

// ============================================================================
// GET/PATCH /api/v1/certificates & GET/PATCH /api/v1/publishers
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustPatchRequest {
    trust_state: TrustState,
    #[serde(default)]
    reason: Option<String>,
}

async fn get_certificates(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "certificate.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let trust_state = match q.get("trust_state") {
        None => None,
        Some(raw_ts) => match TrustState::parse(raw_ts) {
            Some(ts) => Some(ts),
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown trust_state `{raw_ts}`"),
                );
            }
        },
    };
    let fleet_certs = fleet_observed_certificates(&state, &principal.acting_tenant).await;
    if fleet_certs.is_empty() {
        let items = state.api_catalogue.list_certificates(
            &principal.acting_tenant,
            trust_state,
            q.get("q").map(String::as_str),
        );
        return ok(json!({ "items": to_json(&items), "total": items.len() }));
    }

    let mut merged: BTreeMap<String, CertificateRecord> = fleet_certs
        .into_iter()
        .map(|c| (c.thumbprint.to_ascii_lowercase(), c))
        .collect();
    for c in state
        .api_catalogue
        .list_certificates(&principal.acting_tenant, None, None)
    {
        merged.insert(c.thumbprint.to_ascii_lowercase(), c);
    }
    let q_lc = q.get("q").map(|s| s.to_ascii_lowercase());
    let items: Vec<CertificateRecord> = merged
        .into_values()
        .filter(|c| {
            if let Some(ts) = trust_state
                && c.trust_state != ts
            {
                return false;
            }
            if let Some(ref needle) = q_lc {
                let hit = c.subject.to_ascii_lowercase().contains(needle)
                    || c.issuer.to_ascii_lowercase().contains(needle)
                    || c.thumbprint.to_ascii_lowercase().contains(needle);
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();
    ok(json!({ "items": to_json(&items), "total": items.len() }))
}

async fn patch_certificate(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "certificate.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: TrustPatchRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let (before, preview_after, from_fleet) = match state.api_catalogue.preview_patch_certificate(
        &principal.acting_tenant,
        &id,
        req.trust_state,
        req.reason.clone(),
        &principal.id,
        &now,
    ) {
        Ok((b, a)) => (b, a, false),
        Err(CatalogueError::NotFound(_)) => {
            let fleet_certs = fleet_observed_certificates(&state, &principal.acting_tenant).await;
            let Some(found) = fleet_certs
                .into_iter()
                .find(|c| c.id == id || c.thumbprint.eq_ignore_ascii_case(&id))
            else {
                return map_error(CatalogueError::NotFound(format!(
                    "certificate `{id}` not found"
                )));
            };
            let mut after = found.clone();
            after.trust_state = req.trust_state;
            after.reason = req.reason.clone();
            after.updated_by = Some(principal.id.clone());
            after.updated_at = now.clone();
            after.revision += 1;
            (found, after, true)
        }
        Err(e) => return map_error(e),
    };
    let severity = if preview_after.trust_state == TrustState::Blocked {
        AuditSeverity::Warning
    } else {
        AuditSeverity::Notice
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Rule,
        severity,
        "certificate.trust_state_updated",
        "certificate",
        &preview_after.id,
        Some(to_json(&before)),
        Some(to_json(&preview_after)),
    )
    .await
    {
        return *r;
    }
    let after = if from_fleet {
        state
            .api_catalogue
            .upsert_certificate(preview_after.clone());
        preview_after
    } else {
        match state.api_catalogue.patch_certificate(
            &principal.acting_tenant,
            &id,
            req.trust_state,
            req.reason,
            &principal.id,
            &now,
        ) {
            Ok((_, a)) => a,
            Err(e) => return map_error(e),
        }
    };
    ok(to_json(&after))
}

async fn get_publishers(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "rule.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let trust_state = match q.get("trust_state") {
        None => None,
        Some(raw_ts) => match TrustState::parse(raw_ts) {
            Some(ts) => Some(ts),
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown trust_state `{raw_ts}`"),
                );
            }
        },
    };
    let fleet_pubs = fleet_observed_publishers(&state, &principal.acting_tenant).await;
    if fleet_pubs.is_empty() {
        let items = state.api_catalogue.list_publishers(
            &principal.acting_tenant,
            trust_state,
            q.get("q").map(String::as_str),
        );
        return ok(json!({ "items": to_json(&items), "total": items.len() }));
    }

    let mut merged: BTreeMap<String, PublisherRecord> = fleet_pubs
        .into_iter()
        .map(|p| (p.name.to_ascii_lowercase(), p))
        .collect();
    for mut p in state
        .api_catalogue
        .list_publishers(&principal.acting_tenant, None, None)
    {
        let key = p.name.to_ascii_lowercase();
        if let Some(fleet) = merged.get(&key) {
            p.product_count = p.product_count.max(fleet.product_count);
            if p.thumbprint.is_empty() {
                p.thumbprint.clone_from(&fleet.thumbprint);
            }
        }
        merged.insert(key, p);
    }
    let q_lc = q.get("q").map(|s| s.to_ascii_lowercase());
    let items: Vec<PublisherRecord> = merged
        .into_values()
        .filter(|p| {
            if let Some(ts) = trust_state
                && p.trust_state != ts
            {
                return false;
            }
            if let Some(ref needle) = q_lc {
                let hit = p.name.to_ascii_lowercase().contains(needle)
                    || p.thumbprint.to_ascii_lowercase().contains(needle);
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();
    ok(json!({ "items": to_json(&items), "total": items.len() }))
}

async fn patch_publisher(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "rule.manage_publisher").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: TrustPatchRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let (before, preview_after, from_fleet) = match state.api_catalogue.preview_patch_publisher(
        &principal.acting_tenant,
        &id,
        req.trust_state,
        req.reason.clone(),
        &principal.id,
        &now,
    ) {
        Ok((b, a)) => (b, a, false),
        Err(CatalogueError::NotFound(_)) => {
            let fleet_pubs = fleet_observed_publishers(&state, &principal.acting_tenant).await;
            let Some(found) = fleet_pubs
                .into_iter()
                .find(|p| p.id == id || p.name.eq_ignore_ascii_case(&id))
            else {
                return map_error(CatalogueError::NotFound(format!(
                    "publisher `{id}` not found"
                )));
            };
            let mut after = found.clone();
            after.trust_state = req.trust_state;
            after.reason = req.reason.clone();
            after.updated_by = Some(principal.id.clone());
            after.updated_at = now.clone();
            after.revision += 1;
            (found, after, true)
        }
        Err(e) => return map_error(e),
    };
    let severity = if preview_after.trust_state == TrustState::Blocked {
        AuditSeverity::Warning
    } else {
        AuditSeverity::Notice
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Rule,
        severity,
        "publisher.trust_state_updated",
        "publisher",
        &preview_after.id,
        Some(to_json(&before)),
        Some(to_json(&preview_after)),
    )
    .await
    {
        return *r;
    }
    let after = if from_fleet {
        state.api_catalogue.upsert_publisher(preview_after.clone());
        preview_after
    } else {
        match state.api_catalogue.patch_publisher(
            &principal.acting_tenant,
            &id,
            req.trust_state,
            req.reason,
            &principal.id,
            &now,
        ) {
            Ok((_, a)) => a,
            Err(e) => return map_error(e),
        }
    };
    ok(to_json(&after))
}

// ============================================================================
// GET/POST /api/v1/categories & PATCH/DELETE /api/v1/categories/{id}
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCategoryRequest {
    name: String,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    colour: Option<String>,
    #[serde(default)]
    parent_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchCategoryRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    colour: Option<Option<String>>,
    #[serde(default)]
    parent_id: Option<Option<String>>,
}

async fn get_categories(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let items = state.api_catalogue.list_categories(
        &principal.acting_tenant,
        q.get("q").map(String::as_str),
        q.get("parent_id").map(String::as_str),
    );
    ok(json!({ "items": to_json(&items), "total": items.len() }))
}

async fn post_categories(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateCategoryRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(u) => u.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let preview = match state.api_catalogue.preview_create_category(
        id.clone(),
        &principal.acting_tenant,
        &req.name,
        req.slug.as_deref(),
        &req.description,
        req.colour.clone(),
        req.parent_id.clone(),
        &principal.id,
        &now,
    ) {
        Ok(c) => c,
        Err(e) => return map_error(e),
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Policy,
        AuditSeverity::Notice,
        "category.created",
        "category",
        &preview.id,
        None,
        Some(to_json(&preview)),
    )
    .await
    {
        return *r;
    }
    let rec = match state.api_catalogue.create_category(
        id,
        &principal.acting_tenant,
        req.name,
        req.slug,
        req.description,
        req.colour,
        req.parent_id,
        &principal.id,
        &now,
    ) {
        Ok(c) => c,
        Err(e) => return map_error(e),
    };
    created(to_json(&rec))
}

async fn patch_category(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PatchCategoryRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let (before, preview_after) = match state.api_catalogue.preview_patch_category(
        &principal.acting_tenant,
        &id,
        req.name.as_deref(),
        req.description.as_deref(),
        req.colour.clone(),
        req.parent_id.clone(),
        &now,
    ) {
        Ok(pair) => pair,
        Err(e) => return map_error(e),
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Policy,
        AuditSeverity::Notice,
        "category.updated",
        "category",
        &id,
        Some(to_json(&before)),
        Some(to_json(&preview_after)),
    )
    .await
    {
        return *r;
    }
    let (_, after) = match state.api_catalogue.patch_category(
        &principal.acting_tenant,
        &id,
        req.name,
        req.description,
        req.colour,
        req.parent_id,
        &now,
    ) {
        Ok(pair) => pair,
        Err(e) => return map_error(e),
    };
    ok(to_json(&after))
}

async fn delete_category(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::DELETE, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let confirmed_via =
        match require_destructive_confirm(&headers, raw.as_deref(), "delete category") {
            Ok(src) => src,
            Err(r) => return *r,
        };
    let preview_removed = match state
        .api_catalogue
        .preview_delete_category(&principal.acting_tenant, &id)
    {
        Ok(c) => c,
        Err(e) => return map_error(e),
    };
    if let Err(r) = emit_sensitive_audit(
        &state,
        &principal,
        &headers,
        SensitiveEndpointKind::DestructiveDelete,
        "category.deleted",
        "category",
        &id,
        &preview_removed.name,
        Some(to_json(&preview_removed)),
        None,
        Some(confirmed_via),
        None,
    )
    .await
    {
        return *r;
    }
    if let Err(e) = state
        .api_catalogue
        .delete_category(&principal.acting_tenant, &id)
    {
        return map_error(e);
    }
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// Scheduled Tasks (/api/v1/scheduled-tasks)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateScheduledTaskRequest {
    name: String,
    task_type: ScheduledTaskKind,
    schedule_cron: String,
    #[serde(default)]
    target_group_ids: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AbortTaskRequest {
    #[serde(default)]
    reason: Option<String>,
}

async fn get_scheduled_tasks(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "deploy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let status = match q.get("status") {
        None => None,
        Some(raw_st) => match raw_st.trim().to_ascii_lowercase().as_str() {
            "idle" => Some(ScheduledTaskStatus::Idle),
            "running" => Some(ScheduledTaskStatus::Running),
            "aborted" => Some(ScheduledTaskStatus::Aborted),
            "completed" => Some(ScheduledTaskStatus::Completed),
            _ => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown scheduled task status `{raw_st}`"),
                );
            }
        },
    };
    let enabled = match q.get("enabled") {
        None => None,
        Some(raw_en) => match raw_en.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("invalid boolean `enabled={raw_en}`"),
                );
            }
        },
    };
    let items = state
        .api_catalogue
        .list_scheduled_tasks(&principal.acting_tenant, status, enabled);
    ok(json!({ "items": to_json(&items), "total": items.len() }))
}

async fn post_scheduled_tasks(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "deploy.execute").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateScheduledTaskRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(u) => u.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let preview = match state.api_catalogue.preview_create_scheduled_task(
        id.clone(),
        &principal.acting_tenant,
        &req.name,
        req.task_type,
        &req.schedule_cron,
        req.target_group_ids.clone(),
        req.enabled,
        &principal.id,
        &now,
    ) {
        Ok(t) => t,
        Err(e) => return map_error(e),
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Deploy,
        AuditSeverity::Notice,
        "scheduled_task.created",
        "scheduled_task",
        &preview.id,
        None,
        Some(to_json(&preview)),
    )
    .await
    {
        return *r;
    }
    let task = match state.api_catalogue.create_scheduled_task(
        id,
        &principal.acting_tenant,
        req.name,
        req.task_type,
        req.schedule_cron,
        req.target_group_ids,
        req.enabled,
        &principal.id,
        &now,
    ) {
        Ok(t) => t,
        Err(e) => return map_error(e),
    };
    created(to_json(&task))
}

async fn post_scheduled_task_run_now(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "deploy.execute").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let run_id = match next_id_or_500(&state) {
        Ok(u) => u.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    if let Err(e) = state
        .api_catalogue
        .preview_run_scheduled_task_now(&principal.acting_tenant, &id)
    {
        return map_error(e);
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Deploy,
        AuditSeverity::Notice,
        "scheduled_task.run_now",
        "scheduled_task",
        &id,
        None,
        Some(json!({ "run_id": run_id, "status": "running" })),
    )
    .await
    {
        return *r;
    }
    let task = match state.api_catalogue.run_scheduled_task_now(
        &principal.acting_tenant,
        &id,
        run_id.clone(),
        &now,
    ) {
        Ok(t) => t,
        Err(e) => return map_error(e),
    };
    ok(json!({ "task": to_json(&task), "run_id": run_id }))
}

async fn post_scheduled_task_abort(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "deploy.pause_resume").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: AbortTaskRequest = if body.is_empty() {
        AbortTaskRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(r) => r,
            Err(r) => return *r,
        }
    };
    let now = state.now_rfc3339();
    let preview = match state.api_catalogue.preview_abort_scheduled_task(
        &principal.acting_tenant,
        &id,
        req.reason.clone(),
        &now,
    ) {
        Ok(t) => t,
        Err(e) => return map_error(e),
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Deploy,
        AuditSeverity::Warning,
        "scheduled_task.aborted",
        "scheduled_task",
        &id,
        None,
        Some(to_json(&preview)),
    )
    .await
    {
        return *r;
    }
    let task = match state.api_catalogue.abort_scheduled_task(
        &principal.acting_tenant,
        &id,
        req.reason,
        &now,
    ) {
        Ok(t) => t,
        Err(e) => return map_error(e),
    };
    ok(json!({ "task": to_json(&task) }))
}

// ============================================================================
// GET/PUT /api/v1/settings/{section}
// ============================================================================

async fn get_settings_section(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(section): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "instance.settings_view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut bundle = state
        .api_catalogue
        .get_settings_bundle(&principal.acting_tenant);
    if let Some(tenant) = state.tenants.get(&principal.acting_tenant) {
        bundle.retention.events_days = tenant.settings.retention_days_events;
        bundle.retention.audit_days = tenant.settings.retention_days_audit;
        bundle.auth.mfa_required = tenant.settings.mfa_required;
        bundle.auth.session_idle_timeout_mins =
            u32::try_from(tenant.settings.idle_timeout_mins).unwrap_or(30);
        bundle.auth.session_max_lifetime_hours =
            u32::try_from((tenant.settings.absolute_timeout_mins / 60).max(1)).unwrap_or(12);
        if tenant.settings.sso_only {
            bundle
                .auth
                .allowed_methods
                .retain(|m| !m.eq_ignore_ascii_case("local"));
            if bundle.auth.allowed_methods.is_empty() {
                bundle.auth.allowed_methods.push("oidc".to_owned());
            }
        } else if !bundle
            .auth
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case("local"))
        {
            bundle.auth.allowed_methods.insert(0, "local".to_owned());
        }
    }
    let settings = match section.as_str() {
        "smtp" => to_json(&bundle.smtp),
        "auth" => to_json(&bundle.auth),
        "password_policy" => to_json(&bundle.password_policy),
        "retention" => to_json(&bundle.retention),
        "proxy" => to_json(&bundle.proxy),
        _ => {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "unknown-settings-section",
                "Unknown settings section",
                format!(
                    "unknown settings section `{section}`; supported sections: {}",
                    SETTINGS_SECTIONS.join(", ")
                ),
            );
        }
    };
    let revision = bundle.revisions.get(&section).copied().unwrap_or(1);
    let updated_at = bundle.updated_at.get(&section).cloned();
    ok(json!({
        "section": section,
        "tenant_id": principal.acting_tenant,
        "revision": revision,
        "updated_at": updated_at,
        "settings": settings,
    }))
}

async fn put_settings_section(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(section): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, "instance.settings_manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !SETTINGS_SECTIONS.contains(&section.as_str()) {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "unknown-settings-section",
            "Unknown settings section",
            format!(
                "unknown settings section `{section}`; supported sections: {}",
                SETTINGS_SECTIONS.join(", ")
            ),
        );
    }
    let payload: Value = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let (mut before, preview_after) = match state.api_catalogue.preview_update_settings_section(
        &principal.acting_tenant,
        &section,
        payload.clone(),
    ) {
        Ok(res) => res,
        Err(e) => return map_error(e),
    };
    // Prepare tenant-backed retention/auth settings updates before auditing so
    // that audit runs fail-closed BEFORE any mutation and any subsequent
    // failure rolls back `tenants.update_tenant`.
    let tenant_sync_plan = if section == "retention" {
        let parsed: super::RetentionSettings = match serde_json::from_value(payload.clone()) {
            Ok(v) => v,
            Err(e) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("invalid retention settings: {e}"),
                );
            }
        };
        if let Err(e) = super::validate_retention(&parsed) {
            return map_error(e);
        }
        state.tenants.get(&principal.acting_tenant).map(|tenant| {
            let prev_settings = tenant.settings;
            before["events_days"] = json!(prev_settings.retention_days_events);
            before["audit_days"] = json!(prev_settings.retention_days_audit);
            let mut next_settings = prev_settings.clone();
            next_settings.retention_days_events = parsed.events_days;
            next_settings.retention_days_audit = parsed.audit_days;
            (tenant.id, prev_settings, next_settings)
        })
    } else if section == "auth" {
        let parsed: super::AuthSettings = match serde_json::from_value(payload.clone()) {
            Ok(v) => v,
            Err(e) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("invalid auth settings: {e}"),
                );
            }
        };
        if let Err(e) = super::validate_auth(&parsed) {
            return map_error(e);
        }
        state.tenants.get(&principal.acting_tenant).map(|tenant| {
            let prev_settings = tenant.settings;
            before["mfa_required"] = json!(prev_settings.mfa_required);
            before["session_idle_timeout_mins"] = json!(prev_settings.idle_timeout_mins);
            before["session_max_lifetime_hours"] =
                json!((prev_settings.absolute_timeout_mins / 60).max(1));
            let mut next_settings = prev_settings.clone();
            next_settings.mfa_required = parsed.mfa_required;
            next_settings.idle_timeout_mins = i64::from(parsed.session_idle_timeout_mins);
            next_settings.absolute_timeout_mins = i64::from(parsed.session_max_lifetime_hours) * 60;
            next_settings.sso_only = !parsed
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case("local"));
            (tenant.id, prev_settings, next_settings)
        })
    } else {
        None
    };

    if let Err(r) = emit_sensitive_audit(
        &state,
        &principal,
        &headers,
        SensitiveEndpointKind::SettingsMutation,
        "settings.updated",
        "settings_section",
        &section,
        &section,
        Some(before),
        Some(preview_after),
        None,
        None,
    )
    .await
    {
        return *r;
    }

    let applied_tenant_prev =
        if let Some((tenant_id, prev_settings, next_settings)) = tenant_sync_plan {
            if let Err(e) = state
                .tenants
                .update_tenant(&tenant_id, None, Some(next_settings), None)
            {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    e.to_string(),
                );
            }
            Some((tenant_id, prev_settings))
        } else {
            None
        };

    let (_, after, revision) = match state.api_catalogue.update_settings_section(
        &principal.acting_tenant,
        &section,
        payload,
        &now,
    ) {
        Ok(res) => res,
        Err(e) => {
            if let Some((tenant_id, prev_settings)) = applied_tenant_prev {
                let _ = state
                    .tenants
                    .update_tenant(&tenant_id, None, Some(prev_settings), None);
            }
            return map_error(e);
        }
    };
    ok(json!({
        "section": section,
        "tenant_id": principal.acting_tenant,
        "revision": revision,
        "updated_at": now,
        "settings": after,
    }))
}

// ============================================================================
// POST /api/v1/imports & GET /api/v1/imports/{id}
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportHashInput {
    sha256: String,
    #[serde(default = "default_allow")]
    list: HashListKind,
    #[serde(default)]
    note: Option<String>,
}

const fn default_allow() -> HashListKind {
    HashListKind::Allow
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportCategoryInput {
    name: String,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateImportRequest {
    format: ImportFormat,
    mode: ImportMode,
    source_name: String,
    #[serde(default)]
    payload: Option<Value>,
    #[serde(default)]
    hashes: Vec<ImportHashInput>,
    #[serde(default)]
    categories: Vec<ImportCategoryInput>,
}

async fn post_imports(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.import").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateImportRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if req.source_name.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "source_name must not be empty",
        );
    }
    if req.hashes.len() > MAX_HASH_BATCH {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!("hashes exceeds maximum batch size of {MAX_HASH_BATCH}"),
        );
    }
    if req.categories.len() > MAX_IMPORT_CATEGORIES {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!("categories exceeds maximum batch size of {MAX_IMPORT_CATEGORIES}"),
        );
    }

    // Mutating modes (`merge` / `replace`) must hold the mutation permissions
    // for the collections they modify; `replace` additionally requires explicit
    // destructive confirmation (`Prefer: confirm` or `?confirm=true`).
    if req.mode != ImportMode::DryRun {
        if !req.hashes.is_empty() && !principal.permissions.contains("rule.manage_hash") {
            return forbidden_missing_perm("rule.manage_hash");
        }
        if !req.categories.is_empty() && !principal.permissions.contains("policy.edit_draft") {
            return forbidden_missing_perm("policy.edit_draft");
        }
    }
    if req.mode == ImportMode::Replace
        && let Err(r) = require_destructive_confirm(&headers, raw.as_deref(), "replace import")
    {
        return *r;
    }

    let id = match next_id_or_500(&state) {
        Ok(u) => u.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let source_digest = sha256_hex_bytes(&body);

    let mut warnings = Vec::new();
    let mut unmapped_constructs = Vec::new();
    let mut valid_hashes: Vec<HashListEntry> = Vec::new();
    let mut skipped = 0usize;
    let mut lossy = 0usize;

    for h in &req.hashes {
        match normalize_sha256(&h.sha256) {
            Ok(norm) => valid_hashes.push(HashListEntry {
                sha256: norm,
                tenant_id: principal.acting_tenant.clone(),
                list: h.list,
                note: h.note.clone(),
                updated_by: principal.id.clone(),
                updated_at: now.clone(),
            }),
            Err(_) => {
                skipped += 1;
                warnings.push(format!("skipped invalid SHA-256 entry `{}`", h.sha256));
            }
        }
    }

    let mut valid_categories: Vec<(String, String, String)> = Vec::new();
    let mut seen_slugs = BTreeSet::new();
    for c in &req.categories {
        match validate_category_fields(&c.name, c.slug.as_deref(), &c.description) {
            Ok((trimmed_name, slug)) => {
                if !seen_slugs.insert(slug.clone()) {
                    skipped += 1;
                    warnings.push(format!("skipped duplicate category slug `{slug}`"));
                } else {
                    valid_categories.push((trimmed_name, slug, c.description.clone()));
                }
            }
            Err(CatalogueError::Validation(msg)) => {
                skipped += 1;
                warnings.push(format!("skipped invalid category: {msg}"));
            }
            Err(_) => {
                skipped += 1;
                warnings.push("skipped invalid category".to_owned());
            }
        }
    }

    if req.mode == ImportMode::Replace {
        if !req.hashes.is_empty() && valid_hashes.is_empty() {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "replace import contained no valid SHA-256 hashes",
            );
        }
        if !req.categories.is_empty() && valid_categories.is_empty() {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "replace import contained no valid categories",
            );
        }
    }

    // Format-specific payload inspection and real interop parsing (#186).
    let mut payload_items = 0usize;
    let mut payload_extracted_hashes = 0usize;
    if let Some(ref payload) = req.payload {
        if let Some(arr) = payload.as_array() {
            payload_items = arr.len();
        } else if let Some(raw_str) = payload.as_str() {
            let mut handled_by_interop = false;
            let detected = palisade_policy::interop::detect_format(raw_str.as_bytes());
            let import_opts = palisade_policy::interop::ImportOptions::default();

            let interop_result = match req.format {
                ImportFormat::OsNativeXml
                    if matches!(
                        detected,
                        Some(palisade_policy::interop::SourceFormat::CiXml)
                    ) =>
                {
                    handled_by_interop = true;
                    Some(palisade_policy::interop::ci_xml::import(
                        raw_str.as_bytes(),
                        &import_opts,
                    ))
                }
                ImportFormat::OsLegacyXml
                    if matches!(
                        detected,
                        Some(palisade_policy::interop::SourceFormat::LegacyXml)
                    ) =>
                {
                    handled_by_interop = true;
                    Some(palisade_policy::interop::legacy_xml::import(
                        raw_str.as_bytes(),
                        &import_opts,
                    ))
                }
                ImportFormat::CsvHashes => {
                    handled_by_interop = true;
                    let list_opts = palisade_policy::interop::list::ListOptions {
                        skip_invalid: true,
                        ..palisade_policy::interop::list::ListOptions::default()
                    };
                    let primary = palisade_policy::interop::list::import(
                        raw_str.as_bytes(),
                        &list_opts,
                        &import_opts,
                    );
                    let res = match primary {
                        Ok(outcome) => Ok(outcome),
                        Err(palisade_policy::interop::ImportError::Rows(_)) => {
                            let block_opts = palisade_policy::interop::list::ListOptions {
                                skip_invalid: true,
                                target: Some(palisade_policy::interop::list::ListTarget {
                                    rule_set: "Imported hash blocklist".to_owned(),
                                    kind: palisade_policy::model::RuleSetKind::Blocklist,
                                }),
                                ..palisade_policy::interop::list::ListOptions::default()
                            };
                            palisade_policy::interop::list::import(
                                raw_str.as_bytes(),
                                &block_opts,
                                &import_opts,
                            )
                        }
                        Err(e) => Err(e),
                    };
                    Some(res)
                }
                _ => None,
            };

            if let Some(res) = interop_result {
                match res {
                    Ok(outcome) => {
                        let summary = &outcome.report.summary;
                        let rule_count: usize = outcome
                            .document
                            .rule_sets
                            .iter()
                            .map(|rs| rs.rules.len())
                            .sum();
                        let reported_total =
                            summary.mapped + summary.approximated + summary.unsupported;
                        payload_items = reported_total.max(rule_count);
                        lossy += summary.approximated + summary.unsupported;
                        skipped += summary.unsupported;
                        for item in &outcome.report.items {
                            match item.fidelity {
                                palisade_policy::interop::Fidelity::Approximated
                                | palisade_policy::interop::Fidelity::Unsupported => {
                                    unmapped_constructs.push(item.construct.clone());
                                    warnings.push(format!("{}: {}", item.source, item.detail));
                                }
                                palisade_policy::interop::Fidelity::Mapped
                                | palisade_policy::interop::Fidelity::Informational => {}
                            }
                        }
                        for w in &outcome.warnings {
                            warnings.push(format!("{}: {}", w.code, w.message));
                        }
                        if req.format == ImportFormat::CsvHashes {
                            let mut existing_shas: BTreeSet<String> =
                                valid_hashes.iter().map(|h| h.sha256.clone()).collect();
                            for rs in &outcome.document.rule_sets {
                                for rule in &rs.rules {
                                    let list = match (&rule.action, rs.kind) {
                                        (palisade_policy::model::Action::Deny(_), _)
                                        | (_, palisade_policy::model::RuleSetKind::Blocklist) => {
                                            HashListKind::Block
                                        }
                                        _ => HashListKind::Allow,
                                    };
                                    let mut stack = vec![&rule.match_];
                                    while let Some(node) = stack.pop() {
                                        if let palisade_policy::model::Match::Criterion(c) = node
                                            && c.field == palisade_policy::model::Field::HashSha256
                                        {
                                            for val in &c.values {
                                                if let Ok(norm) = normalize_sha256(val)
                                                    && existing_shas.insert(norm.clone())
                                                {
                                                    valid_hashes.push(HashListEntry {
                                                        sha256: norm,
                                                        tenant_id: principal.acting_tenant.clone(),
                                                        list,
                                                        note: rule
                                                            .description
                                                            .clone()
                                                            .or_else(|| Some(rule.name.clone())),
                                                        updated_by: principal.id.clone(),
                                                        updated_at: now.clone(),
                                                    });
                                                    payload_extracted_hashes += 1;
                                                }
                                            }
                                        }
                                        for child in node.children() {
                                            stack.push(child);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        payload_items = raw_str.lines().filter(|l| !l.trim().is_empty()).count();
                        skipped += payload_items.max(1);
                        warnings.push(format!("interop parser rejected payload: {err}"));
                    }
                }
            }

            if !handled_by_interop {
                payload_items = raw_str.lines().filter(|l| !l.trim().is_empty()).count();
                if matches!(
                    req.format,
                    ImportFormat::OsNativeXml | ImportFormat::OsLegacyXml
                ) {
                    if raw_str.contains("FilePathCondition") || raw_str.contains("PathRule") {
                        lossy += 1;
                        unmapped_constructs.push("os_wildcard_path_condition".to_owned());
                        warnings.push(
                            "OS wildcard path rule narrowed to canonical Palisade path matcher"
                                .to_owned(),
                        );
                    }
                    if raw_str.contains("EKU") {
                        lossy += 1;
                        unmapped_constructs.push("extended_key_usage_filter".to_owned());
                        warnings.push(
                            "extended key usage filter requires manual review after import"
                                .to_owned(),
                        );
                    }
                }
            }
        } else if payload.is_object() {
            payload_items = 1;
        }
    }

    if valid_hashes.len() > MAX_HASH_BATCH {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!("imported hashes exceed maximum batch size of {MAX_HASH_BATCH}"),
        );
    }
    let has_hash_input = !req.hashes.is_empty() || payload_extracted_hashes > 0;
    if req.mode != ImportMode::DryRun
        && has_hash_input
        && !principal.permissions.contains("rule.manage_hash")
    {
        return forbidden_missing_perm("rule.manage_hash");
    }

    let payload_only_items = payload_items.saturating_sub(payload_extracted_hashes);
    let total_items = req.hashes.len() + req.categories.len() + payload_items;
    let imported_items =
        valid_hashes.len() + valid_categories.len() + payload_only_items.saturating_sub(lossy);

    let fidelity_score_pct = if total_items == 0 {
        100.0
    } else {
        let clean = imported_items.saturating_sub(lossy);
        let clean_u32 = u32::try_from(clean).unwrap_or(u32::MAX);
        let lossy_u32 = u32::try_from(lossy).unwrap_or(0);
        let total_u32 = u32::try_from(total_items).unwrap_or(1);
        let weighted = f64::from(clean_u32) + (f64::from(lossy_u32) * 0.5);
        ((weighted / f64::from(total_u32)) * 100.0).clamp(0.0, 100.0)
    };

    // Pre-allocate category IDs before auditing so CSPRNG failures happen
    // before audit or state mutation.
    let mut category_ids = Vec::with_capacity(valid_categories.len());
    if req.mode != ImportMode::DryRun {
        for _ in &valid_categories {
            match next_id_or_500(&state) {
                Ok(cid) => category_ids.push(cid.to_string()),
                Err(r) => return *r,
            }
        }
    }

    let status = match req.mode {
        ImportMode::DryRun => ImportStatus::DryRunComplete,
        ImportMode::Merge | ImportMode::Replace => ImportStatus::Completed,
    };

    let record = ImportRecord {
        id: id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        format: req.format,
        mode: req.mode,
        status,
        source_name: req.source_name.trim().to_owned(),
        source_digest,
        fidelity: ImportFidelityReport {
            total_items,
            imported_items,
            skipped_items: skipped,
            lossy_items: lossy,
            fidelity_score_pct,
            warnings,
            unmapped_constructs,
        },
        created_by: principal.id.clone(),
        created_at: now.clone(),
    };

    let severity = match req.mode {
        ImportMode::Replace => AuditSeverity::Warning,
        ImportMode::Merge | ImportMode::DryRun => AuditSeverity::Notice,
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        AuditCategory::Policy,
        severity,
        "policy.import_executed",
        "import",
        &id,
        None,
        Some(json!({
            "format": req.format.as_str(),
            "mode": req.mode.as_str(),
            "total_items": total_items,
            "fidelity_score_pct": fidelity_score_pct,
        })),
    )
    .await
    {
        return *r;
    }

    match req.mode {
        ImportMode::DryRun => {}
        ImportMode::Merge => {
            for entry in &valid_hashes {
                let _ = state.api_catalogue.batch_mutate_hashes(
                    &principal.acting_tenant,
                    entry.list,
                    false,
                    &[(entry.sha256.clone(), entry.note.clone())],
                    &principal.id,
                    &now,
                );
            }
            for ((name, slug, description), cat_id) in
                valid_categories.into_iter().zip(category_ids)
            {
                let _ = state.api_catalogue.create_category(
                    cat_id,
                    &principal.acting_tenant,
                    name,
                    Some(slug),
                    description,
                    None,
                    None,
                    &principal.id,
                    &now,
                );
            }
        }
        ImportMode::Replace => {
            if has_hash_input {
                state
                    .api_catalogue
                    .replace_hashes(&principal.acting_tenant, valid_hashes);
            }
            if !req.categories.is_empty() {
                let replaced_cats: Vec<CategoryRecord> = valid_categories
                    .into_iter()
                    .zip(category_ids)
                    .map(|((name, slug, description), cat_id)| CategoryRecord {
                        id: cat_id,
                        tenant_id: principal.acting_tenant.clone(),
                        name,
                        slug,
                        description,
                        colour: None,
                        parent_id: None,
                        created_by: principal.id.clone(),
                        created_at: now.clone(),
                        updated_at: now.clone(),
                        revision: 1,
                    })
                    .collect();
                if let Err(e) = state
                    .api_catalogue
                    .replace_categories(&principal.acting_tenant, replaced_cats)
                {
                    return map_error(e);
                }
            }
        }
    }

    state.api_catalogue.record_import(record.clone());
    created(to_json(&record))
}

async fn get_import(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(rec) = state
        .api_catalogue
        .get_import(&principal.acting_tenant, &id)
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            format!("import `{id}` not found"),
        );
    };
    ok(to_json(&rec))
}

// ============================================================================
// POST /api/v1/exports/bundles
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportBundleRequest {
    #[serde(default = "default_true")]
    include_policies: bool,
    #[serde(default = "default_true")]
    include_categories: bool,
    #[serde(default = "default_true")]
    include_hashes: bool,
    #[serde(default)]
    include_settings: bool,
    #[serde(default)]
    reason: Option<String>,
}

impl Default for ExportBundleRequest {
    fn default() -> Self {
        Self {
            include_policies: true,
            include_categories: true,
            include_hashes: true,
            include_settings: false,
            reason: None,
        }
    }
}

async fn post_exports_bundles(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.export").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ExportBundleRequest = if body.is_empty() {
        ExportBundleRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(r) => r,
            Err(r) => return *r,
        }
    };
    if req.include_settings && !principal.permissions.contains("instance.settings_view") {
        return forbidden_missing_perm("instance.settings_view");
    }
    let bundle_id = match next_id_or_500(&state) {
        Ok(u) => u.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_rfc3339();
    let tenant = &principal.acting_tenant;

    let policies = if req.include_policies {
        state.policies.list_policies(tenant, false)
    } else {
        Vec::new()
    };
    let categories = if req.include_categories {
        state.api_catalogue.list_categories(tenant, None, None)
    } else {
        Vec::new()
    };
    let hashes = if req.include_hashes {
        state.api_catalogue.list_hashes(tenant)
    } else {
        Vec::new()
    };
    let settings = if req.include_settings {
        let mut s = state.api_catalogue.get_settings_bundle(tenant);
        if let Some(t) = state.tenants.get(tenant) {
            s.retention.events_days = t.settings.retention_days_events;
            s.retention.audit_days = t.settings.retention_days_audit;
        }
        // Never leak credential references or proxy userinfo in exported bundles.
        s.smtp.secret_ref = None;
        s.proxy.https_proxy_url = s.proxy.https_proxy_url.as_deref().and_then(scrub_proxy_url);
        Some(s)
    } else {
        None
    };

    let payload = json!({
        "tenant_id": tenant,
        "schema_version": 1,
        "policies": to_json(&policies),
        "categories": to_json(&categories),
        "hashes": to_json(&hashes),
        "settings": to_json(&settings),
    });
    let canonical_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let content_digest = sha256_hex_bytes(&canonical_bytes);
    let signature = match state.api_catalogue.sign_bundle_digest(&content_digest) {
        Ok(sig) => sig,
        Err(e) => return map_error(e),
    };

    if let Err(r) = emit_sensitive_audit(
        &state,
        &principal,
        &headers,
        SensitiveEndpointKind::BundleExport,
        "export.bundle_created",
        "bundle_export",
        &bundle_id,
        &bundle_id,
        None,
        Some(json!({
            "content_digest": content_digest,
            "key_id": signature.key_id,
            "policies": policies.len(),
            "categories": categories.len(),
            "hashes": hashes.len(),
        })),
        None,
        req.reason,
    )
    .await
    {
        return *r;
    }

    ok(json!({
        "bundle_id": bundle_id,
        "tenant_id": tenant,
        "schema_version": 1,
        "exported_at": now,
        "exported_by": principal.id,
        "content_digest": content_digest,
        "signature": to_json(&signature),
        "counts": {
            "policies": policies.len(),
            "categories": categories.len(),
            "hashes": hashes.len(),
            "settings_sections": if settings.is_some() { SETTINGS_SECTIONS.len() } else { 0 },
        },
        "bundle": payload,
    }))
}

// ============================================================================
// GET /api/v1/scim/v2/Users & GET /api/v1/scim/v2/Groups
// ============================================================================

fn scim_pagination(q: &BTreeMap<String, String>) -> (usize, usize) {
    let start_index = q
        .get("startIndex")
        .or_else(|| q.get("startindex"))
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(1, |n| n.max(1));
    let count = q
        .get("count")
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(100, |n| n.min(scim::MAX_PAGE));
    (start_index, count)
}

fn scim_response(status: StatusCode, body: Value) -> Response {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (
        status,
        [(header::CONTENT_TYPE, "application/scim+json; charset=utf-8")],
        bytes,
    )
        .into_response();
    if status.is_client_error() || status.is_server_error() {
        resp.extensions_mut().insert(crate::http::ProtocolErrorBody);
    }
    resp
}

async fn get_scim_users(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "user.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let filter = match q.get("filter") {
        None => None,
        Some(f) => match scim::parse_filter(f) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST);
                return scim_response(status, err.body());
            }
        },
    };
    let (start_index, count) = scim_pagination(&q);
    let base = "/api/v1/scim/v2";

    let mut users = state.auth.list_users(&principal.acting_tenant);
    users.sort_by(|a, b| a.username.cmp(&b.username).then_with(|| a.id.cmp(&b.id)));

    let filtered: Vec<Value> = users
        .into_iter()
        .filter(|u| {
            let Some(ref flt) = filter else {
                return true;
            };
            scim::eval_filter(flt, &|attr| match attr {
                "username" => vec![u.username.clone()],
                "displayname" => vec![u.display_name.clone()],
                "emails.value" | "emails" => vec![u.email.clone()],
                "active" => vec![(u.status == AccountStatus::Active).to_string()],
                "id" => vec![u.id.clone()],
                _ => Vec::new(),
            })
        })
        .map(|u| {
            let fields = scim::UserFields {
                user_name: u.username,
                display_name: u.display_name,
                email: u.email,
                active: u.status == AccountStatus::Active,
                external_id: None,
                given_name: None,
                family_name: None,
            };
            scim::user_resource(&u.id, &fields, 0, 0, u.revision, base)
        })
        .collect();

    let total = filtered.len();
    let skip = start_index.saturating_sub(1);
    let page: Vec<Value> = filtered.into_iter().skip(skip).take(count).collect();
    scim_response(
        StatusCode::OK,
        scim::list_response(total, start_index, page),
    )
}

async fn get_scim_groups(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "user.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let filter = match q.get("filter") {
        None => None,
        Some(f) => match scim::parse_filter(f) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST);
                return scim_response(status, err.body());
            }
        },
    };
    let (start_index, count) = scim_pagination(&q);
    let base = "/api/v1/scim/v2";

    let bindings = state.rbac.list_bindings(&principal.acting_tenant);
    let users_by_id: BTreeMap<String, String> = state
        .auth
        .list_users(&principal.acting_tenant)
        .into_iter()
        .map(|u| (u.id, u.display_name))
        .collect();

    let mut roles = state.rbac.list_roles(&principal.acting_tenant);
    roles.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    let filtered: Vec<Value> = roles
        .into_iter()
        .filter(|r| {
            let Some(ref flt) = filter else {
                return true;
            };
            scim::eval_filter(flt, &|attr| match attr {
                "displayname" => vec![r.name.clone()],
                "id" => vec![r.id.clone()],
                _ => Vec::new(),
            })
        })
        .map(|r| {
            let members: Vec<Value> = bindings
                .iter()
                .filter(|b| b.role_id == r.id || b.role_id == r.name)
                .map(|b| {
                    let mut entry = json!({
                        "value": b.principal_id,
                        "$ref": format!("{base}/Users/{}", b.principal_id),
                    });
                    if let Some(display) = users_by_id.get(&b.principal_id) {
                        entry["display"] = json!(display);
                    }
                    entry
                })
                .collect();
            json!({
                "schemas": [scim::GROUP_SCHEMA],
                "id": r.id,
                "displayName": r.name,
                "members": members,
                "meta": {
                    "resourceType": "Group",
                    "location": format!("{base}/Groups/{}", r.id),
                    "version": format!("W/\"{}\"", r.revision),
                }
            })
        })
        .collect();

    let total = filtered.len();
    let skip = start_index.saturating_sub(1);
    let page: Vec<Value> = filtered.into_iter().skip(skip).take(count).collect();
    scim_response(
        StatusCode::OK,
        scim::list_response(total, start_index, page),
    )
}
