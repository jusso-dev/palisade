//! Production Postgres persistence and authenticated `/api/v1/learning/windows`
//! routes for scoped learning windows (#70).
//!
//! Stores [`LearningWindow`] specifications and end-of-window [`LearningReport`]s
//! in `palisade.learning_window` (migration `0045_learning_and_capture.sql`,
//! tenant-isolated with row-level security).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use palisade_policy::learning::CompiledScope;
use palisade_proto::comms::repo::{IdentityContent, IdentityUpload, LibVersion, Trigger};
use palisade_proto::events::{Event, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde_json::{Value, json};
use sqlx::types::{Json as SqlJson, Uuid};

use super::routes::{
    CreateWindowRequest, EndWindowRequest, ListQuery, TENANT_READ, TENANT_WRITE, USER_END,
    bump_uuid, caller_principal, can_read_window, can_write_scope, group_read_scope,
    group_write_scope, new_uuid7, no_store_json, problem, store_err,
};
use super::store::StoreError;
use super::{
    DEFAULT_ARM_WINDOW_SECS, DeviceMeta, EvaluationInputs, LearningReport, LearningWindow,
    MAX_WINDOW_DURATION_SECS, MIN_WINDOW_DURATION_SECS, WindowStatus, build_learning_report,
    default_windows_variables,
};
use crate::apps::{ApplicationStore as _, PgApplications};
use crate::db::{Database, TenantScope};
use crate::enrol::repo::{FileRepository as _, MemoryRepository};
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

fn status_str(status: WindowStatus) -> &'static str {
    match status {
        WindowStatus::Armed => "armed",
        WindowStatus::Active => "active",
        WindowStatus::Ended => "ended",
    }
}

fn to_uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn from_uuid(u: Uuid) -> Option<Uuid7> {
    Uuid7::from_bytes(*u.as_bytes())
}

/// Postgres-backed store for [`LearningWindow`]s and end-of-window
/// [`LearningReport`]s (migration `0045_learning_and_capture.sql`).
#[derive(Clone, Debug)]
pub struct PgLearningStore {
    db: Database,
}

impl PgLearningStore {
    /// Creates a store backed by `db`.
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Persists a newly created [`LearningWindow`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] if `window.id` already exists in the
    /// tenant, or [`StoreError::Backend`] on database failure.
    pub async fn create(&self, window: LearningWindow) -> Result<LearningWindow, StoreError> {
        let tenant = to_uuid(window.tenant_id.0);
        let id = to_uuid(window.id);
        let group_id = window.scope.group_id().map(to_uuid);
        let status = status_str(window.status);
        let created_at = window.created_at.unix_micros();

        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant))
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let res = sqlx::query(
            "INSERT INTO palisade.learning_window
                (tenant_id, id, status, group_id, created_at, window_json, report_json)
             VALUES ($1, $2, $3, $4, $5, $6, NULL)
             ON CONFLICT (tenant_id, id) DO NOTHING",
        )
        .bind(tenant)
        .bind(id)
        .bind(status)
        .bind(group_id)
        .bind(created_at)
        .bind(SqlJson(&window))
        .execute(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        if res.rows_affected() == 0 {
            return Err(StoreError::Conflict(format!(
                "learning window {} already exists",
                window.id
            )));
        }
        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(window)
    }

    /// Reads one [`LearningWindow`] belonging to `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if the window does not exist in `tenant`.
    pub async fn get(&self, tenant: TenantId, id: Uuid7) -> Result<LearningWindow, StoreError> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<(SqlJson<LearningWindow>,)> = sqlx::query_as(
            "SELECT window_json FROM palisade.learning_window
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_uuid)
        .bind(to_uuid(id))
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        row.map(|(SqlJson(w),)| w).ok_or(StoreError::NotFound)
    }

    /// Lists [`LearningWindow`]s in `tenant`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] on database failure.
    pub async fn list(
        &self,
        tenant: TenantId,
        status: Option<WindowStatus>,
        group_id: Option<Uuid7>,
    ) -> Result<Vec<LearningWindow>, StoreError> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows: Vec<(SqlJson<LearningWindow>,)> = sqlx::query_as(
            "SELECT window_json FROM palisade.learning_window
             WHERE tenant_id = $1
               AND ($2::text IS NULL OR status = $2)
               AND ($3::uuid IS NULL OR group_id = $3)
             ORDER BY created_at DESC, id DESC",
        )
        .bind(tenant_uuid)
        .bind(status.map(status_str))
        .bind(group_id.map(to_uuid))
        .fetch_all(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(rows.into_iter().map(|(SqlJson(w),)| w).collect())
    }

    /// Marks the window `Ended` atomically and stores its final [`LearningReport`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if absent, or [`StoreError::AlreadyEnded`]
    /// if already ended.
    pub async fn end_window(
        &self,
        tenant: TenantId,
        id: Uuid7,
        ended_at: Timestamp,
        ended_by: String,
        report: LearningReport,
    ) -> Result<LearningWindow, StoreError> {
        let tenant_uuid = to_uuid(tenant.0);
        let id_uuid = to_uuid(id);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<(SqlJson<LearningWindow>,)> = sqlx::query_as(
            "SELECT window_json FROM palisade.learning_window
             WHERE tenant_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(tenant_uuid)
        .bind(id_uuid)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((SqlJson(mut window),)) = row else {
            return Err(StoreError::NotFound);
        };
        if window.status == WindowStatus::Ended {
            return Err(StoreError::AlreadyEnded);
        }
        window.status = WindowStatus::Ended;
        window.ended_at = Some(ended_at);
        window.ended_by = Some(ended_by);

        sqlx::query(
            "UPDATE palisade.learning_window
             SET status = 'ended', window_json = $3, report_json = $4
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_uuid)
        .bind(id_uuid)
        .bind(SqlJson(&window))
        .bind(SqlJson(&report))
        .execute(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(window)
    }

    /// Reads the stored end-of-window report JSON, if the window has ended.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if the window does not exist in `tenant`.
    pub async fn get_report_json(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> Result<Option<Value>, StoreError> {
        let tenant_uuid = to_uuid(tenant.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<(Option<SqlJson<Value>>,)> = sqlx::query_as(
            "SELECT report_json FROM palisade.learning_window
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_uuid)
        .bind(to_uuid(id))
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        row.map(|(rep,)| rep.map(|SqlJson(r)| r))
            .ok_or(StoreError::NotFound)
    }
}

#[derive(Clone)]
struct Api {
    db: Database,
    store: PgLearningStore,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl Api {
    fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<VerifiedToken, (StatusCode, &'static str)> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "missing or invalid authorization header",
            ))?;
        self.tokens
            .verify_authorization_header(auth, None, self.clock.now())
            .map_err(|rej| match rej {
                VerifyRejection::MissingScope => {
                    (StatusCode::FORBIDDEN, "missing required permission")
                }
                VerifyRejection::Malformed
                | VerifyRejection::InvalidCredentials
                | VerifyRejection::Revoked
                | VerifyRejection::Expired => (
                    StatusCode::UNAUTHORIZED,
                    "invalid or expired admin credentials",
                ),
            })
    }

    async fn compute_report(
        &self,
        window: &LearningWindow,
        now: Timestamp,
    ) -> Result<LearningReport, StoreError> {
        let tenant_uuid = to_uuid(window.tenant_id.0);
        let mut tx = self
            .db
            .tenant_tx(&TenantScope::one(tenant_uuid))
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let device_rows: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
            "SELECT id, hostname, group_id FROM palisade.device
             WHERE tenant_id = $1 AND NOT revoked",
        )
        .bind(tenant_uuid)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        let mut device_meta: BTreeMap<HostId, DeviceMeta> = BTreeMap::new();
        for (dev_uuid, hostname, grp_uuid) in device_rows {
            if let Some(dev_id) = from_uuid(dev_uuid) {
                device_meta.insert(
                    HostId(dev_id),
                    DeviceMeta {
                        hostname,
                        group_id: from_uuid(grp_uuid),
                    },
                );
            }
        }

        let from_micros = window.created_at.unix_micros();
        let until_micros = window.ended_at.unwrap_or(now).unix_micros();
        let raw_events: Vec<(String,)> = sqlx::query_as(
            "SELECT envelope FROM palisade.agent_event
             WHERE tenant_id = $1
               AND event_micros >= $2
               AND event_micros <= $3
             ORDER BY event_micros ASC",
        )
        .bind(tenant_uuid)
        .bind(from_micros)
        .bind(until_micros)
        .fetch_all(tx.conn())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        let mut events: Vec<Event> = Vec::new();
        let mut needed_hashes: Vec<Vec<u8>> = Vec::new();
        for (env_json,) in raw_events {
            if let Ok(event) = Event::from_json(&env_json) {
                if let Some(sha) = event.file.as_ref().and_then(|f| f.hashes.sha256) {
                    needed_hashes.push(sha.as_bytes().to_vec());
                }
                events.push(event);
            }
        }

        let repo = MemoryRepository::default();
        if !needed_hashes.is_empty() {
            let id_rows: Vec<(Vec<u8>, String, String, i64)> = sqlx::query_as(
                "SELECT sha256, lib_version, content, first_stored_micros
                 FROM palisade.file_identity
                 WHERE tenant_id = $1 AND sha256 = ANY($2)",
            )
            .bind(tenant_uuid)
            .bind(&needed_hashes)
            .fetch_all(tx.conn())
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;

            let synth_host = HostId(window.id);
            for (sha_bytes, lib_ver, content_json, stored_micros) in id_rows {
                let Ok(arr): Result<[u8; 32], _> = sha_bytes.try_into() else {
                    continue;
                };
                let sha256 = Sha256Hex::from_bytes(arr);
                let Ok(content) = serde_json::from_str::<IdentityContent>(&content_json) else {
                    continue;
                };
                let Ok(lib) = LibVersion::new(&lib_ver).or_else(|_| LibVersion::new("0.1.0"))
                else {
                    continue;
                };
                let ts = Timestamp::from_unix_micros(stored_micros).unwrap_or(now);
                let upload = IdentityUpload {
                    sha256,
                    content,
                    observation: None,
                    trigger: Trigger::Inventory,
                    refresh: false,
                };
                let _ = repo.put_identity(window.tenant_id, synth_host, &upload, lib, ts);
            }
        }

        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let catalogue = crate::catalogue::store::Store::postgres(self.db.clone())
            .read(window.tenant_id)
            .await
            .ok()
            .map(|snap| snap.state.effective());
        let existing_apps = PgApplications::new(self.db.clone())
            .list(window.tenant_id)
            .await
            .unwrap_or_default();
        let vars = default_windows_variables();
        let inputs = EvaluationInputs {
            events: &events,
            devices: &device_meta,
            repo: &repo,
            catalogue: catalogue.as_deref(),
            current_policy: None,
            existing_applications: &existing_apps,
            variables: &vars,
        };
        let mut fallback = window.id;
        let mut next_id = || {
            new_uuid7(now).unwrap_or_else(|| {
                fallback = bump_uuid(fallback);
                fallback
            })
        };
        Ok(build_learning_report(window, &inputs, now, &mut next_id))
    }
}

/// Mounts the production Postgres-backed `/api/v1/learning/windows` routes (#70).
pub fn routes(
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    let api = Api {
        store: PgLearningStore::new(db.clone()),
        db,
        tokens,
        clock,
    };
    Router::new()
        .route(
            "/api/v1/learning/windows",
            post(http_create_window).get(http_list_windows),
        )
        .route("/api/v1/learning/windows/{id}", get(http_get_window))
        .route("/api/v1/learning/windows/{id}/end", post(http_end_window))
        .route("/api/v1/learning/windows/{id}/report", get(http_get_report))
        .with_state(api)
}

async fn http_create_window(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(req): Json<CreateWindowRequest>,
) -> Response {
    let caller = match api.authenticate(&headers) {
        Ok(c) => c,
        Err((status, msg)) => return problem(status, msg),
    };
    if !can_write_scope(&caller, &req.scope) {
        return problem(
            StatusCode::FORBIDDEN,
            "caller lacks write permission for the requested tenant or group scope",
        );
    }
    if let Err(msg) = req.scope.validate() {
        return problem(StatusCode::BAD_REQUEST, msg);
    }
    if let Err(msg) = req.target.validate() {
        return problem(StatusCode::BAD_REQUEST, msg);
    }
    if let Err(msg) = req.denied_location_exceptions.validate() {
        return problem(StatusCode::BAD_REQUEST, msg);
    }
    if let Err(errs) = CompiledScope::compile(&req.learning_scope) {
        let detail = errs
            .into_iter()
            .map(|e| format!("{}: {}", e.path, e.message))
            .collect::<Vec<_>>()
            .join("; ");
        return problem(StatusCode::BAD_REQUEST, detail);
    }
    if !(MIN_WINDOW_DURATION_SECS..=MAX_WINDOW_DURATION_SECS).contains(&req.duration_secs) {
        return problem(
            StatusCode::BAD_REQUEST,
            format!(
                "duration_secs must be between {MIN_WINDOW_DURATION_SECS} and {MAX_WINDOW_DURATION_SECS}"
            ),
        );
    }
    let reason = req.reason.trim();
    if reason.is_empty() || reason.chars().any(char::is_control) {
        return problem(
            StatusCode::BAD_REQUEST,
            "reason must be non-empty and contain no control characters",
        );
    }
    let ticket_ref = match req.ticket_ref {
        Some(t) => {
            let trimmed = t.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "ticket_ref must not be blank or contain control characters",
                );
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let arm_window_secs = req.arm_window_secs.unwrap_or(DEFAULT_ARM_WINDOW_SECS);
    if !(MIN_WINDOW_DURATION_SECS..=MAX_WINDOW_DURATION_SECS).contains(&arm_window_secs) {
        return problem(
            StatusCode::BAD_REQUEST,
            format!(
                "arm_window_secs must be between {MIN_WINDOW_DURATION_SECS} and {MAX_WINDOW_DURATION_SECS}"
            ),
        );
    }

    let now = api.clock.now();
    let Some(id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate learning window ID",
        );
    };
    let ends_at_micros = now
        .unix_micros()
        .saturating_add(i64::from(req.duration_secs).saturating_mul(1_000_000));
    let Some(ends_at) = Timestamp::from_unix_micros(ends_at_micros) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "window expiry timestamp out of range",
        );
    };
    let status = if req.learning_scope.triggers.is_empty() {
        WindowStatus::Active
    } else {
        WindowStatus::Armed
    };
    let window = LearningWindow {
        id,
        tenant_id: caller.tenant,
        scope: req.scope,
        target: req.target,
        learning_scope: req.learning_scope,
        policy_revision: req.policy_revision,
        arm_window_secs,
        reason: reason.to_owned(),
        ticket_ref,
        created_by: caller_principal(&caller),
        permit_user_end: req.permit_user_end,
        notify_user: req.notify_user,
        denied_location_exceptions: req.denied_location_exceptions,
        status,
        created_at: now,
        ends_at,
        ended_at: None,
        ended_by: None,
    };
    match api.store.create(window).await {
        Ok(created) => no_store_json(StatusCode::CREATED, json!(created)),
        Err(err) => store_err(err),
    }
}

async fn http_list_windows(
    State(api): State<Api>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let caller = match api.authenticate(&headers) {
        Ok(c) => c,
        Err((status, msg)) => return problem(status, msg),
    };
    let Some(query) = ListQuery::parse(raw.as_deref().unwrap_or_default()) else {
        return problem(StatusCode::BAD_REQUEST, "invalid query parameters");
    };
    let tenant_wide = caller.has_scope(TENANT_READ) || caller.has_scope(TENANT_WRITE);
    if let Some(group) = query.group_id {
        let group_ok = tenant_wide
            || caller.has_scope(&group_read_scope(group))
            || caller.has_scope(&group_write_scope(group));
        if !group_ok {
            return problem(
                StatusCode::FORBIDDEN,
                "caller lacks read permission for the requested group",
            );
        }
    } else if !tenant_wide
        && !caller.scopes.iter().any(|s| {
            s.starts_with("learning:group_read:") || s.starts_with("learning:group_write:")
        })
    {
        return problem(
            StatusCode::FORBIDDEN,
            "caller lacks learning window read permission",
        );
    }

    match api
        .store
        .list(caller.tenant, query.status, query.group_id)
        .await
    {
        Ok(windows) => {
            let visible: Vec<LearningWindow> = windows
                .into_iter()
                .filter(|w| can_read_window(&caller, w))
                .collect();
            no_store_json(StatusCode::OK, json!({ "windows": visible }))
        }
        Err(err) => store_err(err),
    }
}

async fn http_get_window(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let caller = match api.authenticate(&headers) {
        Ok(c) => c,
        Err((status, msg)) => return problem(status, msg),
    };
    let Ok(id) = Uuid7::from_str(&raw_id) else {
        return problem(StatusCode::BAD_REQUEST, "invalid learning window ID");
    };
    let window = match api.store.get(caller.tenant, id).await {
        Ok(w) => w,
        Err(err) => return store_err(err),
    };
    if !can_read_window(&caller, &window) {
        return problem(
            StatusCode::FORBIDDEN,
            "caller lacks read permission for this learning window's group",
        );
    }
    no_store_json(StatusCode::OK, json!(window))
}

async fn http_end_window(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Option<Json<EndWindowRequest>>,
) -> Response {
    let caller = match api.authenticate(&headers) {
        Ok(c) => c,
        Err((status, msg)) => return problem(status, msg),
    };
    let Ok(id) = Uuid7::from_str(&raw_id) else {
        return problem(StatusCode::BAD_REQUEST, "invalid learning window ID");
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let window = match api.store.get(caller.tenant, id).await {
        Ok(w) => w,
        Err(err) => return store_err(err),
    };

    let admin_write = can_write_scope(&caller, &window.scope);
    let user_end = caller.has_scope(USER_END);
    if req.ended_by_user {
        if !window.permit_user_end {
            return problem(
                StatusCode::FORBIDDEN,
                "this learning window does not permit end-user closure",
            );
        }
        if !user_end && !admin_write {
            return problem(
                StatusCode::FORBIDDEN,
                "caller lacks permission to end this learning window",
            );
        }
    } else if !admin_write && !(user_end && window.permit_user_end) {
        return problem(
            StatusCode::FORBIDDEN,
            "caller lacks write permission to end this learning window",
        );
    }

    if window.status == WindowStatus::Ended {
        return store_err(StoreError::AlreadyEnded);
    }

    let now = api.clock.now();
    let ended_by = caller_principal(&caller);
    let mut closing = window.clone();
    closing.status = WindowStatus::Ended;
    closing.ended_at = Some(now);
    closing.ended_by = Some(ended_by.clone());
    let report = match api.compute_report(&closing, now).await {
        Ok(r) => r,
        Err(err) => return store_err(err),
    };

    match api
        .store
        .end_window(caller.tenant, id, now, ended_by, report.clone())
        .await
    {
        Ok(closed) => no_store_json(
            StatusCode::OK,
            json!({
                "window": closed,
                "report": report,
            }),
        ),
        Err(err) => store_err(err),
    }
}

async fn http_get_report(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let caller = match api.authenticate(&headers) {
        Ok(c) => c,
        Err((status, msg)) => return problem(status, msg),
    };
    let Ok(id) = Uuid7::from_str(&raw_id) else {
        return problem(StatusCode::BAD_REQUEST, "invalid learning window ID");
    };
    let window = match api.store.get(caller.tenant, id).await {
        Ok(w) => w,
        Err(err) => return store_err(err),
    };
    if !can_read_window(&caller, &window) {
        return problem(
            StatusCode::FORBIDDEN,
            "caller lacks read permission for this learning window's group",
        );
    }
    match api.store.get_report_json(caller.tenant, id).await {
        Ok(Some(stored)) => no_store_json(StatusCode::OK, stored),
        Ok(None) => match api.compute_report(&window, api.clock.now()).await {
            Ok(live) => no_store_json(StatusCode::OK, json!(live)),
            Err(err) => store_err(err),
        },
        Err(err) => store_err(err),
    }
}
