//! Authenticated HTTP API routes for scoped learning windows and
//! end-of-window learning reports (`/api/v1/learning/windows`, #70).
//!
//! Endpoints:
//!
//! - `POST /api/v1/learning/windows`: creates a new [`LearningWindow`] with
//!   validated scope, target, filters, triggers, ticket reference,
//!   `permit_user_end`, and explicit denied-location exceptions.
//! - `GET /api/v1/learning/windows`: lists windows in the caller's tenant
//!   filtered to authorized groups, with optional `?status=` and `?group_id=`.
//! - `GET /api/v1/learning/windows/{id}`: reads one window in the caller's
//!   tenant/group.
//! - `POST /api/v1/learning/windows/{id}/end`: ends an active or armed window,
//!   enforcing `permit_user_end` for end-user-initiated closures, runs
//!   server-side audit re-evaluation, persists the end-of-window
//!   [`LearningReport`], and returns both the closed window and the report.
//! - `GET /api/v1/learning/windows/{id}/report`: returns the end-of-window
//!   [`LearningReport`] (or live preview report while still active), including
//!   recommendations generated via `palisade_server::recommend` (#74).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use palisade_policy::learning::CompiledScope;
use palisade_policy::model::LearningScope;
use palisade_proto::events::{HostId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;

use super::store::{LearningStore, StoreError};
use super::{
    DEFAULT_ARM_WINDOW_SECS, DeniedLocationExceptionConfig, DeviceMeta, EvaluationInputs,
    LearningReport, LearningTarget, LearningWindow, MAX_WINDOW_DURATION_SECS,
    MIN_WINDOW_DURATION_SECS, WindowScope, WindowStatus, build_learning_report,
    default_windows_variables,
};
use crate::apps::{ApplicationStore as _, MemoryApplications};
use crate::enrol::{MemoryEvents, MemoryRepository, MemoryStore};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

/// Tenant-wide read permission for learning windows and reports.
pub const TENANT_READ: &str = "learning:tenant_read";
/// Tenant-wide write permission to create and close learning windows.
pub const TENANT_WRITE: &str = "learning:tenant_write";
/// Permission for an end-user-delegated caller to end a window when
/// `permit_user_end` is enabled on the window.
pub const USER_END: &str = "learning:user_end";

/// Group-scoped read permission for learning windows in `group`.
#[must_use]
pub fn group_read_scope(group: Uuid7) -> String {
    format!("learning:group_read:{group}")
}

/// Group-scoped write permission for learning windows in `group`.
#[must_use]
pub fn group_write_scope(group: Uuid7) -> String {
    format!("learning:group_write:{group}")
}

/// Shared state for [`LearningRoutes::routes`].
#[derive(Clone)]
pub struct LearningRoutes {
    /// Learning window & report store.
    pub store: Arc<dyn LearningStore>,
    /// Enrolled devices for scope resolution and `AutoPerDevice` naming.
    pub devices: Arc<MemoryStore>,
    /// Event stream holding uploaded `learning.item` events.
    pub events: Arc<MemoryEvents>,
    /// Verified file identity repository (#64).
    pub repo: Arc<MemoryRepository>,
    /// Existing grouped applications (for `ExistingApplication` targets).
    pub applications: Arc<MemoryApplications>,
    /// Tenant curated catalogue store (#78).
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Admin API token verifier (`Authorization: Bearer ...`).
    pub tokens: Arc<dyn TokenStore>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl fmt::Debug for LearningRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LearningRoutes").finish_non_exhaustive()
    }
}

impl LearningRoutes {
    /// Mounts the authenticated `/api/v1/learning/windows` routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route(
                "/api/v1/learning/windows",
                post(http_create_window).get(http_list_windows),
            )
            .route("/api/v1/learning/windows/{id}", get(http_get_window))
            .route("/api/v1/learning/windows/{id}/end", post(http_end_window))
            .route("/api/v1/learning/windows/{id}/report", get(http_get_report))
            .with_state(self)
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<VerifiedToken, Box<Response>> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Box::new(problem(
                    StatusCode::UNAUTHORIZED,
                    "missing or invalid authorization header",
                ))
            })?;
        self.tokens
            .verify_authorization_header(auth, None, self.clock.now())
            .map_err(|rej| match rej {
                VerifyRejection::MissingScope => Box::new(problem(
                    StatusCode::FORBIDDEN,
                    "missing required permission",
                )),
                VerifyRejection::Malformed
                | VerifyRejection::InvalidCredentials
                | VerifyRejection::Revoked
                | VerifyRejection::Expired => Box::new(problem(
                    StatusCode::UNAUTHORIZED,
                    "invalid or expired admin credentials",
                )),
            })
    }

    async fn compute_report(&self, window: &LearningWindow, now: Timestamp) -> LearningReport {
        let mut device_meta: BTreeMap<HostId, DeviceMeta> = BTreeMap::new();
        for d in self.devices.devices() {
            if d.tenant == window.tenant_id && !d.revoked {
                device_meta.insert(
                    d.device,
                    DeviceMeta {
                        hostname: d.hostname,
                        group_id: Some(d.group),
                    },
                );
            }
        }
        let events = self.events.events();
        let catalogue = self
            .catalogues
            .read(window.tenant_id)
            .await
            .ok()
            .map(|snap| snap.state.effective());
        let existing_apps = self
            .applications
            .list(window.tenant_id)
            .await
            .unwrap_or_default();
        let vars = default_windows_variables();
        let inputs = EvaluationInputs {
            events: &events,
            devices: &device_meta,
            repo: &*self.repo,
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
        build_learning_report(window, &inputs, now, &mut next_id)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateWindowRequest {
    pub(super) scope: WindowScope,
    pub(super) target: LearningTarget,
    #[serde(default)]
    pub(super) learning_scope: LearningScope,
    #[serde(default)]
    pub(super) policy_revision: Option<u64>,
    pub(super) duration_secs: u32,
    #[serde(default)]
    pub(super) arm_window_secs: Option<u32>,
    pub(super) reason: String,
    #[serde(default)]
    pub(super) ticket_ref: Option<String>,
    #[serde(default)]
    pub(super) permit_user_end: bool,
    #[serde(default)]
    pub(super) notify_user: bool,
    #[serde(default)]
    pub(super) denied_location_exceptions: DeniedLocationExceptionConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct EndWindowRequest {
    /// True when the closure was requested by an end user (requires
    /// `window.permit_user_end == true`).
    pub(super) ended_by_user: bool,
}

pub(super) fn can_read_window(caller: &VerifiedToken, window: &LearningWindow) -> bool {
    if caller.has_scope(TENANT_READ) || caller.has_scope(TENANT_WRITE) {
        return true;
    }
    window.scope.group_id().is_some_and(|g| {
        caller.has_scope(&group_read_scope(g)) || caller.has_scope(&group_write_scope(g))
    })
}

pub(super) fn can_write_scope(caller: &VerifiedToken, scope: &WindowScope) -> bool {
    if caller.has_scope(TENANT_WRITE) {
        return true;
    }
    scope
        .group_id()
        .is_some_and(|g| caller.has_scope(&group_write_scope(g)))
}

pub(super) fn caller_principal(caller: &VerifiedToken) -> String {
    let trimmed = caller.created_by.trim();
    if trimmed.is_empty() {
        caller.id.clone()
    } else {
        trimmed.to_owned()
    }
}

async fn http_create_window(
    State(state): State<LearningRoutes>,
    headers: HeaderMap,
    Json(req): Json<CreateWindowRequest>,
) -> Response {
    let caller = match state.authenticate(&headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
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

    let now = state.clock.now();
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
    match state.store.create(window) {
        Ok(created) => no_store_json(StatusCode::CREATED, json!(created)),
        Err(err) => store_err(err),
    }
}

#[derive(Default)]
pub(super) struct ListQuery {
    pub(super) status: Option<WindowStatus>,
    pub(super) group_id: Option<Uuid7>,
}

impl ListQuery {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        let mut out = Self::default();
        if raw.is_empty() {
            return Some(out);
        }
        for (k, v) in form_urlencoded::parse(raw.as_bytes()) {
            match k.as_ref() {
                "status" if out.status.is_none() => {
                    out.status = Some(match v.as_ref() {
                        "armed" => WindowStatus::Armed,
                        "active" => WindowStatus::Active,
                        "ended" => WindowStatus::Ended,
                        _ => return None,
                    });
                }
                "group_id" if out.group_id.is_none() => {
                    out.group_id = Some(Uuid7::from_str(&v).ok()?);
                }
                _ => return None,
            }
        }
        Some(out)
    }
}

async fn http_list_windows(
    State(state): State<LearningRoutes>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let caller = match state.authenticate(&headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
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

    match state
        .store
        .list(caller.tenant, query.status, query.group_id)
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
    State(state): State<LearningRoutes>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let caller = match state.authenticate(&headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let Ok(id) = Uuid7::from_str(&raw_id) else {
        return problem(StatusCode::BAD_REQUEST, "invalid learning window ID");
    };
    let window = match state.store.get(caller.tenant, id) {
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
    State(state): State<LearningRoutes>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Option<Json<EndWindowRequest>>,
) -> Response {
    let caller = match state.authenticate(&headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let Ok(id) = Uuid7::from_str(&raw_id) else {
        return problem(StatusCode::BAD_REQUEST, "invalid learning window ID");
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let window = match state.store.get(caller.tenant, id) {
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
    } else if !admin_write {
        if user_end && window.permit_user_end {
            // Permitted end-user closure via `learning:user_end`.
        } else {
            return problem(
                StatusCode::FORBIDDEN,
                "caller lacks write permission to end this learning window",
            );
        }
    }

    if window.status == WindowStatus::Ended {
        return store_err(StoreError::AlreadyEnded);
    }

    let now = state.clock.now();
    let ended_by = caller_principal(&caller);
    let mut closing = window.clone();
    closing.status = WindowStatus::Ended;
    closing.ended_at = Some(now);
    closing.ended_by = Some(ended_by.clone());
    let report = state.compute_report(&closing, now).await;

    match state
        .store
        .end_window(caller.tenant, id, now, ended_by, report.clone())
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
    State(state): State<LearningRoutes>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let caller = match state.authenticate(&headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let Ok(id) = Uuid7::from_str(&raw_id) else {
        return problem(StatusCode::BAD_REQUEST, "invalid learning window ID");
    };
    let window = match state.store.get(caller.tenant, id) {
        Ok(w) => w,
        Err(err) => return store_err(err),
    };
    if !can_read_window(&caller, &window) {
        return problem(
            StatusCode::FORBIDDEN,
            "caller lacks read permission for this learning window's group",
        );
    }
    match state.store.get_report(caller.tenant, id) {
        Ok(Some(stored)) => no_store_json(StatusCode::OK, json!(stored)),
        Ok(None) => {
            let live = state.compute_report(&window, state.clock.now()).await;
            no_store_json(StatusCode::OK, json!(live))
        }
        Err(err) => store_err(err),
    }
}

pub(super) fn store_err(err: StoreError) -> Response {
    match err {
        StoreError::NotFound => problem(StatusCode::NOT_FOUND, "learning window not found"),
        StoreError::Conflict(msg) => problem(StatusCode::CONFLICT, msg),
        StoreError::AlreadyEnded => {
            problem(StatusCode::CONFLICT, "learning window is already ended")
        }
        StoreError::Backend(msg) => {
            tracing::error!(error = %msg, "learning store error");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The learning window store failed.",
            )
        }
    }
}

pub(super) fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

pub(super) fn no_store_json(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(super) fn new_uuid7(now: Timestamp) -> Option<Uuid7> {
    let mut b = [0u8; 16];
    crate::tls::fill_random(&mut b).ok()?;
    let ms = u64::try_from(now.unix_micros().div_euclid(1_000)).ok()?;
    b[0..6].copy_from_slice(&ms.to_be_bytes()[2..8]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(b)
}

pub(super) fn bump_uuid(id: Uuid7) -> Uuid7 {
    let mut b = *id.as_bytes();
    for slot in b[9..16].iter_mut().rev() {
        let (next, overflow) = slot.overflowing_add(1);
        *slot = next;
        if !overflow {
            break;
        }
    }
    Uuid7::from_bytes(b).unwrap_or(id)
}
