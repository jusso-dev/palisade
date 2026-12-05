//! HTTP routes for application management, editing, missing dependencies,
//! capture import/rescan and live `capture_station` sessions (#72).
//!
//! Development routes live under `/dev/v1/apps/...` (loopback, no auth,
//! matching the other `/dev/v1` endpoints). Authenticated routes live under
//! `/api/v1/apps/...` via [`DevApps::admin_routes`], guarded by `apps:read`
//! and `apps:write` token scopes.
//!
//! - `GET /dev/v1/apps`: list applications with status flags and effective
//!   category (`?category=...&source=...&shared_component=true&active_30d=true`).
//! - `POST /dev/v1/apps/regroup`: run full or incremental grouping with
//!   catalogue enrichment and persist changes.
//! - `GET /dev/v1/apps/{id}`: get one application with status, per-version
//!   views, missing dependencies and edit audit history.
//! - `POST /dev/v1/apps/{id}/rename`: rename an application (`custom_name`).
//! - `POST /dev/v1/apps/merge`: merge `from` into `into` (deduping members
//!   and keys, removing `from`).
//! - `POST /dev/v1/apps/{id}/split`: split by `version_prefix`, `folder`, or
//!   `files`.
//! - `POST /dev/v1/apps/move`: move member files between applications.
//! - `POST /dev/v1/apps/{id}/members/confirm`: confirm/pin files into an
//!   application.
//! - `POST /dev/v1/apps/{id}/members/remove`: remove and exclude a member.
//! - `GET /dev/v1/apps/{id}/dependencies`: view missing library dependencies.
//! - `POST /dev/v1/apps/{id}/dependencies/add`: add consistent (or selected)
//!   missing dependencies to the application.
//! - `POST /dev/v1/apps/captures/import`: import a `palisade.capture.v1` JSON
//!   document as a pinned application.
//! - `POST /dev/v1/apps/{id}/captures/rescan`: compare a new capture against
//!   the stored capture (`?format=csv` for CSV export, `?apply=true` to update
//!   the application's members).
//! - `GET /dev/v1/apps/capture-stations` and
//!   `PUT /dev/v1/apps/capture-stations/{device}`: list and toggle
//!   `capture_station` designation.
//! - `POST /dev/v1/apps/capture-sessions`,
//!   `GET /dev/v1/apps/capture-sessions`,
//!   `GET /dev/v1/apps/capture-sessions/{id}`,
//!   `POST /dev/v1/apps/capture-sessions/{id}/complete`,
//!   `POST /dev/v1/apps/capture-sessions/{id}/cancel`: live packaging-machine
//!   install capture sessions reusing `#70` learning windows.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Router};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::Evidence;
use super::capture::{
    CaptureFile, RescanLine, RescanStatus, application as capture_to_app, rescan, rescan_csv,
};
use super::edit::{
    EditError, EditRecord, MissingDependency, SplitBy, VersionView, confirm, is_consistent, merge,
    missing_dependencies, move_members, remove_member, rename, split, versions,
};
use super::grouping::{apply_catalogue_categories, group_incremental, group_with_catalogue};
use super::model::{Application, Source, Status};
use super::session::{
    DEFAULT_SESSION_SECS, MemoryCaptureSessions, SessionError, StartSessionParams,
};
use super::store::{ApplicationStore, MemoryApplications, StoreError};
use palisade_proto::comms::repo::{IdentityContent, IdentityUpload, LibVersion, Trigger};

use crate::enrol::repo::{FileRepository as _, MemoryRepository};
use crate::enrol::{MemoryDeviceInventory, MemoryEvents, MemoryStore};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken};

/// Read scope for authenticated `/api/v1/apps/...` routes.
pub const SCOPE_READ: &str = "apps:read";
/// Write scope for authenticated `/api/v1/apps/...` routes.
pub const SCOPE_WRITE: &str = "apps:write";

#[derive(Debug, Default)]
struct AppAuxInner {
    captures: BTreeMap<(TenantId, Uuid7), CaptureFile>,
    audit: BTreeMap<(TenantId, Uuid7), Vec<EditRecord>>,
}

/// In-memory storage for imported capture files (for later rescans) and
/// application edit audit trails.
#[derive(Debug, Default)]
pub struct MemoryAppState(Mutex<AppAuxInner>);

impl MemoryAppState {
    fn lock(&self) -> std::sync::MutexGuard<'_, AppAuxInner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores the latest `CaptureFile` associated with `app_id`.
    pub fn put_capture(&self, tenant: TenantId, app_id: Uuid7, capture: CaptureFile) {
        self.lock().captures.insert((tenant, app_id), capture);
    }

    /// Reads the stored `CaptureFile` for `app_id`, if any.
    #[must_use]
    pub fn get_capture(&self, tenant: TenantId, app_id: Uuid7) -> Option<CaptureFile> {
        self.lock().captures.get(&(tenant, app_id)).cloned()
    }

    /// Records an edit audit entry on each application it touched.
    pub fn record_edit(&self, tenant: TenantId, rec: &EditRecord) {
        let mut inner = self.lock();
        for &app_id in &rec.applications {
            inner
                .audit
                .entry((tenant, app_id))
                .or_default()
                .push(rec.clone());
        }
    }

    /// Lists recorded edits for `app_id`.
    #[must_use]
    pub fn audit_for(&self, tenant: TenantId, app_id: Uuid7) -> Vec<EditRecord> {
        self.lock()
            .audit
            .get(&(tenant, app_id))
            .cloned()
            .unwrap_or_default()
    }
}

/// Shared state for [`DevApps::routes`] and [`DevApps::admin_routes`].
#[derive(Clone)]
pub struct DevApps {
    /// Tenant served by these routes.
    pub tenant: TenantId,
    /// Grouped and edited applications.
    pub applications: Arc<MemoryApplications>,
    /// Stored capture files and edit audit records.
    pub aux: Arc<MemoryAppState>,
    /// Live capture-station designation and install-capture sessions.
    pub sessions: Arc<MemoryCaptureSessions>,
    /// Enrolled devices (for inventory aggregation).
    pub devices: Arc<MemoryStore>,
    /// Latest per-device file inventories.
    pub inventory: Arc<MemoryDeviceInventory>,
    /// Stored verified file identities.
    pub repo: Arc<MemoryRepository>,
    /// Accepted tenant catalogue and local overrides.
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Agent event stream.
    pub events: Arc<MemoryEvents>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevApps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevApps")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl DevApps {
    /// Unauthenticated development routes under `/dev/v1/apps/...`.
    pub fn routes(self) -> Router {
        self.build_router("/dev/v1/apps")
    }

    /// Authenticated admin routes under `/api/v1/apps/...`, requiring
    /// `apps:read` for GET endpoints and `apps:write` for mutating endpoints.
    pub fn admin_routes(self, tokens: Arc<dyn TokenStore>) -> Router {
        let read_auth = (
            self.tenant,
            Arc::clone(&self.clock),
            Arc::clone(&tokens),
            SCOPE_READ,
        );
        let write_auth = (self.tenant, Arc::clone(&self.clock), tokens, SCOPE_WRITE);

        let reads = Router::new()
            .route("/api/v1/apps", get(list_apps))
            .route("/api/v1/apps/{id}", get(get_app))
            .route("/api/v1/apps/{id}/dependencies", get(get_dependencies))
            .route("/api/v1/apps/capture-stations", get(list_capture_stations))
            .route("/api/v1/apps/capture-sessions", get(list_capture_sessions))
            .route(
                "/api/v1/apps/capture-sessions/{id}",
                get(get_capture_session),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                read_auth,
                crate::inbox::routes::authenticate,
            ))
            .with_state(self.clone());

        let writes = Router::new()
            .route("/api/v1/apps/regroup", post(regroup_apps))
            .route("/api/v1/apps/merge", post(merge_apps))
            .route("/api/v1/apps/move", post(move_app_members))
            .route("/api/v1/apps/{id}/rename", post(rename_app))
            .route("/api/v1/apps/{id}/split", post(split_app))
            .route("/api/v1/apps/{id}/members/confirm", post(confirm_members))
            .route("/api/v1/apps/{id}/members/remove", post(remove_app_member))
            .route("/api/v1/apps/{id}/dependencies/add", post(add_dependencies))
            .route("/api/v1/apps/captures/import", post(import_capture))
            .route("/api/v1/apps/{id}/captures/rescan", post(rescan_capture))
            .route(
                "/api/v1/apps/capture-stations/{device}",
                put(set_capture_station),
            )
            .route("/api/v1/apps/capture-sessions", post(start_capture_session))
            .route(
                "/api/v1/apps/capture-sessions/{id}/complete",
                post(complete_capture_session),
            )
            .route(
                "/api/v1/apps/capture-sessions/{id}/cancel",
                post(cancel_capture_session),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                write_auth,
                crate::inbox::routes::authenticate,
            ))
            .with_state(self);

        reads.merge(writes)
    }

    fn build_router(self, prefix: &str) -> Router {
        Router::new()
            .route(prefix, get(list_apps))
            .route(&format!("{prefix}/regroup"), post(regroup_apps))
            .route(&format!("{prefix}/merge"), post(merge_apps))
            .route(&format!("{prefix}/move"), post(move_app_members))
            .route(&format!("{prefix}/captures/import"), post(import_capture))
            .route(
                &format!("{prefix}/capture-stations"),
                get(list_capture_stations),
            )
            .route(
                &format!("{prefix}/capture-stations/{{device}}"),
                put(set_capture_station),
            )
            .route(
                &format!("{prefix}/capture-sessions"),
                get(list_capture_sessions).post(start_capture_session),
            )
            .route(
                &format!("{prefix}/capture-sessions/{{id}}"),
                get(get_capture_session),
            )
            .route(
                &format!("{prefix}/capture-sessions/{{id}}/complete"),
                post(complete_capture_session),
            )
            .route(
                &format!("{prefix}/capture-sessions/{{id}}/cancel"),
                post(cancel_capture_session),
            )
            .route(&format!("{prefix}/{{id}}"), get(get_app))
            .route(&format!("{prefix}/{{id}}/rename"), post(rename_app))
            .route(&format!("{prefix}/{{id}}/split"), post(split_app))
            .route(
                &format!("{prefix}/{{id}}/members/confirm"),
                post(confirm_members),
            )
            .route(
                &format!("{prefix}/{{id}}/members/remove"),
                post(remove_app_member),
            )
            .route(
                &format!("{prefix}/{{id}}/dependencies"),
                get(get_dependencies),
            )
            .route(
                &format!("{prefix}/{{id}}/dependencies/add"),
                post(add_dependencies),
            )
            .route(
                &format!("{prefix}/{{id}}/captures/rescan"),
                post(rescan_capture),
            )
            .with_state(self)
    }

    fn evidence(&self) -> Evidence {
        let mut ev = Evidence::default();
        for e in self.events.events() {
            if e.tenant_id == self.tenant
                && e.mode != Some(palisade_proto::events::EventMode::Simulate)
            {
                ev.add_event(&e);
                ev.add_learning_sighting(&e);
            }
        }
        let devices = self
            .devices
            .devices()
            .into_iter()
            .filter(|d| d.tenant == self.tenant && !d.revoked)
            .map(|d| d.device);
        ev.add_inventory(self.tenant, devices, &self.inventory, &*self.repo);
        ev
    }
}

/// Summary view of one application returned by `GET /dev/v1/apps`.
#[derive(Clone, Debug, Serialize)]
pub struct ApplicationView {
    /// The application record.
    #[serde(flatten)]
    pub application: Application,
    /// Effective category (`uncategorised` when `category` is `None`).
    pub effective_category: String,
    /// Activity status flags at the request timestamp.
    pub status: Status,
}

/// Detailed view returned by `GET /dev/v1/apps/{id}`.
#[derive(Clone, Debug, Serialize)]
pub struct ApplicationDetail {
    /// The application with status and effective category.
    pub application: ApplicationView,
    /// Per-version member breakdown.
    pub versions: Vec<VersionView>,
    /// Missing library dependencies observed in executions.
    pub missing_dependencies: Vec<DependencyView>,
    /// Recorded administrator edits.
    pub audit: Vec<EditRecord>,
}

/// One missing dependency entry enriched with its consistency flag.
#[derive(Clone, Debug, Serialize)]
pub struct DependencyView {
    /// The missing dependency record.
    #[serde(flatten)]
    pub dependency: MissingDependency,
    /// Whether load ratio meets the grouping threshold (`>= 80%`).
    pub consistent: bool,
}

/// Request body for `POST /dev/v1/apps/regroup`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegroupRequest {
    /// Optional set of changed file SHA-256s to trigger incremental regrouping
    /// of only the affected components. When omitted, performs a full regroup.
    pub changed_files: Option<Vec<Sha256Hex>>,
}

/// Request body for `POST /dev/v1/apps/{id}/rename`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameRequest {
    /// New display name.
    pub name: String,
}

/// Request body for `POST /dev/v1/apps/merge`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeRequest {
    /// Target application ID kept after merging.
    pub into: Uuid7,
    /// Source application ID merged into `into` and then removed.
    pub from: Uuid7,
}

/// How to split an application via `POST /dev/v1/apps/{id}/split`.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SplitByRequest {
    /// Split members whose version starts with `prefix`.
    VersionPrefix {
        /// Version prefix (e.g. `"2."`).
        prefix: String,
    },
    /// Split members observed under `folder`.
    Folder {
        /// Folder path prefix.
        folder: String,
    },
    /// Split an explicit list of member SHA-256s.
    Files {
        /// Member content hashes to move into the new application.
        files: Vec<Sha256Hex>,
    },
}

/// Request body for `POST /dev/v1/apps/{id}/split`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitRequest {
    /// Name of the newly created application.
    pub name: String,
    /// Split criterion.
    pub by: SplitByRequest,
}

/// Request body for `POST /dev/v1/apps/move`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveMembersRequest {
    /// Source application ID.
    pub from: Uuid7,
    /// Destination application ID.
    pub to: Uuid7,
    /// Member hashes to move.
    pub files: Vec<Sha256Hex>,
}

/// Request body for `POST /dev/v1/apps/{id}/members/confirm`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmMembersRequest {
    /// File hashes to confirm and pin as members.
    pub files: Vec<Sha256Hex>,
}

/// Request body for `POST /dev/v1/apps/{id}/members/remove`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveMemberRequest {
    /// File hash to remove and exclude.
    pub sha256: Sha256Hex,
}

/// Request body for `POST /dev/v1/apps/{id}/dependencies/add`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AddDependenciesRequest {
    /// Specific dependency hashes to add. When `None`, adds all consistent
    /// non-shared missing dependencies automatically.
    pub files: Option<Vec<Sha256Hex>>,
    /// Also include dependencies already belonging to a shared component.
    pub include_shared: bool,
}

/// Request body for `PUT /dev/v1/apps/capture-stations/{device}`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureStationRequest {
    /// Whether this device may run live install-capture sessions.
    pub enabled: bool,
}

/// Request body for `POST /dev/v1/apps/capture-sessions`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartCaptureSessionRequest {
    /// Designated `capture_station` device ID.
    pub device: HostId,
    /// Name of the application being captured.
    pub name: String,
    /// Optional installation folder root.
    #[serde(default)]
    pub root: Option<String>,
    /// Optional `#70` learning path filters.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Whether to require an installer trigger (`msiexec.exe`) to open learning.
    #[serde(default)]
    pub installer_trigger: bool,
    /// Duration of the learning window in seconds (defaults to 3600).
    #[serde(default)]
    pub duration_secs: Option<i64>,
    /// Optional ticket/change reference.
    #[serde(default)]
    pub ticket: Option<String>,
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

fn actor_of(caller: Option<Extension<VerifiedToken>>, headers: &HeaderMap) -> String {
    if let Some(Extension(token)) = caller {
        return token.created_by;
    }
    headers
        .get("x-palisade-actor")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("dev-admin")
        .to_owned()
}

fn store_err(e: StoreError) -> Response {
    match e {
        StoreError::Conflict(sha) => problem(
            StatusCode::CONFLICT,
            format!("file {sha} already belongs to another application"),
        ),
        StoreError::Database(msg) => {
            tracing::error!(error = %msg, "application store failed");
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

fn session_err(e: SessionError) -> Response {
    match e {
        SessionError::UnknownSession(_) => problem(StatusCode::NOT_FOUND, e.to_string()),
        SessionError::NotCaptureStation(_) | SessionError::Invalid(_) => {
            problem(StatusCode::BAD_REQUEST, e.to_string())
        }
        SessionError::AlreadyActive(_) | SessionError::NotActive(_) => {
            problem(StatusCode::CONFLICT, e.to_string())
        }
        SessionError::Capture(err) => problem(StatusCode::UNPROCESSABLE_ENTITY, err.to_string()),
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

fn new_uuid7(now: Timestamp) -> Option<Uuid7> {
    crate::discovery::routes::new_id(now)
}

async fn list_apps(State(s): State<DevApps>, RawQuery(raw): RawQuery) -> Response {
    let params = crate::discovery::routes::query(raw.as_deref());
    let get_param = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let category_filter = get_param("category").map(str::to_lowercase);
    let source_filter = match get_param("source") {
        Some(raw_src) => match Source::parse(raw_src) {
            Some(src) => Some(src),
            None => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    format!("unknown source `{raw_src}`"),
                );
            }
        },
        None => None,
    };
    let shared_filter = get_param("shared_component").and_then(|v| v.parse::<bool>().ok());
    let active_filter = get_param("active_30d").and_then(|v| v.parse::<bool>().ok());

    let apps = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    let views: Vec<ApplicationView> = apps
        .into_iter()
        .map(|a| app_view(a, now))
        .filter(|v| {
            category_filter
                .as_deref()
                .is_none_or(|c| v.effective_category == c)
                && source_filter.is_none_or(|src| v.application.source == src)
                && shared_filter.is_none_or(|sh| v.application.shared_component == sh)
                && active_filter.is_none_or(|act| v.status.active_30d == act)
        })
        .collect();

    (StatusCode::OK, axum::Json(json!({ "applications": views }))).into_response()
}

async fn regroup_apps(
    State(s): State<DevApps>,
    body: Option<axum::Json<RegroupRequest>>,
) -> Response {
    let req = body.map(|axum::Json(r)| r).unwrap_or_default();
    let now = s.clock.now();
    let existing = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let Ok(snapshot) = s.catalogues.read(s.tenant).await else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The catalogue store failed.",
        );
    };
    let catalogue = snapshot.state.effective();
    let ev = s.evidence();

    let mut id_failed = false;
    let fallback_id = s.tenant.0;
    let mut gen_id = || {
        new_uuid7(now).unwrap_or_else(|| {
            id_failed = true;
            fallback_id
        })
    };

    let (grouping, reused_apps, recomputed_apps, recomputed_files, total_files) =
        if let Some(changed_list) = req.changed_files {
            let changed_set: BTreeSet<Sha256Hex> = changed_list.into_iter().collect();
            let inc = group_incremental(&ev, &existing, &changed_set, &catalogue, &mut gen_id);
            (
                inc.grouping,
                inc.reused_apps,
                inc.recomputed_apps,
                inc.recomputed_files,
                inc.total_files,
            )
        } else {
            let total = ev.files.len();
            let g = group_with_catalogue(&ev, &existing, &catalogue, &mut gen_id);
            let recomputed = g.applications.len();
            (g, 0, recomputed, total, total)
        };

    if id_failed {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate application ID",
        );
    }

    let changed: Vec<Application> = grouping
        .applications
        .iter()
        .filter(|a| existing.iter().all(|e| e != *a))
        .cloned()
        .collect();
    if let Err(e) = s
        .applications
        .save(s.tenant, &changed, &grouping.removed)
        .await
    {
        return store_err(e);
    }

    (
        StatusCode::OK,
        axum::Json(json!({
            "applications": grouping.applications,
            "removed": grouping.removed,
            "suggestions": grouping.suggestions,
            "ungrouped": grouping.ungrouped,
            "held": grouping.held,
            "reused_apps": reused_apps,
            "recomputed_apps": recomputed_apps,
            "recomputed_files": recomputed_files,
            "total_files": total_files,
        })),
    )
        .into_response()
}

async fn get_app(State(s): State<DevApps>, Path(id_str): Path<String>) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let all = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let Some(app) = all.iter().find(|a| a.id == id).cloned() else {
        return problem(StatusCode::NOT_FOUND, format!("no application {id}"));
    };
    let ev = s.evidence();
    let now = s.clock.now();
    let version_views = versions(&app, &ev);
    let deps: Vec<DependencyView> = missing_dependencies(&app, &all, &ev)
        .into_iter()
        .map(|d| DependencyView {
            consistent: is_consistent(&d),
            dependency: d,
        })
        .collect();
    let audit = s.aux.audit_for(s.tenant, id);

    (
        StatusCode::OK,
        axum::Json(ApplicationDetail {
            application: app_view(app, now),
            versions: version_views,
            missing_dependencies: deps,
            audit,
        }),
    )
        .into_response()
}

async fn rename_app(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<RenameRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let mut app = match s.applications.get(s.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return problem(StatusCode::NOT_FOUND, format!("no application {id}")),
        Err(e) => return store_err(e),
    };
    let actor = actor_of(caller, &headers);
    let now = s.clock.now();
    let rec = match rename(&mut app, &req.name, &actor, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = s
        .applications
        .save(s.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    s.aux.record_edit(s.tenant, &rec);
    (
        StatusCode::OK,
        axum::Json(json!({ "application": app_view(app, now), "audit": rec })),
    )
        .into_response()
}

async fn merge_apps(
    State(s): State<DevApps>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<MergeRequest>,
) -> Response {
    let mut into = match s.applications.get(s.tenant, req.into).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.into)),
        Err(e) => return store_err(e),
    };
    let from = match s.applications.get(s.tenant, req.from).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.from)),
        Err(e) => return store_err(e),
    };
    let ev = s.evidence();
    let actor = actor_of(caller, &headers);
    let now = s.clock.now();
    let rec = match merge(&mut into, &from, &ev, &actor, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = s
        .applications
        .save(s.tenant, std::slice::from_ref(&into), &[from.id])
        .await
    {
        return store_err(e);
    }
    s.aux.record_edit(s.tenant, &rec);
    (
        StatusCode::OK,
        axum::Json(json!({
            "application": app_view(into, now),
            "removed": from.id,
            "audit": rec,
        })),
    )
        .into_response()
}

async fn split_app(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<SplitRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let mut app = match s.applications.get(s.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    let Some(new_id) = new_uuid7(now) else {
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
    let ev = s.evidence();
    let actor = actor_of(caller, &headers);
    let (created, rec) = match split(&mut app, &by, new_id, &req.name, &ev, &actor, now) {
        Ok(v) => v,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = s
        .applications
        .save(s.tenant, &[app.clone(), created.clone()], &[])
        .await
    {
        return store_err(e);
    }
    s.aux.record_edit(s.tenant, &rec);
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "application": app_view(app, now),
            "created": app_view(created, now),
            "audit": rec,
        })),
    )
        .into_response()
}

async fn move_app_members(
    State(s): State<DevApps>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<MoveMembersRequest>,
) -> Response {
    if req.files.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "files must not be empty");
    }
    let mut from = match s.applications.get(s.tenant, req.from).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.from)),
        Err(e) => return store_err(e),
    };
    let mut to = match s.applications.get(s.tenant, req.to).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(req.to)),
        Err(e) => return store_err(e),
    };
    let ev = s.evidence();
    let actor = actor_of(caller, &headers);
    let now = s.clock.now();
    let rec = match move_members(&mut from, &mut to, &req.files, &ev, &actor, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = s
        .applications
        .save(s.tenant, &[from.clone(), to.clone()], &[])
        .await
    {
        return store_err(e);
    }
    s.aux.record_edit(s.tenant, &rec);
    (
        StatusCode::OK,
        axum::Json(json!({
            "from": app_view(from, now),
            "to": app_view(to, now),
            "audit": rec,
        })),
    )
        .into_response()
}

async fn confirm_members(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<ConfirmMembersRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    if req.files.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "files must not be empty");
    }
    let mut app = match s.applications.get(s.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = s.evidence();
    let actor = actor_of(caller, &headers);
    let now = s.clock.now();
    let mut audits = Vec::with_capacity(req.files.len());
    for sha in req.files {
        let rec = confirm(&mut app, sha, &ev, &actor, now);
        audits.push(rec);
    }
    if let Err(e) = s
        .applications
        .save(s.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    for rec in &audits {
        s.aux.record_edit(s.tenant, rec);
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "application": app_view(app, now), "audits": audits })),
    )
        .into_response()
}

async fn remove_app_member(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<RemoveMemberRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let mut app = match s.applications.get(s.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let ev = s.evidence();
    let actor = actor_of(caller, &headers);
    let now = s.clock.now();
    let rec = match remove_member(&mut app, req.sha256, &ev, &actor, now) {
        Ok(r) => r,
        Err(e) => return edit_err(e),
    };
    if let Err(e) = s
        .applications
        .save(s.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    s.aux.record_edit(s.tenant, &rec);
    (
        StatusCode::OK,
        axum::Json(json!({ "application": app_view(app, now), "audit": rec })),
    )
        .into_response()
}

async fn get_dependencies(State(s): State<DevApps>, Path(id_str): Path<String>) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let all = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let Some(app) = all.iter().find(|a| a.id == id) else {
        return edit_err(EditError::UnknownApplication(id));
    };
    let ev = s.evidence();
    let deps: Vec<DependencyView> = missing_dependencies(app, &all, &ev)
        .into_iter()
        .map(|d| DependencyView {
            consistent: is_consistent(&d),
            dependency: d,
        })
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "application_id": id, "dependencies": deps })),
    )
        .into_response()
}

async fn add_dependencies(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    body: Option<axum::Json<AddDependenciesRequest>>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let req = body.map(|axum::Json(r)| r).unwrap_or_default();
    let all = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(e) => return store_err(e),
    };
    let Some(mut app) = all.iter().find(|a| a.id == id).cloned() else {
        return edit_err(EditError::UnknownApplication(id));
    };
    let ev = s.evidence();
    let missing = missing_dependencies(&app, &all, &ev);
    let mut skipped_shared: BTreeSet<Uuid7> = BTreeSet::new();
    let to_add: Vec<Sha256Hex> = if let Some(explicit) = req.files {
        let missing_map: BTreeMap<Sha256Hex, &MissingDependency> =
            missing.iter().map(|d| (d.sha256, d)).collect();
        let mut chosen = Vec::new();
        for sha in explicit {
            if let Some(d) = missing_map.get(&sha)
                && let Some(shared_id) = d.shared_component
                && !req.include_shared
            {
                skipped_shared.insert(shared_id);
                continue;
            }
            chosen.push(sha);
        }
        chosen
    } else {
        let mut chosen = Vec::new();
        for d in &missing {
            if !is_consistent(d) {
                continue;
            }
            if let Some(shared_id) = d.shared_component
                && !req.include_shared
            {
                skipped_shared.insert(shared_id);
                continue;
            }
            chosen.push(d.sha256);
        }
        chosen
    };

    let actor = actor_of(caller, &headers);
    let now = s.clock.now();
    let mut audits = Vec::new();
    for &sha in &to_add {
        audits.push(confirm(&mut app, sha, &ev, &actor, now));
    }
    if !to_add.is_empty() {
        if let Err(e) = s
            .applications
            .save(s.tenant, std::slice::from_ref(&app), &[])
            .await
        {
            return store_err(e);
        }
        for rec in &audits {
            s.aux.record_edit(s.tenant, rec);
        }
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "application": app_view(app, now),
            "added": to_add,
            "skipped_shared": skipped_shared.into_iter().collect::<Vec<_>>(),
            "audits": audits,
        })),
    )
        .into_response()
}

fn store_captured_identity(
    repo: &MemoryRepository,
    tenant: TenantId,
    device: HostId,
    sha256: Sha256Hex,
    content: &IdentityContent,
    now: Timestamp,
) {
    let Some(lib) = content
        .lib_version()
        .or_else(|| LibVersion::new("0.1.0").ok())
    else {
        return;
    };
    let _ = repo.put_identity(
        tenant,
        device,
        &IdentityUpload {
            sha256,
            trigger: Trigger::Inventory,
            content: content.clone(),
            observation: None,
            refresh: false,
        },
        lib,
        now,
    );
}

async fn import_capture(
    State(s): State<DevApps>,
    RawQuery(raw): RawQuery,
    body: axum::body::Bytes,
) -> Response {
    let params = crate::discovery::routes::query(raw.as_deref());
    let key_pin = match params
        .iter()
        .find(|(k, _)| k == "key_sha256")
        .map(|(_, v)| v.as_str())
    {
        Some(raw_pin) => match raw_pin.parse::<Sha256Hex>() {
            Ok(pin) => Some(pin),
            Err(_) => return problem(StatusCode::BAD_REQUEST, "invalid key_sha256 parameter"),
        },
        None => None,
    };
    let (capture, signer_key) = match CaptureFile::parse_with_key(&body, key_pin) {
        Ok(c) => c,
        Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let now = s.clock.now();
    let (Some(app_id), Some(capture_dev)) = (new_uuid7(now), new_uuid7(now)) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate capture ID",
        );
    };
    let device = HostId(capture_dev);
    for f in &capture.files {
        store_captured_identity(
            &s.repo,
            s.tenant,
            device,
            f.sha256,
            &f.identity,
            capture.captured_at,
        );
    }
    let mut ev = s.evidence();
    capture.add_to(&mut ev, device);
    let mut app = match capture_to_app(&capture, app_id, &ev) {
        Ok(a) => a,
        Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    if let Ok(snapshot) = s.catalogues.read(s.tenant).await {
        let entries = snapshot.state.effective();
        apply_catalogue_categories(std::slice::from_mut(&mut app), &entries, &ev);
    }
    if let Err(e) = s
        .applications
        .save(s.tenant, std::slice::from_ref(&app), &[])
        .await
    {
        return store_err(e);
    }
    let duplicates = capture.duplicates();
    s.aux.put_capture(s.tenant, app.id, capture);
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "application": app_view(app, now),
            "duplicates": duplicates,
            "signer_key_sha256": signer_key,
        })),
    )
        .into_response()
}

async fn rescan_capture(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
    RawQuery(raw): RawQuery,
    body: axum::body::Bytes,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid application ID");
    };
    let params = crate::discovery::routes::query(raw.as_deref());
    let get_param = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let csv = get_param("format") == Some("csv");
    let apply = get_param("apply") == Some("true");

    let existing_app = match s.applications.get(s.tenant, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return edit_err(EditError::UnknownApplication(id)),
        Err(e) => return store_err(e),
    };
    let Some(before) = s.aux.get_capture(s.tenant, id) else {
        return problem(
            StatusCode::CONFLICT,
            format!("application {id} has no stored capture baseline to rescan against"),
        );
    };
    let now_capture = match CaptureFile::parse(&body) {
        Ok(c) => c,
        Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let changes: Vec<RescanLine> = rescan(&before, &now_capture);
    let now = s.clock.now();
    let updated_app = if apply {
        let Some(dev_id) = new_uuid7(now) else {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not generate capture ID",
            );
        };
        let device = HostId(dev_id);
        for f in &now_capture.files {
            store_captured_identity(
                &s.repo,
                s.tenant,
                device,
                f.sha256,
                &f.identity,
                now_capture.captured_at,
            );
        }
        let mut ev = s.evidence();
        now_capture.add_to(&mut ev, device);
        let mut rebuilt = match capture_to_app(&now_capture, existing_app.id, &ev) {
            Ok(a) => a,
            Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        };
        if existing_app.custom_name {
            rebuilt.name = existing_app.name;
            rebuilt.custom_name = true;
        }
        if let Ok(snapshot) = s.catalogues.read(s.tenant).await {
            let entries = snapshot.state.effective();
            apply_catalogue_categories(std::slice::from_mut(&mut rebuilt), &entries, &ev);
        }
        if let Err(e) = s
            .applications
            .save(s.tenant, std::slice::from_ref(&rebuilt), &[])
            .await
        {
            return store_err(e);
        }
        s.aux.put_capture(s.tenant, id, now_capture.clone());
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
    (
        StatusCode::OK,
        axum::Json(json!({
            "application_id": id,
            "changes": changes,
            "summary": summary,
            "duplicates": now_capture.duplicates(),
            "application": updated_app,
        })),
    )
        .into_response()
}

async fn list_capture_stations(State(s): State<DevApps>) -> Response {
    let stations = s.sessions.list_capture_stations(s.tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "capture_stations": stations })),
    )
        .into_response()
}

async fn set_capture_station(
    State(s): State<DevApps>,
    Path(dev_str): Path<String>,
    axum::Json(req): axum::Json<CaptureStationRequest>,
) -> Response {
    let Ok(dev_uuid) = dev_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid device ID");
    };
    let device = HostId(dev_uuid);
    s.sessions
        .set_capture_station(s.tenant, device, req.enabled);
    (
        StatusCode::OK,
        axum::Json(json!({ "device": device, "capture_station": req.enabled })),
    )
        .into_response()
}

async fn start_capture_session(
    State(s): State<DevApps>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<StartCaptureSessionRequest>,
) -> Response {
    let now = s.clock.now();
    let Some(id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate session ID",
        );
    };
    let actor = actor_of(caller, &headers);
    let params = StartSessionParams {
        device: req.device,
        name: req.name,
        root: req.root,
        paths: req.paths,
        installer_trigger: req.installer_trigger,
        duration_secs: req.duration_secs.unwrap_or(DEFAULT_SESSION_SECS),
        actor,
        ticket: req.ticket,
    };
    match s.sessions.start(s.tenant, id, params, now) {
        Ok(session) => (
            StatusCode::CREATED,
            axum::Json(json!({ "session": session })),
        )
            .into_response(),
        Err(e) => session_err(e),
    }
}

async fn list_capture_sessions(State(s): State<DevApps>) -> Response {
    let sessions = s.sessions.list(s.tenant);
    (StatusCode::OK, axum::Json(json!({ "sessions": sessions }))).into_response()
}

async fn get_capture_session(State(s): State<DevApps>, Path(id_str): Path<String>) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid session ID");
    };
    match s.sessions.get(s.tenant, id) {
        Some(session) => {
            (StatusCode::OK, axum::Json(json!({ "session": session }))).into_response()
        }
        None => session_err(SessionError::UnknownSession(id)),
    }
}

async fn complete_capture_session(
    State(s): State<DevApps>,
    Path(id_str): Path<String>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid session ID");
    };
    let now = s.clock.now();
    let Some(app_id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate application ID",
        );
    };
    let events = s.events.events();
    let mut completed = match s
        .sessions
        .complete(s.tenant, id, app_id, now, &events, &*s.repo)
    {
        Ok(c) => c,
        Err(e) => return session_err(e),
    };
    let mut ev = s.evidence();
    completed.capture.add_to(&mut ev, completed.session.device);
    if let Ok(snapshot) = s.catalogues.read(s.tenant).await {
        let entries = snapshot.state.effective();
        apply_catalogue_categories(
            std::slice::from_mut(&mut completed.application),
            &entries,
            &ev,
        );
    }
    if let Err(e) = s
        .applications
        .save(s.tenant, std::slice::from_ref(&completed.application), &[])
        .await
    {
        return store_err(e);
    }
    s.aux.put_capture(
        s.tenant,
        completed.application.id,
        completed.capture.clone(),
    );
    (StatusCode::OK, axum::Json(completed)).into_response()
}

async fn cancel_capture_session(State(s): State<DevApps>, Path(id_str): Path<String>) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid session ID");
    };
    let now = s.clock.now();
    match s.sessions.cancel(s.tenant, id, now) {
        Ok(session) => (StatusCode::OK, axum::Json(json!({ "session": session }))).into_response(),
        Err(e) => session_err(e),
    }
}

#[cfg(test)]
mod tests;
