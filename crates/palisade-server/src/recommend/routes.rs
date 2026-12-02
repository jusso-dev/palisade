//! HTTP routes for running and reviewing rule recommendations (#74, #75).
//!
//! Development routes (`/dev/v1/recommendations...`, matching the other
//! `/dev/v1` endpoints; production RBAC/audit lives in #229):
//!
//! - `POST /dev/v1/recommendations/run`: runs [`super::recommend`] over the
//!   tenant's event stream, evaluates guardrails ([`super::guard::check`]),
//!   persists new/updated review items via [`super::review::intake`] into
//!   [`ReviewStore`], and returns the run summary and items.
//! - `GET /dev/v1/recommendations?status=proposed,held`: lists stored review
//!   items for the tenant.
//! - `GET /dev/v1/recommendations/{id}`: returns one item and its audit
//!   history.
//! - `POST /dev/v1/recommendations/{id}/act`: performs a review action
//!   (`approve`, `reject`, `hold`, `dismiss`, `restore`) with optimistic revision
//!   locking on [`ReviewStore::commit`].

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::events::{TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;

use super::guard::{self, Destination, Settings};
use super::review::store::{ReviewStore, Step, StoreError};
use super::review::{self, Action, Checked, DismissScope, Status};
use super::{Config, Preference, recommend};
use crate::apps::{Evidence, MemoryApplications};
use crate::enrol::{
    FileRepository as _, MemoryDeviceInventory, MemoryEvents, MemoryRepository, MemoryStore,
};
use crate::problem::Problem;

/// Shared state for [`DevRecommendations::routes`].
#[derive(Clone)]
pub struct DevRecommendations {
    /// Tenant served by these development routes.
    pub tenant: TenantId,
    /// Persistent or in-memory review store.
    pub store: Arc<dyn ReviewStore>,
    /// Grouped applications persisted across runs so application IDs and
    /// `app:{id}` recommendation keys stay stable.
    pub applications: Arc<MemoryApplications>,
    /// Verified file identities for signer-based application grouping and matching.
    pub repo: Arc<MemoryRepository>,
    /// Accepted tenant catalogue and local overrides.
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Enrolled devices contributing inventory to the shared application groups.
    pub devices: Arc<MemoryStore>,
    /// Latest completed per-device snapshots.
    pub inventory: Arc<MemoryDeviceInventory>,
    /// Agent event stream.
    pub events: Arc<MemoryEvents>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevRecommendations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevRecommendations")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl DevRecommendations {
    /// Mounts the recommendation run & review routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/recommendations/run", post(run_recommendations))
            .route("/dev/v1/recommendations", get(list_recommendations))
            .route("/dev/v1/recommendations/{id}", get(get_recommendation))
            .route(
                "/dev/v1/recommendations/{id}/act",
                post(act_on_recommendation),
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
        // Regrouping replaces heuristic groups. Include inventory-only applications
        // so an event-only run cannot delete the IDs used by their dismissals.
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

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RunRequest {
    preference: Option<String>,
    min_executions: Option<usize>,
    min_devices: Option<usize>,
    target_group: Option<Uuid7>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActRequest {
    action: String,
    reason: Option<String>,
    dismiss_scope: Option<DismissScope>,
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

async fn run_recommendations(
    State(s): State<DevRecommendations>,
    body: Option<axum::Json<RunRequest>>,
) -> Response {
    let req = body.map(|axum::Json(r)| r).unwrap_or_default();
    let mut cfg = Config::default();
    if let Some(pref_str) = req.preference.as_deref() {
        cfg.preference = match pref_str {
            "strongest" => Preference::Strongest,
            "update_tolerant" => Preference::UpdateTolerant,
            _ => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "preference must be `strongest` or `update_tolerant`",
                );
            }
        };
    }
    if let Some(min_exec) = req.min_executions {
        cfg.min_executions = min_exec;
    }
    if let Some(min_dev) = req.min_devices {
        cfg.min_devices = min_dev;
    }
    let destination = Destination {
        group: req.target_group,
        ..Destination::default()
    };

    let existing = match s.store.all_items(s.tenant).await {
        Ok(items) => items,
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    let Some(run_id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate run ID",
        );
    };
    let ev = s.evidence();
    let mut id_failed = false;
    let apps = match crate::apps::regroup(&*s.applications, s.tenant, &ev, &mut || {
        new_uuid7(now).unwrap_or_else(|| {
            id_failed = true;
            run_id
        })
    })
    .await
    {
        Ok(a) if !id_failed => a,
        Ok(_) => {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not generate application ID",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "application grouping store failed");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The application store failed.",
            );
        }
    };

    let Ok(snapshot) = s.catalogues.read(s.tenant).await else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The catalogue store failed.",
        );
    };
    let computed = tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let mut next = || {
            new_uuid7(now).unwrap_or_else(|| {
                failed = true;
                run_id
            })
        };
        let matching = crate::catalogue::match_with_weight(
            &snapshot.state.effective(),
            &apps.applications,
            &ev,
            snapshot.state.business_weight_percent,
        );
        let mut report = recommend(&ev, &apps.applications, None, &cfg, now, &mut next);
        crate::catalogue::annotate(&mut report, &matching);
        let settings = Settings::default();
        let guard_ctx = guard::Context {
            evidence: &ev,
            current: None,
            destination: &destination,
            simulation: None,
            catalogue: None,
            malicious_files: Some(&matching.malicious_files),
            provenance: None,
            reference_baseline: None,
        };
        let guard_results: Vec<_> = report
            .recommendations
            .iter()
            .map(|r| {
                guard::check(
                    r,
                    &guard::Context {
                        catalogue: matching.for_subject(&r.subject),
                        ..guard_ctx
                    },
                    &settings,
                )
            })
            .collect();
        let checked: Vec<Checked<'_>> = report
            .recommendations
            .iter()
            .zip(guard_results)
            .map(|(recommendation, guardrails)| Checked {
                recommendation,
                guardrails,
                simulation: None,
                destination: destination.clone(),
            })
            .collect();
        let intake = review::intake(&existing, &checked, run_id, now, &mut next);
        let step = Step {
            max_per_day: None,
            changes: Vec::new(),
            items: intake.items.clone(),
            entries: intake.entries.clone(),
        };
        let generated = report.recommendations.len();
        let skipped = report.skipped.len();
        (!failed).then_some((step, intake, generated, skipped))
    })
    .await;

    let Ok(Some((step, intake, generated, skipped))) = computed else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "recommendation run failed",
        );
    };

    if !intake.destination_conflicts.is_empty() {
        return problem(
            StatusCode::CONFLICT,
            "a recommendation for these files belongs to another destination",
        );
    }
    let stored_items = if step.items.is_empty() {
        Vec::new()
    } else {
        match s.store.commit(s.tenant, step).await {
            Ok(saved) => saved,
            Err(e) => return store_err(e),
        }
    };

    (
        StatusCode::OK,
        axum::Json(json!({
            "run_id": run_id,
            "generated": generated,
            "skipped": skipped,
            "hidden": intake.hidden.len(),
            "stored_items": stored_items,
        })),
    )
        .into_response()
}

async fn list_recommendations(
    State(s): State<DevRecommendations>,
    RawQuery(query): RawQuery,
) -> Response {
    let statuses = match parse_status_filter(query.as_deref()) {
        Ok(v) => v,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    match s.store.items(s.tenant, &statuses).await {
        Ok(items) => (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response(),
        Err(e) => store_err(e),
    }
}

async fn get_recommendation(
    State(s): State<DevRecommendations>,
    Path(id_str): Path<String>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let item = match s.store.item(s.tenant, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let history = match s.store.history(s.tenant, id).await {
        Ok(h) => h,
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        axum::Json(json!({ "item": item, "history": history })),
    )
        .into_response()
}

async fn act_on_recommendation(
    State(s): State<DevRecommendations>,
    Path(id_str): Path<String>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<ActRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let action = match req.action.as_str() {
        "approve" => Action::Approve,
        "reject" => Action::Reject,
        "hold" => Action::Hold,
        "dismiss" => Action::Dismiss {
            scope: req.dismiss_scope.unwrap_or(DismissScope::Recommendation),
        },
        "restore" => Action::Restore,
        _ => {
            return problem(
                StatusCode::BAD_REQUEST,
                "action must be one of: approve, reject, hold, dismiss, restore",
            );
        }
    };
    let actor = headers
        .get("x-palisade-actor")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("dev-admin");

    let mut item = match s.store.item(s.tenant, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    if matches!(action, Action::Approve) {
        let Ok(snapshot) = s.catalogues.read(s.tenant).await else {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The catalogue store failed.",
            );
        };
        let entries = snapshot.state.effective();
        let malicious: Vec<_> = entries
            .iter()
            .filter(|e| e.category == crate::catalogue::Category::KnownMalicious)
            .collect();
        if !malicious.is_empty()
            && item.files.iter().any(|hash| {
                let mut facts = s
                    .repo
                    .identity(s.tenant, hash)
                    .map(|i| crate::apps::FileFacts::from_content(&i.content))
                    .unwrap_or_default();
                facts.sha256 = Some(*hash);
                malicious.iter().any(|entry| entry.matches(&facts))
            })
        {
            return problem(
                StatusCode::CONFLICT,
                "G018: a reviewed file currently matches a known-malicious catalogue entry",
            );
        }
    }
    let entry = match review::act(&mut item, action, actor, req.reason.as_deref(), now) {
        Ok(e) => e,
        Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
    };
    let step = Step {
        max_per_day: None,
        changes: Vec::new(),
        items: vec![item.clone()],
        entries: vec![entry.clone()],
    };
    let saved = match s.store.commit(s.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        axum::Json(json!({ "item": saved, "audit": entry })),
    )
        .into_response()
}

fn percent_decode(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err("malformed percent-encoding in query parameter".to_owned());
            };
            let hex = [h1, h2];
            let Ok(s) = std::str::from_utf8(&hex) else {
                return Err("malformed percent-encoding in query parameter".to_owned());
            };
            let Ok(val) = u8::from_str_radix(s, 16) else {
                return Err("malformed percent-encoding in query parameter".to_owned());
            };
            out.push(val);
            i += 3;
        } else if b == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "query parameter is not valid UTF-8".to_owned())
}

fn parse_status_filter(query: Option<&str>) -> Result<Vec<Status>, String> {
    let Some(q) = query else {
        return Ok(Vec::new());
    };
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(percent_decode(k)?, percent_decode(v)?);
        }
    }
    let Some(raw) = params.get("status") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split(',').filter(|p| !p.is_empty()) {
        let st = Status::parse(part).ok_or_else(|| format!("unknown status `{part}`"))?;
        out.push(st);
    }
    Ok(out)
}

fn store_err(err: StoreError) -> Response {
    match err {
        StoreError::AutoApplyLimit => problem(StatusCode::CONFLICT, err.to_string()),
        StoreError::Stale(id) => problem(StatusCode::CONFLICT, format!("stale item {id}")),
        StoreError::Database(msg) => {
            tracing::error!(error = %msg, "recommendation review store failed");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The review store failed.",
            )
        }
    }
}

fn new_uuid7(now: Timestamp) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now.unix_micros().div_euclid(1_000))
        .ok()?
        .to_be_bytes();
    bytes[..6].copy_from_slice(&ms[2..]);
    bytes[6] = 0x70 | (bytes[6] & 0x0f);
    bytes[8] = 0x80 | (bytes[8] & 0x3f);
    Uuid7::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::pki::FixedClock;
    use tower::ServiceExt as _;

    use super::*;
    use crate::recommend::review::store::MemoryReview;

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[15] = n;
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn ts() -> Timestamp {
        Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap()
    }

    #[tokio::test]
    async fn run_list_and_validation_over_http() {
        let tenant = TenantId(uuid(1));
        let events = Arc::new(MemoryEvents::default());
        let app = DevRecommendations {
            tenant,
            store: Arc::new(MemoryReview::default()),
            applications: Arc::new(MemoryApplications::default()),
            repo: Arc::new(MemoryRepository::default()),
            catalogues: Arc::default(),
            devices: Arc::default(),
            inventory: Arc::default(),
            events,
            clock: Arc::new(FixedClock(ts())),
        }
        .routes();

        let run_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/recommendations/run")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"preference":"strongest","min_executions":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_bytes = axum::body::to_bytes(run_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let run_json: serde_json::Value = serde_json::from_slice(&run_bytes).unwrap();
        assert!(run_json["run_id"].is_string());

        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/dev/v1/recommendations?status=proposed%2Cheld")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);

        // Database error detail is never leaked in RFC 9457 Problem responses.
        let db_err_resp = store_err(StoreError::Database(
            "database error 42P01: relation palisade.secret does not exist".to_owned(),
        ));
        assert_eq!(db_err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let err_bytes = axum::body::to_bytes(db_err_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let err_text = String::from_utf8(err_bytes.to_vec()).unwrap();
        assert!(!err_text.contains("42P01"), "{err_text}");
        assert!(!err_text.contains("palisade.secret"), "{err_text}");

        // Unknown status returns 400.
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/dev/v1/recommendations?status=nonexistent")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Missing recommendation returns 404.
        let missing = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/dev/v1/recommendations/{}", uuid(99)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn repeated_runs_preserve_app_keys_and_return_committed_revisions() {
        use crate::enrol::EventStore as _;
        use palisade_proto::events::{Event, HostId};

        let tenant = TenantId(uuid(1));
        let host = HostId(uuid(2));
        let events = Arc::new(MemoryEvents::default());
        let sha_a = "11".repeat(32);
        let sha_b = "22".repeat(32);
        let make_exec = |seq: u64, eid: Uuid7, sha: &str, path: &str| {
            let prev = if seq == 0 {
                String::new()
            } else {
                format!(",\"prev_hash\":\"{}\"", "aa".repeat(32))
            };
            let raw = format!(
                "{{\"schema_version\":\"1.0.0\",\"event_id\":\"{eid}\",\
                  \"event_type\":\"exec.decision\",\"category\":\"execution\",\
                  \"action\":\"execute\",\"outcome\":\"audited\",\"severity\":3,\
                  \"description\":\"Audited execution.\",\
                  \"ts\":\"2026-11-30T12:00:00.000000Z\",\"clock_synced\":true,\
                  \"tenant_id\":\"{t}\",\"host\":{{\"id\":\"{h}\"}},\
                  \"file\":{{\"path\":\"{path}\",\"hashes\":{{\"sha256\":\"{sha}\"}},\
                  \"user_writable_location\":false,\"device_type\":\"fixed\"}},\
                  \"seq\":{seq}{prev}}}",
                t = tenant.0,
                h = host.0,
            );
            Event::from_json(&raw).unwrap()
        };
        events
            .store(
                tenant,
                host,
                &make_exec(0, uuid(10), &sha_a, r"C:\\Program Files\\Acme\\app.exe"),
            )
            .unwrap();
        events
            .store(
                tenant,
                host,
                &make_exec(1, uuid(11), &sha_b, r"C:\\Program Files\\Acme\\helper.exe"),
            )
            .unwrap();

        let app = DevRecommendations {
            tenant,
            store: Arc::new(MemoryReview::default()),
            applications: Arc::new(MemoryApplications::default()),
            repo: Arc::new(MemoryRepository::default()),
            catalogues: Arc::default(),
            devices: Arc::default(),
            inventory: Arc::default(),
            events,
            clock: Arc::new(FixedClock(ts())),
        }
        .routes();

        let run1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/recommendations/run")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"preference":"strongest","min_executions":1,"min_devices":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run1.status(), StatusCode::OK);
        let body1: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(run1.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let stored1 = body1["stored_items"].as_array().unwrap();
        assert_eq!(stored1.len(), 1);
        assert_eq!(stored1[0]["revision"], 1);
        let item_id = stored1[0]["id"].as_str().unwrap().to_owned();
        let key1 = stored1[0]["key"].as_str().unwrap().to_owned();
        assert!(key1.starts_with("app:"), "expected app key, got {key1}");

        // Dismiss the recommendation and verify the committed revision increments to 2.
        let act = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/dev/v1/recommendations/{item_id}/act"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"action":"dismiss","reason":"not needed","dismiss_scope":"recommendation"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(act.status(), StatusCode::OK);
        let act_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(act.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(act_body["item"]["revision"], 2);
        assert_eq!(act_body["item"]["status"], "dismissed");

        // Second run over unchanged evidence keeps the same app ID and suppresses the dismissed item.
        let run2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/recommendations/run")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"preference":"strongest","min_executions":1,"min_devices":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run2.status(), StatusCode::OK);
        let body2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(run2.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body2["hidden"], 1);
        assert_eq!(body2["stored_items"].as_array().unwrap().len(), 0);
    }
}
