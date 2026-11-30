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
//!   (`approve`, `reject`, `dismiss`, `restore`) with optimistic revision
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
use crate::apps::{Evidence, grouping};
use crate::enrol::MemoryEvents;
use crate::problem::Problem;

/// Shared state for [`DevRecommendations::routes`].
#[derive(Clone)]
pub struct DevRecommendations {
    /// Tenant served by these development routes.
    pub tenant: TenantId,
    /// Persistent or in-memory review store.
    pub store: Arc<dyn ReviewStore>,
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
            if e.tenant_id == self.tenant {
                ev.add_event(&e);
            }
        }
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

    let existing = match s.store.items(s.tenant, &[]).await {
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

    let computed = tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let mut next = || {
            new_uuid7(now).unwrap_or_else(|| {
                failed = true;
                run_id
            })
        };
        let apps = grouping::group(&ev, &[], &mut next);
        let report = recommend(&ev, &apps.applications, None, &cfg, now, &mut next);
        let settings = Settings::default();
        let guard_ctx = guard::Context {
            evidence: &ev,
            current: None,
            destination: &destination,
            simulation: None,
            catalogue: None,
            provenance: None,
        };
        let guard_results: Vec<_> = report
            .recommendations
            .iter()
            .map(|r| guard::check(r, &guard_ctx, &settings))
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

    if !step.items.is_empty()
        && let Err(e) = s.store.commit(s.tenant, step).await
    {
        return store_err(e);
    }

    (
        StatusCode::OK,
        axum::Json(json!({
            "run_id": run_id,
            "generated": generated,
            "skipped": skipped,
            "hidden": intake.hidden.len(),
            "stored_items": intake.items,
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
        "dismiss" => Action::Dismiss {
            scope: req.dismiss_scope.unwrap_or(DismissScope::Recommendation),
        },
        "restore" => Action::Restore,
        _ => {
            return problem(
                StatusCode::BAD_REQUEST,
                "action must be one of: approve, reject, dismiss, restore",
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
    let entry = match review::act(&mut item, action, actor, req.reason.as_deref(), now) {
        Ok(e) => e,
        Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
    };
    let step = Step {
        changes: Vec::new(),
        items: vec![item.clone()],
        entries: vec![entry.clone()],
    };
    if let Err(e) = s.store.commit(s.tenant, step).await {
        return store_err(e);
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "item": item, "audit": entry })),
    )
        .into_response()
}

fn parse_status_filter(query: Option<&str>) -> Result<Vec<Status>, String> {
    let Some(q) = query else {
        return Ok(Vec::new());
    };
    let mut params: BTreeMap<&str, &str> = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(k, v);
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
        StoreError::Stale(id) => problem(StatusCode::CONFLICT, format!("stale item {id}")),
        StoreError::Database(msg) => problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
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
                    .uri("/dev/v1/recommendations?status=proposed,held")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);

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
}
