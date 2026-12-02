//! The development server's readiness routes (#71).
//!
//! Like the other `/dev/v1` routes they have **no authentication**: the
//! development server binds to loopback only, and the real admin API, with
//! RBAC and audit, is #229. They read the events the development ingest
//! kept ([`MemoryEvents`]) and the policy published for the development
//! group, and keep reports in a [`ReportStore`].
//!
//! - `POST /dev/v1/readiness` runs an analysis and stores its report. The
//!   JSON body is optional and every field in it too: `policy` (a policy
//!   document; default the published one), `candidate` (a document to
//!   compare with), `devices` (default every enrolled, unrevoked device of
//!   the group), `until` (seconds; default now) and `params`
//!   ([`ReadinessParams`]). It answers `201` with the report and its `id`.
//! - `GET /dev/v1/readiness` lists report summaries, newest first.
//! - `GET /dev/v1/readiness/{id}` returns one report.
//! - `GET /dev/v1/readiness/{id}/items?simulated=true|false|any` returns
//!   the report's top items: those with simulated denies (`true`), those
//!   blocked outright (`false`), or both (`any`, the default).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use palisade_policy::bundle::{BundleLimits, BundleSets, PolicyBundle};
use palisade_policy::model::PolicyDocument;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{HostId, TenantId, Uuid7};
use palisade_proto::pki::Clock;
use palisade_proto::policy_bundle::envelope::Envelope;
use serde::Deserialize;
use serde_json::json;

use super::store::{ReportStore, StoredReport, created_at};
use super::{PAGE_SIZE, ReadinessParams, Report, Request, analyse_pages};
use crate::enrol::{EnrolStore, MemoryEvents, MemoryStore};
use crate::problem::Problem;

/// What the routes read and write.
#[derive(Clone)]
pub struct DevReadiness {
    /// The tenant every request acts for.
    pub tenant: TenantId,
    /// The group the published policy and the default devices come from.
    pub group: Uuid7,
    /// Enrolled devices and published policy.
    pub store: Arc<MemoryStore>,
    /// The ingested events.
    pub events: Arc<MemoryEvents>,
    /// The same application identities and triage items used by the live group inbox.
    pub inbox: crate::inbox::routes::DevInbox,
    /// Where reports go.
    pub reports: Arc<dyn ReportStore>,
    /// The clock, for `until` and report times.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevReadiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevReadiness")
            .field("tenant", &self.tenant)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl DevReadiness {
    /// The routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/readiness", get(list).post(run))
            .route("/dev/v1/readiness/{id}", get(one))
            .route("/dev/v1/readiness/{id}/items", get(items))
            .with_state(self)
    }

    /// The policy published for the group, decoded and validated, with its
    /// library sets.
    fn published(&self) -> Result<(ValidatedPolicy, BundleSets), String> {
        published(&self.store, self.tenant, self.group)?
            .ok_or_else(|| "no policy is published for the group; send one as `policy`".to_owned())
    }

    fn devices(&self) -> BTreeSet<HostId> {
        group_devices(&self.store, self.tenant, self.group)
    }
}

/// The policy published for `group`, decoded and validated, with its
/// library sets; `None` when nothing is published.
pub(crate) fn published(
    store: &MemoryStore,
    tenant: TenantId,
    group: Uuid7,
) -> Result<Option<(ValidatedPolicy, BundleSets)>, String> {
    let Some(published) = store.published(tenant, group) else {
        return Ok(None);
    };
    let limits = BundleLimits::DEFAULT;
    let envelope = Envelope::decode(&published.envelope, &limits)
        .map_err(|e| format!("the published envelope does not decode: {e}"))?;
    let bundle = PolicyBundle::decode(envelope.payload(), &limits)
        .map_err(|e| format!("the published bundle does not decode: {e}"))?;
    let policy = bundle
        .validate()
        .map_err(|e| format!("the published policy is not valid: {} errors", e.len()))?;
    Ok(Some((policy, BundleSets::new(&bundle))))
}

/// The enrolled, unrevoked devices of `group`.
pub(crate) fn group_devices(
    store: &MemoryStore,
    tenant: TenantId,
    group: Uuid7,
) -> BTreeSet<HostId> {
    store
        .devices()
        .into_iter()
        .filter(|d| d.tenant == tenant && d.group == group && !d.revoked)
        .map(|d| d.device)
        .collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBody {
    #[serde(default)]
    policy: Option<serde_json::Value>,
    #[serde(default)]
    candidate: Option<serde_json::Value>,
    #[serde(default)]
    devices: Option<Vec<HostId>>,
    #[serde(default)]
    until: Option<i64>,
    #[serde(default)]
    params: ReadinessParams,
    #[serde(default)]
    unresolved_triage_by_device: BTreeMap<HostId, u64>,
    #[serde(default)]
    inbox_coverage: Option<crate::inbox::scan::Coverage>,
}

pub(crate) fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

fn document(v: &serde_json::Value, what: &str) -> Result<PolicyDocument, Box<Response>> {
    PolicyDocument::from_json(&v.to_string()).map_err(|e| {
        Box::new(problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("`{what}` is not a policy document: {e}"),
        ))
    })
}

/// A fresh UUIDv7: 48 bits of milliseconds, the version, and random bits.
pub(crate) fn new_id(now_secs: i64) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now_secs.checked_mul(1000)?)
        .ok()?
        .to_be_bytes();
    bytes.get_mut(..6)?.copy_from_slice(ms.get(2..)?);
    if let Some(b) = bytes.get_mut(6) {
        *b = 0x70 | (*b & 0x0f);
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = 0x80 | (*b & 0x3f);
    }
    Uuid7::from_bytes(bytes)
}

async fn run(State(s): State<DevReadiness>, body: Bytes) -> Response {
    let body: RunBody = if body.is_empty() {
        RunBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(e) => return problem(StatusCode::BAD_REQUEST, format!("bad body: {e}")),
        }
    };
    let (policy, sets) = match &body.policy {
        Some(v) => match document(v, "policy").map(|d| d.validate()) {
            Ok(Ok(p)) => (p, None),
            Ok(Err(errors)) => {
                return problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("`policy` is not valid: {} errors", errors.len()),
                );
            }
            Err(r) => return *r,
        },
        None => match s.published() {
            Ok((p, sets)) => (p, Some(sets)),
            Err(e) => return problem(StatusCode::CONFLICT, e),
        },
    };
    let candidate = match &body.candidate {
        Some(v) => match document(v, "candidate") {
            Ok(d) => Some(d),
            Err(r) => return *r,
        },
        None => None,
    };
    let timestamp = s.clock.now();
    let now = created_at(timestamp);
    let observed_policy = body.candidate.is_none();
    let live_group = body.until.is_none() && body.devices.is_none() && body.policy.is_none();
    let group = s.devices();
    let devices = body
        .devices
        .map_or_else(|| group.clone(), |v| v.into_iter().collect());
    if !devices.is_subset(&group) {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "requested devices must belong to the active group",
        );
    }
    let until = body.until.unwrap_or(now);
    let params = body.params;
    if let Err(e) = params.check() {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string());
    }
    let cut = s.events.journal_cut(s.tenant);
    let mut unresolved_triage_by_device = body.unresolved_triage_by_device;
    let mut inbox_coverage = body.inbox_coverage;
    if live_group && let Some(library) = &sets {
        let store = s.events.clone();
        let evidence = tokio::task::spawn_blocking(move || {
            let mut evidence = crate::apps::Evidence::default();
            for page in store.pages(cut, PAGE_SIZE, |_| true) {
                for event in &page {
                    evidence.add_event(event);
                    evidence.add_learning_sighting(event);
                }
            }
            evidence
        })
        .await;
        let Ok(evidence) = evidence else {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the evidence scan failed",
            );
        };
        let snapshot = crate::inbox::routes::readiness_snapshot(
            &s.inbox, evidence, &policy, library, &devices, timestamp,
        )
        .await;
        let (coverage, counts) = match snapshot {
            Ok(snapshot) => snapshot,
            Err(response) => return *response,
        };
        // Current group reports always describe the server's own inventory and review state.
        unresolved_triage_by_device = counts;
        inbox_coverage = Some(coverage);
    }
    let store = s.events.clone();
    let analysed = tokio::task::spawn_blocking(move || {
        let req = Request {
            policy: &policy,
            library: sets.as_ref().map(|s| s as _),
            candidate,
            devices,
            until,
            params,
            unresolved_triage_by_device,
            inbox_coverage,
        };
        let (from, until) = params.window(until);
        let pages = store.pages(cut, PAGE_SIZE, |event| {
            req.devices.contains(&event.host.id)
                && (from..until).contains(&super::replay::event_secs(event))
        });
        analyse_pages(&req, pages.map(Ok))
    })
    .await;
    let report: Report = match analysed {
        Ok(Ok(r)) => r,
        Ok(Err(super::AnalysisError::Storage(e))) => {
            tracing::error!(error = %e, "historical replay scratch storage unavailable");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the analysis could not be completed",
            );
        }
        Ok(Err(e)) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "the analysis failed"),
    };
    let Some(id) = new_id(now) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "no report ID");
    };
    let mut stored = match StoredReport::new(id, Some(s.group), now, &report) {
        Ok(r) => r,
        Err(e) => return problem(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if live_group && observed_policy {
        stored.report["inbox_coverage_source"] = json!("live_group");
    }
    if let Err(e) = s.reports.save(s.tenant, stored.clone()).await {
        tracing::error!(error = %e, "a readiness report could not be stored");
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the report could not be stored",
        );
    }
    (StatusCode::CREATED, axum::Json(stored)).into_response()
}

async fn list(State(s): State<DevReadiness>) -> Response {
    match s.reports.list(s.tenant, None, super::store::MAX_LIST).await {
        Ok(r) => axum::Json(json!({ "reports": r })).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "readiness reports could not be listed");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the reports could not be read",
            )
        }
    }
}

async fn fetch(
    reports: &dyn ReportStore,
    tenant: TenantId,
    id: &str,
) -> Result<StoredReport, Box<Response>> {
    let id: Uuid7 = id
        .parse()
        .map_err(|_| Box::new(problem(StatusCode::BAD_REQUEST, "the ID is not a UUIDv7")))?;
    match reports.get(tenant, id).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(Box::new(StatusCode::NOT_FOUND.into_response())),
        Err(e) => {
            tracing::error!(error = %e, "a readiness report could not be read");
            Err(Box::new(problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the report could not be read",
            )))
        }
    }
}

/// Download the immutable report selected by the authenticated tenant.
pub(crate) async fn export_csv(reports: &dyn ReportStore, tenant: TenantId, id: &str) -> Response {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
    let report = match fetch(reports, tenant, id).await {
        Ok(report) => report,
        Err(response) => return *response,
    };
    let Some(csv) = report.csv() else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid stored readiness report",
        );
    };
    (
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"readiness-{}.csv\"", report.id),
            ),
        ],
        csv,
    )
        .into_response()
}

async fn one(State(s): State<DevReadiness>, Path(id): Path<String>) -> Response {
    match fetch(s.reports.as_ref(), s.tenant, &id).await {
        Ok(r) => axum::Json(r).into_response(),
        Err(r) => *r,
    }
}

async fn items(
    State(s): State<DevReadiness>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Response {
    let field = match q.as_deref() {
        None | Some("" | "simulated=any") => None,
        Some("simulated=true") => Some("would_block"),
        Some("simulated=false") => Some("blocked"),
        Some(_) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "`simulated` is `true`, `false` or `any`",
            );
        }
    };
    let report = match fetch(s.reports.as_ref(), s.tenant, &id).await {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let all = report
        .report
        .get("top_items")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let items: Vec<serde_json::Value> = all
        .into_iter()
        .filter(|i| {
            field.is_none_or(|f| {
                i.pointer(&format!("/totals/{f}"))
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|n| n > 0)
            })
        })
        .collect();
    axum::Json(json!({ "items": items })).into_response()
}
