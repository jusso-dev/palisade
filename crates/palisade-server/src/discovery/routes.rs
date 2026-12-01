//! The development server's discovery import routes (#73).
//!
//! The authenticated admin upload uses the configured tenant and group, requires
//! `inbox:write`, and records the verified operator. Loopback development uploads
//! are unscoped and record the `x-palisade-uploader` label (default `dev`).
//!
//! - `POST /api/v1/groups/{group}/discovery/imports`: same formats as the development
//!   upload. The group's next inbox refresh includes these observations.
//! - `POST /dev/v1/discovery/imports?source=evtx|csv|osquery|offline_scan&file_name=...[&device=...]`
//!   with the file as the body: imports it and answers `201` with the
//!   audit line, counts and the rejected rows. An offline scan accepts a
//!   signed .palscan archive or inventory JSON. Optional `scan_key_sha256`
//!   pins the scanner public key and requires an archive. A CSV upload may name a
//!   column profile as JSON in the `x-palisade-csv-profile` header.
//! - `GET /dev/v1/discovery/imports`: the audit lines, newest first.
//! - `GET /dev/v1/discovery/imports/{id}`: one import, items and all.
//! - `GET /dev/v1/discovery/files`: every imported file, deduplicated by
//!   SHA-256, with each source's count.
//! - `GET /dev/v1/discovery/recommendations`: the development tenant's
//!   evidence (the agents' events and the repository's identities) plus
//!   every import, grouped and recommended, each recommendation labelled
//!   with its sources, confidence and whether it may be auto-approved.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::token::{TokenStore, VerifiedToken};
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use palisade_proto::discovery::csv::Profile;
use palisade_proto::discovery::{DiscoverySource, ImportError, Limits};
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::MappingSet;
use palisade_proto::pki::Clock;
use serde_json::json;

use super::store::ImportStore;
use super::{Upload, files, label, merge, run};
use crate::apps::{Evidence, grouping};
use crate::enrol::MemoryEvents;
use crate::enrol::repo::{FileRepository, MemoryRepository};
use crate::problem::Problem;
use crate::recommend::{Config, recommend};

/// What the routes read and write.
#[derive(Clone)]
pub struct DevDiscovery {
    /// The tenant every request acts for.
    pub tenant: TenantId,
    /// Where imports go.
    pub imports: Arc<dyn ImportStore>,
    /// The agents' events, for the recommendations' agent evidence.
    pub events: Arc<MemoryEvents>,
    /// The file repository, for stored identities.
    pub repo: Arc<MemoryRepository>,
    /// The clock, for upload times.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The shipped mapping files, for EVTX imports.
    pub mappings: Arc<MappingSet>,
    /// The import limits. The request body limit of the listener applies
    /// first.
    pub limits: Limits,
}

impl std::fmt::Debug for DevDiscovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevDiscovery")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl DevDiscovery {
    /// Authenticated upload for the configured inbox group. The route binds the scope.
    pub fn admin_routes(self, group: Uuid7, tokens: Arc<dyn TokenStore>) -> Router {
        Router::new()
            .route(
                &format!("/api/v1/groups/{group}/discovery/imports"),
                axum::routing::post(upload),
            )
            .layer(Extension(group))
            .route_layer(axum::middleware::from_fn_with_state(
                (self.tenant, self.clock.clone(), tokens, "inbox:write"),
                crate::inbox::routes::authenticate,
            ))
            .with_state(self)
    }

    /// The routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/discovery/imports", get(list).post(upload))
            .route("/dev/v1/discovery/imports/{id}", get(one))
            .route("/dev/v1/discovery/files", get(discovered))
            .route("/dev/v1/discovery/recommendations", get(recommendations))
            .with_state(self)
    }
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

pub(crate) fn query(raw: Option<&str>) -> Vec<(String, String)> {
    raw.unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// Percent-decoding of a query value (`+` is a space).
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = hex {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A fresh UUIDv7: 48 bits of milliseconds, the version, and random bits.
pub(crate) fn new_id(now: Timestamp) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now.unix_micros().div_euclid(1000))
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

async fn upload(
    State(s): State<DevDiscovery>,
    RawQuery(raw): RawQuery,
    group: Option<Extension<Uuid7>>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let q = query(raw.as_deref());
    let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let Some(source) = get("source").as_deref().and_then(DiscoverySource::parse) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "`source` must be evtx, csv, osquery or offline_scan",
        );
    };
    let Some(file_name) = get("file_name") else {
        return problem(StatusCode::BAD_REQUEST, "`file_name` is required");
    };
    let header = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
    let uploaded_by = caller.map_or_else(
        || header("x-palisade-uploader").unwrap_or("dev").to_owned(),
        |Extension(token)| token.created_by,
    );
    let profile = match header("x-palisade-csv-profile") {
        Some(p) if source == DiscoverySource::Csv => match Profile::from_json(p) {
            Ok(p) => Some(p),
            Err(e) => return problem(StatusCode::BAD_REQUEST, e),
        },
        Some(_) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "a column profile applies to CSV uploads only",
            );
        }
        None => None,
    };
    let at = s.clock.now();
    let Some(id) = new_id(at) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "no import ID");
    };
    let device = get("device");
    let scan_key_sha256 = match get("scan_key_sha256")
        .map(|pin| pin.parse::<Sha256Hex>())
        .transpose()
    {
        Ok(pin) => pin,
        Err(_) => return problem(StatusCode::BAD_REQUEST, "invalid scan_key_sha256"),
    };
    let (mappings, limits) = (Arc::clone(&s.mappings), s.limits);
    let imported = tokio::task::spawn_blocking(move || {
        let up = Upload {
            id,
            source,
            file_name: &file_name,
            uploaded_by: &uploaded_by,
            at,
            device_name: device.as_deref(),
            csv_profile: profile.as_ref(),
            scan_key_sha256,
        };
        run(&up, &body, &mappings, limits)
    })
    .await;
    let mut imported = match imported {
        Ok(Ok(i)) => i,
        Ok(Err(ImportError::TooLarge(n))) => {
            return problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("{n} bytes is over the import limit"),
            );
        }
        Ok(Err(e)) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "the import failed"),
    };
    imported.group = group.map(|Extension(id)| id);
    if let Err(e) = s.imports.save(s.tenant, &imported).await {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, e.0);
    }
    tracing::info!(
        import = %imported.id,
        source = imported.source.as_str(),
        uploaded_by = %imported.uploaded_by,
        bytes = imported.bytes,
        items = imported.items.len(),
        rejected = imported.rejected_total,
        "discovery import stored"
    );
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "import": imported.summary(),
            "rejected": imported.rejected,
            "programs": imported.programs.len(),
        })),
    )
        .into_response()
}

async fn list(State(s): State<DevDiscovery>) -> Response {
    match s.imports.list(s.tenant, super::store::MAX_LIST).await {
        Ok(l) => axum::Json(json!({ "imports": l })).into_response(),
        Err(e) => problem(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

async fn one(State(s): State<DevDiscovery>, Path(id): Path<String>) -> Response {
    let Ok(id) = id.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "the ID is not a UUIDv7");
    };
    match s.imports.get(s.tenant, id).await {
        Ok(Some(i)) => axum::Json(i).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => problem(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

async fn discovered(State(s): State<DevDiscovery>) -> Response {
    let items = match s.imports.items(s.tenant).await {
        Ok(i) => i,
        Err(e) => return problem(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    let repo = Arc::clone(&s.repo);
    let tenant = s.tenant;
    let known = move |sha: &Sha256Hex| repo.identity(tenant, sha).is_some();
    axum::Json(json!({ "files": files(&items, &known) })).into_response()
}

async fn recommendations(State(s): State<DevDiscovery>) -> Response {
    let items = match s.imports.items(s.tenant).await {
        Ok(i) => i,
        Err(e) => return problem(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    let mut evidence = Evidence::default();
    for e in s.events.events() {
        if e.tenant_id == s.tenant {
            evidence.add_event(&e);
        }
    }
    // One lookup per file. Only a whole-file SHA-256 names a stored
    // identity: an Authenticode digest never does.
    let shas: BTreeSet<Sha256Hex> = evidence
        .files
        .keys()
        .copied()
        .chain(items.iter().filter_map(|i| i.sha256))
        .collect();
    for sha in shas {
        if let Some(i) = s.repo.identity(s.tenant, &sha) {
            evidence.add_identity(sha, &i.content);
        }
    }
    let now = s.clock.now();
    let tenant = s.tenant;
    let ran = tokio::task::spawn_blocking(move || {
        let provenance = merge(&mut evidence, tenant, &items);
        let mut failed = false;
        let mut ids = || {
            new_id(now).unwrap_or_else(|| {
                failed = true;
                tenant.0
            })
        };
        let apps = grouping::group(&evidence, &[], &mut ids).applications;
        let report = recommend(&evidence, &apps, None, &Config::default(), now, &mut ids);
        (!failed).then(|| (label(&report, &provenance), report.skipped))
    })
    .await;
    match ran {
        Ok(Some((labelled, skipped))) => {
            axum::Json(json!({ "recommendations": labelled, "skipped": skipped })).into_response()
        }
        Ok(None) => problem(StatusCode::INTERNAL_SERVER_ERROR, "no rule IDs"),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the recommendation run failed",
        ),
    }
}
