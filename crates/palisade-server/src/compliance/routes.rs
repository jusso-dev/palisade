//! Evidence pack and manual attestation routes (#216).
//!
//! - `POST /api/v1/compliance/evidence-packs`: generates a pack as a
//!   background job (`202` with the job and its `Location`), audited as
//!   `admin.evidence_pack.generated`.
//! - `GET /api/v1/compliance/evidence-packs`: stored packs with their hashes.
//! - `GET /api/v1/compliance/evidence-packs/{id}/download`: the ZIP.
//! - `POST /api/v1/compliance/attestations`: a manual attestation for a
//!   process control, with base64 documents that packs include and hash.
//! - `GET /api/v1/compliance/attestations`: attestations, without content.
//!
//! Every route needs `compliance.export_evidence` (the `compliance:export`
//! capability), which is a sensitive permission.

use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use palisade_proto::evidence_pack::{PackSigner, sha256};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::evidence::{
    Attestation, AttestationDocument, EvidenceInputs, MAX_ATTESTATION_BYTES, MAX_PACKS_PER_TENANT,
    PackRequest, build_pack, load_pack, save_pack, valid_document_name,
};
use super::evidence_catalogue::{Evaluator, Outcome, control_by_id};
use crate::mgmt::MgmtState;
use crate::mgmt::api::{JobStatus, MAX_ACTIVE_JOBS_PER_TENANT};
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    problem_resp,
};

/// Maximum concurrent evidence-pack ZIP/signing tasks across the server.
const MAX_CONCURRENT_PACK_BUILDS: usize = 4;

fn pack_build_semaphore() -> Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    Arc::clone(SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PACK_BUILDS))))
}

/// The permission every evidence route requires.
pub const EXPORT_PERMISSION: &str = "compliance.export_evidence";

const ACCESS: RouteAccess = RouteAccess::Permission {
    perm: EXPORT_PERMISSION,
    step_up: false,
};

/// Routes for the management router.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/compliance/evidence-packs",
            get(list_packs).post(generate_pack),
        )
        .route(
            "/api/v1/compliance/evidence-packs/{id}/download",
            get(download_pack),
        )
        .route(
            "/api/v1/compliance/attestations",
            get(list_attestations).post(create_attestation),
        )
}

fn validation(detail: impl Into<String>) -> Response {
    problem_resp(
        StatusCode::BAD_REQUEST,
        "validation",
        "Validation failed",
        detail,
    )
}

async fn generate_pack(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(&state, &headers, &Method::POST, ACCESS, None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let request: PackRequest = if body.is_empty() {
        PackRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let tenant = principal.acting_tenant.clone();
    let now = state.now_secs();
    let params = match request.resolve(&tenant, now) {
        Ok(p) => p,
        Err(e) => return validation(e.to_string()),
    };
    let existing_packs = state.evidence.active_pack_count(&tenant, now);
    let active_pack_jobs = state
        .jobs
        .list(&tenant)
        .into_iter()
        .filter(|j| {
            j.job_type == "evidence_pack"
                && matches!(j.status, JobStatus::Queued | JobStatus::Running)
        })
        .count();
    if existing_packs.saturating_add(active_pack_jobs) >= MAX_PACKS_PER_TENANT {
        return problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-requests",
            "Evidence pack limit reached",
            format!(
                "tenant already has the maximum of {MAX_PACKS_PER_TENANT} unexpired or pending evidence packs"
            ),
        );
    }
    let pack_id = match next_id_or_500(&state) {
        Ok(id) => id.to_string(),
        Err(r) => return *r,
    };
    let job_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let Some(job) = state.jobs.try_enqueue(
        job_id,
        tenant.clone(),
        "evidence_pack".to_owned(),
        principal.id.clone(),
        now,
        MAX_ACTIVE_JOBS_PER_TENANT,
    ) else {
        return problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-requests",
            "Too many active jobs",
            format!(
                "tenant already has the maximum of {MAX_ACTIVE_JOBS_PER_TENANT} active background jobs"
            ),
        );
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "admin.evidence_pack.generated",
        AuditCategory::Export,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "evidence_pack",
        &pack_id,
        &format!(
            "{} evidence pack as of {}",
            params.target_level, params.as_of
        ),
        None,
        Some(json!({ "parameters": params, "job_id": job_id.to_string() })),
        None,
        None,
    )
    .await
    {
        state
            .jobs
            .fail(&job.id, "audit persistence failed".to_owned(), now);
        return *r;
    }

    let bg = state.clone();
    let bg_job = job.id.clone();
    let created_by = principal.id.clone();
    tokio::spawn(async move {
        let Ok(permit) = pack_build_semaphore().acquire_owned().await else {
            bg.jobs.fail(
                &bg_job,
                "evidence pack worker pool unavailable".to_owned(),
                bg.now_secs(),
            );
            return;
        };
        if bg.jobs.mark_running(&bg_job, 10).is_none() {
            drop(permit);
            return;
        }
        let inputs = EvidenceInputs::snapshot(&bg, &tenant);
        let worker = bg.clone();
        let task_params = params.clone();
        let built = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let signer = worker.evidence.signer().map(|s| PackSigner {
                signer: s.signer.as_ref(),
                kid: s.kid,
            });
            build_pack(&inputs, &task_params, worker.now_secs(), signer.as_ref())
        })
        .await;
        match built {
            Ok(Ok(built)) => {
                let saved = save_pack(&bg, pack_id, &tenant, &built, &params, &created_by, &bg_job);
                if let Err(e) = saved.await {
                    tracing::error!(error = %e, "an evidence pack was not saved");
                    let why = "the pack could not be saved".to_owned();
                    bg.jobs.fail(&bg_job, why, bg.now_secs());
                }
            }
            Ok(Err(e)) => {
                bg.jobs.fail(&bg_job, e.to_string(), bg.now_secs());
            }
            Err(_) => {
                bg.jobs.fail(
                    &bg_job,
                    "evidence pack task panicked".to_owned(),
                    bg.now_secs(),
                );
            }
        }
    });

    let mut res = (StatusCode::ACCEPTED, axum::Json(&job)).into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("/api/v1/jobs/{}", job.id)) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res
}

async fn list_packs(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(&state, &headers, &Method::GET, ACCESS, None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .evidence
        .list(&principal.acting_tenant, state.now_secs());
    axum::Json(json!({
        "items": items,
        "retention_days": state.evidence.retention_days(),
        "signed": state.evidence.signer().is_some(),
    }))
    .into_response()
}

async fn download_pack(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(&state, &headers, &Method::GET, ACCESS, None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let pack = match load_pack(&state, &principal.acting_tenant, &id).await {
        Ok(pack) => pack,
        Err(e) => return crate::mgmt::persist::unavailable(&e),
    };
    let Some((info, zip)) = pack else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "evidence pack not found",
        );
    };
    let disposition = format!(
        "attachment; filename=\"evidence-pack-{}-{}.zip\"",
        info.target_level, info.id
    );
    let mut res = (StatusCode::OK, zip).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&info.sha256) {
        h.insert("x-palisade-sha256", v);
    }
    res
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentInput {
    name: String,
    content_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationInput {
    ism_id: String,
    outcome: Outcome,
    statement: String,
    #[serde(default)]
    documents: Vec<DocumentInput>,
}

async fn create_attestation(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(&state, &headers, &Method::POST, ACCESS, None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: AttestationInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(control) = control_by_id(&input.ism_id) else {
        return validation(format!("unknown control `{}`", input.ism_id));
    };
    if control.evaluator != Evaluator::ManualAttestation {
        return validation(format!(
            "`{}` is evaluated by Palisade, not by manual attestation",
            control.ism_id
        ));
    }
    let statement = input.statement.trim();
    if statement.is_empty() || statement.chars().count() > 4000 {
        return validation("statement must be 1..=4000 characters");
    }
    if input.documents.len() > 20 {
        return validation("at most 20 documents per attestation");
    }
    let mut documents = Vec::with_capacity(input.documents.len());
    let mut total = 0usize;
    for doc in input.documents {
        if !valid_document_name(&doc.name) {
            return validation(format!("invalid document name `{}`", doc.name));
        }
        if documents
            .iter()
            .any(|d: &AttestationDocument| d.name == doc.name)
        {
            return validation(format!("duplicate document name `{}`", doc.name));
        }
        let Ok(content) = STANDARD.decode(doc.content_base64.as_bytes()) else {
            return validation(format!("document `{}` is not base64", doc.name));
        };
        total = total.saturating_add(content.len());
        if total > MAX_ATTESTATION_BYTES {
            return validation("attestation documents exceed 8 MiB");
        }
        documents.push(AttestationDocument {
            name: doc.name,
            sha256: sha256(&content).to_string(),
            size: u64::try_from(content.len()).unwrap_or(u64::MAX),
            content: Arc::new(content),
        });
    }
    if let Err(e) = state
        .evidence
        .check_attestation_quota(&principal.acting_tenant, total)
    {
        return problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-requests",
            "Attestation quota exceeded",
            e.to_string(),
        );
    }
    let id = match next_id_or_500(&state) {
        Ok(id) => id.to_string(),
        Err(r) => return *r,
    };
    let attestation = Attestation {
        id: id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        ism_id: control.ism_id.to_owned(),
        outcome: input.outcome,
        attester_id: principal.id.clone(),
        attester: principal.display_name.clone(),
        statement: statement.to_owned(),
        attested_at_secs: state.now_secs(),
        documents,
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "admin.evidence_attestation.created",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "evidence_attestation",
        &id,
        control.ism_id,
        None,
        Some(serde_json::to_value(&attestation).unwrap_or(Value::Null)),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    if let Err(e) = state.evidence.try_add_attestation(attestation.clone()) {
        return problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "too-many-requests",
            "Attestation quota exceeded",
            e.to_string(),
        );
    }
    (StatusCode::CREATED, axum::Json(attestation)).into_response()
}

async fn list_attestations(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(&state, &headers, &Method::GET, ACCESS, None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.evidence.attestations(&principal.acting_tenant);
    axum::Json(json!({ "items": items })).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::events::TenantId;
    use palisade_proto::evidence_pack::{self, VerifyOptions};
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
    use tower::ServiceExt as _;

    use super::*;
    use crate::compliance::evidence::EvidenceSigner;
    use crate::token::CreateTokenRequest;

    fn token(state: &MgmtState, scopes: &[&str]) -> String {
        let issued = state
            .api_tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(state.root_tenant_id),
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "evidence test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        auth: &str,
        body: Value,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(if body.is_null() {
                Body::empty()
            } else {
                Body::from(body.to_string())
            })
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    #[tokio::test]
    async fn generate_list_download_and_verify_a_signed_pack() {
        let state = MgmtState::for_tests();
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::ContentSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let public = signer.public_key(&kid).unwrap();
        assert!(state.evidence.set_signer(EvidenceSigner {
            signer: Arc::new(signer),
            kid
        }));
        let app = crate::mgmt::routes::router(state.clone());
        let auth = token(&state, &[EXPORT_PERMISSION]);

        // Without the permission: 403.
        let weak = token(&state, &["report.view"]);
        let (st, _, _) = call(
            &app,
            "POST",
            "/api/v1/compliance/evidence-packs",
            &weak,
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, _, body) = call(
            &app,
            "POST",
            "/api/v1/compliance/attestations",
            &auth,
            json!({
                "ism_id": "ISM-1906",
                "outcome": "Effective",
                "statement": "SOC runbook reviewed",
                "documents": [{"name": "soc-runbook.txt", "content_base64": STANDARD.encode(b"runbook")}],
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let (st, _, _) = call(
            &app,
            "POST",
            "/api/v1/compliance/attestations",
            &auth,
            json!({"ism_id": "ISM-0843", "outcome": "Effective", "statement": "x"}),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "automated controls cannot be attested"
        );

        let (st, headers, body) = call(
            &app,
            "POST",
            "/api/v1/compliance/evidence-packs",
            &auth,
            json!({"target_level": "ML2"}),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::ACCEPTED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let job: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            headers[header::LOCATION]
                .to_str()
                .unwrap()
                .ends_with(job["id"].as_str().unwrap())
        );

        let mut done = None;
        for _ in 0..500 {
            let j = state
                .jobs
                .get(
                    &state.root_tenant_id.to_string(),
                    job["id"].as_str().unwrap(),
                )
                .unwrap();
            if j.finished_at_secs.is_some() {
                done = Some(j);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let done = done.expect("evidence job finished");
        let result = done.result.expect("job succeeded");
        let pack_id = result["id"].as_str().unwrap().to_owned();

        let (st, _, body) = call(
            &app,
            "GET",
            "/api/v1/compliance/evidence-packs",
            &auth,
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let list: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(list["items"][0]["id"], pack_id);
        assert_eq!(list["signed"], true);
        assert_eq!(list["retention_days"], 395);

        let (st, headers, zip) = call(
            &app,
            "GET",
            &format!("/api/v1/compliance/evidence-packs/{pack_id}/download"),
            &auth,
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "application/zip");
        assert_eq!(
            headers["x-palisade-sha256"].to_str().unwrap(),
            list["items"][0]["sha256"]
        );
        let report = evidence_pack::verify(
            &zip,
            &VerifyOptions {
                trusted_keys: vec![public],
                require_signature: true,
            },
        )
        .unwrap();
        assert!(
            report
                .manifest
                .files
                .iter()
                .any(|f| f.path.ends_with("/soc-runbook.txt"))
        );

        // Generation and attestation are audited.
        let actions: Vec<String> = state
            .audit
            .all_for_tenant(&state.root_tenant_id.to_string())
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert!(actions.iter().any(|a| a == "admin.evidence_pack.generated"));
        assert!(
            actions
                .iter()
                .any(|a| a == "admin.evidence_attestation.created")
        );

        let (st, _, _) = call(
            &app,
            "GET",
            "/api/v1/compliance/evidence-packs/00000000-0000-7000-8000-000000000009/download",
            &auth,
            Value::Null,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn invalid_requests_are_rejected_before_a_job_starts() {
        let state = MgmtState::for_tests();
        let app = crate::mgmt::routes::router(state.clone());
        let auth = token(&state, &[EXPORT_PERMISSION]);
        for body in [
            json!({"target_level": "ML0"}),
            json!({"sample_size": 0}),
            json!({"nope": true}),
        ] {
            let (st, _, _) = call(
                &app,
                "POST",
                "/api/v1/compliance/evidence-packs",
                &auth,
                body,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
        }
        assert!(
            state
                .jobs
                .list(&state.root_tenant_id.to_string())
                .is_empty()
        );
    }

    #[tokio::test]
    async fn generate_pack_and_attestation_enforce_job_pack_and_byte_quotas() {
        use crate::compliance::evidence::{
            EvidenceQuotaError, MAX_ATTESTATIONS_PER_TENANT, MAX_TENANT_ATTESTATION_BYTES,
        };

        let state = MgmtState::for_tests();
        let tenant = state.root_tenant_id.to_string();
        let app = crate::mgmt::routes::router(state.clone());
        let auth = token(&state, &[EXPORT_PERMISSION]);

        // 1. Active job cap: filling MAX_ACTIVE_JOBS_PER_TENANT active jobs rejects new packs with 429.
        for _ in 0..MAX_ACTIVE_JOBS_PER_TENANT {
            state.jobs.enqueue(
                state.next_id(),
                tenant.clone(),
                "export".to_owned(),
                "seeder".to_owned(),
                state.now_secs(),
            );
        }
        let (st_jobs, _, _) = call(
            &app,
            "POST",
            "/api/v1/compliance/evidence-packs",
            &auth,
            json!({}),
        )
        .await;
        assert_eq!(st_jobs, StatusCode::TOO_MANY_REQUESTS);

        // 2. Per-tenant attestation byte quota rejects excess uploads with 429.
        let chunk = Arc::new(vec![0u8; MAX_ATTESTATION_BYTES]);
        let chunks_needed = MAX_TENANT_ATTESTATION_BYTES / MAX_ATTESTATION_BYTES;
        for i in 0..chunks_needed {
            state
                .evidence
                .try_add_attestation(Attestation {
                    id: format!("att-bytes-{i}"),
                    tenant_id: tenant.clone(),
                    ism_id: "ISM-1906".to_owned(),
                    outcome: Outcome::Effective,
                    attester_id: "tester".to_owned(),
                    attester: "Tester".to_owned(),
                    statement: "quota fill".to_owned(),
                    attested_at_secs: state.now_secs(),
                    documents: vec![AttestationDocument {
                        name: "doc.bin".to_owned(),
                        sha256: "00".repeat(32),
                        size: u64::try_from(chunk.len()).unwrap(),
                        content: Arc::clone(&chunk),
                    }],
                })
                .unwrap();
        }
        let (st_bytes, _, _) = call(
            &app,
            "POST",
            "/api/v1/compliance/attestations",
            &auth,
            json!({
                "ism_id": "ISM-1906",
                "outcome": "Effective",
                "statement": "over byte cap",
                "documents": [{"name": "extra.txt", "content_base64": STANDARD.encode(b"x")}],
            }),
        )
        .await;
        assert_eq!(st_bytes, StatusCode::TOO_MANY_REQUESTS);

        // 3. Per-tenant attestation count quota on a second tenant.
        let other = "tenant-count-cap";
        for i in 0..MAX_ATTESTATIONS_PER_TENANT {
            state
                .evidence
                .try_add_attestation(Attestation {
                    id: format!("att-cnt-{i}"),
                    tenant_id: other.to_owned(),
                    ism_id: "ISM-1906".to_owned(),
                    outcome: Outcome::Effective,
                    attester_id: "tester".to_owned(),
                    attester: "Tester".to_owned(),
                    statement: "ok".to_owned(),
                    attested_at_secs: state.now_secs(),
                    documents: Vec::new(),
                })
                .unwrap();
        }
        let err = state
            .evidence
            .try_add_attestation(Attestation {
                id: "att-cnt-over".to_owned(),
                tenant_id: other.to_owned(),
                ism_id: "ISM-1906".to_owned(),
                outcome: Outcome::Effective,
                attester_id: "tester".to_owned(),
                attester: "Tester".to_owned(),
                statement: "over".to_owned(),
                attested_at_secs: state.now_secs(),
                documents: Vec::new(),
            })
            .unwrap_err();
        assert_eq!(
            err,
            EvidenceQuotaError::TooManyAttestations {
                max: MAX_ATTESTATIONS_PER_TENANT
            }
        );
    }
}
