//! REST API routes for policy simulations and synchronous single-event policy
//! testing (#192).
//!
//! Mounted inside `mgmt::routes::router` before `credential_middleware`:
//! - `POST /api/v1/simulations` (`policy.edit_draft`)
//! - `GET /api/v1/simulations/{id}` (`policy.view`)
//! - `POST /api/v1/policies/{id}/actions/test` (`policy.view`)

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_policy::decision::{Decision, Outcome, ReasonCode};
use palisade_policy::evaluate::Subject;
use palisade_policy::policy_sim::corpus::{
    CorpusEvent, CsvColumnMap, InventoryFile, InventoryHost, deduplicate_corpus,
    generate_synthetic_inventory_corpus, ndjson_object_to_event, parse_code_integrity_xml,
    parse_csv, parse_legacy_rule_collection_xml, parse_native_ndjson,
};
use palisade_policy::policy_sim::simulate::{
    SimVerdict, SimulationOptions, SimulationThresholds, evaluate_thresholds, simulate_diff,
    simulate_single, verdict_from_outcome,
};
use palisade_policy::policy_sim::test_suite::{GivenSpec, MemoryFixtureLoader, build_given_input};
use palisade_policy::policy_sim::{EXIT_OK, deterministic_trace_id, parse_mode, reason_code_name};
use palisade_policy::trace::{
    Catalog, ObjectExtras, TraceLevel, TraceOptions, Tracer, Verbosity, explain, render_text,
};
use palisade_policy::validate::ValidatedPolicy;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, problem_resp,
};

use super::{
    MAX_CONCURRENT_SIMULATIONS, MAX_SIMULATION_EVENTS, MAX_SIMULATION_SAMPLE_PATHS,
    MAX_SIMULATION_TOP_N, PolicySimServerError, RolloutGateVerification, SIMULATION_RETENTION_SECS,
    SimulationProgress, SimulationRecord, SimulationResult, SimulationStatus,
    parse_canonical_policy_value, resolve_managed_policy,
};

static SIMULATION_SEMAPHORE: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SIMULATIONS)));

pub(crate) async fn run_blocking_with_permit<F, T>(
    semaphore: Arc<tokio::sync::Semaphore>,
    work: F,
) -> Result<Result<T, tokio::task::JoinError>, tokio::sync::AcquireError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = semaphore.acquire_owned().await?;
    Ok(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await)
}

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Builds the `/api/v1/simulations` and `/api/v1/policies/{id}/actions/test`
/// router merged into `mgmt::routes::router` before `credential_middleware`.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/simulations", post(create_simulation))
        .route("/api/v1/simulations/{id}", get(get_simulation))
        .route(
            "/api/v1/policies/{id}/actions/test",
            post(test_policy_event),
        )
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    permission: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(permission), None).await
}

fn map_error(err: PolicySimServerError) -> Response {
    match err {
        PolicySimServerError::NotFound(msg) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        PolicySimServerError::Validation(msg) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        ),
    }
}

/// Identifies a target policy for simulation: either a managed policy in
/// [`crate::mgmt::policy_lifecycle::PolicyStore`] or an inline canonical policy
/// document (JSON object or YAML/JSON string).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRefSpec {
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default)]
    use_draft: bool,
    #[serde(default)]
    revision_no: Option<i64>,
    #[serde(default)]
    canonical_policy: Option<Value>,
}

/// Corpus input supplied to `POST /api/v1/simulations`.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
enum CorpusSourceSpec {
    /// Use execution events stored in the tenant's server event store.
    TenantEvents,
    /// Structured [`CorpusEvent`] array.
    Events { events: Vec<CorpusEvent> },
    /// Palisade native NDJSON text.
    Ndjson { data: String },
    /// OS-native CodeIntegrity Operational XML text.
    CodeIntegrityXml { data: String },
    /// OS-native legacy rule-collection XML text.
    LegacyRuleCollectionXml { data: String },
    /// CSV text with optional canonical-field column mapping.
    Csv {
        data: String,
        #[serde(default)]
        map: BTreeMap<String, String>,
    },
    /// Synthetic inventory corpus generated from hosts x files.
    SyntheticInventory {
        hosts: Vec<InventoryHost>,
        files: Vec<InventoryFile>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSimulationRequest {
    /// Optional baseline policy (when set, runs a baseline-vs-candidate diff).
    #[serde(default)]
    baseline: Option<PolicyRefSpec>,
    /// Candidate (or sole) policy to simulate.
    candidate: PolicyRefSpec,
    /// Corpus source (defaults to tenant's stored execution events).
    #[serde(default)]
    corpus: Option<CorpusSourceSpec>,
    /// Collapse identical `(host, file, user, parent)` tuples before replay.
    #[serde(default)]
    deduplicate: bool,
    /// Optional enforcement mode override (`audit`, `enforce`, `learning`, `monitor`, `disabled`).
    #[serde(default)]
    mode_override: Option<String>,
    /// Top-N blocked / newly-blocked files cap.
    #[serde(default)]
    top_n: Option<usize>,
    /// Max sample paths per file impact entry.
    #[serde(default)]
    max_sample_paths: Option<usize>,
    /// Optional rollout-gate impact thresholds (applied to diff simulations).
    #[serde(default)]
    thresholds: Option<SimulationThresholds>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyTestActionRequest {
    /// Evaluate the policy's active draft instead of published revision.
    #[serde(default)]
    use_draft: bool,
    /// Evaluate a specific published revision number.
    #[serde(default)]
    revision_no: Option<i64>,
    /// Optional canonical policy override (JSON object or YAML string).
    #[serde(default)]
    canonical_policy: Option<Value>,
    /// Event facts & context (`file`, `process`, `user`, `computer`, `time`, `mode_override`, `event_type`).
    #[serde(default)]
    given: GivenSpec,
    /// Optional inline `pal fileinfo --json` fixtures keyed by `given.file.from` reference.
    #[serde(default)]
    fixtures: BTreeMap<String, Value>,
}

fn resolve_policy_ref(
    state: &MgmtState,
    tenant_id: &str,
    spec: &PolicyRefSpec,
) -> Result<ValidatedPolicy, PolicySimServerError> {
    if let Some(val) = &spec.canonical_policy {
        return parse_canonical_policy_value(val);
    }
    if let Some(pid) = &spec.policy_id {
        let (validated, _) = resolve_managed_policy(
            &state.policies,
            tenant_id,
            pid,
            spec.use_draft,
            spec.revision_no,
        )?;
        return Ok(validated);
    }
    Err(PolicySimServerError::Validation(
        "policy reference must specify either policy_id or canonical_policy".to_owned(),
    ))
}

fn validate_corpus_spec(source: Option<&CorpusSourceSpec>) -> Result<(), PolicySimServerError> {
    match source {
        Some(CorpusSourceSpec::Events { events }) if events.len() > MAX_SIMULATION_EVENTS => {
            Err(PolicySimServerError::Validation(format!(
                "simulation corpus ({} events) exceeds maximum of {MAX_SIMULATION_EVENTS} events",
                events.len()
            )))
        }
        Some(CorpusSourceSpec::SyntheticInventory { hosts, files }) => {
            let total = hosts.len().saturating_mul(files.len());
            if total > MAX_SIMULATION_EVENTS {
                return Err(PolicySimServerError::Validation(format!(
                    "synthetic inventory corpus ({} hosts x {} files = {} events) exceeds maximum of {MAX_SIMULATION_EVENTS} events",
                    hosts.len(),
                    files.len(),
                    total
                )));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn build_corpus_blocking(
    source: CorpusSourceSpec,
    tenant_records: Vec<serde_json::Map<String, Value>>,
) -> Result<Vec<CorpusEvent>, PolicySimServerError> {
    let events = match source {
        CorpusSourceSpec::TenantEvents => {
            let start = tenant_records.len().saturating_sub(MAX_SIMULATION_EVENTS);
            let slice = &tenant_records[start..];
            let mut events = Vec::with_capacity(slice.len());
            for (idx, rec) in slice.iter().enumerate() {
                let ev = ndjson_object_to_event(rec, idx + 1)
                    .map_err(|e| PolicySimServerError::Validation(e.to_string()))?;
                events.push(ev);
            }
            events
        }
        CorpusSourceSpec::Events { events } => events,
        CorpusSourceSpec::Ndjson { data } => parse_native_ndjson(data.as_bytes())
            .map_err(|e| PolicySimServerError::Validation(e.to_string()))?,
        CorpusSourceSpec::CodeIntegrityXml { data } => parse_code_integrity_xml(data.as_bytes())
            .map_err(|e| PolicySimServerError::Validation(e.to_string()))?,
        CorpusSourceSpec::LegacyRuleCollectionXml { data } => {
            parse_legacy_rule_collection_xml(data.as_bytes())
                .map_err(|e| PolicySimServerError::Validation(e.to_string()))?
        }
        CorpusSourceSpec::Csv { data, map } => {
            let specs: Vec<String> = map.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
            let refs: Vec<&str> = specs.iter().map(String::as_str).collect();
            let col_map = CsvColumnMap::from_specs(refs)
                .map_err(|e| PolicySimServerError::Validation(e.to_string()))?;
            parse_csv(data.as_bytes(), &col_map)
                .map_err(|e| PolicySimServerError::Validation(e.to_string()))?
        }
        CorpusSourceSpec::SyntheticInventory { hosts, files } => {
            let total = hosts.len().saturating_mul(files.len());
            if total > MAX_SIMULATION_EVENTS {
                return Err(PolicySimServerError::Validation(format!(
                    "synthetic inventory corpus ({} hosts x {} files = {} events) exceeds maximum of {MAX_SIMULATION_EVENTS} events",
                    hosts.len(),
                    files.len(),
                    total
                )));
            }
            generate_synthetic_inventory_corpus(&hosts, &files)
        }
    };
    if events.len() > MAX_SIMULATION_EVENTS {
        return Err(PolicySimServerError::Validation(format!(
            "simulation corpus ({} events) exceeds maximum of {MAX_SIMULATION_EVENTS} events",
            events.len()
        )));
    }
    Ok(events)
}

/// `POST /api/v1/simulations` — create and run a policy simulation against an
/// event corpus (single replay or baseline-vs-candidate diff) with 7-day
/// retention and optional rollout-gate impact threshold verification (#192).
async fn create_simulation(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.edit_draft").await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let req: CreateSimulationRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    let candidate = match resolve_policy_ref(&state, &principal.acting_tenant, &req.candidate) {
        Ok(p) => p,
        Err(err) => return map_error(err),
    };
    let baseline = match &req.baseline {
        Some(spec) => match resolve_policy_ref(&state, &principal.acting_tenant, spec) {
            Ok(p) => Some(p),
            Err(err) => return map_error(err),
        },
        None => None,
    };

    let mode_override = match &req.mode_override {
        Some(m) => match parse_mode(m) {
            Ok(parsed) => Some(parsed),
            Err(msg) => return map_error(PolicySimServerError::Validation(msg)),
        },
        None => None,
    };

    if let Err(err) = validate_corpus_spec(req.corpus.as_ref()) {
        return map_error(err);
    }

    let mut opts = SimulationOptions {
        mode_override,
        ..SimulationOptions::default()
    };
    if let Some(n) = req.top_n {
        opts.top_n = n.min(MAX_SIMULATION_TOP_N);
    }
    if let Some(n) = req.max_sample_paths {
        opts.max_sample_paths = n.min(MAX_SIMULATION_SAMPLE_PATHS);
    }

    let corpus_spec = req.corpus.unwrap_or(CorpusSourceSpec::TenantEvents);
    let tenant_records = if matches!(corpus_spec, CorpusSourceSpec::TenantEvents) {
        state.events.records_for_tenant(&principal.acting_tenant)
    } else {
        Vec::new()
    };
    let deduplicate = req.deduplicate;
    let thresholds = req.thresholds;

    let sim_output = match run_blocking_with_permit(Arc::clone(&SIMULATION_SEMAPHORE), move || {
        let raw_corpus = build_corpus_blocking(corpus_spec, tenant_records)?;
        let (corpus, deduplication) = if deduplicate {
            let (deduped, summary) = deduplicate_corpus(raw_corpus);
            (deduped, Some(summary))
        } else {
            (raw_corpus, None)
        };
        let total_events = corpus.len();
        let (result, rollout_gate) = match baseline {
            Some(base_pol) => {
                let diff = simulate_diff(&base_pol, &candidate, &corpus, &opts)
                    .map_err(|e| PolicySimServerError::Validation(e.to_string()))?;
                let gate = match &thresholds {
                    Some(th) => {
                        let eval = evaluate_thresholds(&diff, th);
                        RolloutGateVerification {
                            checked: true,
                            passed: eval.passed,
                            exit_code: eval.exit_code,
                            evaluation: Some(eval),
                        }
                    }
                    None => RolloutGateVerification {
                        checked: false,
                        passed: true,
                        exit_code: EXIT_OK,
                        evaluation: None,
                    },
                };
                (SimulationResult::Diff(Box::new(diff)), gate)
            }
            None => {
                let single = simulate_single(&candidate, &corpus, &opts)
                    .map_err(|e| PolicySimServerError::Validation(e.to_string()))?;
                let gate = RolloutGateVerification {
                    checked: false,
                    passed: true,
                    exit_code: EXIT_OK,
                    evaluation: None,
                };
                (SimulationResult::Single(Box::new(single)), gate)
            }
        };
        Ok::<_, PolicySimServerError>((total_events, deduplication, result, rollout_gate))
    })
    .await
    {
        Ok(res) => res,
        Err(_) => {
            return problem_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                "simulation-unavailable",
                "Service unavailable",
                "simulation worker pool is unavailable",
            );
        }
    };

    let (total_events, deduplication, result, rollout_gate) = match sim_output {
        Ok(Ok(v)) => v,
        Ok(Err(err)) => return map_error(err),
        Err(_) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "simulation-failed",
                "Internal server error",
                "simulation execution task failed",
            );
        }
    };

    let now_secs = state.now_secs();
    let sim_id = state.next_id().to_string();
    let record = SimulationRecord {
        id: sim_id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        created_by: principal.id.clone(),
        created_at_secs: now_secs,
        expires_at_secs: now_secs.saturating_add(SIMULATION_RETENTION_SECS),
        status: SimulationStatus::Completed,
        progress: SimulationProgress {
            total_events,
            processed_events: total_events,
            percent: 100,
        },
        deduplication,
        result,
        rollout_gate,
    };

    let stored = state.policy_sim.insert(record, now_secs);

    if let Err(resp) = audit_action_required(
        &state,
        &principal,
        &headers,
        "policy_simulation.create",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "simulation",
        &sim_id,
        &sim_id,
        None,
        Some(json!({
            "total_events": total_events,
            "rollout_gate_passed": stored.rollout_gate.passed,
            "expires_at_secs": stored.expires_at_secs,
        })),
        None,
        None,
    )
    .await
    {
        return *resp;
    }

    (StatusCode::CREATED, axum::Json(stored)).into_response()
}

/// `GET /api/v1/simulations/{id}` — fetch simulation progress, offline-compatible
/// result, and rollout-gate verification (subject to 7-day retention, #192).
async fn get_simulation(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let now_secs = state.now_secs();
    match state
        .policy_sim
        .get(&principal.acting_tenant, &id, now_secs)
    {
        Some(record) => (StatusCode::OK, axum::Json(record)).into_response(),
        None => map_error(PolicySimServerError::NotFound(format!(
            "simulation {id} not found or expired"
        ))),
    }
}

/// `POST /api/v1/policies/{id}/actions/test` — synchronous single-event policy
/// tester returning the verdict, decision, human explanation, and full rule
/// trace (#192).
async fn test_policy_event(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.view").await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let req: PolicyTestActionRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    let (validated, source) = if let Some(val) = &req.canonical_policy {
        // Still verify the referenced policy exists in the caller's tenant.
        if state
            .policies
            .get_policy(&principal.acting_tenant, &id)
            .filter(|p| p.deleted_at_secs.is_none())
            .is_none()
        {
            return map_error(PolicySimServerError::NotFound(format!(
                "policy {id} not found"
            )));
        }
        match parse_canonical_policy_value(val) {
            Ok(v) => (v, "canonical_override".to_owned()),
            Err(err) => return map_error(err),
        }
    } else {
        match resolve_managed_policy(
            &state.policies,
            &principal.acting_tenant,
            &id,
            req.use_draft,
            req.revision_no,
        ) {
            Ok(pair) => pair,
            Err(err) => return map_error(err),
        }
    };

    let mut loader = MemoryFixtureLoader::default();
    for (k, v) in &req.fixtures {
        let serialized = match v {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap_or_default(),
        };
        loader.insert(k.clone(), serialized);
    }

    let default_mode = validated.document().policy.mode;
    let built = match build_given_input(&req.given, default_mode, &loader) {
        Ok(b) => b,
        Err(e) => return map_error(PolicySimServerError::Validation(e.to_string())),
    };

    let mut tracer = match Tracer::new(&validated) {
        Ok(t) => t,
        Err(e) => return map_error(PolicySimServerError::Validation(e.to_string())),
    };
    if let Some(clock) = built.rule_clock {
        tracer.set_clock(clock);
    }

    let subject = Subject {
        object_type: built.object_type,
        facts: &built.facts,
        variables: &built.variables,
        context: &built.context,
    };
    let trace_id = deterministic_trace_id(&format!("policy-test:{id}:{}", state.now_secs()));
    let trace = tracer.trace(
        &subject,
        &ObjectExtras::default(),
        &built.device_state,
        trace_id,
        &TraceOptions::at(TraceLevel::Full),
    );
    let explicit_known = tracer.evaluator().explicit_matches_known(&subject);
    let mandatory_block = trace.decision.as_ref().is_some_and(|d| {
        d.outcome() == Outcome::Blocked && d.reason_code() == ReasonCode::MandatoryDeny
    });
    let verdict = match trace.decision.as_ref() {
        None => SimVerdict::NotEvaluated,
        Some(_) if !explicit_known && !mandatory_block => SimVerdict::Indeterminate,
        Some(d) => verdict_from_outcome(d.outcome()),
    };

    let explain_doc = explain(&trace, Verbosity::Detailed);
    let explanation = render_text(&explain_doc, &Catalog::english());
    let reason_code = trace.decision.as_ref().map(reason_code_name);
    let deciding_rule = trace
        .decision
        .as_ref()
        .and_then(Decision::matched_rule)
        .map(|r| {
            json!({
                "rule_id": r.rule_id,
                "display_id": r.display_id,
                "rule_set_id": r.rule_set_id,
            })
        });

    let p = &validated.document().policy;
    (
        StatusCode::OK,
        axum::Json(json!({
            "policy_id": id,
            "policy_name": p.name,
            "policy_revision": p.revision,
            "source": source,
            "verdict": verdict,
            "reason_code": reason_code,
            "deciding_rule": deciding_rule,
            "explanation": explanation,
            "decision": trace.decision,
            "trace": trace,
        })),
    )
        .into_response()
}
