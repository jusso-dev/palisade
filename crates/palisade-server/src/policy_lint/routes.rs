//! HTTP API routes for policy static linting, lint summaries, and audited
//! publish overrides (#191).
//!
//! Mounted inside `mgmt::routes::router` before `credential_middleware`:
//! - `POST /api/v1/lint` (`policy.view`)
//! - `GET /api/v1/policies/{id}/lint-summary` (`policy.view`)
//! - `POST /api/v1/policies/{id}/lint-override` (`policy.approve_change`)

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_policy::model::{PolicyDocument as CanonicalPolicyDocument, Timestamp};
use palisade_policy::static_lint::{
    CompileTarget, FailOn, FleetSnapshot, LintConfig, LintContext, ProfileId, format_human,
    format_junit, format_sarif, lint_policy, lint_yaml,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::rbac::ResourceRef;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_object_request, authorize_request,
    decode_json_body, problem_resp,
};

use super::{
    LintOverrideRecord, MAX_OVERRIDE_REASON_LEN, MIN_OVERRIDE_REASON_LEN, convert_managed_policy,
};

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Builds the policy lint router merged into `mgmt::routes::router` before
/// `credential_middleware`.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/lint", post(run_lint))
        .route(
            "/api/v1/policies/{id}/lint-summary",
            get(get_policy_lint_summary),
        )
        .route(
            "/api/v1/policies/{id}/lint-override",
            post(create_policy_lint_override),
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

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn created(v: Value) -> Response {
    (StatusCode::CREATED, axum::Json(v)).into_response()
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LintRequest {
    /// Raw YAML policy text (supports inline `x-lint-ignore` and `PAL6003`).
    yaml: Option<String>,
    /// Canonical policy document JSON.
    document: Option<CanonicalPolicyDocument>,
    /// Stored server policy ID (lints active draft or published revision).
    policy_id: Option<String>,
    /// Specific revision number to lint when `policy_id` is supplied.
    revision_no: Option<i64>,
    /// Built-in lint profile name (default `"default"`).
    profile: Option<String>,
    /// Optional `.palisade-lint.yaml` configuration text.
    config_yaml: Option<String>,
    /// Output format (`json`, `sarif`, `human`, `junit`; default `json`).
    format: Option<String>,
    /// Threshold for non-zero exit code (`error`, `warning`, `info`, `hint`).
    fail_on: Option<String>,
    /// Whether to include suppressed findings in output.
    #[serde(default)]
    show_suppressed: bool,
    /// Optional source file URI for spans and SARIF locations.
    source_file: Option<String>,
    /// Target compilation engines (`palisade-agent`, `os-native-ci`, `os-native-legacy`).
    #[serde(default)]
    compile_targets: Vec<String>,
    /// Optional fleet/catalogue snapshot.
    fleet: Option<FleetSnapshot>,
}

async fn run_lint(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let scoped_policy_id = serde_json::from_slice::<Value>(&body).ok().and_then(|v| {
        let obj = v.as_object()?;
        if obj.get("yaml").is_some_and(|x| !x.is_null())
            || obj.get("document").is_some_and(|x| !x.is_null())
        {
            return None;
        }
        obj.get("policy_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let principal = if let Some(ref pid) = scoped_policy_id {
        let pid = pid.clone();
        match authorize_object_request(
            &state,
            &headers,
            &Method::POST,
            perm("policy.view"),
            |tenant_id| ResourceRef {
                tenant_id: tenant_id.to_owned(),
                policy_id: Some(pid),
                ..ResourceRef::default()
            },
        )
        .await
        {
            Ok(p) => p,
            Err(r) => return *r,
        }
    } else {
        match auth(&state, &headers, &Method::POST, "policy.view").await {
            Ok(p) => p,
            Err(r) => return *r,
        }
    };
    let req: LintRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if req.yaml.is_none() && req.document.is_none() && req.policy_id != scoped_policy_id {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Invalid lint request",
            "inconsistent `policy_id` in request body".to_owned(),
        );
    }

    let mut cfg = if let Some(cfg_yaml) = &req.config_yaml {
        match LintConfig::from_yaml(cfg_yaml) {
            Ok(c) => c,
            Err(e) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid lint configuration",
                    e.to_string(),
                );
            }
        }
    } else {
        LintConfig::default()
    };

    if let Some(raw_profile) = &req.profile {
        match ProfileId::parse(raw_profile) {
            Some(p) => cfg.profile = p,
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid lint profile",
                    format!("unknown lint profile `{raw_profile}`"),
                );
            }
        }
    }

    if let Some(raw_fail) = &req.fail_on {
        match FailOn::parse(raw_fail) {
            Some(f) => cfg.fail_on = f,
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid fail_on threshold",
                    format!("unknown fail_on value `{raw_fail}`"),
                );
            }
        }
    }
    if req.show_suppressed {
        cfg.show_suppressed = true;
    }

    let mut targets = Vec::new();
    for raw_t in &req.compile_targets {
        match CompileTarget::parse(raw_t) {
            Some(t) => targets.push(t),
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid compile target",
                    format!("unknown compile target `{raw_t}`"),
                );
            }
        }
    }

    let now_secs = state.now_secs();
    let mut ctx = LintContext::at(Timestamp(now_secs));
    ctx.source_file = req.source_file.clone();
    if !targets.is_empty() {
        ctx.compile_targets = targets;
    }
    ctx.fleet = req.fleet.clone();

    let (report, raw_src_for_human) = if let Some(yaml) = &req.yaml {
        match lint_yaml(yaml, &cfg, &ctx) {
            Ok(rep) => (rep, Some(yaml.as_str())),
            Err(e) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid YAML policy document",
                    e.to_string(),
                );
            }
        }
    } else if let Some(doc) = &req.document {
        (lint_policy(doc, &cfg, &ctx), None)
    } else if let Some(policy_id) = &req.policy_id {
        let Some(policy) = state
            .policies
            .get_policy(&principal.acting_tenant, policy_id)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Policy not found",
                format!("policy `{policy_id}` not found"),
            );
        };
        let (rev_no, managed_doc) = if let Some(rno) = req.revision_no {
            match state
                .policies
                .get_revision(&principal.acting_tenant, policy_id, rno)
            {
                Some(rev) => (rev.revision_no, rev.document),
                None => {
                    return problem_resp(
                        StatusCode::NOT_FOUND,
                        "not-found",
                        "Policy revision not found",
                        format!("policy `{policy_id}` revision {rno} not found"),
                    );
                }
            }
        } else if let Some(draft) = state
            .policies
            .active_draft(&principal.acting_tenant, policy_id)
        {
            (0, draft.document)
        } else if let Some(rev) = state
            .policies
            .active_revision(&principal.acting_tenant, policy_id)
        {
            (rev.revision_no, rev.document)
        } else {
            (0, crate::mgmt::policy_lifecycle::PolicyDocument::default())
        };

        let (canonical, mut derived_fleet) =
            convert_managed_policy(&policy.id, &policy.name, rev_no, &managed_doc);
        if let Some(caller_fleet) = req.fleet {
            derived_fleet = caller_fleet;
        }
        ctx.fleet = Some(derived_fleet);
        // `POST /api/v1/lint` is strictly read-only: never overwrite stored
        // authoritative lint summaries from caller-supplied config/fleet.
        let rep = lint_policy(&canonical, &cfg, &ctx);
        (rep, None)
    } else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Missing lint input",
            "provide one of `yaml`, `document`, or `policy_id`".to_owned(),
        );
    };

    let exit_code = report.exit_code(cfg.fail_on);
    let format = req
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();

    match format.as_str() {
        "json" => ok(json!({
            "profile": report.profile,
            "exit_code": exit_code,
            "summary": to_json(&report.summary),
            "diagnostics": to_json(&report.diagnostics),
            "suppressed": if cfg.show_suppressed { to_json(&report.suppressed) } else { json!([]) },
        })),
        "sarif" => {
            let sarif_str = format_sarif(&report);
            let sarif_val: Value = serde_json::from_str(&sarif_str).unwrap_or(Value::Null);
            ok(json!({
                "profile": report.profile,
                "exit_code": exit_code,
                "summary": to_json(&report.summary),
                "sarif": sarif_val,
            }))
        }
        "human" => ok(json!({
            "profile": report.profile,
            "exit_code": exit_code,
            "summary": to_json(&report.summary),
            "formatted": format_human(&report, raw_src_for_human, cfg.show_suppressed),
        })),
        "junit" => ok(json!({
            "profile": report.profile,
            "exit_code": exit_code,
            "summary": to_json(&report.summary),
            "junit_xml": format_junit(&report),
        })),
        other => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Unsupported format",
            format!("unsupported format `{other}` (expected json, sarif, human, or junit)"),
        ),
    }
}

async fn get_policy_lint_summary(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::GET,
        perm("policy.view"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            policy_id: Some(id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };

    let latest = match state
        .policy_lint
        .latest_summary(&principal.acting_tenant, &id)
    {
        Some(existing) => existing,
        None => {
            let Some(policy) = state.policies.get_policy(&principal.acting_tenant, &id) else {
                return problem_resp(
                    StatusCode::NOT_FOUND,
                    "not-found",
                    "Policy not found",
                    format!("policy `{id}` has no stored lint summary and was not found"),
                );
            };
            let now_secs = state.now_secs();
            if let Some(rev) = state
                .policies
                .active_revision(&principal.acting_tenant, &id)
            {
                state
                    .policy_lint
                    .record_published_revision(&policy, &rev, now_secs)
            } else {
                let managed = state
                    .policies
                    .active_draft(&principal.acting_tenant, &id)
                    .map(|d| d.document)
                    .unwrap_or_default();
                let (canonical, fleet) =
                    convert_managed_policy(&policy.id, &policy.name, 0, &managed);
                let mut ctx = LintContext::at(Timestamp(now_secs));
                ctx.fleet = Some(fleet);
                let rep = lint_policy(&canonical, &LintConfig::default(), &ctx);
                state
                    .policy_lint
                    .record_report(&principal.acting_tenant, &id, 0, &rep, now_secs)
            }
        }
    };

    let history = state
        .policy_lint
        .revision_history(&principal.acting_tenant, &id);
    let overrides = state
        .policy_lint
        .list_overrides(&principal.acting_tenant, &id);

    ok(json!({
        "latest": to_json(&latest),
        "revisions": to_json(&history),
        "overrides": to_json(&overrides),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LintOverrideRequest {
    /// Mandatory audited justification reason.
    reason: String,
    /// Optional policy revision number (`0` targets the active draft / latest summary).
    #[serde(default)]
    revision_no: i64,
    /// Optional explicit list of lint IDs being overridden.
    #[serde(default)]
    lint_ids: Vec<String>,
}

async fn create_policy_lint_override(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("policy.approve_change"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            policy_id: Some(id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: LintOverrideRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };

    let trimmed = req.reason.trim();
    if trimmed.len() < MIN_OVERRIDE_REASON_LEN || trimmed.len() > MAX_OVERRIDE_REASON_LEN {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Invalid override reason",
            format!(
                "lint override requires an audited `reason` between {MIN_OVERRIDE_REASON_LEN} and {MAX_OVERRIDE_REASON_LEN} characters"
            ),
        );
    }

    if state
        .policies
        .get_policy(&principal.acting_tenant, &id)
        .is_none()
        && state
            .policy_lint
            .latest_summary(&principal.acting_tenant, &id)
            .is_none()
    {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Policy not found",
            format!("policy `{id}` not found"),
        );
    }

    let now_secs = state.now_secs();
    let now_ms = u64::try_from(now_secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1000);
    let override_id = crate::mgmt::api::new_uuid7(now_ms).to_string();

    let approved_by = state.api_auth.person_behind(&principal.id);
    let record = LintOverrideRecord {
        id: override_id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        policy_id: id.clone(),
        revision_no: req.revision_no,
        approved_by,
        reason: trimmed.to_owned(),
        overridden_lint_ids: req.lint_ids,
        created_at_secs: now_secs,
    };

    if let Err(resp) = audit_action_required(
        &state,
        &principal,
        &headers,
        "policy.lint_override",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "policy",
        &id,
        &format!("{id}:lint-override"),
        None,
        Some(to_json(&record)),
        Some(trimmed.to_owned()),
        None,
    )
    .await
    {
        return *resp;
    }

    let saved = state.policy_lint.record_override(record);
    created(to_json(&saved))
}
