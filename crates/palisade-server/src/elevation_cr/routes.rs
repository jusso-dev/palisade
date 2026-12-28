//! HTTP routes for offline challenge/response elevation code generation and
//! reconnect reconciliation (#159).
//!
//! - `POST /api/v1/elevation/challenge-responses`: RBAC-gated
//!   (`elevation.challenge.generate`), enforces tenant `allowed_profiles`
//!   (`reduced_admin` default; `full_admin` and `support` require explicit
//!   opt-in), generates Mode S, Mode L, Mode P, or Mode T responses, and
//!   appends a full `admin_audit` record.
//! - `POST /api/v1/elevation/challenge-responses/reconcile`: RBAC-gated
//!   (`elevation.approve`), ingests offline elevation uses uploaded by
//!   reconnected devices and reconciles them into grants history with
//!   generator identity and use time.
//! - `GET /api/v1/elevation/challenge-responses/grants`: RBAC-gated
//!   (`elevation.view`), lists reconciled offline grants and issuance records
//!   for the caller's acting tenant.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_core::elevation_cr::{
    AuthorisationPeriod, ChildrenPolicy, ElevationAction, ElevationCrMode, ElevationProfileId,
    ModeSChallenge, ModeSPeriodSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ElevationCrServerError, GenerateModePParams, GenerateModeSParams,
    GenerateSignedFromRequestParams, OfflineUseUpload, decode_hex_32,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    problem_resp,
};

/// RBAC permission required to generate offline elevation codes (#159).
pub const GENERATE_PERMISSION: &str = "elevation.challenge.generate";

/// RBAC permission required to reconcile uploaded offline elevation uses (#159).
pub const RECONCILE_PERMISSION: &str = "elevation.approve";

/// RBAC permission required to view offline elevation grants history (#159).
pub const VIEW_PERMISSION: &str = "elevation.view";

const MAX_REASON_LEN: usize = 1024;

const fn perm(id: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: id,
        step_up: false,
    }
}

/// Mounts the offline elevation challenge/response management routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/elevation/challenge-responses",
            post(generate_challenge_response),
        )
        .route(
            "/api/v1/elevation/challenge-responses/reconcile",
            post(reconcile_offline_elevations),
        )
        .route(
            "/api/v1/elevation/challenge-responses/grants",
            get(list_elevation_grants),
        )
}

/// Request body for `POST /api/v1/elevation/challenge-responses` (#159).
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GenerateElevationCrRequest {
    /// Mode S: 8-digit symmetric response.
    ModeS {
        /// Target device ID.
        device_id: String,
        /// Requesting user SID.
        user_sid: String,
        /// Lowercase 64-char hex SHA-256 of the target executable.
        target_sha256: String,
        /// 8-digit challenge shown on the endpoint prompt (`NNNN-NNNN` or `NNNNNNNN`).
        challenge: String,
        /// Token profile (`reduced_admin` default; `full_admin`/`support` need opt-in).
        #[serde(default)]
        profile: Option<String>,
        /// Period (`once`, `session`, `until`, or `helpdesk_defined`).
        period: ModeSPeriodSpec,
        /// Mandatory helpdesk justification.
        reason: String,
        /// Optional ticket reference.
        #[serde(default)]
        ticket_ref: Option<String>,
    },
    /// Mode L: decrypt sealed `PLR1-...` request blob and return signed `PLA1-...`.
    ModeL {
        /// Sealed `PLR1-...` RFC 4648 base32+checksum request blob.
        request_blob: String,
        /// Optional action override (`run` or `elevate`).
        #[serde(default)]
        action: Option<ElevationAction>,
        /// Optional profile override (`reduced_admin` default).
        #[serde(default)]
        profile: Option<String>,
        /// Authorisation period.
        period: AuthorisationPeriod,
        /// Child-process inheritance policy.
        #[serde(default = "default_children_none")]
        children: ChildrenPolicy,
        /// Lifetime in seconds (bounded by tenant `max_until_days`).
        lifetime_secs: u64,
        /// Mandatory helpdesk justification.
        reason: String,
        /// Optional ticket reference.
        #[serde(default)]
        ticket_ref: Option<String>,
    },
    /// Mode T: short-lived (1–5 minutes) signed approver code from request blob.
    ModeT {
        /// Sealed `PLR1-...` RFC 4648 base32+checksum request blob.
        request_blob: String,
        /// Optional action override.
        #[serde(default)]
        action: Option<ElevationAction>,
        /// Optional profile override.
        #[serde(default)]
        profile: Option<String>,
        /// Authorisation period (typically `once`).
        #[serde(default = "default_period_once")]
        period: AuthorisationPeriod,
        /// Child-process inheritance policy.
        #[serde(default = "default_children_none")]
        children: ChildrenPolicy,
        /// Lifetime in seconds (MUST be `60..=300` = 1–5 minutes).
        lifetime_secs: u64,
        /// Mandatory justification.
        reason: String,
        /// Optional ticket reference.
        #[serde(default)]
        ticket_ref: Option<String>,
    },
    /// Mode P: proactive pre-issued Ed25519-signed authorisation (<= 120d, default 7d).
    ModeP {
        /// Target device ID.
        device_id: String,
        /// Optional user SID (`None` = any user on device).
        #[serde(default)]
        user_sid: Option<String>,
        /// Optional target file SHA-256 hex (`None` = any app; requires break-glass).
        #[serde(default)]
        target_sha256: Option<String>,
        /// Granted action (`elevate` or `run`).
        #[serde(default = "default_action_elevate")]
        action: ElevationAction,
        /// Token profile (`reduced_admin` default).
        #[serde(default)]
        profile: Option<String>,
        /// Authorisation period.
        period: AuthorisationPeriod,
        /// Child-process inheritance policy.
        #[serde(default = "default_children_none")]
        children: ChildrenPolicy,
        /// Validity horizon in days (`None` = default 7 days; max 120 days).
        #[serde(default)]
        valid_days: Option<u16>,
        /// Explicit break-glass flag required when `target_sha256` is omitted.
        #[serde(default)]
        break_glass_wildcard: bool,
        /// Mandatory justification.
        reason: String,
        /// Optional ticket reference.
        #[serde(default)]
        ticket_ref: Option<String>,
    },
}

const fn default_children_none() -> ChildrenPolicy {
    ChildrenPolicy::None
}

const fn default_period_once() -> AuthorisationPeriod {
    AuthorisationPeriod::Once
}

const fn default_action_elevate() -> ElevationAction {
    ElevationAction::Elevate
}

/// Request body for `POST /api/v1/elevation/challenge-responses/reconcile`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReconcileOfflineUsesRequest {
    /// Offline elevation records uploaded by a reconnected device.
    pub records: Vec<OfflineUseUpload>,
}

fn validate_reason(reason: &str) -> Result<String, Box<Response>> {
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_REASON_LEN {
        return Err(Box::new(problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "reason is mandatory (1..=1024 characters)",
        )));
    }
    Ok(trimmed.to_owned())
}

fn parse_optional_profile(raw: Option<&str>) -> Result<ElevationProfileId, Box<Response>> {
    match raw {
        None => Ok(ElevationProfileId::ReducedAdmin),
        Some(s) => ElevationProfileId::parse(s).map_err(|e| {
            Box::new(problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                e.to_string(),
            ))
        }),
    }
}

fn map_server_error(err: ElevationCrServerError) -> Response {
    match err {
        ElevationCrServerError::ProfileNotAllowed(profile) => problem_resp(
            StatusCode::FORBIDDEN,
            "profile-not-allowed",
            "Profile not allowed",
            format!(
                "elevation profile `{profile}` requires explicit opt-in in tenant challenge.allowed_profiles"
            ),
        ),
        ElevationCrServerError::WildcardRequiresBreakGlass => problem_resp(
            StatusCode::FORBIDDEN,
            "wildcard-requires-break-glass",
            "Break-glass required",
            "proactive wildcard ('any app') authorisation requires break-glass approval",
        ),
        ElevationCrServerError::LifetimeOutOfBounds(msg)
        | ElevationCrServerError::Validation(msg) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        ),
        ElevationCrServerError::Crypto(msg) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            msg,
        ),
    }
}

async fn generate_challenge_response(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm(GENERATE_PERMISSION),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };

    let req: GenerateElevationCrRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };

    let rec_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let tenant_id = principal.acting_tenant.clone();

    match req {
        GenerateElevationCrRequest::ModeS {
            device_id,
            user_sid,
            target_sha256,
            challenge,
            profile,
            period,
            reason,
            ticket_ref,
        } => {
            let reason = match validate_reason(&reason) {
                Ok(r) => r,
                Err(resp) => return *resp,
            };
            let profile_id = match parse_optional_profile(profile.as_deref()) {
                Ok(p) => p,
                Err(resp) => return *resp,
            };
            let Some(target_bytes) = decode_hex_32(&target_sha256) else {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    "target_sha256 must be 64 hexadecimal characters",
                );
            };
            let parsed_challenge = match ModeSChallenge::parse(&challenge) {
                Ok(c) => c,
                Err(e) => {
                    return problem_resp(
                        StatusCode::BAD_REQUEST,
                        "validation",
                        "Validation failed",
                        format!("invalid Mode S challenge: {e}"),
                    );
                }
            };
            let generated = match state.elevation_cr.generate_mode_s(
                &tenant_id,
                GenerateModeSParams {
                    record_id: rec_id.clone(),
                    device_id: device_id.clone(),
                    user_sid,
                    target_sha256: target_bytes,
                    challenge: parsed_challenge,
                    profile_id: profile_id.clone(),
                    period,
                    generator_id: principal.id.clone(),
                    reason: reason.clone(),
                    ticket_ref: ticket_ref.clone(),
                },
                now_secs,
            ) {
                Ok(v) => v,
                Err(e) => return map_server_error(e),
            };

            if let Err(r) = audit_action_required(
                &state,
                &principal,
                &headers,
                "elevation.challenge_response.generated",
                AuditCategory::Approval,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "device",
                &device_id,
                &device_id,
                None,
                Some(json!({
                    "record_id": rec_id,
                    "mode": "mode_s",
                    "profile": profile_id.as_str(),
                    "target_sha256": generated.record.target_sha256_hex,
                    "period": generated.record.period,
                    "issued_window": generated.issued_window,
                })),
                Some(reason),
                ticket_ref,
            )
            .await
            {
                return *r;
            }

            (
                StatusCode::CREATED,
                axum::Json(json!({
                    "id": generated.record.id,
                    "mode": "mode_s",
                    "response_code": generated.response_code.formatted(),
                    "issued_window": generated.issued_window,
                    "device_id": generated.record.device_id,
                    "profile": generated.record.profile_id.as_str(),
                    "period": generated.record.period,
                    "generator_id": generated.record.generator_id,
                    "issued_at_unix_secs": generated.record.issued_at_unix_secs,
                    "not_after_unix_secs": generated.record.not_after_unix_secs,
                })),
            )
                .into_response()
        }
        GenerateElevationCrRequest::ModeL {
            request_blob,
            action,
            profile,
            period,
            children,
            lifetime_secs,
            reason,
            ticket_ref,
        } => {
            handle_signed_from_request(
                &state,
                &principal,
                &headers,
                &tenant_id,
                rec_id,
                now_secs,
                ElevationCrMode::ModeL,
                request_blob,
                action,
                profile,
                period,
                children,
                lifetime_secs,
                reason,
                ticket_ref,
            )
            .await
        }
        GenerateElevationCrRequest::ModeT {
            request_blob,
            action,
            profile,
            period,
            children,
            lifetime_secs,
            reason,
            ticket_ref,
        } => {
            handle_signed_from_request(
                &state,
                &principal,
                &headers,
                &tenant_id,
                rec_id,
                now_secs,
                ElevationCrMode::ModeT,
                request_blob,
                action,
                profile,
                period,
                children,
                lifetime_secs,
                reason,
                ticket_ref,
            )
            .await
        }
        GenerateElevationCrRequest::ModeP {
            device_id,
            user_sid,
            target_sha256,
            action,
            profile,
            period,
            children,
            valid_days,
            break_glass_wildcard,
            reason,
            ticket_ref,
        } => {
            let reason = match validate_reason(&reason) {
                Ok(r) => r,
                Err(resp) => return *resp,
            };
            let profile_id = match parse_optional_profile(profile.as_deref()) {
                Ok(p) => p,
                Err(resp) => return *resp,
            };
            let target_bytes = match target_sha256 {
                None => None,
                Some(hex) => match decode_hex_32(&hex) {
                    Some(b) => Some(b),
                    None => {
                        return problem_resp(
                            StatusCode::BAD_REQUEST,
                            "validation",
                            "Validation failed",
                            "target_sha256 must be 64 hexadecimal characters",
                        );
                    }
                },
            };

            let caller_is_break_glass = break_glass_wildcard
                && principal.permissions.contains("override.generate_unscoped");
            let generated = match state.elevation_cr.generate_mode_p(
                &tenant_id,
                GenerateModePParams {
                    record_id: rec_id.clone(),
                    device_id: device_id.clone(),
                    user_sid,
                    target_sha256: target_bytes,
                    action,
                    profile_id: profile_id.clone(),
                    period,
                    children,
                    valid_days,
                    caller_is_break_glass,
                    generator_id: principal.id.clone(),
                    reason: reason.clone(),
                    ticket_ref: ticket_ref.clone(),
                },
                now_secs,
            ) {
                Ok(v) => v,
                Err(e) => return map_server_error(e),
            };

            if let Err(r) = audit_action_required(
                &state,
                &principal,
                &headers,
                "elevation.challenge_response.generated",
                AuditCategory::Approval,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "device",
                &device_id,
                &device_id,
                None,
                Some(json!({
                    "record_id": rec_id,
                    "mode": "mode_p",
                    "profile": profile_id.as_str(),
                    "target_sha256": generated.record.target_sha256_hex,
                    "period": generated.record.period,
                    "children": generated.record.children,
                    "jti": generated.record.jti_hex,
                    "not_after_unix_secs": generated.record.not_after_unix_secs,
                })),
                Some(reason),
                ticket_ref,
            )
            .await
            {
                return *r;
            }

            (
                StatusCode::CREATED,
                axum::Json(json!({
                    "id": generated.record.id,
                    "mode": "mode_p",
                    "authorisation_blob": generated.authorisation_blob,
                    "jti": generated.record.jti_hex,
                    "device_id": generated.record.device_id,
                    "user_sid": generated.record.user_sid,
                    "target_sha256": generated.record.target_sha256_hex,
                    "profile": generated.record.profile_id.as_str(),
                    "action": generated.record.action,
                    "children": generated.record.children,
                    "period": generated.record.period,
                    "generator_id": generated.record.generator_id,
                    "issued_at_unix_secs": generated.record.issued_at_unix_secs,
                    "not_after_unix_secs": generated.record.not_after_unix_secs,
                })),
            )
                .into_response()
        }
    }
}

async fn reconcile_offline_elevations(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm(RECONCILE_PERMISSION),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };

    let req: ReconcileOfflineUsesRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let (reconciled, acknowledged_record_ids) = match state.elevation_cr.reconcile_offline_uses(
        &principal.acting_tenant,
        req.records,
        now_secs,
    ) {
        Ok(v) => v,
        Err(e) => return map_server_error(e),
    };

    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "elevation.challenge_response.reconciled",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "tenant",
        &principal.acting_tenant,
        &principal.acting_tenant,
        None,
        Some(json!({
            "reconciled_count": reconciled.len(),
            "acknowledged_count": acknowledged_record_ids.len(),
        })),
        None,
        None,
    )
    .await
    {
        return *r;
    }

    (
        StatusCode::OK,
        axum::Json(json!({
            "reconciled_count": reconciled.len(),
            "acknowledged_record_ids": acknowledged_record_ids,
            "grants": reconciled,
        })),
    )
        .into_response()
}

async fn list_elevation_grants(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm(VIEW_PERMISSION),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };

    let grants = state
        .elevation_cr
        .list_reconciled_grants(&principal.acting_tenant);
    let issuances = state.elevation_cr.list_issuances(&principal.acting_tenant);

    (
        StatusCode::OK,
        axum::Json(json!({
            "grants": grants,
            "issuances": issuances,
        })),
    )
        .into_response()
}

#[allow(clippy::too_many_arguments)]
async fn handle_signed_from_request(
    state: &MgmtState,
    principal: &crate::mgmt::auth::Principal,
    headers: &HeaderMap,
    tenant_id: &str,
    rec_id: String,
    now_secs: i64,
    mode: ElevationCrMode,
    request_blob: String,
    action: Option<ElevationAction>,
    profile: Option<String>,
    period: AuthorisationPeriod,
    children: ChildrenPolicy,
    lifetime_secs: u64,
    reason: String,
    ticket_ref: Option<String>,
) -> Response {
    let reason = match validate_reason(&reason) {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let profile_override = match profile {
        None => None,
        Some(s) => match ElevationProfileId::parse(&s) {
            Ok(p) => Some(p),
            Err(e) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    e.to_string(),
                );
            }
        },
    };

    let generated = match state.elevation_cr.generate_signed_from_request(
        tenant_id,
        GenerateSignedFromRequestParams {
            record_id: rec_id.clone(),
            mode,
            request_blob,
            action_override: action,
            profile_override,
            period,
            children,
            lifetime_secs,
            generator_id: principal.id.clone(),
            reason: reason.clone(),
            ticket_ref: ticket_ref.clone(),
        },
        now_secs,
    ) {
        Ok(v) => v,
        Err(e) => return map_server_error(e),
    };

    if let Err(r) = audit_action_required(
        state,
        principal,
        headers,
        "elevation.challenge_response.generated",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "device",
        &generated.record.device_id,
        &generated.record.device_id,
        None,
        Some(json!({
            "record_id": rec_id,
            "mode": mode.as_str(),
            "profile": generated.record.profile_id.as_str(),
            "target_sha256": generated.record.target_sha256_hex,
            "period": generated.record.period,
            "children": generated.record.children,
            "jti": generated.record.jti_hex,
            "not_after_unix_secs": generated.record.not_after_unix_secs,
        })),
        Some(reason),
        ticket_ref,
    )
    .await
    {
        return *r;
    }

    (
        StatusCode::CREATED,
        axum::Json(json!({
            "id": generated.record.id,
            "mode": mode.as_str(),
            "authorisation_blob": generated.authorisation_blob,
            "jti": generated.record.jti_hex,
            "device_id": generated.record.device_id,
            "user_sid": generated.record.user_sid,
            "target_sha256": generated.record.target_sha256_hex,
            "profile": generated.record.profile_id.as_str(),
            "action": generated.record.action,
            "children": generated.record.children,
            "period": generated.record.period,
            "generator_id": generated.record.generator_id,
            "issued_at_unix_secs": generated.record.issued_at_unix_secs,
            "not_after_unix_secs": generated.record.not_after_unix_secs,
        })),
    )
        .into_response()
}
