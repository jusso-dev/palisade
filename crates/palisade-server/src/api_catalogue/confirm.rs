//! Destructive-action confirmation guard and high-severity audit helpers for
//! sensitive REST endpoints (#186).
//!
//! Destructive endpoints (such as category deletion and bulk hash removal)
//! require explicit caller confirmation via either:
//! - RFC 7240 header `Prefer: confirm` (or `Prefer: confirm=true`), or
//! - query parameter `?confirm=true`.
//!
//! Missing or false confirmation is rejected with `428 Precondition Required`
//! carrying an RFC 9457 Problem Details payload.

#![forbid(unsafe_code)]

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{audit_action_required, parse_query_map, request_id_from_headers};
use crate::problem::Problem;

/// RFC 7240 preference header name checked by [`require_destructive_confirm`].
pub const PREFER_HEADER: &str = "prefer";

/// Query parameter name checked by [`require_destructive_confirm`].
pub const CONFIRM_QUERY_PARAM: &str = "confirm";

/// Indicates how a caller satisfied destructive-action confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationSource {
    /// Confirmed via `Prefer: confirm` (or `Prefer: confirm=true`) header.
    PreferHeader,
    /// Confirmed via `?confirm=true` query parameter.
    QueryParam,
}

impl ConfirmationSource {
    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreferHeader => "prefer_header",
            Self::QueryParam => "query_param",
        }
    }
}

/// Checks whether the request explicitly confirmed a destructive action via
/// `Prefer: confirm` / `Prefer: confirm=true` or `?confirm=true`.
///
/// Returns `Ok(ConfirmationSource)` when confirmed, or a `428 Precondition
/// Required` RFC 9457 Problem Details response when missing or declined.
pub fn require_destructive_confirm(
    headers: &HeaderMap,
    raw_query: Option<&str>,
    operation_label: &str,
) -> Result<ConfirmationSource, Box<Response>> {
    if has_prefer_confirm(headers) {
        return Ok(ConfirmationSource::PreferHeader);
    }
    if has_query_confirm(raw_query) {
        return Ok(ConfirmationSource::QueryParam);
    }
    let problem = Problem {
        status: StatusCode::PRECONDITION_REQUIRED,
        slug: "confirmation-required",
        title: "Destructive confirmation required",
        detail: format!(
            "{operation_label} requires explicit confirmation via header `Prefer: confirm` or query parameter `?confirm=true`"
        ),
        extensions: serde_json::Map::new(),
    }
    .with_extension("required_header", json!("Prefer: confirm"))
    .with_extension("required_query", json!("confirm=true"))
    .with_extension("operation", json!(operation_label));

    let req_id = request_id_from_headers(headers);
    let mut resp = problem.render(&req_id);
    resp.extensions_mut().insert(problem);
    Err(Box::new(resp))
}

/// Returns `true` when any `Prefer` header carries `confirm` or `confirm=true`.
#[must_use]
pub fn has_prefer_confirm(headers: &HeaderMap) -> bool {
    for value in headers.get_all(PREFER_HEADER) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let token = item.split(';').next().unwrap_or("").trim();
            if token.eq_ignore_ascii_case("confirm") {
                return true;
            }
            if let Some((k, v)) = token.split_once('=')
                && k.trim().eq_ignore_ascii_case("confirm")
                && v.trim().eq_ignore_ascii_case("true")
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when the raw query string contains `confirm=true` (or `confirm=1`).
#[must_use]
pub fn has_query_confirm(raw_query: Option<&str>) -> bool {
    let q = parse_query_map(raw_query);
    q.get(CONFIRM_QUERY_PARAM)
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

/// Classification of sensitive REST endpoints requiring high-severity audit trails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveEndpointKind {
    /// Offline override code issuance or revocation.
    OverrideCode,
    /// Agent or osquery enrolment key rotation/issuance.
    EnrolmentKey,
    /// Binary or evidence file download.
    FileDownload,
    /// Outbound webhook signing secret creation or rotation.
    WebhookSecret,
    /// Confirmed destructive resource deletion.
    DestructiveDelete,
    /// Server-wide typed settings mutation.
    SettingsMutation,
    /// Signed policy/tenant bundle export.
    BundleExport,
    /// Bulk allow/block hash list mutation.
    BulkHashMutation,
}

impl SensitiveEndpointKind {
    /// Audit category used when recording events for this sensitive endpoint.
    #[must_use]
    pub const fn audit_category(self) -> AuditCategory {
        match self {
            Self::OverrideCode => AuditCategory::Approval,
            Self::EnrolmentKey => AuditCategory::Group,
            Self::FileDownload | Self::BundleExport => AuditCategory::Export,
            Self::WebhookSecret | Self::SettingsMutation => AuditCategory::System,
            Self::DestructiveDelete => AuditCategory::Policy,
            Self::BulkHashMutation => AuditCategory::Rule,
        }
    }

    /// Minimum high-severity audit level enforced for this sensitive endpoint.
    #[must_use]
    pub const fn audit_severity(self) -> AuditSeverity {
        match self {
            Self::OverrideCode | Self::EnrolmentKey | Self::WebhookSecret => {
                AuditSeverity::Critical
            }
            Self::FileDownload
            | Self::DestructiveDelete
            | Self::SettingsMutation
            | Self::BundleExport
            | Self::BulkHashMutation => AuditSeverity::Warning,
        }
    }

    /// Stable machine-readable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OverrideCode => "override_code",
            Self::EnrolmentKey => "enrolment_key",
            Self::FileDownload => "file_download",
            Self::WebhookSecret => "webhook_secret",
            Self::DestructiveDelete => "destructive_delete",
            Self::SettingsMutation => "settings_mutation",
            Self::BundleExport => "bundle_export",
            Self::BulkHashMutation => "bulk_hash_mutation",
        }
    }
}

/// Declarative security policy row for sensitive or destructive endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SensitiveEndpointPolicy {
    /// HTTP method.
    pub method: &'static str,
    /// Route path template.
    pub path: &'static str,
    /// Sensitive classification.
    pub kind: SensitiveEndpointKind,
    /// Whether `Prefer: confirm` or `?confirm=true` is enforced.
    pub requires_confirm: bool,
    /// Minimum audit severity emitted by the handler.
    pub min_severity: AuditSeverity,
    /// Rationale for elevated controls.
    pub rationale: &'static str,
}

/// Authoritative list of sensitive and destructive endpoint policies (#186).
pub const SENSITIVE_ENDPOINT_POLICIES: &[SensitiveEndpointPolicy] = &[
    SensitiveEndpointPolicy {
        method: "POST",
        path: "/api/v1/override-codes",
        kind: SensitiveEndpointKind::OverrideCode,
        requires_confirm: false,
        min_severity: AuditSeverity::Critical,
        rationale: "Issuing offline override codes bypasses normal enforcement controls",
    },
    SensitiveEndpointPolicy {
        method: "POST",
        path: "/api/v1/override-codes/{id}/revoke",
        kind: SensitiveEndpointKind::OverrideCode,
        requires_confirm: false,
        min_severity: AuditSeverity::Critical,
        rationale: "Revoking offline override codes alters break-glass posture",
    },
    SensitiveEndpointPolicy {
        method: "POST",
        path: "/api/v1/osquery/enroll-secrets",
        kind: SensitiveEndpointKind::EnrolmentKey,
        requires_confirm: false,
        min_severity: AuditSeverity::Critical,
        rationale: "Issuing enrolment secrets allows new endpoints to join the fleet",
    },
    SensitiveEndpointPolicy {
        method: "GET",
        path: "/api/v1/compliance/evidence-packs/{id}/download",
        kind: SensitiveEndpointKind::FileDownload,
        requires_confirm: false,
        min_severity: AuditSeverity::Warning,
        rationale: "Downloading evidence archives exports sensitive compliance telemetry",
    },
    SensitiveEndpointPolicy {
        method: "GET",
        path: "/api/v1/siem/exports/{id}/download",
        kind: SensitiveEndpointKind::FileDownload,
        requires_confirm: false,
        min_severity: AuditSeverity::Warning,
        rationale: "Downloading SIEM export bundles exposes bulk execution history",
    },
    SensitiveEndpointPolicy {
        method: "POST",
        path: "/api/v1/webhooks/{id}/rotate-secret",
        kind: SensitiveEndpointKind::WebhookSecret,
        requires_confirm: false,
        min_severity: AuditSeverity::Critical,
        rationale: "Rotating outbound webhook HMAC secrets exposes fresh signing material once",
    },
    SensitiveEndpointPolicy {
        method: "POST",
        path: "/api/v1/hashes/batch",
        kind: SensitiveEndpointKind::BulkHashMutation,
        requires_confirm: true,
        min_severity: AuditSeverity::Warning,
        rationale: "Bulk hash removal requires Prefer: confirm or ?confirm=true and warning audit",
    },
    SensitiveEndpointPolicy {
        method: "DELETE",
        path: "/api/v1/categories/{id}",
        kind: SensitiveEndpointKind::DestructiveDelete,
        requires_confirm: true,
        min_severity: AuditSeverity::Warning,
        rationale: "Deleting a category requires Prefer: confirm or ?confirm=true and warning audit",
    },
    SensitiveEndpointPolicy {
        method: "PUT",
        path: "/api/v1/settings/{section}",
        kind: SensitiveEndpointKind::SettingsMutation,
        requires_confirm: false,
        min_severity: AuditSeverity::Warning,
        rationale: "Mutating global or tenant server settings changes security posture",
    },
    SensitiveEndpointPolicy {
        method: "POST",
        path: "/api/v1/exports/bundles",
        kind: SensitiveEndpointKind::BundleExport,
        requires_confirm: false,
        min_severity: AuditSeverity::Warning,
        rationale: "Exporting signed policy bundles extracts full tenant policy state",
    },
];

/// Emits a mandatory high-severity audit entry for a sensitive endpoint.
///
/// Propagates persistence failure as a `500` Problem Details response so
/// sensitive actions cannot complete without an immutable audit record.
#[allow(clippy::too_many_arguments)]
pub async fn emit_sensitive_audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    kind: SensitiveEndpointKind,
    action: &str,
    target_type: &str,
    target_id: &str,
    target_display: &str,
    before: Option<Value>,
    after: Option<Value>,
    confirmed_via: Option<ConfirmationSource>,
    reason: Option<String>,
) -> Result<(), Box<Response>> {
    let enriched_after = match (after, confirmed_via) {
        (Some(Value::Object(mut obj)), Some(src)) => {
            obj.insert("sensitive_endpoint".to_owned(), json!(kind.as_str()));
            obj.insert("confirmed_via".to_owned(), json!(src.as_str()));
            Some(Value::Object(obj))
        }
        (Some(val), Some(src)) => Some(json!({
            "sensitive_endpoint": kind.as_str(),
            "confirmed_via": src.as_str(),
            "payload": val,
        })),
        (None, Some(src)) => Some(json!({
            "sensitive_endpoint": kind.as_str(),
            "confirmed_via": src.as_str(),
        })),
        (Some(Value::Object(mut obj)), None) => {
            obj.insert("sensitive_endpoint".to_owned(), json!(kind.as_str()));
            Some(Value::Object(obj))
        }
        (Some(val), None) => Some(json!({
            "sensitive_endpoint": kind.as_str(),
            "payload": val,
        })),
        (None, None) => Some(json!({
            "sensitive_endpoint": kind.as_str(),
        })),
    };

    audit_action_required(
        state,
        principal,
        headers,
        action,
        kind.audit_category(),
        AuditOutcome::Success,
        kind.audit_severity(),
        target_type,
        target_id,
        target_display,
        before,
        enriched_after,
        reason,
        None,
    )
    .await
}
