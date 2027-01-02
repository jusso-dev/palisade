//! Management plane HTTP router, unified auth + RBAC + CSRF + tenant-scope +
//! rate-limit enforcement, OpenAPI 3.1 generator, and route-walk coverage
//! verification (#126-#135, #138, #185, #202, #228, #229).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::MgmtState;
use super::api::{
    BackgroundJob, BatchItemResult, BatchResponse, IdempotencyCheck, LegalHoldTargetKind,
    MAX_ACTIVE_JOBS_PER_TENANT, MAX_BATCH_OPS, evaluate_server_health, format_etag,
    hash_request_bytes, multi_status_response, paginate_sorted, parse_if_match,
    security_headers_middleware, validate_display_name,
};
use super::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use super::auth::{
    AccountStatus, AuthError, CSRF_COOKIE_NAME, CSRF_HEADER_NAME, DEFAULT_STEP_UP_WINDOW_SECS,
    PasswordRequirements, Principal, SESSION_COOKIE_NAME, SessionIpBinding, TotpAlgorithm,
    clear_cookie, extract_cookie_from_headers, format_csrf_cookie, format_session_cookie,
};
use super::deploy::{DeployError, DeployItem, PendingQueueItem, RingMetrics, RolloutStrategy};
use super::groups::{
    AssignmentRule, EnforcementMode, GroupError, GroupKind, NewGroupSpec, Platform,
};
use super::policy_lifecycle::{
    DEFAULT_LOCK_TTL_SECS, OverridePermission, PolicyDocument, PolicyError, PolicyRule,
    PolicyScopeLevel, ReviewDecision, RuleGroupAction, render_diff_markdown,
};
use super::pql::{self, PqlDomain, PqlError, PqlExecResult};
use super::rbac::{
    AuthzDecision, BindingSource, PERMISSION_CATALOGUE, PermSet, RbacError, ResourceRef,
    RoleBinding, RoleScope, ScopeKind,
};
use super::tenants::{
    SupportAccessLevel, SupportAccessVerdict, Tenant, TenantError, TenantKind, TenantSettings,
    TenantStatus, TenantTypeHint, check_ip_access, evaluate_support_access, ip_in_cidr,
};
use crate::problem::Problem;

/// Access policy declared for every management route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAccess {
    /// Strict public allowlist (`/api/v1/about`, `/api/v1/openapi.json`,
    /// `/.well-known/security.txt`, `/api/v1/auth/login`).
    Public,
    /// Requires an authenticated principal (self-service session / MFA routes).
    AuthenticatedSelf,
    /// Requires a specific permission from [`PERMISSION_CATALOGUE`].
    Permission {
        /// Dotted permission ID.
        perm: &'static str,
        /// Whether recent step-up authentication is also required.
        step_up: bool,
    },
}

/// Declarative entry in the management route table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: &'static str,
    /// Axum path template.
    pub path: &'static str,
    /// Short OpenAPI summary.
    pub summary: &'static str,
    /// Required access policy.
    pub access: RouteAccess,
}

pub(crate) const fn perm(id: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: id,
        step_up: false,
    }
}

const fn perm_step_up(id: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: id,
        step_up: true,
    }
}

/// Authoritative management route table. Every route registered in [`router`]
/// MUST appear here, and the router-walk test verifies 100% coverage and
/// enforcement.
pub const ROUTE_SPECS: &[RouteSpec] = &[
    // Public allowlist
    RouteSpec {
        method: "GET",
        path: "/.well-known/security.txt",
        summary: "RFC 9116 vulnerability disclosure metadata",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/about",
        summary: "Server version, API version, schema version, and features",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/openapi.json",
        summary: "Generated OpenAPI 3.1 specification",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/login",
        summary: "Authenticate with local credentials and optional TOTP/recovery code",
        access: RouteAccess::Public,
    },
    // Self-service Auth / MFA / Sessions
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/logout",
        summary: "Terminate the current session",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/logout-all",
        summary: "Revoke all active sessions for the current user",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/step-up",
        summary: "Re-authenticate to refresh step-up auth_time",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/password",
        summary: "Rotate the current user's password and revoke other active sessions",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/auth/sessions",
        summary: "List active sessions for the current user",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/auth/sessions/{id}",
        summary: "Revoke one active session",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/mfa/enrol",
        summary: "Start TOTP MFA enrolment (QR + 10 recovery codes)",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/auth/mfa/verify",
        summary: "Verify a live TOTP code to activate MFA",
        access: RouteAccess::AuthenticatedSelf,
    },
    // Users
    RouteSpec {
        method: "GET",
        path: "/api/v1/users",
        summary: "List user accounts in tenant",
        access: perm("user.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/users",
        summary: "Create a local user account",
        access: perm("user.invite"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/users/{id}",
        summary: "Update a user's profile or enable, disable, or lock the account",
        access: perm("user.update"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/users/{id}",
        summary: "Delete a local user account and revoke its credentials",
        access: perm_step_up("user.delete"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/users/{id}/reset-password",
        summary: "Administratively reset a user's password and revoke active sessions",
        access: perm_step_up("user.update"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/users/{id}/mfa/reset",
        summary: "Reset a user's enrolled MFA factors and revoke active sessions",
        access: perm_step_up("user.reset_mfa"),
    },
    // RBAC
    RouteSpec {
        method: "GET",
        path: "/api/v1/rbac/permissions",
        summary: "List the published granular permission catalogue",
        access: perm("role.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/rbac/roles",
        summary: "List built-in and custom roles",
        access: perm("role.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/rbac/roles",
        summary: "Create a custom or shared role",
        access: perm("role.manage"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/rbac/roles/{id}",
        summary: "Update a custom role",
        access: perm("role.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/rbac/roles/{id}",
        summary: "Delete a custom role",
        access: perm("role.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/rbac/bindings",
        summary: "List scoped RBAC role bindings",
        access: perm("role_binding.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/rbac/bindings",
        summary: "Grant a scoped RBAC role binding",
        access: perm("role_binding.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/rbac/bindings/{id}",
        summary: "Revoke a scoped RBAC role binding",
        access: perm("role_binding.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/rbac/explain",
        summary: "Explain why a principal can or cannot perform an action",
        access: perm("role.view"),
    },
    // Audit
    RouteSpec {
        method: "GET",
        path: "/api/v1/audit",
        summary: "Query or checkpoint-pull the admin audit log",
        access: perm("audit.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/audit/verify",
        summary: "Verify the tenant admin audit SHA-256 hash chain",
        access: perm("audit.verify_chain"),
    },
    // Tenants
    RouteSpec {
        method: "GET",
        path: "/api/v1/tenants",
        summary: "List tenants in scope",
        access: perm("tenant.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/tenants",
        summary: "Create a child organisation or template tenant",
        access: perm("tenant.create"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/tenants/{id}",
        summary: "Get a tenant by ID or slug",
        access: perm("tenant.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/tenants/{id}",
        summary: "Update tenant metadata or settings (If-Match ETag)",
        access: perm("tenant.update"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/tenants/{id}/suspend",
        summary: "Suspend a tenant",
        access: perm("tenant.suspend"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/tenants/{id}/resume",
        summary: "Resume a suspended tenant",
        access: perm("tenant.suspend"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/tenants/{id}",
        summary: "Soft-delete a tenant with slug confirmation",
        access: perm_step_up("tenant.delete"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/tenants/{id}/clone-from-template",
        summary: "Clone groups and settings from a template tenant",
        access: perm("tenant.create"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/tenants/{id}/support-access",
        summary: "Configure hosting operator support access dial",
        access: perm_step_up("tenant.support_access_manage"),
    },
    // Computer Groups, Assignment Rules & Effective Policy
    RouteSpec {
        method: "GET",
        path: "/api/v1/groups",
        summary: "List computer groups (cursor paginated)",
        access: perm("group.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/groups",
        summary: "Create a computer group (supports Idempotency-Key)",
        access: perm("group.create"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/groups/batch",
        summary: "Batch create computer groups (207 Multi-Status)",
        access: perm("group.create"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/groups/{group}",
        summary: "Get a computer group with ETag",
        access: perm("group.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/groups/{group}",
        summary: "Update a computer group (If-Match ETag)",
        access: perm("group.update"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/groups/{group}",
        summary: "Delete a computer group",
        access: perm("group.delete"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/assignment-rules",
        summary: "List ordered dynamic assignment rules",
        access: perm("assignment_rule.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/assignment-rules",
        summary: "Replace dynamic assignment rules (preserves catch-all)",
        access: perm("assignment_rule.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/assignment-rules/preview",
        summary: "Preview computer moves for proposed assignment rules",
        access: perm("assignment_rule.view"),
    },
    // Enrolment codes and enrolled computers
    RouteSpec {
        method: "GET",
        path: "/api/v1/enrolment-codes",
        summary: "List enrolment codes, without the codes themselves",
        access: perm("group.manage_enrolment_key"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/enrolment-codes",
        summary: "Create an enrolment code for a group; the code is shown once",
        access: perm("group.manage_enrolment_key"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/enrolment-codes/{hash}",
        summary: "Revoke an enrolment code",
        access: perm("group.manage_enrolment_key"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/computers",
        summary: "List computers, optionally filtered with a PQL query",
        access: perm("computer.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/computers/move",
        summary: "Move computers to another group",
        access: perm("computer.move_group"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/computers/{id}",
        summary: "Get one computer with its device status",
        access: perm("computer.view_details"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/computers/{id}",
        summary: "Update a computer's directory metadata (OU and tags)",
        access: perm("computer.update"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/computers/{id}/check-in",
        summary: "Ask a computer to check in now",
        access: perm("computer.force_checkin"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/computers/{id}/quarantine",
        summary: "Put a computer into quarantine, or release it",
        access: perm("computer.set_mode"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/computers/{id}/retire",
        summary: "Retire a computer: its certificate is revoked for good",
        access: perm("computer.archive"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/computers/{id}/unlock-token",
        summary: "Issue a single-use token to stop, upgrade or remove a computer's agent",
        access: perm("computer.uninstall_token"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/computers/{id}/effective-policy",
        summary: "Compute effective policy (RSoP) summary for a computer",
        access: perm("computer.view_details"),
    },
    // Policy Lifecycle & Rule Groups
    RouteSpec {
        method: "GET",
        path: "/api/v1/policies",
        summary: "List managed policies",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies",
        summary: "Create a managed policy",
        access: perm("policy.create"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/policies/{id}",
        summary: "Get a managed policy",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/policies/{id}",
        summary: "Soft-delete a policy into the recycle bin",
        access: perm("policy.delete"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/restore",
        summary: "Restore a policy from the recycle bin (inactive)",
        access: perm("policy.restore"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/lock",
        summary: "Acquire or heartbeat a policy check-out lock",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/policies/{id}/lock",
        summary: "Release or override a policy check-out lock",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/policies/{id}/draft",
        summary: "Save a policy draft",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/draft/submit",
        summary: "Submit a policy draft for two-person review",
        access: perm("policy.submit_for_review"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/draft/review",
        summary: "Approve, request changes, or reject a submitted draft",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/publish",
        summary: "Publish a draft to an immutable content-addressed revision",
        access: perm("policy.publish"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/policies/{id}/revisions",
        summary: "List immutable policy revisions",
        access: perm("policy.view_history"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/policies/{id}/diff",
        summary: "Semantic rule-ID diff between two revisions (JSON or Markdown)",
        access: perm("policy.view_history"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/rollback",
        summary: "Forward-only rollback to a previous revision",
        access: perm("policy.rollback"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/rule-groups",
        summary: "List reusable rule groups",
        access: perm("rule_group.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/rule-groups",
        summary: "Create a reusable rule group with cycle detection",
        access: perm("rule_group.manage_own"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/rule-groups/{id}",
        summary: "Update a reusable rule group",
        access: perm("rule_group.manage_own"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/rule-groups/{id}",
        summary: "Delete an unreferenced reusable rule group",
        access: perm("rule_group.manage_own"),
    },
    // Deployments, Rings & Emergency Lockdown
    RouteSpec {
        method: "GET",
        path: "/api/v1/deployments/queue",
        summary: "List published revisions pending deployment",
        access: perm("deploy.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/deployments",
        summary: "List policy deployments",
        access: perm("deploy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/deployments",
        summary: "Start an immediate, ring, or canary deployment",
        access: perm("deploy.execute"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/deployments/{id}",
        summary: "Get deployment status and ring states",
        access: perm("deploy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/deployments/{id}/evaluate",
        summary: "Evaluate active ring gates against metrics",
        access: perm("deploy.pause_resume"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/deployments/{id}/pause",
        summary: "Pause an active deployment",
        access: perm("deploy.pause_resume"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/deployments/{id}/resume",
        summary: "Resume a paused deployment",
        access: perm("deploy.pause_resume"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/deployments/{id}/abort",
        summary: "Abort a deployment",
        access: perm("deploy.pause_resume"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/deployments/{id}/advance",
        summary: "Advance active ring immediately",
        access: perm("deploy.pause_resume"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/emergency-lockdown",
        summary: "Get current emergency lockdown status",
        access: perm("deploy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/emergency-lockdown",
        summary: "Trigger tenant-wide emergency lockdown (step-up MFA)",
        access: perm_step_up("deploy.emergency_lockdown"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/emergency-lockdown/restore",
        summary: "Restore exact pre-lockdown modes from snapshot",
        access: perm_step_up("deploy.restore_from_lockdown"),
    },
    // Jobs, Events Search, Saved Searches, Privacy & Health
    RouteSpec {
        method: "GET",
        path: "/api/v1/jobs",
        summary: "List background jobs",
        access: perm("instance.health_view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/jobs",
        summary: "Enqueue an async background job (202 Accepted)",
        access: perm("api.use"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/jobs/{id}",
        summary: "Poll status of an async background job",
        access: perm("api.use"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/jobs/{id}",
        summary: "Cancel a queued or running background job",
        access: perm("api.use"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/events/search",
        summary: "Search tamper-evident execution events with PQL",
        access: perm("event.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/saved-searches",
        summary: "List saved PQL searches",
        access: perm("event.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/saved-searches",
        summary: "Create a saved PQL search",
        access: perm("event.saved_search_manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/saved-searches/{id}",
        summary: "Delete a saved PQL search",
        access: perm("event.saved_search_manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privacy/export",
        summary: "Export data-subject records (audited)",
        access: perm_step_up("privacy.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privacy/delete",
        summary: "Delete data-subject records honoring legal holds",
        access: perm_step_up("privacy.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privacy/legal-holds",
        summary: "List legal holds",
        access: perm("privacy.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privacy/legal-holds",
        summary: "Create a legal hold",
        access: perm("privacy.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/privacy/legal-holds/{id}",
        summary: "Release a legal hold",
        access: perm("privacy.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/health/server",
        summary: "Structured server health indicators",
        access: perm("instance.health_view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/health/server/{id}/mute",
        summary: "Mute a server health indicator with reason",
        access: perm("instance.settings_manage"),
    },
    // Approvals, Challenge/Response & Armed Installs (#121, #123, #139-#142)
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals",
        summary: "List tenant approval requests with SLA status",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals",
        summary: "Submit an approval request to the tenant queue",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/{id}",
        summary: "Get one approval request and its immutable event history",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/{id}/approve",
        summary: "Approve an approval request with separation-of-duties enforcement",
        access: perm("approval.approve_computer"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/{id}/deny",
        summary: "Deny an approval request",
        access: perm("approval.reject"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/{id}/escalate",
        summary: "Escalate an approval request with mandatory reason",
        access: perm("approval.escalation_optional"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/{id}/expire",
        summary: "Expire an approval request",
        access: perm("approval.reject"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/{id}/preview-rule",
        summary: "Preview a workbench policy rule draft for an approval request",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/challenge-response/respond",
        summary: "Compute an offline 8-digit Challenge/Response answer",
        access: perm("override.generate"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/challenge-response/log",
        summary: "List offline Challenge/Response issuance log",
        access: perm("override.view_usage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/armed-installs",
        summary: "List armed install sessions",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/armed-installs",
        summary: "Arm a single-endpoint installer session with mandatory reason and TTL cap",
        access: perm("approval.approve_computer"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/armed-installs/{id}/revoke",
        summary: "Revoke an armed install session",
        access: perm("approval.reject"),
    },
    // M2 Controls: Override Codes, Windows, Exceptions, Updaters, Branding & Messages
    RouteSpec {
        method: "GET",
        path: "/api/v1/override-codes",
        summary: "List offline override code grants",
        access: perm("override.view_usage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/override-codes",
        summary: "Derive a 10-digit HKDF+HOTP offline override code",
        access: perm("override.generate"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/override-codes/{id}/revoke",
        summary: "Revoke an offline override code",
        access: perm("override.revoke"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/windows",
        summary: "List maintenance, update and learning windows with active evaluation",
        access: perm("maintenance.start_end"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/windows",
        summary: "Create a time-boxed or RRULE recurring maintenance window",
        access: perm("maintenance.start_end"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/windows/{id}",
        summary: "Get one maintenance window",
        access: perm("maintenance.start_end"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/windows/{id}",
        summary: "Update a maintenance window",
        access: perm("maintenance.start_end"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/windows/{id}/end",
        summary: "End a maintenance window early",
        access: perm("maintenance.start_end"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/windows/{id}/active",
        summary: "Evaluate whether a maintenance window is active at a timestamp",
        access: perm("maintenance.start_end"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/exceptions",
        summary: "List governed exception register entries",
        access: perm("exception.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/exceptions",
        summary: "Create a policy exception (enforcing blocklist-always-wins)",
        access: perm("exception.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/exceptions/{id}",
        summary: "Get one policy exception",
        access: perm("exception.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/exceptions/{id}",
        summary: "Update a policy exception",
        access: perm("exception.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/exceptions/{id}",
        summary: "Revoke a policy exception",
        access: perm("exception.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/updaters",
        summary: "List approved updater catalogue definitions",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/updaters",
        summary: "Create a signer-anchored updater catalogue entry",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/updaters/{id}",
        summary: "Get one updater catalogue entry",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/updaters/{id}",
        summary: "Update an updater catalogue entry",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/updaters/{id}",
        summary: "Delete an updater catalogue entry",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/branding",
        summary: "Get effective tenant branding configuration",
        access: perm("tenant.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/branding",
        summary: "Update tenant branding configuration with WCAG AA contrast validation",
        access: perm("branding.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/messages",
        summary: "List tenant custom dialog and block message templates",
        access: perm("message.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/messages",
        summary: "Create a custom dialog or block message template",
        access: perm("message.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/messages/{id}",
        summary: "Get one message template",
        access: perm("message.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/messages/{id}",
        summary: "Update a message template",
        access: perm("message.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/messages/{id}",
        summary: "Delete a message template",
        access: perm("message.manage"),
    },
    // osquery companion admin routes (#370)
    RouteSpec {
        method: "GET",
        path: "/api/v1/osquery/nodes",
        summary: "List enrolled osquery companion nodes and their mapped computers",
        access: perm("osquery.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/osquery/nodes/{id}/revoke",
        summary: "Revoke an osquery node key",
        access: perm("osquery.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/osquery/enroll-secrets",
        summary: "Register a tenant osquery enrolment secret",
        access: perm("osquery.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/osquery/enroll-secrets",
        summary: "Revoke a tenant osquery enrolment secret by plaintext value",
        access: perm("osquery.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/osquery/enroll-secrets/{id}",
        summary: "Revoke a tenant osquery enrolment secret by hash ID",
        access: perm("osquery.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/osquery/saved-queries",
        summary: "List built-in and saved osquery queries",
        access: perm("osquery.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/osquery/saved-queries",
        summary: "Save a read-only osquery query",
        access: perm("osquery.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/osquery/saved-queries/{id}",
        summary: "Delete a saved osquery query",
        access: perm("osquery.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/osquery/queries",
        summary: "List live osquery queries",
        access: perm("osquery.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/osquery/queries",
        summary: "Queue a read-only live osquery query against nodes, computers or groups",
        access: perm("osquery.query"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/osquery/queries/{id}",
        summary: "Get one live osquery query with its results",
        access: perm("osquery.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/osquery/queries/{id}/cancel",
        summary: "Cancel a live osquery query",
        access: perm("osquery.query"),
    },
    // Ruleset governance (#211)
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/settings",
        summary: "Get tenant ruleset governance settings",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/governance/settings",
        summary: "Update tenant ruleset governance settings",
        access: perm("governance.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/governance/signals",
        summary: "Merge rule-hit, certificate and reputation risk signals",
        access: perm("governance.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/campaigns",
        summary: "List ruleset review campaigns",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/governance/campaigns",
        summary: "Start an on-demand ruleset review campaign",
        access: perm("governance.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/campaigns/{id}",
        summary: "Get a review campaign with its items and risk signals",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/governance/campaigns/{id}/decisions",
        summary: "Record an attest, renew, modify or retire decision",
        access: perm("governance.review"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/governance/campaigns/{id}/complete",
        summary: "Complete a campaign and sign its attestation record",
        access: perm("governance.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/campaigns/{id}/notifications",
        summary: "Campaign notification schedule and sent notifications",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/prompts",
        summary: "Review prompts and overdue banner for the caller",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/controls",
        summary: "ISM-1582, ISM-1676 and ISM-1647 control status",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/stale",
        summary: "Stale-rule report",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/governance/queue",
        summary: "Add stale items to the next campaign or propose retirement",
        access: perm("governance.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/rules",
        summary: "Per-rule ownership and review metadata",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/register",
        summary: "Exception register view and CSV/PDF export",
        access: perm("exception.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/attestations/{id}",
        summary: "Get or export a signed attestation record",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/governance/attestations/{id}/verify",
        summary: "Verify an attestation's signature and audit chaining",
        access: perm("governance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/governance/publish-check/{id}",
        summary: "Check a policy draft against the governance publish gates",
        access: perm("policy.publish"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/exceptions/{id}/accept-risk",
        summary: "Accept residual risk on a pending high-risk exception",
        access: perm("risk.accept"),
    },
    // Directory and identity integration (#204)
    RouteSpec {
        method: "GET",
        path: "/api/v1/identity/connections",
        summary: "List OIDC, SAML, LDAP and SCIM identity connections (secrets redacted)",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/identity/connections",
        summary: "Create an identity connection",
        access: perm_step_up("idp.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/identity/connections/{id}",
        summary: "Get one identity connection (secrets redacted)",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/identity/connections/{id}",
        summary: "Replace an identity connection's settings",
        access: perm_step_up("idp.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/identity/connections/{id}",
        summary: "Delete an identity connection",
        access: perm_step_up("idp.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/identity/connections/{id}/scim-token",
        summary: "Issue or rotate a SCIM bearer token (shown once)",
        access: perm_step_up("scim.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/identity/connections/{id}/directory-sync",
        summary: "Directory sync status and synced groups",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/identity/connections/{id}/directory-sync",
        summary: "Ingest an LDAP / Active Directory sync batch (full or delta)",
        access: perm_step_up("directory_connector.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/identity/connections/{id}/privileged-accounts",
        summary: "Privileged directory account findings (ISM-1647/1648 evidence)",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/identity/role-mappings",
        summary: "List ordered group-to-role mapping rules",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/identity/role-mappings",
        summary: "Replace ordered group-to-role mapping rules",
        access: perm_step_up("role_binding.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/identity/role-mappings/preview",
        summary: "Preview which roles a user or claim set would receive",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/identity/sso-policy",
        summary: "Get the tenant console SSO policy",
        access: perm("idp.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/identity/sso-policy",
        summary: "Update the tenant console SSO policy",
        access: perm_step_up("idp.manage"),
    },
    // Outbound syslog destinations (#198)
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/syslog",
        summary: "List syslog output destinations with queue and delivery status",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/syslog/{id}/test",
        summary: "Send a synthetic event to a syslog destination and report the transport result",
        access: perm("integration.manage"),
    },
    // SIEM export: checkpoint pull, bulk export jobs and destinations (#199)
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/pull/events",
        summary: "Pull execution events after an opaque checkpoint (limit <= 10000)",
        access: perm("event.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/pull/admin-audit",
        summary: "Pull admin audit records after an opaque checkpoint",
        access: perm("audit.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/pull/policy-changes",
        summary: "Pull policy and rule changes with typed diffs after an opaque checkpoint",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/destinations",
        summary: "List SIEM push destinations with sent, failed, latency and backlog metrics",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/exports",
        summary: "List bulk export jobs",
        access: perm("event.export"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/siem/exports",
        summary: "Queue a bulk CSV, NDJSON or XML export job",
        access: perm("event.export"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/exports/{id}",
        summary: "Get a bulk export job with its progress",
        access: perm("event.export"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/siem/exports/{id}/cancel",
        summary: "Cancel a queued or running bulk export job",
        access: perm("event.export"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/siem/exports/{id}/download-url",
        summary: "Issue a time-limited signed download link for a finished export",
        access: perm("event.export"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/siem/exports/{id}/download",
        summary: "Download a finished export with its signed token",
        access: perm("event.export"),
    },
    // Alert and response rules engine, alerts and incidents (#201)
    RouteSpec {
        method: "GET",
        path: "/api/v1/alerts",
        summary: "List alerts with status, severity, rule and host filters",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/alerts/evaluate",
        summary: "Evaluate canonical events against the tenant's alert rules",
        access: perm("alert_rule.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/alerts/threat-scores",
        summary: "List hosts with a decaying threat score",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/alerts/{id}",
        summary: "Get an alert with evidence and action log",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/alerts/{id}",
        summary: "Acknowledge, resolve, suppress or assign an alert",
        access: perm("alert.triage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/alerts/{id}/confirm-action",
        summary: "Confirm or decline an automated action awaiting confirmation",
        access: perm("alert.confirm_action"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/alert-rules",
        summary: "List alert rules",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/alert-rules",
        summary: "Create an alert rule",
        access: perm("alert_rule.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/alert-rules/export",
        summary: "Export alert rules as YAML",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/alert-rules/import",
        summary: "Import alert rules from YAML",
        access: perm("alert_rule.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/alert-rules/backtest",
        summary: "Back-test alert rules against historic events",
        access: perm("alert_rule.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/alert-rules/{id}",
        summary: "Get an alert rule",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/alert-rules/{id}",
        summary: "Replace an alert rule",
        access: perm("alert_rule.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/alert-rules/{id}",
        summary: "Delete an alert rule",
        access: perm("alert_rule.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/incidents",
        summary: "List incidents",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/incidents",
        summary: "Create an incident from alerts",
        access: perm("incident.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/incidents/{id}",
        summary: "Get an incident with notes and timeline",
        access: perm("alert.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/incidents/{id}",
        summary: "Update an incident's status or assignee, or add a note",
        access: perm("incident.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/incidents/{id}/alerts",
        summary: "Add alerts to an incident",
        access: perm("incident.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/incidents/{id}/export",
        summary: "Export an incident as JSON for incident reporting",
        access: perm("alert.view"),
    },
    // Live SSE event stream (#136)
    RouteSpec {
        method: "GET",
        path: "/api/v1/stream",
        summary: "Tenant-scoped Server-Sent Events live update stream",
        access: perm("tenant.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/compliance/evidence-packs",
        summary: "Generate a signed assessor evidence pack (background job, #216)",
        access: perm("compliance.export_evidence"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/compliance/evidence-packs",
        summary: "List stored assessor evidence packs with their hashes",
        access: perm("compliance.export_evidence"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/compliance/evidence-packs/{id}/download",
        summary: "Download an assessor evidence pack ZIP",
        access: perm("compliance.export_evidence"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/compliance/attestations",
        summary: "Record a manual attestation for a process control",
        access: perm("compliance.export_evidence"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/compliance/attestations",
        summary: "List manual attestations for process controls",
        access: perm("compliance.export_evidence"),
    },
    // API credentials, OAuth2 client credentials and introspection (#187)
    RouteSpec {
        method: "GET",
        path: "/.well-known/jwks.json",
        summary: "JSON Web Key Set for verifying OAuth access tokens",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/oauth/token",
        summary: "OAuth2 client-credentials grant returning an Ed25519 JWT access token",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/oauth/revoke",
        summary: "Revoke an OAuth access token by adding its jti to the revocation list",
        access: perm_step_up("api_client.manage_any"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/me",
        summary: "Introspect the caller: principal, permissions, tenants, expiry and rate tier",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/api-clients",
        summary: "List API clients (service accounts) with usage and expiry",
        access: perm("api_client.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/api-clients",
        summary: "Create an API client; the secret is shown once",
        access: perm_step_up("api_client.manage_own"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/api-clients/{id}",
        summary: "Get an API client",
        access: perm("api_client.view"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/api-clients/{id}",
        summary: "Delete an API client and its secrets",
        access: perm_step_up("api_client.manage_own"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/api-clients/{id}/actions/rotate",
        summary: "Issue a new API client secret with an overlap window for the old one",
        access: perm_step_up("api_client.manage_own"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/api-clients/{id}/actions/disable",
        summary: "Disable an API client without deleting it",
        access: perm("api_client.manage_own"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/api-clients/{id}/actions/enable",
        summary: "Re-enable a disabled API client",
        access: perm("api_client.manage_own"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/tokens",
        summary: "List the caller's personal access tokens",
        access: perm("api.use"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/tokens",
        summary: "Create a personal access token; the token is shown once",
        access: perm_step_up("api_client.manage_own"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/tokens/{id}",
        summary: "Revoke one of the caller's personal access tokens",
        access: perm("api.use"),
    },
    // Outbound webhooks and event subscriptions (#188)
    RouteSpec {
        method: "GET",
        path: "/api/v1/webhooks",
        summary: "List webhook subscriptions (secrets redacted)",
        access: perm("webhook.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/webhooks",
        summary: "Create a webhook subscription; returns the signing secret once",
        access: perm("webhook.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/webhooks/{id}",
        summary: "Get a webhook subscription (secrets redacted)",
        access: perm("webhook.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/webhooks/{id}",
        summary: "Replace a webhook subscription; omitted secrets are kept",
        access: perm("webhook.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/webhooks/{id}",
        summary: "Delete a webhook subscription",
        access: perm("webhook.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/webhooks/{id}/test",
        summary: "Send a signed ping event synchronously and return the attempt",
        access: perm("webhook.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/webhooks/{id}/deliveries",
        summary: "List a webhook's deliveries and attempt history (credentials redacted)",
        access: perm("webhook.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/webhooks/{id}/deliveries/{delivery_id}/replay",
        summary: "Queue a dead-lettered or finished delivery again",
        access: perm("webhook.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/webhooks/{id}/rotate-secret",
        summary: "Rotate the signing secret, keeping the old one valid for an overlap window",
        access: perm("webhook.manage"),
    },
    // JIT per-process elevation grants, auto-approval, and opt-in compatibility modes (#158)
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/grants",
        summary: "List per-process JIT elevation grants",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants",
        summary: "Create a per-process JIT elevation grant (request, proactive, bulk, or self-elevation)",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/grants/auto-approval",
        summary: "Get tenant threshold auto-approval policy and distinct approver evidence",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/elevation/grants/auto-approval",
        summary: "Update tenant threshold auto-approval policy",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/device-risk",
        summary: "Report device risk escalation to revoke active grants on high risk",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/grants/{id}",
        summary: "Get one per-process JIT elevation grant",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/{id}/approve",
        summary: "Approve a pending per-process JIT elevation grant",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/{id}/reject",
        summary: "Reject a pending per-process JIT elevation grant",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/{id}/arm",
        summary: "Arm a per-process JIT grant for hash-pinned arm-and-trigger mode",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/{id}/trigger",
        summary: "Trigger an armed grant when the hash-pinned target launches",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/{id}/start-now",
        summary: "Start a delayed-start approved grant immediately",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/grants/{id}/revoke",
        summary: "Revoke a per-process JIT elevation grant",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/session-admin",
        summary: "List opt-in session-wide temporary admin grants (e8_compliant=false)",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin",
        summary: "Request or activate an opt-in session-wide temporary admin grant",
        access: perm("jit_admin.approve"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/session-admin/policy",
        summary: "Get tenant opt-in session-admin and ephemeral-admin compatibility policies",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/elevation/session-admin/policy",
        summary: "Update tenant opt-in session-admin and ephemeral-admin compatibility policies",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/session-admin/ephemeral",
        summary: "List opt-in one-time ephemeral local admin account grants (e8_compliant=false)",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin/ephemeral",
        summary: "Provision an opt-in one-time ephemeral local admin account for a per-file target",
        access: perm("jit_admin.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin/ephemeral/{id}/revoke",
        summary: "Revoke an active one-time ephemeral local admin account grant",
        access: perm("jit_admin.approve"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/session-admin/{id}",
        summary: "Get one session-wide temporary admin grant",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin/{id}/approve",
        summary: "Approve a pending session-wide temporary admin grant",
        access: perm("jit_admin.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin/{id}/extend",
        summary: "Extend an active session-wide temporary admin grant within limits",
        access: perm("jit_admin.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin/{id}/end",
        summary: "End an active session-wide temporary admin grant early",
        access: perm("jit_admin.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/session-admin/{id}/revoke",
        summary: "Force-revoke a session-wide temporary admin grant",
        access: perm("jit_admin.approve"),
    },
    // Offline challenge/response elevation codes (#159)
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/challenge-responses",
        summary: "Generate an offline elevation challenge/response or proactive authorisation code",
        access: perm("elevation.challenge.generate"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/challenge-responses/reconcile",
        summary: "Reconcile offline elevation uses uploaded by reconnected devices",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/challenge-responses/grants",
        summary: "List reconciled offline elevation grants and issuance records",
        access: perm("elevation.view"),
    },
    // Privilege discovery, privilege monitoring, local-admin inventory & recommendations (#160)
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/config",
        summary: "Get tenant privilege discovery and monitoring configuration",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/privilege-discovery/config",
        summary: "Update privilege discovery window, targets, exclusions, and monitoring settings",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privilege-discovery/ingest",
        summary: "Ingest an endpoint privilege discovery batch (admin tokens, standard apps, UAC prompts)",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privilege-discovery/monitoring/ingest",
        summary: "Ingest endpoint privilege monitoring reports for minimum-rights analysis",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privilege-discovery/inventory/ingest",
        summary: "Ingest endpoint local-admin and privileged-group inventory snapshot and group changes",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/applications",
        summary: "List discovered applications requiring administrative rights",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/applications/{id}",
        summary: "Get application privilege discovery drill-down and minimum-rights analysis",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privilege-discovery/applications/{id}/hide",
        summary: "Suppress an application from privilege discovery views and recommendations",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privilege-discovery/applications/{id}/unhide",
        summary: "Restore a previously hidden application to privilege discovery views",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/endpoints",
        summary: "List endpoints with elevated launch metrics and local-admin counts",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/endpoints/{id}",
        summary: "Get endpoint privilege discovery and local-admin inventory drill-down",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/users",
        summary: "List users with elevated application activity and local-admin footprint",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/users/{id}",
        summary: "Get user privilege discovery and privileged-group membership drill-down",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/dashboard/new-apps",
        summary: "Dashboard of new applications first seen in period, split by admin-rights vs standard",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/inventory/admins",
        summary: "Local-admin counts per host and users who hold local-admin rights anywhere",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/inventory/backup",
        summary: "Export a pre-removal local-admin backup snapshot report",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/privilege-discovery/recommendations",
        summary: "Generate automatic draft elevation rule proposals with reasoning and impact",
        access: perm("recommendation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/privilege-discovery/recommendations/{id}/draft-rule",
        summary: "Create a draft elevation rule from a recommendation or application",
        access: perm("recommendation.apply"),
    },
    // Elevation audit trail, analytics and reports (#162)
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/events",
        summary: "List hash-chained elevation and privilege events",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/events/export",
        summary: "Export elevation events as CSV",
        access: perm("event.export"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/verify",
        summary: "Verify the tenant's elevation event hash chain",
        access: perm("audit.verify_chain"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/analytics",
        summary: "Elevation console analytics with child-inheritance filter",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/audit/draft-rules",
        summary: "Pre-fill draft elevation rules from selected events",
        access: perm("rule.manage_elevation"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/reports/privileged-access-summary",
        summary: "Weekly privileged access summary report",
        access: perm("report.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/reports/local-admin-inventory",
        summary: "Local admin inventory report",
        access: perm("report.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/reports/non-compliant-usage",
        summary: "Non-compliant (session admin) elevation usage report",
        access: perm("report.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/audit/reports/unused-rules",
        summary: "Unused elevation rules report (ISM-1582)",
        access: perm("report.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/evidence/e17",
        summary: "Restrict administrative privileges evidence dataset",
        access: perm("compliance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/elevation/audit/retention",
        summary: "Get elevation event retention, partitions and drop log",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/elevation/audit/retention",
        summary: "Set elevation event retention (minimum 365 days)",
        access: perm_step_up("event.retention_manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/elevation/audit/retention/run",
        summary: "Run the audited elevation event retention job",
        access: perm_step_up("event.retention_manage"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/elevation/audit/preserve-list",
        summary: "Replace the local admin preserve list",
        access: perm("elevation.manage_policy"),
    },
    // Multi-channel approvals (#144)
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/channels/config",
        summary: "Get the tenant's approval-channel configuration",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/approvals/channels/config",
        summary: "Replace the tenant's approval-channel configuration",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/channels/integrations",
        summary: "List team-chat and inbound approval integrations (secrets redacted)",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/integrations",
        summary: "Create an approval integration; returns the signing secret once",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/approvals/channels/integrations/{id}",
        summary: "Delete an approval integration and its chat account links",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/integrations/{id}/card",
        summary: "Render a team-chat approval card for a request",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/channels/decisions",
        summary: "List decisions made through approval channels",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/channels/offer/{id}",
        summary: "Get the caller's quick-decision offer for a request",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/email/{id}/links",
        summary: "Issue signed single-use email approval links for one approver",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/email/inspect",
        summary: "Read an email approval link for the confirmation page without changing state",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/email/redeem",
        summary: "Redeem an email approval link as the signed-in bound approver",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/chat/{id}/callback",
        summary: "HMAC-signed team-chat card callback (button press or account link)",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/chat/{id}/link/confirm",
        summary: "Confirm a team-chat account link code from a console session",
        access: RouteAccess::AuthenticatedSelf,
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/channels/mobile/queue",
        summary: "Mobile approval queue with quick-decision offers",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/mobile/{id}/decide",
        summary: "Quick decision from the mobile web app",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/approvals/channels/push/subscriptions",
        summary: "List the caller's web push subscriptions",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/push/subscriptions",
        summary: "Register a web push subscription",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/approvals/channels/push/subscriptions/{id}",
        summary: "Remove a web push subscription",
        access: perm("approval.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/approvals/channels/inbound/{id}",
        summary: "HMAC-signed inbound approval webhook with idempotency key",
        access: RouteAccess::Public,
    },
    // Self-service application catalogue (#145)
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/items",
        summary: "List self-service catalogue items and versions",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/items",
        summary: "Publish a self-service catalogue item version",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/items/{id}",
        summary: "Get every version of a self-service catalogue item",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/items/{id}/enabled",
        summary: "Enable or disable a self-service catalogue item",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/items/{id}/retire",
        summary: "Retire one version of a self-service catalogue item",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/items/{id}/seats",
        summary: "Seat report for a self-service catalogue item",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/items/{id}/seats/reclaim",
        summary: "Reclaim unused licence seats",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/items/{id}/licence-key",
        summary: "View an item's licence key (step-up MFA)",
        access: perm_step_up("catalogue.licence.view_key"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/settings",
        summary: "Get the catalogue taxonomy, blocklist mirror and category mappings",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/self-service/settings",
        summary: "Replace the catalogue taxonomy, blocklist mirror and category mappings",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/preview",
        summary: "Preview the catalogue as a given device and user",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/export",
        summary: "Export the self-service catalogue as JSON",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/import",
        summary: "Import self-service catalogue items from JSON",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/requests",
        summary: "List catalogue install requests",
        access: perm("catalogue.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/requests",
        summary: "Request an item, or an app not in the catalogue",
        access: perm("catalogue.install"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/requests/{id}/resolve",
        summary: "Approve or decline a catalogue install request",
        access: perm("catalogue.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/self-service/logs",
        summary: "Browse the catalogue install, uninstall and licence log",
        access: perm("catalogue.view_logs"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/browse",
        summary: "List the catalogue items visible to a device and user",
        access: perm("catalogue.install"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/alternatives",
        summary: "Approved catalogue alternatives for a block dialog",
        access: perm("catalogue.install"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/install",
        summary: "Broker a catalogue install: visibility, approval and seats",
        access: perm("catalogue.install"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/install/result",
        summary: "Report a catalogue install result",
        access: perm("catalogue.install"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/uninstall",
        summary: "Report a catalogue uninstall and release the seat",
        access: perm("catalogue.install"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/self-service/entitlements",
        summary: "Offline catalogue entitlements for a device",
        access: perm("catalogue.install"),
    },
    // ITSM ticketing integration via REST (#203)
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/itsm/connectors",
        summary: "List ITSM connector definitions",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/connectors",
        summary: "Create an ITSM connector from a JSON or YAML definition",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/itsm/connectors/{id}",
        summary: "Get an ITSM connector definition",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/integrations/itsm/connectors/{id}",
        summary: "Replace an ITSM connector definition",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/integrations/itsm/connectors/{id}",
        summary: "Delete an ITSM connector; ticket links are kept",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/itsm/examples",
        summary: "List the shipped example ITSM connector definitions",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/validate",
        summary: "Validate an ITSM connector definition without saving it",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/connectors/{id}/test",
        summary: "Dry-run an ITSM connector: render every request without sending",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/connectors/{id}/tickets",
        summary: "Create or update the ticket for a Palisade object (idempotent)",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/connectors/{id}/poll",
        summary: "Poll open tickets now and apply ticket-driven approval decisions",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/connectors/{id}/inbound",
        summary: "Receive an HMAC-signed ticket state callback from the ITSM",
        access: RouteAccess::Public,
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/itsm/links",
        summary: "List ticket links with their sync state and errors",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/itsm/settings",
        summary: "Get the tenant's ticket reference and post-request URL settings",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/integrations/itsm/settings",
        summary: "Replace the tenant's ticket reference and post-request URL settings",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/references/validate",
        summary: "Check a ticket reference against the ITSM for a change that may require one",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/itsm/post-request-url",
        summary: "Render the tray's post-request URL and record the request",
        access: perm("integration.view"),
    },
    // Developer device profiles & audited developer mode (#163)
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-mode/profiles",
        summary: "List tenant developer device profiles",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/dev-mode/profiles/{id}",
        summary: "Lint and upsert a tenant developer device profile",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-mode/status",
        summary: "List active, pending, and suspended developer mode sessions",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-mode/request",
        summary: "Request or activate a session-scoped developer mode window",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-mode/sessions/{id}/approve",
        summary: "Approve a pending developer mode session request",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-mode/sessions/{id}/renew",
        summary: "Renew an active developer mode session with fresh justification",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-mode/sessions/{id}/end",
        summary: "End a developer mode session and record final match count",
        access: perm("elevation.approve"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-mode/sessions/{id}/suspend",
        summary: "Suspend a developer mode session due to high device risk",
        access: perm("elevation.manage_policy"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-mode/history",
        summary: "List per-user and per-device developer mode session history",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-mode/top-binaries",
        summary: "List top binaries allowed by developer allowances for rule promotion",
        access: perm("elevation.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-mode/allow-events",
        summary: "Record an unsampled developer-allowance execution event",
        access: perm("elevation.manage_policy"),
    },
    // Internal code-signing CA and signing service (#166)
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/ca",
        summary: "Get code-signing CA hierarchy status, warnings, and renewal reminders",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/ca",
        summary: "Create a Palisade-managed code-signing CA hierarchy with encrypted offline root export",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/ca/import",
        summary: "Import an external code-signing CA chain or generate a PKCS#10 CSR",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/ca/csrs/{id}/complete",
        summary: "Complete a pending external-PKI CSR with a signed certificate",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/certs",
        summary: "List code-signing certificates and renewal reminders",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/certs",
        summary: "Issue a code-signing, policy-signing, catalog-signing, or TSA certificate",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/certs/{id}/renew",
        summary: "Re-key renew a signing certificate while preserving stable subject CN and O",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/certs/{id}/revoke",
        summary: "Revoke a signing certificate with optional revoked_after cutoff semantics",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/crl",
        summary: "Fetch the signed X.509v2 CRL and offline policy-bundle revocations",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/tsa/timestamp",
        summary: "Issue a verifiable RFC 3161-style signed timestamp token",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/jobs",
        summary: "List signing jobs",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/jobs",
        summary: "Submit a signing job (full artefact, digest-only, or catalog hash list)",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/jobs/{id}",
        summary: "Get details of a signing job",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/jobs/{id}/approve",
        summary: "Second-person approve a pending release-tier signing job",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/jobs/{id}/reject",
        summary: "Reject a pending release-tier signing job",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/artefacts/{id}",
        summary: "Look up signed artefacts in inventory by pre-sign or post-sign SHA-256 hash",
        access: perm("audit.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/signing/audit",
        summary: "Query the append-only hash-chained signing audit log and chain verification",
        access: perm("audit.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/signing/trust-rules/preview",
        summary: "Preview publisher+product Palisade and OS-native RSA-only trust rules",
        access: perm("policy.view"),
    },
    // CI build signing and auto-trust (#167)
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/oidc-providers",
        summary: "List CI OIDC workload identity providers",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/oidc-providers",
        summary: "Create or update a CI OIDC workload identity provider",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/ci-signing/oidc-providers/{id}",
        summary: "Delete a CI OIDC workload identity provider",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/claim-mappings",
        summary: "List CI OIDC claim mapping rules",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/claim-mappings",
        summary: "Create or update a CI OIDC claim mapping rule",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/ci-signing/claim-mappings/{id}",
        summary: "Delete a CI OIDC claim mapping rule",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/certs",
        summary: "List registered build-signing certificates",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/certs",
        summary: "Register or update a build-signing certificate",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/sources",
        summary: "List trusted_build_source policy objects",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/sources",
        summary: "Create or update a trusted_build_source policy object",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/ci-signing/sources/{id}",
        summary: "Delete a trusted_build_source policy object",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/submit",
        summary: "Submit a CI build signing job and provenance statement",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/verify",
        summary: "Verify artefact signature, revocation status, provenance, and ring trust",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/releases",
        summary: "List tracked CI signed releases",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/releases/promote",
        summary: "Promote a signed release to a deployment ring",
        access: perm("deploy.execute"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/ci-signing/releases/revoke",
        summary: "Issue an emergency deny-wins revocation for a build artefact or version",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/summary",
        summary: "Get the Build trust observability summary",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/ci-signing/alerts",
        summary: "List CI build-signing anomaly alerts",
        access: perm("policy.view"),
    },
    // Developer workstation exemptions, risk trade-off table, campaigns & E17 evidence (#172)
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions/risk-table",
        summary: "Get the machine-readable developer risk trade-off table",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions",
        summary: "List tenant developer workstation exceptions",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions",
        summary: "Create or auto-draft a developer workstation exception",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions/{id}",
        summary: "Get a single developer workstation exception",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/dev-exceptions/{id}",
        summary: "Update a draft or pending developer workstation exception",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/{id}/submit",
        summary: "Submit a draft developer exception for authority approval",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/{id}/approve",
        summary: "Approve a developer exception and accept residual risk (review_by <= 365 days)",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/{id}/retire",
        summary: "Permanently retire a developer workstation exception",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/expiry-sweep",
        summary: "Run pre-expiry (30/7/1-day) alerting and automatic expiry sweep",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions/alerts",
        summary: "List pre-expiry and expiry alerts and events for developer exceptions",
        access: perm("audit.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/unused-scan",
        summary: "Flag active developer exceptions with zero hits in N days (default 60) for retirement",
        access: perm("compliance.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions/campaigns",
        summary: "List annual ISM-1582 developer-exception review campaigns",
        access: perm("compliance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/campaigns",
        summary: "Create an annual ISM-1582 developer-exception review campaign with 90-day usage stats",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions/campaigns/{id}",
        summary: "Get one ISM-1582 developer-exception review campaign",
        access: perm("compliance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/campaigns/{id}/decide",
        summary: "Record an attest, renew, or retire decision on a campaign item",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/dev-exceptions/evidence/e17",
        summary: "Generate the E17 Developer workstations evidence pack section from live state",
        access: perm("compliance.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/dev-exceptions/evidence/e17",
        summary: "Generate the E17 Developer workstations evidence pack section from a supplied snapshot",
        access: perm("compliance.view"),
    },
    // REST resource coverage catalogue (#186)
    RouteSpec {
        method: "GET",
        path: "/api/v1/catalogue/coverage",
        summary: "Inspect the live REST API resource coverage matrix (JSON or Markdown)",
        access: perm("api.use"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/hashes/query",
        summary: "Batch lookup up to 1000 SHA-256 hashes across tenant allow and block lists",
        access: perm("file.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/hashes/batch",
        summary: "Batch add or remove SHA-256 hashes in tenant allow or block lists (confirm required on remove)",
        access: perm("rule.manage_hash"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/inventory/search",
        summary: "Search observed fleet file inventory by name, hash, path, or publisher",
        access: perm("file.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/certificates",
        summary: "List observed code-signing certificates in the acting tenant",
        access: perm("certificate.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/certificates/{id}",
        summary: "Update trust state for an observed code-signing certificate",
        access: perm("certificate.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/publishers",
        summary: "List observed software publishers in the acting tenant",
        access: perm("rule.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/publishers/{id}",
        summary: "Update trust state for an observed software publisher",
        access: perm("rule.manage_publisher"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/categories",
        summary: "List policy and rule categories in the acting tenant",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/categories",
        summary: "Create a policy and rule category",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/categories/{id}",
        summary: "Update a policy and rule category",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/categories/{id}",
        summary: "Delete a policy and rule category (requires Prefer: confirm or ?confirm=true)",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/scheduled-tasks",
        summary: "List scheduled operational tasks for the acting tenant",
        access: perm("deploy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/scheduled-tasks",
        summary: "Create a scheduled operational task",
        access: perm("deploy.execute"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/scheduled-tasks/{id}/actions/abort",
        summary: "Abort a scheduled operational task",
        access: perm("deploy.pause_resume"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/scheduled-tasks/{id}/actions/run-now",
        summary: "Trigger immediate execution of a scheduled operational task",
        access: perm("deploy.execute"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/settings/{section}",
        summary: "Read a typed server settings section (smtp, auth, password_policy, retention, proxy)",
        access: perm("instance.settings_view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/settings/{section}",
        summary: "Update a typed server settings section (smtp, auth, password_policy, retention, proxy)",
        access: perm("instance.settings_manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/imports",
        summary: "Run a multi-format policy or hash import (dry_run, merge, or replace) with fidelity report",
        access: perm("policy.import"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/imports/{id}",
        summary: "Retrieve a recorded import job and its conversion fidelity report",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/exports/bundles",
        summary: "Export a signed tenant and policy bundle",
        access: perm("policy.export"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/scim/v2/Users",
        summary: "List tenant user accounts as a SCIM 2.0 ListResponse",
        access: perm("user.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/scim/v2/Groups",
        summary: "List tenant RBAC groups as a SCIM 2.0 ListResponse",
        access: perm("user.view"),
    },
    // Policy static linting, summaries & audited overrides (#191)
    RouteSpec {
        method: "POST",
        path: "/api/v1/lint",
        summary: "Run static analysis and Essential Eight compliance linting on a policy bundle or stored policy",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/policies/{id}/lint-summary",
        summary: "Get the latest stored static lint summary and revision history for a policy",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/lint-override",
        summary: "Record an audited override acknowledging lint errors on a policy",
        access: perm("policy.approve_change"),
    },
    // Policy tests & simulation against an event corpus (#192)
    RouteSpec {
        method: "POST",
        path: "/api/v1/simulations",
        summary: "Run a policy simulation against an event corpus with optional impact thresholds",
        access: perm("policy.edit_draft"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/simulations/{id}",
        summary: "Get policy simulation progress, result, and rollout-gate verification (7-day retention)",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/policies/{id}/actions/test",
        summary: "Synchronously test a single event against a policy and return decision + full rule trace",
        access: perm("policy.view"),
    },
    // GitOps pull-mode sources, sync, drift, break-glass & push webhooks (#193)
    RouteSpec {
        method: "GET",
        path: "/api/v1/gitops-sources",
        summary: "List GitOps pull-mode repository sources",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/gitops-sources",
        summary: "Create a GitOps pull-mode repository source",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/gitops-sources/{id}",
        summary: "Get one GitOps pull-mode repository source",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "PATCH",
        path: "/api/v1/gitops-sources/{id}",
        summary: "Update a GitOps pull-mode repository source",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "DELETE",
        path: "/api/v1/gitops-sources/{id}",
        summary: "Delete a GitOps pull-mode repository source",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/gitops-sources/{id}/sync",
        summary: "Run an immediate pull-mode GitOps reconciliation sync",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/gitops-sources/{id}/drift",
        summary: "Detect drift against Git HEAD and export a canonical YAML patch",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/gitops-sources/{id}/break-glass",
        summary: "Perform an audited break-glass edit on a Git-managed object",
        access: perm("policy.approve_change"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/gitops-sources/{id}/suggested-patches",
        summary: "List and export queued console-approved rules as YAML patches",
        access: perm("policy.view"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/gitops-sources/{id}/hooks",
        summary: "Inbound HMAC-verified Git push webhook triggering pull-mode sync",
        access: RouteAccess::Public,
    },
    // OTLP / OpenTelemetry export integration (#200)
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/otlp/config",
        summary: "Read the tenant OTLP/OpenTelemetry exporter configuration (secret references only)",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "PUT",
        path: "/api/v1/integrations/otlp/config",
        summary: "Update and validate the tenant OTLP/OpenTelemetry exporter configuration",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/otlp/test",
        summary: "Send a synthetic OTLP log probe to the configured collector",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "POST",
        path: "/api/v1/integrations/otlp/flush",
        summary: "Flush queued OTLP logs, metrics snapshots, and trace spans for the tenant",
        access: perm("integration.manage"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/otlp/metrics",
        summary: "Inspect the current tenant server OTLP metrics snapshot",
        access: perm("integration.view"),
    },
    RouteSpec {
        method: "GET",
        path: "/api/v1/integrations/otlp/status",
        summary: "Inspect tenant OTLP exporter queue depth, counters, and last error",
        access: perm("integration.view"),
    },
];

/// Builds the complete M3 management plane [`Router`].
pub fn router(state: MgmtState) -> Router {
    Router::new()
        // Public
        .route("/.well-known/security.txt", get(security_txt))
        .route("/api/v1/about", get(about))
        .route("/api/v1/openapi.json", get(openapi_json))
        .route("/api/v1/auth/login", post(auth_login))
        // Auth / MFA / Sessions
        .route("/api/v1/auth/logout", post(auth_logout))
        .route("/api/v1/auth/logout-all", post(auth_logout_all))
        .route("/api/v1/auth/step-up", post(auth_step_up))
        .route("/api/v1/auth/password", post(auth_change_password))
        .route("/api/v1/auth/sessions", get(auth_list_sessions))
        .route("/api/v1/auth/sessions/{id}", delete(auth_revoke_session))
        .route("/api/v1/auth/mfa/enrol", post(auth_mfa_enrol))
        .route("/api/v1/auth/mfa/verify", post(auth_mfa_verify))
        .route("/api/v1/users", get(users_list).post(users_create))
        .route(
            "/api/v1/users/{id}",
            patch(users_patch).delete(users_delete),
        )
        .route(
            "/api/v1/users/{id}/reset-password",
            post(users_reset_password),
        )
        .route("/api/v1/users/{id}/mfa/reset", post(users_reset_mfa))
        // RBAC
        .route("/api/v1/rbac/permissions", get(rbac_permissions))
        .route(
            "/api/v1/rbac/roles",
            get(rbac_list_roles).post(rbac_create_role),
        )
        .route(
            "/api/v1/rbac/roles/{id}",
            put(rbac_update_role).delete(rbac_delete_role),
        )
        .route(
            "/api/v1/rbac/bindings",
            get(rbac_list_bindings).post(rbac_grant_binding),
        )
        .route("/api/v1/rbac/bindings/{id}", delete(rbac_revoke_binding))
        .route("/api/v1/rbac/explain", get(rbac_explain))
        // Audit
        .route("/api/v1/audit", get(audit_list))
        .route("/api/v1/audit/verify", get(audit_verify))
        // Tenants
        .route("/api/v1/tenants", get(tenants_list).post(tenants_create))
        .route(
            "/api/v1/tenants/{id}",
            get(tenants_get).patch(tenants_patch).delete(tenants_delete),
        )
        .route("/api/v1/tenants/{id}/suspend", post(tenants_suspend))
        .route("/api/v1/tenants/{id}/resume", post(tenants_resume))
        .route(
            "/api/v1/tenants/{id}/clone-from-template",
            post(tenants_clone_from_template),
        )
        .route(
            "/api/v1/tenants/{id}/support-access",
            put(tenants_set_support_access),
        )
        // Groups & Assignment Rules & Computers
        .route("/api/v1/groups", get(groups_list).post(groups_create))
        .route("/api/v1/groups/batch", post(groups_batch_create))
        .route(
            "/api/v1/groups/{group}",
            get(groups_get).patch(groups_patch).delete(groups_delete),
        )
        .route(
            "/api/v1/assignment-rules",
            get(assignment_rules_list).put(assignment_rules_replace),
        )
        .route(
            "/api/v1/assignment-rules/preview",
            post(assignment_rules_preview),
        )
        .route(
            "/api/v1/computers/{id}/effective-policy",
            get(computer_effective_policy),
        )
        // Policies & Rule Groups
        .route("/api/v1/policies", get(policies_list).post(policies_create))
        .route(
            "/api/v1/policies/{id}",
            get(policies_get).delete(policies_delete),
        )
        .route("/api/v1/policies/{id}/restore", post(policies_restore))
        .route(
            "/api/v1/policies/{id}/lock",
            post(policies_lock).delete(policies_unlock),
        )
        .route("/api/v1/policies/{id}/draft", put(policies_save_draft))
        .route(
            "/api/v1/policies/{id}/draft/submit",
            post(policies_submit_draft),
        )
        .route(
            "/api/v1/policies/{id}/draft/review",
            post(policies_review_draft),
        )
        .route("/api/v1/policies/{id}/publish", post(policies_publish))
        .route("/api/v1/policies/{id}/revisions", get(policies_revisions))
        .route("/api/v1/policies/{id}/diff", get(policies_diff))
        .route("/api/v1/policies/{id}/rollback", post(policies_rollback))
        .route(
            "/api/v1/rule-groups",
            get(rule_groups_list).post(rule_groups_create),
        )
        .route(
            "/api/v1/rule-groups/{id}",
            put(rule_groups_update).delete(rule_groups_delete),
        )
        // Deployments & Emergency Lockdown
        .route("/api/v1/deployments/queue", get(deploy_queue))
        .route("/api/v1/deployments", get(deploy_list).post(deploy_start))
        .route("/api/v1/deployments/{id}", get(deploy_get))
        .route("/api/v1/deployments/{id}/evaluate", post(deploy_evaluate))
        .route("/api/v1/deployments/{id}/pause", post(deploy_pause))
        .route("/api/v1/deployments/{id}/resume", post(deploy_resume))
        .route("/api/v1/deployments/{id}/abort", post(deploy_abort))
        .route("/api/v1/deployments/{id}/advance", post(deploy_advance))
        .route(
            "/api/v1/emergency-lockdown",
            get(lockdown_status).post(lockdown_activate),
        )
        .route("/api/v1/emergency-lockdown/restore", post(lockdown_restore))
        // Jobs, Events Search, Saved Searches, Privacy & Server Health
        .route("/api/v1/jobs", get(jobs_list).post(jobs_create))
        .route("/api/v1/jobs/{id}", get(jobs_get).delete(jobs_cancel))
        .route("/api/v1/events/search", post(events_search))
        .route(
            "/api/v1/saved-searches",
            get(saved_searches_list).post(saved_searches_create),
        )
        .route("/api/v1/saved-searches/{id}", delete(saved_searches_delete))
        .route("/api/v1/privacy/export", post(privacy_export))
        .route("/api/v1/privacy/delete", post(privacy_delete))
        .route(
            "/api/v1/privacy/legal-holds",
            get(legal_holds_list).post(legal_holds_create),
        )
        .route(
            "/api/v1/privacy/legal-holds/{id}",
            delete(legal_holds_release),
        )
        .route("/api/v1/health/server", get(server_health))
        .route("/api/v1/health/server/{id}/mute", post(server_health_mute))
        .route("/api/v1/stream", get(crate::console::sse_stream))
        .merge(super::approvals::routes())
        .merge(super::m2_controls::routes())
        .merge(super::osquery::routes())
        .merge(super::fleet::routes::router())
        .merge(crate::governance::routes::routes())
        .merge(super::identity::routes::routes())
        .merge(super::syslog_output::routes())
        .merge(crate::siem_export::routes::routes())
        .merge(crate::compliance::routes::routes())
        .merge(crate::api_auth::routes::routes())
        .merge(crate::webhooks::routes::routes())
        .merge(crate::alerting::routes::routes())
        .merge(crate::elevation_jit::routes::routes())
        .merge(crate::elevation_cr::routes::routes())
        .merge(crate::privilege_discovery::routes::routes())
        .merge(crate::elevation_audit::routes::routes())
        .merge(crate::approval_channels::routes::routes())
        .merge(crate::self_service::routes::routes())
        .merge(crate::itsm::routes::routes())
        .merge(crate::dev_mode::routes::routes())
        .merge(crate::signing_ca::routes::routes())
        .merge(crate::ci_signing::routes::routes())
        .merge(crate::dev_exceptions::routes::routes())
        .merge(crate::api_catalogue::routes::routes())
        .merge(crate::policy_lint::routes::routes())
        .merge(crate::policy_sim::routes::routes())
        .merge(crate::gitops::routes::routes())
        .merge(crate::otlp_export::routes::routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::api_auth::routes::credential_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            resolve_client_ip_middleware,
        ))
        // Outside everything that reads state, credentials included.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::mgmt::persist::layer,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

// ============================================================================
// Unified Request Authentication, CSRF, Tenant Resolution & Authorization
// ============================================================================

/// Internal request header written by [`resolve_client_ip_middleware`] after
/// stripping any client-supplied value. Handlers read the authenticated client
/// IP from here instead of trusting `X-Forwarded-For` directly.
const RESOLVED_CLIENT_IP_HEADER: HeaderName =
    HeaderName::from_static("x-palisade-internal-client-ip");

/// Optional header quoted by hosting instance operators when accessing a tenant
/// whose support-access dial requires a support PIN (#128).
const SUPPORT_PIN_HEADER: HeaderName = HeaderName::from_static("x-palisade-support-pin");

pub(crate) async fn resolve_client_ip_middleware(
    State(state): State<MgmtState>,
    mut req: AxumRequest,
    next: Next,
) -> Response {
    // Never trust a caller-injected copy of the internal resolved-IP header.
    req.headers_mut().remove(&RESOLVED_CLIENT_IP_HEADER);

    let peer_ip: IpAddr = req
        .extensions()
        .get::<crate::http::Peer>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |p| p.0.ip());

    let peer_is_trusted_proxy = state
        .trusted_proxies
        .iter()
        .any(|cidr| ip_in_cidr(peer_ip, cidr));

    let resolved_ip = if peer_is_trusted_proxy {
        // Flatten all X-Forwarded-For header values in order before walking
        // right-to-left so a client-supplied leading header cannot shadow the
        // hop appended by a trusted proxy in a second header.
        let parsed: Vec<IpAddr> = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|raw| raw.split(','))
            .filter_map(|part| part.trim().parse::<IpAddr>().ok())
            .collect();
        // Walk right-to-left and pick the first hop outside trusted proxies.
        parsed
            .iter()
            .rev()
            .find(|ip| {
                !state
                    .trusted_proxies
                    .iter()
                    .any(|cidr| ip_in_cidr(**ip, cidr))
            })
            .or_else(|| parsed.first())
            .copied()
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    if let Ok(val) = HeaderValue::from_str(&resolved_ip.to_string()) {
        req.headers_mut().insert(RESOLVED_CLIENT_IP_HEADER, val);
    }

    next.run(req).await
}

pub(crate) fn client_ip_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(&RESOLVED_CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1")
        .to_owned()
}

pub(crate) fn next_id_or_500(state: &MgmtState) -> Result<Uuid7, Box<Response>> {
    state.try_next_id().map_err(|msg| {
        Box::new(problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            msg,
        ))
    })
}

pub(crate) fn request_id_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(&crate::http::REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("mgmt")
        .to_owned()
}

pub(crate) fn user_agent_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

pub(crate) fn problem_resp(
    status: StatusCode,
    slug: &'static str,
    title: &'static str,
    detail: impl Into<String>,
) -> Response {
    Problem {
        status,
        slug,
        title,
        detail: detail.into(),
        extensions: Map::new(),
    }
    .into_response()
}

pub(crate) fn forbidden_missing_perm(perm: &'static str) -> Response {
    Problem {
        status: StatusCode::FORBIDDEN,
        slug: "forbidden",
        title: "Forbidden",
        detail: format!("missing required permission '{perm}'"),
        extensions: Map::new(),
    }
    .with_extension("missing_permission", json!(perm))
    .into_response()
}

pub(crate) fn parse_query_map(raw: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(q) = raw {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            map.insert(k.into_owned(), v.into_owned());
        }
    }
    map
}

pub(crate) fn decode_json_body<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, Box<Response>> {
    serde_json::from_slice(bytes).map_err(|e| {
        Box::new(problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!("invalid JSON body: {e}"),
        ))
    })
}

pub(crate) struct AuthContext {
    pub(crate) principal: Principal,
    /// What the principal holds across the whole acting tenant (see
    /// [`tenant_wide_permissions`]).
    tenant_wide: PermSet,
    header_pinned: bool,
    pub(crate) client_ip: String,
    pub(crate) now_secs: i64,
    pub(crate) is_write: bool,
}

#[allow(clippy::too_many_arguments)]
fn enforce_tenant_policies(
    state: &MgmtState,
    headers: &HeaderMap,
    tenant: &Tenant,
    client_ip: &str,
    is_write: bool,
    allow_suspended_write: bool,
    is_instance_operator: bool,
    now_secs: i64,
) -> Result<(), Box<Response>> {
    if !check_ip_access(&tenant.settings, client_ip) {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "ip-restricted",
            "Forbidden",
            "source IP is not permitted by tenant network policy",
        )));
    }
    if tenant.status == TenantStatus::Suspended && is_write && !allow_suspended_write {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "tenant-suspended",
            "Forbidden",
            "tenant is suspended and read-only",
        )));
    }
    if tenant.status == TenantStatus::Deleting && is_write && !allow_suspended_write {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "tenant-deleted",
            "Forbidden",
            "tenant is being deleted and is read-only",
        )));
    }
    if is_instance_operator {
        match evaluate_support_access(&tenant.settings, is_write, now_secs) {
            SupportAccessVerdict::Allowed => {
                if tenant.settings.support_pin_hash.is_some() {
                    let supplied = headers
                        .get(&SUPPORT_PIN_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .unwrap_or("");
                    if supplied.is_empty()
                        || !state.tenants.verify_support_pin(&tenant.id, supplied)
                    {
                        return Err(Box::new(problem_resp(
                            StatusCode::FORBIDDEN,
                            "support-pin-required",
                            "Support PIN required",
                            "a valid X-Palisade-Support-Pin header is required for support access to this tenant",
                        )));
                    }
                }
            }
            SupportAccessVerdict::NotFound => {
                return Err(Box::new(problem_resp(
                    StatusCode::NOT_FOUND,
                    "not-found",
                    "Not found",
                    "resource not found",
                )));
            }
            SupportAccessVerdict::ReadOnlyDenied => {
                return Err(Box::new(problem_resp(
                    StatusCode::FORBIDDEN,
                    "support-access-read-only",
                    "Forbidden",
                    "tenant support access is read-only",
                )));
            }
        }
    }
    Ok(())
}

/// The permissions `principal` holds across the whole acting tenant, leaving
/// out bindings restricted to specific groups, policies or rule groups.
/// `principal.permissions` includes those, so it answers "may this principal
/// do this anywhere", never "may they do it everywhere".
pub(crate) fn tenant_wide_permissions(
    state: &MgmtState,
    principal: &Principal,
    now_secs: i64,
) -> PermSet {
    if principal.on_behalf_of_tenant.is_some() || principal.token_id.is_some() {
        // Already tenant-wide: these principals skip per-object checks.
        return principal.permissions;
    }
    state.rbac.effective_tenant_permissions(
        &principal.id,
        &principal.acting_tenant,
        &state.tenants.ancestors_of(&principal.acting_tenant),
        now_secs,
    )
}

pub(crate) fn authenticate_request_context(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
) -> Result<AuthContext, Box<Response>> {
    let now_secs = state.now_secs();
    let client_ip = client_ip_from_headers(headers);
    let user_agent = user_agent_from_headers(headers);

    // Rate limit per IP & route class.
    if let Err(retry) = state
        .rate_limiter
        .check_and_record(&client_ip, "mgmt_api", 600, now_secs)
    {
        let mut res = problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "rate-limited",
            "Too many requests",
            format!("rate limit exceeded; retry after {retry}s"),
        );
        if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return Err(Box::new(res));
    }

    // 1. Resolve principal from Authorization: Bearer OR __Host-palisade_session cookie.
    let mut principal = resolve_principal(state, headers, &client_ip, &user_agent, now_secs)?;

    // 2. Enforce CSRF double-submit on cookie-authenticated mutations.
    let is_write = matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if principal.is_cookie_auth && is_write {
        let csrf_cookie = extract_cookie_from_headers(headers, CSRF_COOKIE_NAME);
        let csrf_header = headers.get(CSRF_HEADER_NAME).and_then(|v| v.to_str().ok());
        // Look up active session for constant-time hash verification.
        let raw_sess = extract_cookie_from_headers(headers, SESSION_COOKIE_NAME).unwrap_or("");
        let home_settings = state
            .tenants
            .get(&principal.home_tenant)
            .map(|t| t.settings)
            .unwrap_or_default();
        let (_, sess) = state
            .auth
            .authenticate_session(
                raw_sess,
                &client_ip,
                &user_agent,
                home_settings.session_bind_ip,
                false,
                home_settings.idle_timeout_mins * 60,
                now_secs,
            )
            .map_err(|_| {
                Box::new(problem_resp(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Unauthenticated",
                    "session is no longer valid",
                ))
            })?;
        if state
            .auth
            .verify_csrf(&sess, csrf_cookie, csrf_header)
            .is_err()
        {
            return Err(Box::new(problem_resp(
                StatusCode::FORBIDDEN,
                "csrf-invalid",
                "Forbidden",
                "missing or invalid double-submit CSRF token",
            )));
        }
    }

    // 3. Resolve requested tenant header (`Palisade-Tenant` or `X-Palisade-Tenant`)
    //    and validate impersonation if switching into a child tenant (#128, #185).
    let header_a = headers
        .get("palisade-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let header_b = headers
        .get("x-palisade-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let (Some(a), Some(b)) = (header_a, header_b)
        && a != b
    {
        return Err(Box::new(problem_resp(
            StatusCode::BAD_REQUEST,
            "tenant-mismatch",
            "Bad request",
            "Palisade-Tenant and X-Palisade-Tenant headers disagree",
        )));
    }
    let mut header_pinned = false;
    if let Some(requested_raw) = header_a.or(header_b) {
        header_pinned = true;
        let Some(target) = state.tenants.get(requested_raw) else {
            return Err(Box::new(problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "requested tenant not found",
            )));
        };
        if target.id != principal.home_tenant {
            let ancestors = state.tenants.ancestors_of(&target.id);
            // Impersonation and token principals skip per-object checks, so
            // bindings restricted to single objects never count for them.
            let direct_wide = state.rbac.effective_tenant_permissions(
                &principal.id,
                &target.id,
                &ancestors,
                now_secs,
            );
            let direct_perms = if principal.token_id.is_some() {
                direct_wide
            } else {
                state
                    .rbac
                    .effective_permissions(&principal.id, &target.id, &ancestors, now_secs)
            };
            let home_wide = tenant_wide_permissions(state, &principal, now_secs);
            let can_impersonate = state
                .tenants
                .is_descendant(&principal.home_tenant, &target.id)
                && home_wide.contains("tenant.impersonate");
            if can_impersonate {
                principal.on_behalf_of_tenant = Some(target.id.clone());
                principal.acting_tenant = target.id.clone();
                principal.permissions = home_wide.union(direct_wide);
            } else if !direct_perms.to_names().is_empty() {
                principal.acting_tenant = target.id.clone();
                principal.permissions = direct_perms;
            } else {
                return Err(Box::new(forbidden_missing_perm("tenant.impersonate")));
            }
        }
    }

    Ok(AuthContext {
        tenant_wide: tenant_wide_permissions(state, &principal, now_secs),
        principal,
        header_pinned,
        client_ip,
        now_secs,
        is_write,
    })
}

/// Resolves `raw_target` (UUID or slug) to a canonical [`Tenant`], authorizes
/// `ctx.principal` for `perm` on that tenant across session, bearer-token, and
/// impersonation principals, and enforces the target tenant's network (CIDR),
/// suspension, and support-access policies.
fn authorize_target_tenant(
    state: &MgmtState,
    headers: &HeaderMap,
    ctx: &AuthContext,
    raw_target: &str,
    perm: &'static str,
    is_write: bool,
    allow_suspended_write: bool,
) -> Result<(Tenant, bool /* used_impersonation */), Box<Response>> {
    let Some(target) = state.tenants.get(raw_target) else {
        if !ctx.principal.permissions.contains(perm) {
            return Err(Box::new(forbidden_missing_perm(perm)));
        }
        return Err(Box::new(problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "tenant not found",
        )));
    };

    let target_ancestors = state.tenants.ancestors_of(&target.id);
    let is_same = target.id == ctx.principal.acting_tenant;
    let is_descendant = state
        .tenants
        .is_descendant(&ctx.principal.acting_tenant, &target.id);
    let res_ref = ResourceRef {
        tenant_id: target.id.clone(),
        ..ResourceRef::default()
    };
    let direct_authz = state.rbac.authorize(
        &ctx.principal.id,
        perm,
        &res_ref,
        &target_ancestors,
        ctx.now_secs,
    );

    let mut used_impersonation = ctx.principal.on_behalf_of_tenant.is_some();

    if ctx.principal.on_behalf_of_tenant.is_some() {
        // Impersonation sessions are strictly confined to the impersonated
        // acting tenant and its descendants.
        if !(is_same || is_descendant) {
            return Err(Box::new(problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "tenant not found",
            )));
        }
        if !ctx.principal.permissions.contains(perm) {
            return Err(Box::new(forbidden_missing_perm(perm)));
        }
    } else if ctx.principal.token_id.is_some() {
        // Bearer API tokens are scoped to their acting tenant, its descendants
        // when holding `tenant.impersonate` (or an explicit RBAC binding), or an
        // explicit RBAC binding when no tenant header pinned the scope.
        if is_same {
            if !ctx.principal.permissions.contains(perm) {
                return Err(Box::new(forbidden_missing_perm(perm)));
            }
        } else if is_descendant {
            let can_descend_impersonate = ctx.principal.permissions.contains("tenant.impersonate");
            match direct_authz {
                AuthzDecision::Allowed { .. } => {}
                AuthzDecision::DeniedMissingPermission { permission } => {
                    if can_descend_impersonate && ctx.principal.permissions.contains(perm) {
                        used_impersonation = true;
                    } else {
                        return Err(Box::new(forbidden_missing_perm(permission)));
                    }
                }
                AuthzDecision::DeniedOutOfScope => {
                    if can_descend_impersonate {
                        if ctx.principal.permissions.contains(perm) {
                            used_impersonation = true;
                        } else {
                            return Err(Box::new(forbidden_missing_perm(perm)));
                        }
                    } else {
                        return Err(Box::new(problem_resp(
                            StatusCode::NOT_FOUND,
                            "not-found",
                            "Not found",
                            "tenant not found",
                        )));
                    }
                }
            }
        } else {
            if ctx.header_pinned {
                return Err(Box::new(problem_resp(
                    StatusCode::NOT_FOUND,
                    "not-found",
                    "Not found",
                    "tenant not found",
                )));
            }
            match direct_authz {
                AuthzDecision::Allowed { .. } => {}
                AuthzDecision::DeniedMissingPermission { permission } => {
                    return Err(Box::new(forbidden_missing_perm(permission)));
                }
                AuthzDecision::DeniedOutOfScope => {
                    return Err(Box::new(problem_resp(
                        StatusCode::NOT_FOUND,
                        "not-found",
                        "Not found",
                        "tenant not found",
                    )));
                }
            }
        }
    } else {
        // Normal session principal: enforce RBAC scope on `target.id`, plus
        // header-pinning containment and ancestor->descendant impersonation.
        if ctx.header_pinned && !(is_same || is_descendant) {
            return Err(Box::new(problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "tenant not found",
            )));
        }
        match direct_authz {
            AuthzDecision::Allowed { .. } => {}
            AuthzDecision::DeniedMissingPermission { permission } => {
                return Err(Box::new(forbidden_missing_perm(permission)));
            }
            AuthzDecision::DeniedOutOfScope => {
                if is_descendant && ctx.tenant_wide.contains("tenant.impersonate") {
                    if ctx.tenant_wide.contains(perm) {
                        used_impersonation = true;
                    } else {
                        return Err(Box::new(forbidden_missing_perm(perm)));
                    }
                } else {
                    return Err(Box::new(problem_resp(
                        StatusCode::NOT_FOUND,
                        "not-found",
                        "Not found",
                        "tenant not found",
                    )));
                }
            }
        }
    }

    // Apply the TARGET tenant's network (CIDR), suspension, and support-access rules.
    enforce_tenant_policies(
        state,
        headers,
        &target,
        &ctx.client_ip,
        is_write,
        allow_suspended_write,
        ctx.principal.is_instance_operator,
        ctx.now_secs,
    )?;

    Ok((target, used_impersonation))
}

fn effective_step_up_window_secs(state: &MgmtState, tenant_id: &str) -> i64 {
    let bundle = state.api_catalogue.get_settings_bundle(tenant_id);
    if bundle.updated_at.contains_key("auth") {
        i64::from(bundle.auth.step_up_window_secs)
    } else {
        DEFAULT_STEP_UP_WINDOW_SECS
    }
}

async fn authorize_tenant_request(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
    raw_target: &str,
    allow_suspended_write: bool,
) -> Result<(Principal, Tenant), Box<Response>> {
    let mut ctx = authenticate_request_context(state, headers, method)?;
    let (perm, step_up) = match access {
        RouteAccess::Permission { perm, step_up } => (perm, step_up),
        RouteAccess::Public | RouteAccess::AuthenticatedSelf => {
            return Err(Box::new(problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Internal server error",
                "tenant route missing explicit permission",
            )));
        }
    };

    let (target, used_impersonation) = authorize_target_tenant(
        state,
        headers,
        &ctx,
        raw_target,
        perm,
        ctx.is_write,
        allow_suspended_write,
    )?;

    if step_up
        && ctx.principal.is_cookie_auth
        && !ctx.principal.has_recent_step_up(
            ctx.now_secs,
            effective_step_up_window_secs(state, &target.id),
        )
    {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "step-up-required",
            "Step-up authentication required",
            "this sensitive action requires recent re-authentication via /api/v1/auth/step-up",
        )));
    }

    // Attribute subsequent audit records to the target tenant.
    ctx.principal.acting_tenant = target.id.clone();
    if used_impersonation && target.id != ctx.principal.home_tenant {
        ctx.principal.on_behalf_of_tenant = Some(target.id.clone());
    }

    Ok((ctx.principal, target))
}

/// Checks whether `principal` holds `perm` for the concrete `resource`
/// (enforcing object-scoped `group_ids` / `policy_ids` / `rule_group_ids`
/// bindings for session principals).
pub(crate) fn principal_can_on_resource(
    state: &MgmtState,
    principal: &Principal,
    perm: &'static str,
    resource: &ResourceRef,
    now_secs: i64,
) -> bool {
    if !principal.permissions.contains(perm) {
        return false;
    }
    if principal.on_behalf_of_tenant.is_some() || principal.token_id.is_some() {
        return true;
    }
    let ancestors = state.tenants.ancestors_of(&resource.tenant_id);
    matches!(
        state
            .rbac
            .authorize(&principal.id, perm, resource, &ancestors, now_secs),
        AuthzDecision::Allowed { .. }
    )
}

async fn authorize_request_inner(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
    resource: Option<&ResourceRef>,
    allow_object_scoped_listing: bool,
) -> Result<Principal, Box<Response>> {
    let ctx = authenticate_request_context(state, headers, method)?;
    let mut principal = ctx.principal;

    // 4. Tenant CIDR allowlist/blocklist & support-access dial (#128, #229).
    if let Some(tenant) = state.tenants.get(&principal.acting_tenant) {
        enforce_tenant_policies(
            state,
            headers,
            &tenant,
            &ctx.client_ip,
            ctx.is_write,
            false,
            principal.is_instance_operator,
            ctx.now_secs,
        )?;
    }

    // 5. Enforce route permission, object-scope bindings, & optional step-up auth_time.
    match access {
        RouteAccess::Public | RouteAccess::AuthenticatedSelf => Ok(principal),
        RouteAccess::Permission { perm, step_up } => {
            if !principal.permissions.contains(perm) {
                return Err(Box::new(forbidden_missing_perm(perm)));
            }
            if principal.on_behalf_of_tenant.is_none() && principal.token_id.is_none() {
                if let Some(res_ref) = resource {
                    let ancestors = state.tenants.ancestors_of(&res_ref.tenant_id);
                    match state.rbac.authorize(
                        &principal.id,
                        perm,
                        res_ref,
                        &ancestors,
                        ctx.now_secs,
                    ) {
                        AuthzDecision::Allowed { .. } => {}
                        AuthzDecision::DeniedMissingPermission { permission } => {
                            return Err(Box::new(forbidden_missing_perm(permission)));
                        }
                        AuthzDecision::DeniedOutOfScope => {
                            return Err(Box::new(problem_resp(
                                StatusCode::NOT_FOUND,
                                "not-found",
                                "Not found",
                                "resource not found",
                            )));
                        }
                    }
                } else if !allow_object_scoped_listing {
                    // Tenant-wide route: verify a non-object-scoped binding grants `perm`.
                    let tenant_ref = ResourceRef {
                        tenant_id: principal.acting_tenant.clone(),
                        ..ResourceRef::default()
                    };
                    let ancestors = state.tenants.ancestors_of(&tenant_ref.tenant_id);
                    match state.rbac.authorize(
                        &principal.id,
                        perm,
                        &tenant_ref,
                        &ancestors,
                        ctx.now_secs,
                    ) {
                        AuthzDecision::Allowed { .. } => {}
                        AuthzDecision::DeniedMissingPermission { permission } => {
                            return Err(Box::new(forbidden_missing_perm(permission)));
                        }
                        AuthzDecision::DeniedOutOfScope => {
                            return Err(Box::new(forbidden_missing_perm(perm)));
                        }
                    }
                    // The handler works on the whole tenant, so its further
                    // checks (grant ceilings, secondary permissions) must not
                    // count bindings restricted to single objects.
                    principal.permissions = ctx.tenant_wide;
                }
            }
            if step_up
                && principal.is_cookie_auth
                && !principal.has_recent_step_up(
                    ctx.now_secs,
                    effective_step_up_window_secs(state, &principal.acting_tenant),
                )
            {
                return Err(Box::new(problem_resp(
                    StatusCode::FORBIDDEN,
                    "step-up-required",
                    "Step-up authentication required",
                    "this sensitive action requires recent re-authentication via /api/v1/auth/step-up",
                )));
            }
            Ok(principal)
        }
    }
}

pub(crate) async fn authorize_request(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
    resource: Option<&ResourceRef>,
) -> Result<Principal, Box<Response>> {
    authorize_request_inner(state, headers, method, access, resource, false).await
}

/// Authorizes a collection listing endpoint whose results will be filtered
/// per-object via [`principal_can_on_resource`], allowing principals that hold
/// object-scoped bindings (`group_ids`, `policy_ids`, `rule_group_ids`) to
/// list only the objects inside their scope.
async fn authorize_list_request(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
) -> Result<Principal, Box<Response>> {
    authorize_request_inner(state, headers, method, access, None, true).await
}

/// Authorizes an object-scoped endpoint where the target object's ID is in the
/// URL path (`group_id`, `policy_id`, or `rule_group_id`).
pub(crate) async fn authorize_object_request(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
    build_resource: impl FnOnce(&str) -> ResourceRef,
) -> Result<Principal, Box<Response>> {
    let ctx = authenticate_request_context(state, headers, method)?;
    let res_ref = build_resource(&ctx.principal.acting_tenant);
    authorize_request_inner(state, headers, method, access, Some(&res_ref), false).await
}

pub(crate) fn resolve_principal(
    state: &MgmtState,
    headers: &HeaderMap,
    client_ip: &str,
    user_agent: &str,
    now_secs: i64,
) -> Result<Principal, Box<Response>> {
    // API clients, PATs and OAuth access tokens (#187).
    if let Some(resolved) =
        crate::api_auth::routes::principal_for(state, headers, client_ip, user_agent, now_secs)
    {
        return resolved;
    }

    // Prefer Authorization: Bearer <token> for API calls.
    if let Some(auth_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let now_ts = state.clock.now();
        let verified = state
            .api_tokens
            .verify_authorization_header(auth_hdr, None, now_ts)
            .map_err(|_| {
                let mut res = problem_resp(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Unauthenticated",
                    "invalid or expired bearer token",
                );
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer realm=\"palisade\""),
                );
                Box::new(res)
            })?;
        let tenant_id = verified.tenant.0.to_string();
        let ancestors = state.tenants.ancestors_of(&tenant_id);
        // Token principals skip per-object checks, so bindings restricted to
        // single objects do not count (as for personal access tokens).
        let mut perms =
            state
                .rbac
                .effective_tenant_permissions(&verified.id, &tenant_id, &ancestors, now_secs);
        for scope in &verified.scopes {
            if scope == "*" || scope == "admin:all" {
                if let Some(sa) = state.rbac.get_role("Super Admin") {
                    perms = perms.union(sa.perm_set());
                }
            } else {
                perms.insert(scope);
            }
        }
        return Ok(Principal {
            id: verified.id.clone(),
            username: verified.created_by.clone(),
            display_name: verified.created_by,
            home_tenant: tenant_id.clone(),
            acting_tenant: tenant_id,
            on_behalf_of_tenant: None,
            auth_method: AuthMethod::Token,
            actor_kind: ActorKind::ApiClient,
            channel: AuditChannel::Api,
            session_id: None,
            token_id: Some(verified.id),
            auth_time_secs: now_secs,
            is_cookie_auth: false,
            is_instance_operator: false,
            permissions: perms,
            source_ip: client_ip.to_owned(),
            user_agent: user_agent.to_owned(),
        });
    }

    // Fall back to __Host-palisade_session cookie.
    if let Some(raw_token) = extract_cookie_from_headers(headers, SESSION_COOKIE_NAME) {
        // Resolve the session's home tenant first so we apply its configured
        // idle timeout and IP binding policy atomically during authentication.
        let home_settings = state
            .auth
            .session_tenant_for_token(raw_token)
            .and_then(|tid| state.tenants.get(&tid))
            .map(|t| t.settings)
            .unwrap_or_default();
        let idle_secs = home_settings.idle_timeout_mins * 60;
        let (user, sess) = state
            .auth
            .authenticate_session(
                raw_token,
                client_ip,
                user_agent,
                home_settings.session_bind_ip,
                false,
                idle_secs,
                now_secs,
            )
            .map_err(|e| {
                Box::new(problem_resp(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "Unauthenticated",
                    e.to_string(),
                ))
            })?;
        let ancestors = state.tenants.ancestors_of(&user.tenant_id);
        let perms =
            state
                .rbac
                .effective_permissions(&user.id, &user.tenant_id, &ancestors, now_secs);
        return Ok(Principal {
            id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            home_tenant: user.tenant_id.clone(),
            acting_tenant: user.tenant_id.clone(),
            on_behalf_of_tenant: None,
            auth_method: sess.auth_method,
            actor_kind: if user.is_instance_operator {
                ActorKind::InstanceOperator
            } else {
                ActorKind::User
            },
            channel: AuditChannel::Console,
            session_id: Some(sess.id),
            token_id: None,
            auth_time_secs: sess.auth_time_secs,
            is_cookie_auth: true,
            is_instance_operator: user.is_instance_operator,
            permissions: perms,
            source_ip: client_ip.to_owned(),
            user_agent: user_agent.to_owned(),
        });
    }

    let mut res = problem_resp(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Unauthenticated",
        "authentication required via session cookie or Bearer token",
    );
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"palisade\""),
    );
    Err(Box::new(res))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit_action_required(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    category: AuditCategory,
    outcome: AuditOutcome,
    severity: AuditSeverity,
    target_type: &str,
    target_id: &str,
    target_display: &str,
    before: Option<Value>,
    after: Option<Value>,
    reason: Option<String>,
    ticket_ref: Option<String>,
) -> Result<(), Box<Response>> {
    let tenant_uuid = principal
        .acting_tenant
        .parse::<Uuid7>()
        .unwrap_or(state.root_tenant_id);
    let obo = principal
        .on_behalf_of_tenant
        .as_deref()
        .and_then(|s| s.parse::<Uuid7>().ok());
    state
        .record_audit(NewAuditRecord {
            tenant_id: tenant_uuid,
            on_behalf_of_tenant: obo,
            actor_id: principal.id.clone(),
            actor_kind: principal.actor_kind,
            actor_display: principal.display_name.clone(),
            auth_method: principal.auth_method,
            session_id: principal
                .session_id
                .clone()
                .or_else(|| principal.token_id.clone()),
            source_ip: principal.source_ip.clone(),
            user_agent: principal.user_agent.clone(),
            channel: principal.channel,
            action: action.to_owned(),
            category,
            outcome,
            severity,
            target_type: target_type.to_owned(),
            target_id: target_id.to_owned(),
            target_display: target_display.to_owned(),
            before,
            after,
            reason,
            ticket_ref,
            request_id: request_id_from_headers(headers),
            correlation_id: None,
        })
        .await
        .map(|_| ())
        .map_err(|e| {
            Box::new(problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit-persistence-failed",
                "Audit persistence failed",
                format!("failed to persist admin audit record: {e}"),
            ))
        })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit_action(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    category: AuditCategory,
    outcome: AuditOutcome,
    severity: AuditSeverity,
    target_type: &str,
    target_id: &str,
    target_display: &str,
    before: Option<Value>,
    after: Option<Value>,
    reason: Option<String>,
    ticket_ref: Option<String>,
) {
    let _ = audit_action_required(
        state,
        principal,
        headers,
        action,
        category,
        outcome,
        severity,
        target_type,
        target_id,
        target_display,
        before,
        after,
        reason,
        ticket_ref,
    )
    .await;
}

// ============================================================================
// Public Endpoints: security.txt, /api/v1/about, /api/v1/openapi.json
// ============================================================================

async fn security_txt() -> Response {
    let body = "\
Contact: https://github.com/jusso-dev/palisade/security/advisories/new\n\
Expires: 2028-01-01T00:00:00.000Z\n\
Preferred-Languages: en\n\
Policy: https://github.com/jusso-dev/palisade/blob/main/SECURITY.md\n";
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response()
}

/// Response for `GET /api/v1/about` (#185).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AboutResponse {
    /// Server crate version.
    pub server_version: String,
    /// REST API major version.
    pub api_version: String,
    /// Embedded database schema migration version.
    pub schema_version: i64,
    /// Enabled management features.
    pub features: Vec<String>,
}

async fn about() -> Response {
    let schema_version = crate::db::migrator()
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0);
    axum::Json(AboutResponse {
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
        api_version: "v1".to_owned(),
        schema_version,
        features: vec![
            "auth.argon2id".to_owned(),
            "auth.totp".to_owned(),
            "rbac.granular".to_owned(),
            "audit.hash_chain".to_owned(),
            "pql".to_owned(),
            "policy.lifecycle".to_owned(),
            "deploy.staged_rings".to_owned(),
            "privacy.legal_hold".to_owned(),
        ],
    })
    .into_response()
}

fn openapi_success_status(spec: &RouteSpec) -> (&'static str, &'static str) {
    match (spec.method, spec.path) {
        (
            "POST",
            "/api/v1/jobs"
            | "/api/v1/compliance/evidence-packs"
            | "/api/v1/webhooks/{id}/deliveries/{delivery_id}/replay"
            | "/api/v1/siem/exports",
        ) => ("202", "Accepted"),
        ("POST", "/api/v1/groups/batch") => ("207", "Multi-Status"),
        (
            "POST",
            "/api/v1/auth/mfa/enrol"
            | "/api/v1/users"
            | "/api/v1/rbac/roles"
            | "/api/v1/rbac/bindings"
            | "/api/v1/tenants"
            | "/api/v1/tenants/{id}/clone-from-template"
            | "/api/v1/groups"
            | "/api/v1/policies"
            | "/api/v1/policies/{id}/publish"
            | "/api/v1/policies/{id}/rollback"
            | "/api/v1/rule-groups"
            | "/api/v1/deployments"
            | "/api/v1/emergency-lockdown"
            | "/api/v1/saved-searches"
            | "/api/v1/privacy/legal-holds"
            | "/api/v1/identity/connections"
            | "/api/v1/identity/connections/{id}/scim-token"
            | "/api/v1/compliance/attestations"
            | "/api/v1/api-clients"
            | "/api/v1/tokens"
            | "/api/v1/webhooks"
            | "/api/v1/approvals/channels/integrations"
            | "/api/v1/approvals/channels/email/{id}/links"
            | "/api/v1/approvals/channels/push/subscriptions"
            | "/api/v1/self-service/items"
            | "/api/v1/self-service/requests"
            | "/api/v1/integrations/itsm/connectors"
            | "/api/v1/ci-signing/oidc-providers"
            | "/api/v1/ci-signing/claim-mappings"
            | "/api/v1/ci-signing/certs"
            | "/api/v1/ci-signing/sources"
            | "/api/v1/ci-signing/submit"
            | "/api/v1/ci-signing/releases/revoke"
            | "/api/v1/categories"
            | "/api/v1/scheduled-tasks"
            | "/api/v1/imports",
        ) => ("201", "Created"),
        (
            "DELETE",
            "/api/v1/users/{id}"
            | "/api/v1/rbac/roles/{id}"
            | "/api/v1/rbac/bindings/{id}"
            | "/api/v1/groups/{group}"
            | "/api/v1/policies/{id}/lock"
            | "/api/v1/rule-groups/{id}"
            | "/api/v1/saved-searches/{id}"
            | "/api/v1/identity/connections/{id}"
            | "/api/v1/api-clients/{id}"
            | "/api/v1/tokens/{id}"
            | "/api/v1/webhooks/{id}"
            | "/api/v1/approvals/channels/integrations/{id}"
            | "/api/v1/approvals/channels/push/subscriptions/{id}"
            | "/api/v1/integrations/itsm/connectors/{id}"
            | "/api/v1/ci-signing/oidc-providers/{id}"
            | "/api/v1/ci-signing/claim-mappings/{id}"
            | "/api/v1/ci-signing/sources/{id}"
            | "/api/v1/categories/{id}",
        ) => ("204", "No Content"),
        _ => ("200", "Success"),
    }
}

fn openapi_path_parameters(path: &str) -> Vec<Value> {
    let mut params = Vec::new();
    for segment in path.split('/') {
        if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
            && !name.is_empty()
        {
            params.push(json!({
                "name": name,
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }));
        }
    }
    params
}

/// Permissions a handler checks on top of the route's
/// `x-palisade-permission` (always required) or depending on the request
/// body (described in prose), so clients provisioned from the spec are not
/// surprised by a 403.
fn openapi_additional_permissions(
    method: &str,
    path: &str,
) -> Option<(&'static [&'static str], &'static str)> {
    const CONN_KIND: &str = "Also requires scim.manage for SCIM connections and directory_connector.manage for LDAP connections.";
    match (method, path) {
        ("PUT", "/api/v1/identity/role-mappings") => Some((
            &["idp.manage"],
            "Also requires idp.manage. Mapped roles must not exceed the caller's permissions or scope.",
        )),
        (
            "POST" | "PUT" | "DELETE",
            "/api/v1/identity/connections" | "/api/v1/identity/connections/{id}",
        ) => Some((&[], CONN_KIND)),
        _ => None,
    }
}

/// Generates the OpenAPI 3.1.0 JSON document covering every route in
/// [`ROUTE_SPECS`] and key DTO schemas via `schemars`.
#[must_use]
pub fn generate_openapi_spec() -> Value {
    let mut paths = Map::new();
    for spec in ROUTE_SPECS {
        let entry = paths
            .entry(spec.path.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(methods) = entry {
            let mut op = Map::new();
            op.insert(
                "operationId".to_owned(),
                json!(crate::api_catalogue::inventory::operation_id_for(
                    spec.method,
                    spec.path
                )),
            );
            op.insert("summary".to_owned(), json!(spec.summary));
            let path_params = openapi_path_parameters(spec.path);
            if !path_params.is_empty() {
                op.insert("parameters".to_owned(), Value::Array(path_params));
            }
            match spec.access {
                RouteAccess::Public => {
                    op.insert("security".to_owned(), json!([]));
                }
                RouteAccess::AuthenticatedSelf => {
                    op.insert(
                        "security".to_owned(),
                        json!([{ "bearerAuth": [] }, { "sessionCookie": [] }]),
                    );
                }
                RouteAccess::Permission { perm, step_up } => {
                    op.insert(
                        "security".to_owned(),
                        json!([{ "bearerAuth": [] }, { "sessionCookie": [] }]),
                    );
                    op.insert("x-palisade-permission".to_owned(), json!(perm));
                    if step_up {
                        op.insert("x-palisade-step-up".to_owned(), json!(true));
                    }
                    if let Some((extra, note)) =
                        openapi_additional_permissions(spec.method, spec.path)
                    {
                        op.insert("x-palisade-additional-permissions".to_owned(), json!(extra));
                        op.insert("description".to_owned(), json!(note));
                    }
                }
            }
            let (ok_code, ok_desc) = openapi_success_status(spec);
            let mut responses = Map::new();
            responses.insert(ok_code.to_owned(), json!({ "description": ok_desc }));
            responses.insert(
                "400".to_owned(),
                json!({ "description": "RFC 9457 Problem Details" }),
            );
            responses.insert(
                "401".to_owned(),
                json!({ "description": "Unauthenticated" }),
            );
            responses.insert(
                "403".to_owned(),
                json!({ "description": "Forbidden (names missing_permission)" }),
            );
            op.insert("responses".to_owned(), Value::Object(responses));
            methods.insert(spec.method.to_ascii_lowercase(), Value::Object(op));
        }
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Palisade Management API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Palisade central management REST API (#185)."
        },
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer"
                },
                "sessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": SESSION_COOKIE_NAME
                }
            },
            "schemas": {
                "AboutResponse": schemars::schema_for!(AboutResponse).as_value(),
                "AuditEntry": schemars::schema_for!(super::audit::AuditEntry).as_value(),
                "Tenant": schemars::schema_for!(super::tenants::Tenant).as_value(),
                "ComputerGroup": schemars::schema_for!(super::groups::ComputerGroup).as_value(),
                "ManagedPolicy": schemars::schema_for!(super::policy_lifecycle::ManagedPolicy).as_value(),
                "PolicyDiff": schemars::schema_for!(super::policy_lifecycle::PolicyDiff).as_value(),
                "PolicyDeployment": schemars::schema_for!(super::deploy::PolicyDeployment).as_value(),
                "ServerHealthSnapshot": schemars::schema_for!(super::api::ServerHealthSnapshot).as_value(),
            }
        },
        "x-palisade-permissions": PERMISSION_CATALOGUE.len(),
        "x-palisade-sensitive-fields": ["command_line", "user_name", "email", "secret"]
    })
}

async fn openapi_json() -> Response {
    axum::Json(generate_openapi_spec()).into_response()
}

// ============================================================================
// Auth, MFA, Sessions & Users Handlers (#130, #229)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    tenant_id: Option<String>,
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
}

async fn auth_login(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let req: LoginRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let client_ip = client_ip_from_headers(&headers);
    let user_agent = user_agent_from_headers(&headers);
    if let Err(retry_after_secs) =
        state
            .rate_limiter
            .check_and_record(&client_ip, "auth_login", 60, now_secs)
    {
        return locked_out_response(retry_after_secs);
    }
    let tenant_key = req
        .tenant_id
        .as_deref()
        .unwrap_or(&state.root_tenant_id.to_string())
        .to_owned();
    let tenant = match state.tenants.get(&tenant_key) {
        Some(t) => t,
        None => {
            return problem_resp(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Authentication failed",
                "invalid credentials",
            );
        }
    };
    if !check_ip_access(&tenant.settings, &client_ip) {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "ip-restricted",
            "Forbidden",
            "source IP is blocked by tenant policy",
        );
    }

    let idle_secs = tenant.settings.idle_timeout_mins * 60;
    let abs_secs = tenant.settings.absolute_timeout_mins * 60;
    let sess_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };

    match state
        .auth
        .login_with_policy_async(
            tenant.id.clone(),
            req.username.clone(),
            req.password,
            req.totp_code,
            client_ip.clone(),
            user_agent.clone(),
            tenant.settings.sso_only,
            tenant.settings.mfa_required,
            idle_secs,
            abs_secs,
            sess_id,
            now_secs,
        )
        .await
    {
        Ok((user, issued)) => {
            let tenant_uuid = tenant.id.parse::<Uuid7>().unwrap_or(state.root_tenant_id);
            let _ = state
                .record_audit(NewAuditRecord {
                    tenant_id: tenant_uuid,
                    on_behalf_of_tenant: None,
                    actor_id: user.id.clone(),
                    actor_kind: ActorKind::User,
                    actor_display: user.display_name.clone(),
                    auth_method: if issued.summary.auth_method == "password+totp" {
                        AuthMethod::PasswordTotp
                    } else {
                        AuthMethod::Password
                    },
                    session_id: Some(issued.summary.id.clone()),
                    source_ip: client_ip,
                    user_agent,
                    channel: AuditChannel::Console,
                    action: "admin.login.success".to_owned(),
                    category: AuditCategory::Auth,
                    outcome: AuditOutcome::Success,
                    severity: if user.is_break_glass {
                        AuditSeverity::Critical
                    } else {
                        AuditSeverity::Info
                    },
                    target_type: "session".to_owned(),
                    target_id: issued.summary.id.clone(),
                    target_display: user.username.clone(),
                    before: None,
                    after: None,
                    reason: None,
                    ticket_ref: None,
                    request_id: request_id_from_headers(&headers),
                    correlation_id: None,
                })
                .await;

            let mut res = (
                StatusCode::OK,
                axum::Json(json!({
                    "session": issued.summary,
                    "csrf_token": issued.raw_csrf_token,
                })),
            )
                .into_response();
            if let Ok(v) =
                HeaderValue::from_str(&format_session_cookie(&issued.raw_session_token, abs_secs))
            {
                res.headers_mut().append(header::SET_COOKIE, v);
            }
            if let Ok(v) =
                HeaderValue::from_str(&format_csrf_cookie(&issued.raw_csrf_token, abs_secs))
            {
                res.headers_mut().append(header::SET_COOKIE, v);
            }
            res
        }
        Err(AuthError::LockedOut { retry_after_secs }) => locked_out_response(retry_after_secs),
        Err(AuthError::MfaRequired) => problem_resp(
            StatusCode::UNAUTHORIZED,
            "mfa-required",
            "MFA required",
            "a TOTP or recovery code is required to complete sign-in",
        ),
        Err(AuthError::MfaEnrollmentRequired) => problem_resp(
            StatusCode::FORBIDDEN,
            "mfa-enrollment-required",
            "MFA enrolment required",
            "this tenant requires MFA; enrol a verified TOTP factor before signing in",
        ),
        Err(AuthError::SsoOnly) => problem_resp(
            StatusCode::FORBIDDEN,
            "sso-only",
            "SSO required",
            "local login is disabled for this tenant",
        ),
        Err(e) => {
            // The lockout bounds how often this is reached.
            if e == AuthError::InvalidCredentials {
                let username: String = req.username.chars().take(256).collect();
                let _ = state
                    .record_audit(NewAuditRecord {
                        tenant_id: tenant.id.parse::<Uuid7>().unwrap_or(state.root_tenant_id),
                        on_behalf_of_tenant: None,
                        actor_id: "unknown".to_owned(),
                        actor_kind: ActorKind::User,
                        actor_display: username.clone(),
                        auth_method: AuthMethod::Password,
                        session_id: None,
                        source_ip: client_ip,
                        user_agent,
                        channel: AuditChannel::Console,
                        action: "admin.login.failure".to_owned(),
                        category: AuditCategory::Auth,
                        outcome: AuditOutcome::Failed,
                        severity: AuditSeverity::Warning,
                        target_type: "session".to_owned(),
                        target_id: String::new(),
                        target_display: username,
                        before: None,
                        after: None,
                        reason: None,
                        ticket_ref: None,
                        request_id: request_id_from_headers(&headers),
                        correlation_id: None,
                    })
                    .await;
            }
            problem_resp(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Authentication failed",
                "invalid credentials",
            )
        }
    }
}

fn locked_out_response(retry_after_secs: i64) -> Response {
    let mut res = problem_resp(
        StatusCode::TOO_MANY_REQUESTS,
        "rate-limited",
        "Account temporarily locked",
        "too many failed login attempts",
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, v);
    }
    res
}

async fn auth_logout(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Some(sid) = &principal.session_id {
        state.auth.revoke_session(sid, state.now_secs());
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "admin.logout",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "session",
        principal.session_id.as_deref().unwrap_or(""),
        &principal.username,
        None,
        None,
        None,
        None,
    )
    .await;
    let mut res = axum::Json(json!({ "logged_out": true })).into_response();
    if let Ok(v) = HeaderValue::from_str(&clear_cookie(SESSION_COOKIE_NAME)) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&clear_cookie(CSRF_COOKIE_NAME)) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

async fn auth_logout_all(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let count = state
        .auth
        .revoke_all_user_sessions(&principal.id, state.now_secs());
    audit_action(
        &state,
        &principal,
        &headers,
        "admin.session.revoked_all",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "user",
        &principal.id,
        &principal.username,
        None,
        Some(json!({ "revoked_count": count })),
        None,
        None,
    )
    .await;
    axum::Json(json!({ "revoked_count": count })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepUpRequest {
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
}

async fn auth_step_up(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: StepUpRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    if let Err(retry_after_secs) =
        state
            .rate_limiter
            .check_and_record(&principal.source_ip, "auth_step_up", 30, now_secs)
    {
        return locked_out_response(retry_after_secs);
    }
    let Some(sid) = &principal.session_id else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "Bad request",
            "step-up applies to interactive console sessions",
        );
    };
    match state
        .auth
        .step_up_session_async(sid.clone(), req.password, req.totp_code, now_secs)
        .await
    {
        Ok(()) => axum::Json(json!({ "stepped_up": true, "auth_time": now_secs })).into_response(),
        Err(AuthError::LockedOut { retry_after_secs }) => locked_out_response(retry_after_secs),
        Err(e) => problem_resp(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Step-up failed",
            e.to_string(),
        ),
    }
}

/// Resolves the effective password policy for `tenant_id`. If the tenant has
/// explicitly saved `/api/v1/settings/password_policy`, every configured rule
/// is enforced; otherwise the default NIST SP 800-63B baseline applies.
pub(crate) fn effective_password_requirements(
    state: &MgmtState,
    tenant_id: &str,
) -> PasswordRequirements {
    let bundle = state.api_catalogue.get_settings_bundle(tenant_id);
    if bundle.updated_at.contains_key("password_policy") {
        let p = &bundle.password_policy;
        PasswordRequirements {
            min_length: usize::try_from(p.min_length).unwrap_or(14),
            require_uppercase: p.require_uppercase,
            require_lowercase: p.require_lowercase,
            require_digit: p.require_digit,
            require_symbol: p.require_symbol,
            history_depth: usize::try_from(p.history_depth).unwrap_or(5),
        }
    } else {
        PasswordRequirements::default()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

async fn auth_change_password(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if principal.token_id.is_some() || principal.actor_kind != ActorKind::User {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "passwords must be changed from an interactive console session",
        );
    }
    let req: ChangePasswordRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    if let Err(retry_after_secs) = state.rate_limiter.check_and_record(
        &principal.source_ip,
        "auth_change_password",
        10,
        now_secs,
    ) {
        return locked_out_response(retry_after_secs);
    }
    let reqs = effective_password_requirements(&state, &principal.home_tenant);
    match state
        .auth
        .change_password_async(
            principal.id.clone(),
            req.current_password,
            req.new_password,
            reqs,
            principal.session_id.clone(),
            principal.source_ip.clone(),
            now_secs,
        )
        .await
    {
        Ok(revoked_other_sessions) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "auth.password.changed",
                AuditCategory::Auth,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "user",
                &principal.id,
                &principal.username,
                None,
                Some(json!({ "revoked_other_sessions": revoked_other_sessions })),
                None,
                None,
            )
            .await;
            axum::Json(json!({
                "changed": true,
                "revoked_other_sessions": revoked_other_sessions,
            }))
            .into_response()
        }
        Err(AuthError::LockedOut { retry_after_secs }) => locked_out_response(retry_after_secs),
        Err(AuthError::InvalidCredentials) => problem_resp(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Unauthenticated",
            "current password is incorrect",
        ),
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
    }
}

async fn auth_list_sessions(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let sessions = state.auth.list_user_sessions(&principal.id);
    axum::Json(json!({ "items": sessions })).into_response()
}

async fn auth_revoke_session(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let ctx = match authenticate_request_context(&state, &headers, &Method::DELETE) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some((owner_user_id, owner_tenant_id)) = state.auth.session_owner(&id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "active session not found",
        );
    };
    let principal = if owner_user_id == ctx.principal.id {
        if let Some(tenant) = state.tenants.get(&ctx.principal.acting_tenant)
            && let Err(r) = enforce_tenant_policies(
                &state,
                &headers,
                &tenant,
                &ctx.client_ip,
                true,
                false,
                ctx.principal.is_instance_operator,
                ctx.now_secs,
            )
        {
            return *r;
        }
        ctx.principal
    } else {
        // Revoking another user's session requires `session.revoke_any` authorized
        // on the session owner's tenant (preventing cross-tenant session revocation).
        if let Err(r) = authorize_target_tenant(
            &state,
            &headers,
            &ctx,
            &owner_tenant_id,
            "session.revoke_any",
            true,
            false,
        ) {
            return *r;
        }
        let mut p = ctx.principal;
        p.acting_tenant = owner_tenant_id;
        p
    };
    let revoked = state.auth.revoke_session(&id, state.now_secs());
    if !revoked {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "active session not found",
        );
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "admin.session.revoked",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "session",
        &id,
        &owner_user_id,
        None,
        None,
        None,
        None,
    )
    .await;
    axum::Json(json!({ "revoked": true, "session_id": id })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaEnrolRequest {
    #[serde(default = "default_mfa_label")]
    label: String,
    #[serde(default)]
    algorithm: TotpAlgorithm,
}

fn default_mfa_label() -> String {
    "Authenticator".to_owned()
}

async fn auth_mfa_enrol(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: MfaEnrolRequest = if body.is_empty() {
        MfaEnrolRequest {
            label: default_mfa_label(),
            algorithm: TotpAlgorithm::Sha1,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    match state.auth.enrol_totp(
        state.next_id(),
        &principal.id,
        "Palisade",
        req.label,
        req.algorithm,
    ) {
        Ok(resp) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "auth.mfa.enrolled",
                AuditCategory::Auth,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "mfa_factor",
                &resp.factor_id,
                &principal.username,
                None,
                None,
                None,
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(resp)).into_response()
        }
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "MFA error",
            e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaVerifyRequest {
    factor_id: String,
    code: String,
}

async fn auth_mfa_verify(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: MfaVerifyRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_u64 = u64::try_from(state.now_secs().max(0)).unwrap_or(0);
    match state
        .auth
        .verify_totp_enrolment(&principal.id, &req.factor_id, &req.code, now_u64)
    {
        Ok(()) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "auth.mfa.verified",
                AuditCategory::Auth,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "mfa_factor",
                &req.factor_id,
                &principal.username,
                None,
                Some(json!({ "verified": true })),
                None,
                None,
            )
            .await;
            axum::Json(json!({ "verified": true, "factor_id": req.factor_id })).into_response()
        }
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "MFA verification failed",
            e.to_string(),
        ),
    }
}

async fn users_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("user.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let items = state.auth.list_users(&principal.acting_tenant);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUserRequest {
    username: String,
    email: String,
    display_name: String,
    password: String,
}

async fn users_create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::POST, perm("user.invite"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let req: CreateUserRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let user_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let reqs = effective_password_requirements(&state, &principal.acting_tenant);
    // Break-glass and instance-operator flags cannot be provisioned via the
    // ordinary user-invite endpoint (break-glass accounts are CLI-bootstrapped).
    match state
        .auth
        .create_user_with_requirements_async(
            user_id,
            principal.acting_tenant.clone(),
            req.username,
            req.email,
            req.display_name,
            req.password,
            reqs,
            false,
            false,
        )
        .await
    {
        Ok(summary) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "user.create",
                AuditCategory::User,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "user",
                &summary.id,
                &summary.username,
                None,
                serde_json::to_value(&summary).ok(),
                None,
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(summary)).into_response()
        }
        Err(AuthError::DuplicateUser(u)) => problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            format!("user '{u}' already exists"),
        ),
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
    }
}

fn is_last_active_tenant_admin(
    state: &MgmtState,
    tenant_id: &str,
    target_user_id: &str,
    now_secs: i64,
) -> bool {
    let ancestors = state.tenants.ancestors_of(tenant_id);
    if !state
        .rbac
        .effective_tenant_permissions(target_user_id, tenant_id, &ancestors, now_secs)
        .contains("role_binding.manage")
    {
        return false;
    }
    !state.auth.list_users(tenant_id).into_iter().any(|u| {
        u.id != target_user_id
            && u.status == AccountStatus::Active
            && state
                .rbac
                .effective_tenant_permissions(&u.id, tenant_id, &ancestors, now_secs)
                .contains("role_binding.manage")
    })
}

fn revoke_all_user_pats(state: &MgmtState, user_id: &str, now_secs: i64) -> usize {
    let mut revoked = 0usize;
    for pat in state.api_auth.list_pats(user_id) {
        if pat.revoked_at.is_none()
            && state
                .api_auth
                .revoke_pat(user_id, &pat.id, now_secs)
                .is_ok()
        {
            revoked += 1;
        }
    }
    revoked
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchUserRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    status: Option<AccountStatus>,
}

async fn users_patch(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PATCH,
        perm("user.update"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PatchUserRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.display_name.is_none() && req.email.is_none() && req.status.is_none() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "at least one of display_name, email, or status must be provided",
        );
    }
    let disabling = matches!(
        req.status,
        Some(AccountStatus::Disabled | AccountStatus::Locked)
    );
    if disabling && !principal.permissions.contains("user.disable") {
        return forbidden_missing_perm("user.disable");
    }
    let now_secs = state.now_secs();
    if disabling {
        let caller_person = state.api_auth.person_behind(&principal.id);
        if id == principal.id || id == caller_person {
            return problem_resp(
                StatusCode::CONFLICT,
                "conflict",
                "Conflict",
                "you cannot disable or lock your own account",
            );
        }
        if is_last_active_tenant_admin(&state, &principal.acting_tenant, &id, now_secs) {
            return problem_resp(
                StatusCode::CONFLICT,
                "conflict",
                "Conflict",
                "cannot disable the last active tenant administrator",
            );
        }
    }
    match state.auth.update_user(
        &principal.acting_tenant,
        &id,
        req.display_name,
        req.email,
        req.status,
        now_secs,
    ) {
        Ok((before, after, revoked_sessions)) => {
            let revoked_pats = if disabling {
                revoke_all_user_pats(&state, &id, now_secs)
            } else {
                0
            };
            let action = match req.status {
                Some(AccountStatus::Disabled) => "user.disable",
                Some(AccountStatus::Locked) => "user.lock",
                Some(AccountStatus::Active) if before.status != AccountStatus::Active => {
                    "user.enable"
                }
                _ => "user.update",
            };
            audit_action(
                &state,
                &principal,
                &headers,
                action,
                AuditCategory::User,
                AuditOutcome::Success,
                if disabling {
                    AuditSeverity::Warning
                } else {
                    AuditSeverity::Notice
                },
                "user",
                &after.id,
                &after.username,
                serde_json::to_value(&before).ok(),
                Some(json!({
                    "user": after,
                    "revoked_sessions": revoked_sessions,
                    "revoked_pats": revoked_pats,
                })),
                None,
                None,
            )
            .await;
            axum::Json(after).into_response()
        }
        Err(AuthError::NotFound(msg)) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        Err(AuthError::ProtectedAccount(msg)) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
    }
}

async fn users_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_step_up("user.delete"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let caller_person = state.api_auth.person_behind(&principal.id);
    if id == principal.id || id == caller_person {
        return problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            "you cannot delete your own account",
        );
    }
    let now_secs = state.now_secs();
    if is_last_active_tenant_admin(&state, &principal.acting_tenant, &id, now_secs) {
        return problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            "cannot delete the last active tenant administrator",
        );
    }
    match state
        .auth
        .delete_user_in_tenant(&principal.acting_tenant, &id, now_secs)
    {
        Ok((deleted, revoked_sessions)) => {
            let revoked_pats = revoke_all_user_pats(&state, &id, now_secs);
            let revoked_bindings = state
                .rbac
                .revoke_bindings_for_principal_in_tenant(&principal.acting_tenant, &id);
            audit_action(
                &state,
                &principal,
                &headers,
                "user.delete",
                AuditCategory::User,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "user",
                &deleted.id,
                &deleted.username,
                serde_json::to_value(&deleted).ok(),
                Some(json!({
                    "revoked_sessions": revoked_sessions,
                    "revoked_pats": revoked_pats,
                    "revoked_bindings": revoked_bindings,
                })),
                None,
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(AuthError::NotFound(msg)) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        Err(AuthError::ProtectedAccount(msg)) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminResetPasswordRequest {
    new_password: String,
    #[serde(default)]
    force_password_change: bool,
}

async fn users_reset_password(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("user.update"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: AdminResetPasswordRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let reqs = effective_password_requirements(&state, &principal.acting_tenant);
    match state
        .auth
        .admin_reset_password_async(
            principal.acting_tenant.clone(),
            id,
            req.new_password,
            reqs,
            req.force_password_change,
            now_secs,
        )
        .await
    {
        Ok((summary, revoked_sessions)) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "user.password_reset",
                AuditCategory::User,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "user",
                &summary.id,
                &summary.username,
                None,
                Some(json!({
                    "revoked_sessions": revoked_sessions,
                    "force_password_change": req.force_password_change,
                })),
                None,
                None,
            )
            .await;
            axum::Json(json!({
                "reset": true,
                "user": summary,
                "revoked_sessions": revoked_sessions,
            }))
            .into_response()
        }
        Err(AuthError::NotFound(msg)) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        Err(AuthError::ProtectedAccount(msg)) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
    }
}

async fn users_reset_mfa(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("user.reset_mfa"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    match state
        .auth
        .reset_mfa(&principal.acting_tenant, &id, now_secs)
    {
        Ok((summary, removed_factors, revoked_sessions)) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "user.mfa.reset",
                AuditCategory::User,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "user",
                &summary.id,
                &summary.username,
                None,
                Some(json!({
                    "removed_factors": removed_factors,
                    "revoked_sessions": revoked_sessions,
                })),
                None,
                None,
            )
            .await;
            axum::Json(json!({
                "reset": true,
                "user": summary,
                "removed_factors": removed_factors,
                "revoked_sessions": revoked_sessions,
            }))
            .into_response()
        }
        Err(AuthError::NotFound(msg)) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        Err(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
    }
}

// ============================================================================
// RBAC Handlers (#131)
// ============================================================================

async fn rbac_permissions(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let _principal =
        match authorize_request(&state, &headers, &Method::GET, perm("role.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    axum::Json(json!({
        "count": PERMISSION_CATALOGUE.len(),
        "items": PERMISSION_CATALOGUE,
    }))
    .into_response()
}

async fn rbac_list_roles(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("role.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let ancestors = state.tenants.ancestors_of(&principal.acting_tenant);
    let items = state
        .rbac
        .list_roles_in_scope(&principal.acting_tenant, &ancestors);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRoleRequest {
    name: String,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
    #[serde(default)]
    shareable: bool,
    #[serde(default)]
    lock_policy_assignment: bool,
}

async fn rbac_create_role(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::POST, perm("role.manage"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let req: CreateRoleRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let name = match validate_display_name(&req.name) {
        Ok(n) => n,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                e,
            );
        }
    };
    let role_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    match state.rbac.create_role(
        role_id,
        principal.acting_tenant.clone(),
        name,
        req.description,
        req.permissions,
        req.shareable,
        req.lock_policy_assignment,
        Some(&principal.permissions),
    ) {
        Ok(role) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "role.create",
                AuditCategory::Role,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "role",
                &role.id,
                &role.name,
                None,
                serde_json::to_value(&role).ok(),
                None,
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(role)).into_response()
        }
        Err(e) => rbac_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRoleRequest {
    permissions: Vec<String>,
    #[serde(default)]
    description: Option<String>,
}

async fn rbac_update_role(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::PUT, perm("role.manage"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let req: UpdateRoleRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let before = state
        .rbac
        .get_role(&id)
        .and_then(|r| serde_json::to_value(r).ok());
    match state.rbac.update_role_for_tenant(
        &principal.acting_tenant,
        &id,
        req.permissions,
        req.description,
        Some(&principal.permissions),
    ) {
        Ok(role) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "role.update",
                AuditCategory::Role,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "role",
                &role.id,
                &role.name,
                before,
                serde_json::to_value(&role).ok(),
                None,
                None,
            )
            .await;
            axum::Json(role).into_response()
        }
        Err(e) => rbac_err_response(e),
    }
}

async fn rbac_delete_role(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::DELETE, perm("role.manage"), None).await
        {
            Ok(p) => p,
            Err(r) => return *r,
        };
    match state
        .rbac
        .delete_role_for_tenant(&principal.acting_tenant, &id)
    {
        Ok(()) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "role.delete",
                AuditCategory::Role,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "role",
                &id,
                &id,
                None,
                None,
                None,
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => rbac_err_response(e),
    }
}

async fn rbac_list_bindings(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("role_binding.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.rbac.list_bindings(&principal.acting_tenant);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBindingRequest {
    principal_id: String,
    role_id: String,
    #[serde(default = "default_scope_kind")]
    scope_kind: ScopeKind,
    #[serde(default)]
    group_ids: Vec<String>,
    #[serde(default)]
    policy_ids: Vec<String>,
    #[serde(default)]
    rule_group_ids: Vec<String>,
    #[serde(default)]
    valid_until_secs: Option<i64>,
}

const fn default_scope_kind() -> ScopeKind {
    ScopeKind::TenantOnly
}

/// Scope and permission delegation ceiling for `POST /api/v1/rbac/bindings`
/// and `PUT /api/v1/identity/role-mappings`.
pub(crate) struct DelegationCeiling {
    /// RBAC principal ID whose active bindings must cover the requested scope
    /// (cookie sessions, PAT owners, and RBAC-bound static tokens).
    pub(crate) rbac_granter_id: Option<String>,
    /// Effective permission ceiling allowed for the requested scope.
    pub(crate) max_permissions: PermSet,
}

/// Returns the union of permissions granted by `client`'s bindings that cover
/// `(scope.tenant_id, scope.scope_kind)`, or `None` if no binding covers it.
fn api_client_delegation_perms(
    state: &MgmtState,
    client: &crate::api_auth::ApiClient,
    scope: &RoleScope,
    ancestors: &BTreeSet<String>,
) -> Option<PermSet> {
    let mut covered = false;
    let mut binding_perms = PermSet::empty();
    for b in &client.bindings {
        let b_tid = state
            .tenants
            .get(&b.tenant_id)
            .map_or_else(|| b.tenant_id.clone(), |t| t.id);
        let covers = match b.scope_kind {
            ScopeKind::TenantOnly => {
                b_tid == scope.tenant_id && scope.scope_kind == ScopeKind::TenantOnly
            }
            ScopeKind::TenantAndDescendants => {
                b_tid == scope.tenant_id || ancestors.contains(&b_tid)
            }
            ScopeKind::DescendantsOnly => {
                (b_tid == scope.tenant_id && scope.scope_kind == ScopeKind::DescendantsOnly)
                    || (b_tid != scope.tenant_id && ancestors.contains(&b_tid))
            }
        };
        if !covers {
            continue;
        }
        covered = true;
        if let Some(role) = b.role.as_deref().and_then(|r| {
            state
                .rbac
                .resolve_enabled_role(r, &scope.tenant_id, ancestors)
        }) {
            binding_perms = binding_perms.union(role.perm_set());
        }
        if let Ok(set) = crate::api_auth::expand_scopes(&b.scopes) {
            binding_perms = binding_perms.union(set);
        }
    }
    covered.then_some(binding_perms)
}

fn rbac_bound_delegation_ceiling(
    state: &MgmtState,
    rbac_principal_id: String,
    principal_perms: PermSet,
    scope: &RoleScope,
    ancestors: &BTreeSet<String>,
    now_secs: i64,
    err_msg: &str,
) -> Result<DelegationCeiling, String> {
    if !state
        .rbac
        .scope_within_principal_bindings(&rbac_principal_id, scope, ancestors, now_secs)
    {
        return Err(err_msg.to_owned());
    }
    let held = state
        .rbac
        .delegable_permissions(&rbac_principal_id, scope, ancestors, now_secs)
        .unwrap_or_else(PermSet::empty);
    Ok(DelegationCeiling {
        rbac_granter_id: Some(rbac_principal_id),
        max_permissions: held.intersection(principal_perms),
    })
}

/// Evaluates whether `principal` is permitted to delegate roles at `scope`
/// within `principal.acting_tenant`, returning the effective permission
/// ceiling (and RBAC granter ID when RBAC bindings govern the caller).
pub(crate) fn evaluate_delegation_ceiling(
    state: &MgmtState,
    principal: &Principal,
    scope: &RoleScope,
    ancestors: &BTreeSet<String>,
    now_secs: i64,
) -> Result<DelegationCeiling, String> {
    // 1. Personal access token (`token_id.is_some() && actor_kind == User`):
    //    Resolve the owning user via `person_behind` so RBAC scope/delegation
    //    ceilings apply to that user's bindings (failing closed if none cover).
    if principal.token_id.is_some() && principal.actor_kind == ActorKind::User {
        let owner_id = state.api_auth.person_behind(&principal.id);
        return rbac_bound_delegation_ceiling(
            state,
            owner_id,
            principal.permissions,
            scope,
            ancestors,
            now_secs,
            "requested scope exceeds your own role bindings",
        );
    }

    // 2. Cookie-authenticated session (`token_id.is_none()`):
    if principal.token_id.is_none() {
        if principal.on_behalf_of_tenant.is_some() {
            return Ok(DelegationCeiling {
                rbac_granter_id: None,
                max_permissions: principal.permissions,
            });
        }
        return rbac_bound_delegation_ceiling(
            state,
            principal.id.clone(),
            principal.permissions,
            scope,
            ancestors,
            now_secs,
            "requested scope exceeds your own role bindings",
        );
    }

    // 3. API client (client secret or OAuth access token):
    //    Cap allowed ScopeKind and delegable permissions by the client's own
    //    bindings covering `(scope.tenant_id, scope.scope_kind)`.
    if let Some(client) = state.api_auth.get_client(&principal.id) {
        let Some(binding_perms) = api_client_delegation_perms(state, &client, scope, ancestors)
        else {
            return Err("requested scope exceeds the API client's tenant bindings".to_owned());
        };
        return Ok(DelegationCeiling {
            rbac_granter_id: None,
            max_permissions: binding_perms.intersection(principal.permissions),
        });
    }

    // 4. Legacy static admin API token (`state.api_tokens`):
    //    If RBAC bindings exist for this token ID in the tenant, enforce them;
    //    otherwise cap at `TenantOnly` unless the token holds `tenant.impersonate`
    //    (or is acting via child-tenant impersonation).
    if principal.on_behalf_of_tenant.is_none()
        && state.rbac.principal_has_binding_in_tenant(
            &principal.id,
            &scope.tenant_id,
            ancestors,
            now_secs,
        )
    {
        return rbac_bound_delegation_ceiling(
            state,
            principal.id.clone(),
            principal.permissions,
            scope,
            ancestors,
            now_secs,
            "requested scope exceeds the token's role bindings",
        );
    }
    if scope.scope_kind != ScopeKind::TenantOnly
        && !principal.permissions.contains("tenant.impersonate")
        && principal.on_behalf_of_tenant.is_none()
    {
        return Err(
            "descendant scope requires descendant token binding or tenant.impersonate".to_owned(),
        );
    }
    Ok(DelegationCeiling {
        rbac_granter_id: None,
        max_permissions: principal.permissions,
    })
}

async fn rbac_grant_binding(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("role_binding.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: GrantBindingRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let binding_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let ancestors = state.tenants.ancestors_of(&principal.acting_tenant);
    let binding = RoleBinding {
        id: binding_id.to_string(),
        principal_id: req.principal_id,
        role_id: req.role_id,
        scope: RoleScope {
            tenant_id: principal.acting_tenant.clone(),
            scope_kind: req.scope_kind,
            group_ids: req.group_ids,
            policy_ids: req.policy_ids,
            rule_group_ids: req.rule_group_ids,
        },
        valid_from_secs: now_secs,
        valid_until_secs: req.valid_until_secs,
        source: BindingSource::Manual,
        granted_by: Some(principal.id.clone()),
    };
    let ceiling =
        match evaluate_delegation_ceiling(&state, &principal, &binding.scope, &ancestors, now_secs)
        {
            Ok(c) => c,
            Err(detail) => {
                return problem_resp(StatusCode::FORBIDDEN, "grant-ceiling", "Forbidden", detail);
            }
        };
    match state.rbac.grant_binding_in_scope(
        binding,
        &ancestors,
        Some(&ceiling.max_permissions),
        ceiling.rbac_granter_id.as_deref(),
        now_secs,
    ) {
        Ok(granted) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "role_binding.grant",
                AuditCategory::Role,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "role_binding",
                &granted.id,
                &granted.principal_id,
                None,
                serde_json::to_value(&granted).ok(),
                None,
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(granted)).into_response()
        }
        Err(e) => rbac_err_response(e),
    }
}

async fn rbac_revoke_binding(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("role_binding.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !state
        .rbac
        .revoke_binding_for_tenant(&principal.acting_tenant, &id)
    {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "role binding not found",
        );
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "role_binding.revoke",
        AuditCategory::Role,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "role_binding",
        &id,
        &id,
        None,
        None,
        None,
        None,
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

async fn rbac_explain(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let ctx = match authenticate_request_context(&state, &headers, &Method::GET) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let requested_tenant = q
        .get("tenant_id")
        .map_or(ctx.principal.acting_tenant.as_str(), String::as_str);
    let (target_tenant, _) = match authorize_target_tenant(
        &state,
        &headers,
        &ctx,
        requested_tenant,
        "role.view",
        false,
        false,
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let principal = ctx.principal;
    let target_principal = q
        .get("principal_id")
        .map_or(principal.id.as_str(), String::as_str);
    let Some(permission) = q.get("permission") else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "query parameter 'permission' is required",
        );
    };
    let ancestors = state.tenants.ancestors_of(&target_tenant.id);
    if target_principal != principal.id {
        let user_in_tenant = state
            .auth
            .list_users(&target_tenant.id)
            .iter()
            .any(|u| u.id == target_principal);
        let binding_in_tenant = state.rbac.principal_has_binding_in_tenant(
            target_principal,
            &target_tenant.id,
            &ancestors,
            state.now_secs(),
        );
        if !user_in_tenant && !binding_in_tenant {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "principal not found in tenant scope",
            );
        }
    }
    let resource = ResourceRef {
        tenant_id: target_tenant.id,
        group_id: q.get("group_id").cloned(),
        policy_id: q.get("policy_id").cloned(),
        rule_group_id: q.get("rule_group_id").cloned(),
    };
    let explanation = state.rbac.explain_permission(
        target_principal,
        permission,
        &resource,
        &ancestors,
        state.now_secs(),
    );
    axum::Json(explanation).into_response()
}

fn rbac_err_response(err: RbacError) -> Response {
    match err {
        RbacError::NotFound(m) => problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m),
        RbacError::ImmutableBuiltin(m) | RbacError::DuplicateName(m) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m)
        }
        RbacError::UnknownPermissions(p) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!("unknown permission(s): {}", p.join(", ")),
        ),
        RbacError::GrantCeilingViolated { missing } => Problem {
            status: StatusCode::FORBIDDEN,
            slug: "forbidden",
            title: "Grant ceiling violated",
            detail: format!("caller lacks permission(s): {}", missing.join(", ")),
            extensions: Map::new(),
        }
        .with_extension("missing_permissions", json!(missing))
        .into_response(),
    }
}

// ============================================================================
// Admin Audit Handlers (#132)
// ============================================================================

async fn audit_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("audit.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let q = parse_query_map(raw.as_deref());
    let after_seq = q.get("after").and_then(|v| v.parse::<i64>().ok());
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .min(10_000);
    let mut entries = if let Some(db) = &state.database {
        let tenant_uuid = principal
            .acting_tenant
            .parse::<Uuid7>()
            .unwrap_or(state.root_tenant_id);
        match super::audit::pg_list_audit(db, tenant_uuid, after_seq, limit).await {
            Ok(rows) => rows,
            Err(e) => {
                return problem_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal-error",
                    "Audit query failed",
                    e.to_string(),
                );
            }
        }
    } else {
        state.audit.list(&principal.acting_tenant, after_seq, limit)
    };

    // Capture the scanned high-water sequence number BEFORE applying any PQL
    // filter so empty filtered pages still advance the caller's checkpoint.
    let scanned_checkpoint = entries.last().map(|e| e.seq).or(after_seq);

    if let Some(filter) = q.get("filter")
        && !filter.trim().is_empty()
    {
        let parsed = match pql::parse_and_validate(filter, PqlDomain::Audit, &principal.permissions)
        {
            Ok(p) => p,
            Err(e) => return pql_err_response(e),
        };
        let recs: Vec<Map<String, Value>> = entries
            .iter()
            .filter_map(|e| serde_json::to_value(e).ok())
            .filter_map(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .collect();
        match pql::execute_in_memory(&parsed, &recs, state.now_secs()) {
            PqlExecResult::Stats { field, buckets } => {
                return axum::Json(json!({
                    "stats_field": field,
                    "stats": buckets,
                    "checkpoint": scanned_checkpoint,
                }))
                .into_response();
            }
            PqlExecResult::Records(filtered) => {
                let ids: BTreeSet<String> = filtered
                    .iter()
                    .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect();
                entries.retain(|e| ids.contains(&e.id));
            }
        }
    }

    axum::Json(json!({
        "items": entries,
        "checkpoint": scanned_checkpoint,
    }))
    .into_response()
}

/// Verifies `tenant`'s audit chain where it is stored. With a database the
/// in-memory log only holds what this process wrote, so it cannot be checked
/// on its own.
pub(crate) async fn verify_audit_chain(
    state: &MgmtState,
    tenant: &str,
) -> Result<super::audit::ChainVerification, crate::db::DbError> {
    match &state.database {
        Some(db) => {
            let tenant = tenant.parse::<Uuid7>().unwrap_or(state.root_tenant_id);
            super::audit::pg_verify_tenant_chain(db, tenant).await
        }
        None => Ok(state.audit.verify(tenant)),
    }
}

async fn audit_verify(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("audit.verify_chain"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let verdict = match verify_audit_chain(&state, &principal.acting_tenant).await {
        Ok(v) => v,
        Err(e) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Audit verification failed",
                e.to_string(),
            );
        }
    };
    axum::Json(verdict).into_response()
}

// ============================================================================
// Tenant Handlers (#128)
// ============================================================================

async fn tenants_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("tenant.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let q = parse_query_map(raw.as_deref());
    let include_desc = q
        .get("include_descendants")
        .is_some_and(|v| v == "true" || v == "1");
    let items = state
        .tenants
        .list(Some(&principal.acting_tenant), include_desc);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTenantRequest {
    #[serde(default)]
    parent_id: Option<String>,
    #[serde(default = "default_org_kind")]
    kind: TenantKind,
    slug: String,
    display_name: String,
    #[serde(default)]
    settings: TenantSettings,
}

const fn default_org_kind() -> TenantKind {
    TenantKind::Organisation
}

async fn tenants_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut ctx = match authenticate_request_context(&state, &headers, &Method::POST) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let req: CreateTenantRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => {
            if !ctx.principal.permissions.contains("tenant.create") {
                return forbidden_missing_perm("tenant.create");
            }
            return *r;
        }
    };
    let parent_raw = req
        .parent_id
        .as_deref()
        .unwrap_or(ctx.principal.acting_tenant.as_str());
    let (parent, used_impersonation) = match authorize_target_tenant(
        &state,
        &headers,
        &ctx,
        parent_raw,
        "tenant.create",
        true,
        false,
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    ctx.principal.acting_tenant = parent.id.clone();
    if used_impersonation && parent.id != ctx.principal.home_tenant {
        ctx.principal.on_behalf_of_tenant = Some(parent.id.clone());
    }
    let principal = ctx.principal;
    match state.tenants.create_tenant(
        state.next_id(),
        Some(parent.id),
        req.kind,
        req.slug,
        req.display_name,
        req.settings,
        None,
    ) {
        Ok(t) => {
            state.groups.seed_builtins_for_tenant(
                &t.id,
                [
                    state.next_id(),
                    state.next_id(),
                    state.next_id(),
                    state.next_id(),
                    state.next_id(),
                ],
            );
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.create",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "tenant",
                &t.id,
                &t.slug,
                None,
                serde_json::to_value(&t).ok(),
                None,
                None,
            )
            .await;
            let mut res = (StatusCode::CREATED, axum::Json(t.clone())).into_response();
            if let Ok(etag) = HeaderValue::from_str(&format_etag(t.revision)) {
                res.headers_mut().insert(header::ETAG, etag);
            }
            res
        }
        Err(e) => tenant_err_response(e),
    }
}

async fn tenants_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (_principal, t) = match authorize_tenant_request(
        &state,
        &headers,
        &Method::GET,
        perm("tenant.view"),
        &id,
        false,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let mut res = axum::Json(t.clone()).into_response();
    if let Ok(etag) = HeaderValue::from_str(&format_etag(t.revision)) {
        res.headers_mut().insert(header::ETAG, etag);
    }
    res
}

/// Settings fields editable via `PATCH /api/v1/tenants/{id}`.
/// Support-access dial settings (`support_access`, `support_expires_secs`,
/// `support_pin_hash`) are intentionally excluded and can only be changed via
/// `PUT /api/v1/tenants/{id}/support-access` with step-up auth.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchTenantSettings {
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    default_language: Option<String>,
    #[serde(default)]
    domains: Option<Vec<String>>,
    #[serde(default)]
    idle_timeout_mins: Option<i64>,
    #[serde(default)]
    absolute_timeout_mins: Option<i64>,
    #[serde(default)]
    mfa_required: Option<bool>,
    #[serde(default)]
    sso_only: Option<bool>,
    #[serde(default)]
    session_bind_ip: Option<SessionIpBinding>,
    #[serde(default)]
    ip_allowlist: Option<Vec<String>>,
    #[serde(default)]
    ip_blocklist: Option<Vec<String>>,
    #[serde(default)]
    data_label: Option<String>,
    #[serde(default)]
    tenant_type: Option<TenantTypeHint>,
    #[serde(default)]
    retention_days_events: Option<u32>,
    #[serde(default)]
    retention_days_audit: Option<u32>,
    #[serde(default)]
    require_review: Option<bool>,
    #[serde(default)]
    required_reviewers: Option<u8>,
}

impl PatchTenantSettings {
    fn apply_onto(self, mut base: TenantSettings) -> TenantSettings {
        if let Some(v) = self.timezone {
            base.timezone = v;
        }
        if let Some(v) = self.default_language {
            base.default_language = v;
        }
        if let Some(v) = self.domains {
            base.domains = v;
        }
        if let Some(v) = self.idle_timeout_mins {
            base.idle_timeout_mins = v;
        }
        if let Some(v) = self.absolute_timeout_mins {
            base.absolute_timeout_mins = v;
        }
        if let Some(v) = self.mfa_required {
            base.mfa_required = v;
        }
        if let Some(v) = self.sso_only {
            base.sso_only = v;
        }
        if let Some(v) = self.session_bind_ip {
            base.session_bind_ip = v;
        }
        if let Some(v) = self.ip_allowlist {
            base.ip_allowlist = v;
        }
        if let Some(v) = self.ip_blocklist {
            base.ip_blocklist = v;
        }
        if let Some(v) = self.data_label {
            base.data_label = v;
        }
        if let Some(v) = self.tenant_type {
            base.tenant_type = v;
        }
        if let Some(v) = self.retention_days_events {
            base.retention_days_events = v;
        }
        if let Some(v) = self.retention_days_audit {
            base.retention_days_audit = v;
        }
        if let Some(v) = self.require_review {
            base.require_review = v;
        }
        if let Some(v) = self.required_reviewers {
            base.required_reviewers = v;
        }
        base
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchTenantRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    settings: Option<PatchTenantSettings>,
    #[serde(default)]
    revision: Option<i64>,
}

async fn tenants_patch(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let (principal, target) = match authorize_tenant_request(
        &state,
        &headers,
        &Method::PATCH,
        perm("tenant.update"),
        &id,
        false,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let req: PatchTenantRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let if_match = match parse_if_match(&headers) {
        Ok(v) => v.or(req.revision),
        Err(e) => {
            return problem_resp(StatusCode::BAD_REQUEST, "validation", "Invalid If-Match", e);
        }
    };
    let before = serde_json::to_value(&target).ok();
    let merged_settings = req
        .settings
        .map(|patch| patch.apply_onto(target.settings.clone()));
    match state
        .tenants
        .update_tenant(&target.id, req.display_name, merged_settings, if_match)
    {
        Ok(t) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.update",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "tenant",
                &t.id,
                &t.slug,
                before,
                serde_json::to_value(&t).ok(),
                None,
                None,
            )
            .await;
            let mut res = axum::Json(t.clone()).into_response();
            if let Ok(etag) = HeaderValue::from_str(&format_etag(t.revision)) {
                res.headers_mut().insert(header::ETAG, etag);
            }
            res
        }
        Err(e) => tenant_err_response(e),
    }
}

async fn tenants_suspend(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (principal, target) = match authorize_tenant_request(
        &state,
        &headers,
        &Method::POST,
        perm("tenant.suspend"),
        &id,
        false,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state
        .tenants
        .set_status(&target.id, TenantStatus::Suspended)
    {
        Ok(t) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.suspend",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "tenant",
                &t.id,
                &t.slug,
                None,
                serde_json::to_value(&t).ok(),
                None,
                None,
            )
            .await;
            axum::Json(t).into_response()
        }
        Err(e) => tenant_err_response(e),
    }
}

async fn tenants_resume(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (principal, target) = match authorize_tenant_request(
        &state,
        &headers,
        &Method::POST,
        perm("tenant.suspend"),
        &id,
        true,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state.tenants.set_status(&target.id, TenantStatus::Active) {
        Ok(t) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.resume",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "tenant",
                &t.id,
                &t.slug,
                None,
                serde_json::to_value(&t).ok(),
                None,
                None,
            )
            .await;
            axum::Json(t).into_response()
        }
        Err(e) => tenant_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteTenantRequest {
    confirm_slug: String,
}

async fn tenants_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let (principal, target) = match authorize_tenant_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_step_up("tenant.delete"),
        &id,
        true,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let req: DeleteTenantRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state.tenants.soft_delete(&target.id, &req.confirm_slug) {
        Ok(t) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.delete",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Critical,
                "tenant",
                &t.id,
                &t.slug,
                None,
                serde_json::to_value(&t).ok(),
                None,
                None,
            )
            .await;
            axum::Json(t).into_response()
        }
        Err(e) => tenant_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CloneTemplateRequest {
    slug: String,
    display_name: String,
    #[serde(default)]
    parent_id: Option<String>,
}

async fn tenants_clone_from_template(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(template_id): Path<String>,
    body: Bytes,
) -> Response {
    let mut ctx = match authenticate_request_context(&state, &headers, &Method::POST) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if state.tenants.get(&template_id).is_none()
        && !ctx.principal.permissions.contains("tenant.create")
    {
        return forbidden_missing_perm("tenant.create");
    }
    let (tpl, _) = match authorize_target_tenant(
        &state,
        &headers,
        &ctx,
        &template_id,
        "tenant.view",
        false,
        true,
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let req: CloneTemplateRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => {
            if !ctx.principal.permissions.contains("tenant.create") {
                return forbidden_missing_perm("tenant.create");
            }
            return *r;
        }
    };
    if tpl.kind != TenantKind::Template {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "source tenant must have kind = template",
        );
    }
    let parent_raw = req
        .parent_id
        .as_deref()
        .unwrap_or(ctx.principal.acting_tenant.as_str());
    let (parent, used_impersonation) = match authorize_target_tenant(
        &state,
        &headers,
        &ctx,
        parent_raw,
        "tenant.create",
        true,
        false,
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    ctx.principal.acting_tenant = parent.id.clone();
    if used_impersonation && parent.id != ctx.principal.home_tenant {
        ctx.principal.on_behalf_of_tenant = Some(parent.id.clone());
    }
    let principal = ctx.principal;
    match state.tenants.create_tenant(
        state.next_id(),
        Some(parent.id),
        TenantKind::Organisation,
        req.slug,
        req.display_name,
        tpl.settings.clone(),
        Some(tpl.id.clone()),
    ) {
        Ok(created) => {
            state.groups.seed_builtins_for_tenant(
                &created.id,
                [
                    state.next_id(),
                    state.next_id(),
                    state.next_id(),
                    state.next_id(),
                    state.next_id(),
                ],
            );
            let cloned_groups = state
                .groups
                .clone_template_groups(&tpl.id, &created.id, || state.next_id());
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.clone_from_template",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "tenant",
                &created.id,
                &created.slug,
                None,
                Some(json!({
                    "template_id": tpl.id,
                    "cloned_groups": cloned_groups.len(),
                })),
                None,
                None,
            )
            .await;
            (
                StatusCode::CREATED,
                axum::Json(json!({
                    "tenant": created,
                    "cloned_groups": cloned_groups,
                })),
            )
                .into_response()
        }
        Err(e) => tenant_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupportAccessRequest {
    level: SupportAccessLevel,
    #[serde(default)]
    duration_hours: Option<i64>,
    #[serde(default)]
    support_pin: Option<String>,
}

async fn tenants_set_support_access(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let (principal, target) = match authorize_tenant_request(
        &state,
        &headers,
        &Method::PUT,
        perm_step_up("tenant.support_access_manage"),
        &id,
        false,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let req: SupportAccessRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let expires = req
        .duration_hours
        .map(|h| state.now_secs().saturating_add(h.clamp(1, 720) * 3600));
    match state.tenants.set_support_access(
        &target.id,
        req.level,
        expires,
        req.support_pin.as_deref(),
    ) {
        Ok(t) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "tenant.support_access.updated",
                AuditCategory::Tenant,
                AuditOutcome::Success,
                AuditSeverity::Critical,
                "tenant",
                &t.id,
                &t.slug,
                None,
                Some(json!({ "level": req.level, "expires_secs": expires })),
                None,
                None,
            )
            .await;
            axum::Json(t).into_response()
        }
        Err(e) => tenant_err_response(e),
    }
}

fn tenant_err_response(err: TenantError) -> Response {
    match err {
        TenantError::Validation(m) | TenantError::Hierarchy(m) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            m,
        ),
        TenantError::NotFound(m) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m)
        }
        TenantError::Conflict(m) => problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m),
        TenantError::PreconditionFailed { current_revision } => Problem {
            status: StatusCode::PRECONDITION_FAILED,
            slug: "precondition-failed",
            title: "Precondition failed",
            detail: format!("stale ETag/revision; current revision is {current_revision}"),
            extensions: Map::new(),
        }
        .with_extension("current_revision", json!(current_revision))
        .into_response(),
    }
}

// ============================================================================
// Computer Groups, Assignment Rules & Effective Policy (#129, #185)
// ============================================================================

async fn groups_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal =
        match authorize_list_request(&state, &headers, &Method::GET, perm("group.view")).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let q = parse_query_map(raw.as_deref());
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .min(1000);
    let include_count = q
        .get("count")
        .is_some_and(|v| v == "exact" || v == "estimate");
    let cursor = q.get("cursor").map(String::as_str);

    let now_secs = state.now_secs();
    let mut groups: Vec<_> = state
        .groups
        .list_groups(&principal.acting_tenant)
        .into_iter()
        .filter(|g| {
            principal_can_on_resource(
                &state,
                &principal,
                "group.view",
                &ResourceRef {
                    tenant_id: principal.acting_tenant.clone(),
                    group_id: Some(g.id.clone()),
                    ..ResourceRef::default()
                },
                now_secs,
            )
        })
        .collect();
    groups.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });

    match paginate_sorted(
        &groups,
        |g| (g.name.to_ascii_lowercase(), g.id.clone()),
        cursor,
        limit,
        include_count,
        &state.cursor_signer,
    ) {
        Ok(page) => {
            let total = page.total;
            let mut res = axum::Json(page).into_response();
            if let Some(t) = total
                && let Ok(v) = HeaderValue::from_str(&t.to_string())
            {
                res.headers_mut()
                    .insert(HeaderName::from_static("palisade-total-count"), v);
            }
            res
        }
        Err(e) => problem_resp(StatusCode::BAD_REQUEST, "validation", "Invalid cursor", e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGroupRequest {
    #[serde(default)]
    parent_id: Option<String>,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    kind: GroupKind,
    #[serde(default)]
    platform: Platform,
    #[serde(default)]
    mode: EnforcementMode,
    #[serde(default)]
    membership_query: Option<String>,
}

async fn groups_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("group.create"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let body_hash = hash_request_bytes(&body);
    let now_secs = state.now_secs();

    if let Some(ref key) = idem_key {
        match state.idempotency.check_and_claim(
            &principal.acting_tenant,
            &principal.id,
            key,
            &body_hash,
            now_secs,
        ) {
            IdempotencyCheck::Fresh => {}
            IdempotencyCheck::Replay { status, body } => {
                let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
                return (code, axum::Json(body)).into_response();
            }
            IdempotencyCheck::BodyMismatch => {
                return problem_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "idempotency-mismatch",
                    "Idempotency key conflict",
                    "Idempotency-Key was already used with a different request body",
                );
            }
            IdempotencyCheck::InFlight => {
                return problem_resp(
                    StatusCode::CONFLICT,
                    "idempotency-in-flight",
                    "Request already in flight",
                    "a request with this Idempotency-Key is currently being processed",
                );
            }
        }
    }

    let release_claim = |state: &MgmtState, key: &Option<String>| {
        if let Some(k) = key {
            state
                .idempotency
                .release(&principal.acting_tenant, &principal.id, k);
        }
    };

    let req: CreateGroupRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => {
            release_claim(&state, &idem_key);
            return *r;
        }
    };
    if req.mode == EnforcementMode::Enforce
        && !principal_can_on_resource(
            &state,
            &principal,
            "policy.set_mode_enforce",
            &ResourceRef {
                tenant_id: principal.acting_tenant.clone(),
                ..ResourceRef::default()
            },
            now_secs,
        )
    {
        release_claim(&state, &idem_key);
        return forbidden_missing_perm("policy.set_mode_enforce");
    }
    let group_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => {
            release_claim(&state, &idem_key);
            return *r;
        }
    };
    match state.groups.create_group(
        group_id,
        principal.acting_tenant.clone(),
        req.parent_id,
        req.name,
        req.description,
        req.kind,
        req.platform,
        req.mode,
        req.membership_query,
    ) {
        Ok(group) => {
            let val = serde_json::to_value(&group).unwrap_or(Value::Null);
            if let Some(key) = idem_key {
                state.idempotency.record(
                    &principal.acting_tenant,
                    &principal.id,
                    &key,
                    body_hash,
                    StatusCode::CREATED.as_u16(),
                    val.clone(),
                    state.now_secs(),
                );
            }
            audit_action(
                &state,
                &principal,
                &headers,
                "group.create",
                AuditCategory::Group,
                AuditOutcome::Success,
                AuditSeverity::Info,
                "computer_group",
                &group.id,
                &group.name,
                None,
                Some(val),
                None,
                None,
            )
            .await;
            let mut res = (StatusCode::CREATED, axum::Json(group.clone())).into_response();
            if let Ok(etag) = HeaderValue::from_str(&format_etag(group.revision)) {
                res.headers_mut().insert(header::ETAG, etag);
            }
            res
        }
        Err(e) => {
            release_claim(&state, &idem_key);
            group_err_response(e)
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchCreateGroupsRequest {
    #[serde(default)]
    atomic: bool,
    items: Vec<CreateGroupRequest>,
}

async fn groups_batch_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("group.create"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: BatchCreateGroupsRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.items.len() > MAX_BATCH_OPS {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Batch limit exceeded",
            format!("batch accepts at most {MAX_BATCH_OPS} operations"),
        );
    }

    let now_secs = state.now_secs();
    if req
        .items
        .iter()
        .any(|item| item.mode == EnforcementMode::Enforce)
        && !principal_can_on_resource(
            &state,
            &principal,
            "policy.set_mode_enforce",
            &ResourceRef {
                tenant_id: principal.acting_tenant.clone(),
                ..ResourceRef::default()
            },
            now_secs,
        )
    {
        return forbidden_missing_perm("policy.set_mode_enforce");
    }

    if req.atomic {
        let mut specs = Vec::with_capacity(req.items.len());
        for item in req.items {
            let id = match next_id_or_500(&state) {
                Ok(id) => id,
                Err(r) => return *r,
            };
            specs.push(NewGroupSpec {
                id,
                parent_id: item.parent_id,
                name: item.name,
                description: item.description,
                kind: item.kind,
                platform: item.platform,
                mode: item.mode,
                membership_query: item.membership_query,
            });
        }
        let item_count = specs.len();
        return match state
            .groups
            .create_groups_batch_atomic(&principal.acting_tenant, specs)
        {
            Ok(created) => {
                for g in &created {
                    audit_action(
                        &state,
                        &principal,
                        &headers,
                        "group.create",
                        AuditCategory::Group,
                        AuditOutcome::Success,
                        AuditSeverity::Info,
                        "computer_group",
                        &g.id,
                        &g.name,
                        None,
                        serde_json::to_value(g).ok(),
                        None,
                        None,
                    )
                    .await;
                }
                let results = created
                    .into_iter()
                    .enumerate()
                    .map(|(idx, g)| BatchItemResult {
                        index: idx,
                        status: 201,
                        id: Some(g.id),
                        problem: None,
                    })
                    .collect();
                multi_status_response(&BatchResponse::from_results(true, results)).into_response()
            }
            Err(errors) => {
                let mut err_map = BTreeMap::new();
                for (idx, opt_err) in errors.into_iter().enumerate() {
                    if let Some(err) = opt_err {
                        let (code, msg) = match err {
                            GroupError::Conflict(m) => (409, m),
                            GroupError::NotFound(m) => (404, m),
                            other => (400, other.to_string()),
                        };
                        err_map.insert(idx, (code, msg));
                    }
                }
                let results = (0..item_count)
                    .map(|idx| {
                        if let Some((status, msg)) = err_map.remove(&idx) {
                            BatchItemResult {
                                index: idx,
                                status,
                                id: None,
                                problem: Some(msg),
                            }
                        } else {
                            BatchItemResult {
                                index: idx,
                                status: 424,
                                id: None,
                                problem: Some("rolled back due to atomic batch failure".to_owned()),
                            }
                        }
                    })
                    .collect();
                multi_status_response(&BatchResponse::from_results(true, results)).into_response()
            }
        };
    }

    let mut results = Vec::with_capacity(req.items.len());
    for (idx, item) in req.items.into_iter().enumerate() {
        let id = match next_id_or_500(&state) {
            Ok(id) => id,
            Err(r) => return *r,
        };
        match state.groups.create_group(
            id,
            principal.acting_tenant.clone(),
            item.parent_id,
            item.name,
            item.description,
            item.kind,
            item.platform,
            item.mode,
            item.membership_query,
        ) {
            Ok(g) => {
                audit_action(
                    &state,
                    &principal,
                    &headers,
                    "group.create",
                    AuditCategory::Group,
                    AuditOutcome::Success,
                    AuditSeverity::Info,
                    "computer_group",
                    &g.id,
                    &g.name,
                    None,
                    serde_json::to_value(&g).ok(),
                    None,
                    None,
                )
                .await;
                results.push(BatchItemResult {
                    index: idx,
                    status: 201,
                    id: Some(g.id),
                    problem: None,
                });
            }
            Err(GroupError::Conflict(m)) => results.push(BatchItemResult {
                index: idx,
                status: 409,
                id: None,
                problem: Some(m),
            }),
            Err(e) => results.push(BatchItemResult {
                index: idx,
                status: 400,
                id: None,
                problem: Some(e.to_string()),
            }),
        }
    }

    multi_status_response(&BatchResponse::from_results(req.atomic, results)).into_response()
}

async fn groups_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::GET,
        perm("group.view"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            group_id: Some(group_id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(g) = state.groups.get_group(&principal.acting_tenant, &group_id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "group not found",
        );
    };
    let mut res = axum::Json(g.clone()).into_response();
    if let Ok(etag) = HeaderValue::from_str(&format_etag(g.revision)) {
        res.headers_mut().insert(header::ETAG, etag);
    }
    res
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchGroupRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mode: Option<EnforcementMode>,
    #[serde(default)]
    assigned_policy_ids: Option<Vec<String>>,
    #[serde(default)]
    allow_auto_in: Option<bool>,
    #[serde(default)]
    allow_auto_out: Option<bool>,
    /// Why the group may enforce without a readiness report.
    #[serde(default)]
    readiness_override_reason: Option<String>,
    #[serde(default)]
    revision: Option<i64>,
}

async fn groups_patch(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::PATCH,
        perm("group.update"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            group_id: Some(group_id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PatchGroupRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let group_res = ResourceRef {
        tenant_id: principal.acting_tenant.clone(),
        group_id: Some(group_id.clone()),
        ..ResourceRef::default()
    };
    if req.assigned_policy_ids.is_some()
        && !principal_can_on_resource(
            &state,
            &principal,
            "group.assign_policy",
            &group_res,
            now_secs,
        )
    {
        return forbidden_missing_perm("group.assign_policy");
    }
    // Saving another setting of a group that already enforces is no change of
    // mode.
    let enforces = state
        .groups
        .get_group(&principal.acting_tenant, &group_id)
        .is_some_and(|g| g.mode == EnforcementMode::Enforce);
    if req.mode == Some(EnforcementMode::Enforce)
        && !enforces
        && !principal_can_on_resource(
            &state,
            &principal,
            "policy.set_mode_enforce",
            &group_res,
            now_secs,
        )
    {
        return forbidden_missing_perm("policy.set_mode_enforce");
    }
    if let Some(ref policy_ids) = req.assigned_policy_ids {
        let ancestors = state.tenants.ancestors_of(&principal.acting_tenant);
        let global_ancestor_ids: BTreeSet<String> = state
            .policies
            .global_policies_for_ancestors(&ancestors)
            .into_iter()
            .map(|(_, id, ..)| id)
            .collect();
        for pid in policy_ids {
            let valid_local = state
                .policies
                .get_policy(&principal.acting_tenant, pid)
                .is_some_and(|p| p.deleted_at_secs.is_none());
            if !valid_local && !global_ancestor_ids.contains(pid) {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!(
                        "assigned policy '{pid}' does not exist in tenant scope or is soft-deleted"
                    ),
                );
            }
        }
    }
    let if_match = match parse_if_match(&headers) {
        Ok(v) => v.or(req.revision),
        Err(e) => {
            return problem_resp(StatusCode::BAD_REQUEST, "validation", "Invalid If-Match", e);
        }
    };
    let before = state
        .groups
        .get_group(&principal.acting_tenant, &group_id)
        .and_then(|g| serde_json::to_value(g).ok());
    let enforce_anyway = req
        .readiness_override_reason
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty() && req.mode == Some(EnforcementMode::Enforce));
    match state.groups.update_group(
        &principal.acting_tenant,
        &group_id,
        req.name,
        req.description,
        req.mode,
        req.assigned_policy_ids,
        req.allow_auto_in,
        req.allow_auto_out,
        if_match,
    ) {
        Ok(mut g) => {
            if let Some(reason) = &enforce_anyway {
                let decision = super::groups::ReadinessOverride {
                    reason: reason.clone(),
                    actor_id: principal.id.clone(),
                    at_secs: now_secs,
                };
                g.readiness_override = Some(decision.clone());
                state
                    .groups
                    .set_readiness_override(&principal.acting_tenant, &group_id, decision);
            }
            audit_action(
                &state,
                &principal,
                &headers,
                "group.update",
                AuditCategory::Group,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "computer_group",
                &g.id,
                &g.name,
                before,
                serde_json::to_value(&g).ok(),
                enforce_anyway,
                None,
            )
            .await;
            let mut res = axum::Json(g.clone()).into_response();
            if let Ok(etag) = HeaderValue::from_str(&format_etag(g.revision)) {
                res.headers_mut().insert(header::ETAG, etag);
            }
            res
        }
        Err(e) => group_err_response(e),
    }
}

async fn groups_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("group.delete"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            group_id: Some(group_id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let force = q.get("force").is_some_and(|v| v == "true" || v == "1");
    let before = state
        .groups
        .get_group(&principal.acting_tenant, &group_id)
        .and_then(|g| serde_json::to_value(g).ok());
    // Nothing is moved out of a group that then stays.
    if let Err(e) = state
        .groups
        .check_deletable(&principal.acting_tenant, &group_id)
    {
        return group_err_response(e);
    }
    if force
        && let Err(e) =
            super::fleet::routes::empty_group(&state, &principal.acting_tenant, &group_id).await
    {
        return problem_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "Unavailable",
            format!("the group's computers could not be moved: {e}"),
        );
    }
    match state
        .groups
        .delete_group(&principal.acting_tenant, &group_id, force)
    {
        Ok(()) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "group.delete",
                AuditCategory::Group,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "computer_group",
                &group_id,
                &group_id,
                before,
                None,
                None,
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => group_err_response(e),
    }
}

async fn assignment_rules_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("assignment_rule.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let rules = state.groups.list_assignment_rules(&principal.acting_tenant);
    axum::Json(json!({ "items": rules })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentRuleInput {
    priority: i32,
    name: String,
    condition_expr: String,
    target_group_id: String,
    #[serde(default = "default_true_bool")]
    enabled: bool,
}

const fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceAssignmentRulesRequest {
    rules: Vec<AssignmentRuleInput>,
}

async fn assignment_rules_replace(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm("assignment_rule.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ReplaceAssignmentRulesRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let rules: Vec<AssignmentRule> = req
        .rules
        .into_iter()
        .map(|r| AssignmentRule {
            id: state.next_id().to_string(),
            tenant_id: principal.acting_tenant.clone(),
            priority: r.priority,
            name: r.name,
            condition_expr: r.condition_expr,
            target_group_id: r.target_group_id,
            enabled: r.enabled,
            is_catchall: false,
        })
        .collect();
    let before =
        serde_json::to_value(state.groups.list_assignment_rules(&principal.acting_tenant)).ok();
    match state
        .groups
        .replace_assignment_rules(&principal.acting_tenant, rules)
    {
        Ok(saved) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "assignment_rules.replace",
                AuditCategory::Group,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "assignment_rules",
                &principal.acting_tenant,
                &principal.acting_tenant,
                before,
                serde_json::to_value(&saved).ok(),
                None,
                None,
            )
            .await;
            if state.fleet.get().is_some()
                && let Err(e) = state.apply_assignment_rules().await
            {
                tracing::error!(error = %e, "assignment rules were not applied");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            axum::Json(json!({ "items": saved })).into_response()
        }
        Err(e) => group_err_response(e),
    }
}

async fn assignment_rules_preview(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("assignment_rule.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ReplaceAssignmentRulesRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let mut rules: Vec<AssignmentRule> = req
        .rules
        .into_iter()
        .map(|r| AssignmentRule {
            id: "preview".to_owned(),
            tenant_id: principal.acting_tenant.clone(),
            priority: r.priority,
            name: r.name,
            condition_expr: r.condition_expr,
            target_group_id: r.target_group_id,
            enabled: r.enabled,
            is_catchall: false,
        })
        .collect();
    // Append tenant's catch-all rule for accurate simulation.
    if let Some(catchall) = state
        .groups
        .list_assignment_rules(&principal.acting_tenant)
        .into_iter()
        .find(|r| r.is_catchall)
    {
        rules.push(catchall);
    }
    match state
        .groups
        .preview_assignment_rules(&principal.acting_tenant, &rules, state.now_secs())
    {
        Ok(moves) => {
            axum::Json(json!({ "moves_count": moves.len(), "moves": moves })).into_response()
        }
        Err(e) => group_err_response(e),
    }
}

async fn computer_effective_policy(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(computer_id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("computer.view_details"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let ancestors = state.tenants.ancestors_of(&principal.acting_tenant);
    let globals = state.policies.global_policies_for_ancestors(&ancestors);
    match state
        .groups
        .effective_policy(&principal.acting_tenant, &computer_id, &globals)
    {
        Ok(summary) => axum::Json(summary).into_response(),
        Err(e) => group_err_response(e),
    }
}

fn group_err_response(err: GroupError) -> Response {
    match err {
        GroupError::Validation(m) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            m,
        ),
        GroupError::NotFound(m) => problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m),
        GroupError::Conflict(m) => problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m),
        GroupError::PreconditionFailed { current_revision } => Problem {
            status: StatusCode::PRECONDITION_FAILED,
            slug: "precondition-failed",
            title: "Precondition failed",
            detail: format!("stale ETag/revision; current revision is {current_revision}"),
            extensions: Map::new(),
        }
        .with_extension("current_revision", json!(current_revision))
        .into_response(),
    }
}

// ============================================================================
// Policy Lifecycle & Rule Group Handlers (#133, #134)
// ============================================================================

async fn policies_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal =
        match authorize_list_request(&state, &headers, &Method::GET, perm("policy.view")).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let q = parse_query_map(raw.as_deref());
    let include_deleted = q.get("recycle_bin").is_some_and(|v| v == "true");
    let now_secs = state.now_secs();
    let items: Vec<_> = state
        .policies
        .list_policies(&principal.acting_tenant, include_deleted)
        .into_iter()
        .filter(|p| {
            principal_can_on_resource(
                &state,
                &principal,
                "policy.view",
                &ResourceRef {
                    tenant_id: principal.acting_tenant.clone(),
                    policy_id: Some(p.id.clone()),
                    ..ResourceRef::default()
                },
                now_secs,
            )
        })
        .collect();
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePolicyRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    platform: Platform,
    #[serde(default)]
    scope_level: PolicyScopeLevel,
    #[serde(default)]
    group_name_prefix: Option<String>,
    #[serde(default)]
    overridable: OverridePermission,
    #[serde(default)]
    require_review: bool,
    #[serde(default = "default_reviewers")]
    required_reviewers: u8,
}

const fn default_reviewers() -> u8 {
    1
}

async fn policies_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::POST, perm("policy.create"), None).await
        {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let req: CreatePolicyRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let pol_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    match state.policies.create_policy(
        pol_id,
        principal.acting_tenant.clone(),
        req.name,
        req.description,
        req.platform,
        req.scope_level,
        req.group_name_prefix,
        req.overridable,
        req.require_review,
        req.required_reviewers,
    ) {
        Ok(pol) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "policy.create",
                AuditCategory::Policy,
                AuditOutcome::Success,
                AuditSeverity::Info,
                "policy",
                &pol.id,
                &pol.name,
                None,
                serde_json::to_value(&pol).ok(),
                None,
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(pol)).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

async fn policies_get(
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
    let Some(p) = state.policies.get_policy(&principal.acting_tenant, &id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "policy not found",
        );
    };
    axum::Json(p).into_response()
}

async fn policies_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("policy.delete"),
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
    match state
        .policies
        .soft_delete_policy(&principal.acting_tenant, &id, state.now_secs())
    {
        Ok(p) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "policy.delete",
                AuditCategory::Policy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "policy",
                &p.id,
                &p.name,
                None,
                serde_json::to_value(&p).ok(),
                None,
                None,
            )
            .await;
            axum::Json(p).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

async fn policies_restore(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("policy.restore"),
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
    match state.policies.restore_policy(&principal.acting_tenant, &id) {
        Ok(p) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "policy.restore",
                AuditCategory::Policy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "policy",
                &p.id,
                &p.name,
                None,
                serde_json::to_value(&p).ok(),
                None,
                None,
            )
            .await;
            axum::Json(p).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

async fn policies_lock(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("policy.edit_draft"),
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
    match state.policies.acquire_lock(
        &principal.acting_tenant,
        &id,
        &state.api_auth.person_behind(&principal.id),
        &principal.display_name,
        state.now_secs(),
        DEFAULT_LOCK_TTL_SECS,
    ) {
        Ok(lock) => axum::Json(lock).into_response(),
        Err(e) => policy_err_response(e),
    }
}

async fn policies_unlock(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("policy.edit_draft"),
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
    let q = parse_query_map(raw.as_deref());
    let force = q.get("override").is_some_and(|v| v == "true" || v == "1");
    let now_secs = state.now_secs();
    if force
        && !principal_can_on_resource(
            &state,
            &principal,
            "policy.lock_override",
            &ResourceRef {
                tenant_id: principal.acting_tenant.clone(),
                policy_id: Some(id.clone()),
                ..ResourceRef::default()
            },
            now_secs,
        )
    {
        return forbidden_missing_perm("policy.lock_override");
    }
    match state.policies.release_lock(
        &principal.acting_tenant,
        &id,
        &state.api_auth.person_behind(&principal.id),
        force,
        now_secs,
    ) {
        Ok(prev) => {
            if force {
                audit_action(
                    &state,
                    &principal,
                    &headers,
                    "policy.lock_override",
                    AuditCategory::Policy,
                    AuditOutcome::Success,
                    AuditSeverity::Warning,
                    "policy",
                    &id,
                    &id,
                    prev.and_then(|l| serde_json::to_value(l).ok()),
                    None,
                    None,
                    None,
                )
                .await;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveDraftRequest {
    document: PolicyDocument,
    #[serde(default)]
    keep_lock: bool,
}

pub(crate) async fn policies_save_draft(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::PUT,
        perm("policy.edit_draft"),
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
    let req: SaveDraftRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let draft_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    match state.policies.upsert_draft(
        draft_id,
        &principal.acting_tenant,
        &id,
        &state.api_auth.person_behind(&principal.id),
        req.document,
        req.keep_lock,
        state.now_secs(),
    ) {
        Ok(draft) => axum::Json(draft).into_response(),
        Err(e) => policy_err_response(e),
    }
}

async fn policies_submit_draft(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("policy.submit_for_review"),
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
    let actor = state.api_auth.person_behind(&principal.id);
    match state.policies.submit_draft_for_review_by(
        &principal.acting_tenant,
        &id,
        &actor,
        state.now_secs(),
    ) {
        Ok(draft) => axum::Json(draft).into_response(),
        Err(e) => policy_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewDraftRequest {
    decision: ReviewDecision,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    rule_comments: BTreeMap<String, String>,
    #[serde(default)]
    draft_id: Option<String>,
    #[serde(default)]
    content_sha256: Option<String>,
}

async fn policies_review_draft(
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
    let req: ReviewDraftRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let review_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    match state.policies.review_draft_bound(
        review_id,
        &principal.acting_tenant,
        &id,
        req.draft_id.as_deref(),
        req.content_sha256.as_deref(),
        &state.api_auth.person_behind(&principal.id),
        req.decision,
        req.comment,
        req.rule_comments,
        state.now_secs(),
    ) {
        Ok((draft, review)) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "policy.review",
                AuditCategory::Policy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "policy",
                &id,
                &id,
                None,
                serde_json::to_value(&review).ok(),
                Some(review.comment.clone()),
                None,
            )
            .await;
            axum::Json(json!({ "draft": draft, "review": review })).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishPolicyRequest {
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ticket_ref: Option<String>,
    #[serde(default = "default_source")]
    source: String,
    /// Linked harness run or simulation for "testing after change" (#211).
    #[serde(default)]
    test_evidence: Option<crate::governance::TestEvidenceLink>,
}

fn default_source() -> String {
    "api".to_owned()
}

async fn policies_publish(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("policy.publish"),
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
    let req: PublishPolicyRequest = if body.is_empty() {
        PublishPolicyRequest {
            reason: String::new(),
            ticket_ref: None,
            source: default_source(),
            test_evidence: None,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    // Ruleset governance gates (#211): metadata and testing after change.
    if let Err(r) = crate::governance::routes::check_publish(
        &state,
        &principal.acting_tenant,
        &id,
        req.test_evidence.as_ref(),
    ) {
        return *r;
    }
    let rev_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let actor = state.api_auth.person_behind(&principal.id);
    match state.policies.publish_draft(
        rev_id,
        &principal.acting_tenant,
        &id,
        &actor,
        req.reason.clone(),
        req.ticket_ref.clone(),
        req.source,
        state.now_secs(),
    ) {
        Ok(rev) => {
            state
                .governance
                .record_published_rules(&principal.acting_tenant, &rev);
            if let Some(pol) = state.policies.get_policy(&principal.acting_tenant, &id) {
                state
                    .policy_lint
                    .record_published_revision(&pol, &rev, rev.published_at_secs);
            }
            if let Some(link) = req.test_evidence.clone() {
                state.governance.record_test_evidence(
                    &principal.acting_tenant,
                    crate::governance::TestEvidenceRecord {
                        policy_id: rev.policy_id.clone(),
                        revision_no: rev.revision_no,
                        link,
                        recorded_by: principal.id.clone(),
                        recorded_at_secs: rev.published_at_secs,
                    },
                );
            }
            // Queue into tenant pending deploy queue (#135).
            state.deploy.enqueue_pending(
                &principal.acting_tenant,
                PendingQueueItem {
                    policy_id: rev.policy_id.clone(),
                    revision_no: rev.revision_no,
                    published_by: principal.id.clone(),
                    published_at_secs: rev.published_at_secs,
                    diff_summary: format!("revision {}", rev.revision_no),
                },
            );
            audit_action(
                &state,
                &principal,
                &headers,
                "policy.publish",
                AuditCategory::Policy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "policy_revision",
                &rev.id,
                &format!("{}:r{}", rev.policy_id, rev.revision_no),
                None,
                Some(json!({
                    "revision_no": rev.revision_no,
                    "content_sha256": rev.content_sha256,
                })),
                Some(req.reason),
                req.ticket_ref,
            )
            .await;
            state.publish_live_event(
                &principal.acting_tenant,
                "policy.published",
                json!({
                    "policy_id": rev.policy_id,
                    "revision_no": rev.revision_no,
                    "content_sha256": rev.content_sha256,
                }),
            );
            (StatusCode::CREATED, axum::Json(rev)).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

async fn policies_revisions(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::GET,
        perm("policy.view_history"),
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
    let items = state.policies.list_revisions(&principal.acting_tenant, &id);
    axum::Json(json!({ "items": items })).into_response()
}

async fn policies_diff(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::GET,
        perm("policy.view_history"),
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
    let q = parse_query_map(raw.as_deref());
    let (Some(from_rev), Some(to_rev)) = (
        q.get("from").and_then(|v| v.parse::<i64>().ok()),
        q.get("to").and_then(|v| v.parse::<i64>().ok()),
    ) else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "query parameters 'from' and 'to' revision numbers are required",
        );
    };
    match state
        .policies
        .diff_revisions(&principal.acting_tenant, &id, from_rev, to_rev)
    {
        Ok(diff) => {
            if q.get("format")
                .is_some_and(|f| f == "markdown" || f == "md")
            {
                (
                    [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
                    render_diff_markdown(&diff),
                )
                    .into_response()
            } else {
                let mut res = axum::Json(diff).into_response();
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/vnd.palisade.diff+json"),
                );
                res
            }
        }
        Err(e) => policy_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackPolicyRequest {
    target_revision: i64,
    reason: String,
    #[serde(default)]
    ticket_ref: Option<String>,
}

async fn policies_rollback(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("policy.rollback"),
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
    let req: RollbackPolicyRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let rev_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    match state.policies.rollback_to_revision(
        rev_id,
        &principal.acting_tenant,
        &id,
        req.target_revision,
        &principal.id,
        req.reason.clone(),
        req.ticket_ref.clone(),
        state.now_secs(),
    ) {
        Ok(rev) => {
            state
                .governance
                .record_published_rules(&principal.acting_tenant, &rev);
            // Replaces the queued revision being rolled back, which would
            // otherwise stay the one offered for deployment.
            state.deploy.enqueue_pending(
                &principal.acting_tenant,
                PendingQueueItem {
                    policy_id: rev.policy_id.clone(),
                    revision_no: rev.revision_no,
                    published_by: principal.id.clone(),
                    published_at_secs: rev.published_at_secs,
                    diff_summary: format!(
                        "revision {} (rollback to {})",
                        rev.revision_no, req.target_revision
                    ),
                },
            );
            audit_action(
                &state,
                &principal,
                &headers,
                "policy.rollback",
                AuditCategory::Policy,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "policy_revision",
                &rev.id,
                &format!("{}:r{}", rev.policy_id, rev.revision_no),
                None,
                Some(json!({
                    "new_revision_no": rev.revision_no,
                    "rolled_back_from": rev.rolled_back_from,
                    "content_sha256": rev.content_sha256,
                })),
                Some(req.reason),
                req.ticket_ref,
            )
            .await;
            state.publish_live_event(
                &principal.acting_tenant,
                "policy.rolled_back",
                json!({
                    "policy_id": rev.policy_id,
                    "revision_no": rev.revision_no,
                    "content_sha256": rev.content_sha256,
                }),
            );
            (StatusCode::CREATED, axum::Json(rev)).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

async fn rule_groups_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_list_request(&state, &headers, &Method::GET, perm("rule_group.view")).await
        {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let now_secs = state.now_secs();
    let items: Vec<_> = state
        .policies
        .list_rule_groups(&principal.acting_tenant)
        .into_iter()
        .filter(|rg| {
            principal_can_on_resource(
                &state,
                &principal,
                "rule_group.view",
                &ResourceRef {
                    tenant_id: principal.acting_tenant.clone(),
                    rule_group_id: Some(rg.id.clone()),
                    ..ResourceRef::default()
                },
                now_secs,
            )
        })
        .collect();
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRuleGroupRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    action: RuleGroupAction,
    #[serde(default)]
    platform: Platform,
    #[serde(default)]
    entries: Vec<PolicyRule>,
    #[serde(default)]
    child_group_ids: Vec<String>,
}

async fn rule_groups_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("rule_group.manage_own"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateRuleGroupRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let rg_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let owner_id = state.api_auth.person_behind(&principal.id);
    match state.policies.create_rule_group(
        rg_id,
        principal.acting_tenant.clone(),
        req.name,
        req.description,
        req.action,
        req.platform,
        owner_id,
        false,
        req.entries,
        req.child_group_ids,
    ) {
        Ok(rg) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "rule_group.create",
                AuditCategory::Rule,
                AuditOutcome::Success,
                AuditSeverity::Info,
                "rule_group",
                &rg.id,
                &rg.name,
                None,
                serde_json::to_value(&rg).ok(),
                None,
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(rg)).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRuleGroupRequest {
    entries: Vec<PolicyRule>,
    #[serde(default)]
    child_group_ids: Vec<String>,
}

async fn rule_groups_update(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::PUT,
        perm("rule_group.manage_own"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            rule_group_id: Some(id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: UpdateRuleGroupRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let can_any = principal_can_on_resource(
        &state,
        &principal,
        "rule_group.manage_any",
        &ResourceRef {
            tenant_id: principal.acting_tenant.clone(),
            rule_group_id: Some(id.clone()),
            ..ResourceRef::default()
        },
        state.now_secs(),
    );
    let before = state
        .policies
        .list_rule_groups(&principal.acting_tenant)
        .into_iter()
        .find(|rg| rg.id == id)
        .and_then(|rg| serde_json::to_value(rg).ok());
    let actor_id = state.api_auth.person_behind(&principal.id);
    match state.policies.update_rule_group(
        &principal.acting_tenant,
        &id,
        &actor_id,
        can_any,
        req.entries,
        req.child_group_ids,
    ) {
        Ok(rg) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "rule_group.update",
                AuditCategory::Rule,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "rule_group",
                &rg.id,
                &rg.name,
                before,
                serde_json::to_value(&rg).ok(),
                None,
                None,
            )
            .await;
            axum::Json(rg).into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

async fn rule_groups_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("rule_group.manage_own"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            rule_group_id: Some(id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let can_any = principal_can_on_resource(
        &state,
        &principal,
        "rule_group.manage_any",
        &ResourceRef {
            tenant_id: principal.acting_tenant.clone(),
            rule_group_id: Some(id.clone()),
            ..ResourceRef::default()
        },
        state.now_secs(),
    );
    let actor_id = state.api_auth.person_behind(&principal.id);
    match state
        .policies
        .delete_rule_group(&principal.acting_tenant, &id, &actor_id, can_any)
    {
        Ok(()) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "rule_group.delete",
                AuditCategory::Rule,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "rule_group",
                &id,
                &id,
                None,
                None,
                None,
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => policy_err_response(e),
    }
}

fn policy_err_response(err: PolicyError) -> Response {
    match err {
        PolicyError::Validation(m) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            m,
        ),
        PolicyError::NotFound(m) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m)
        }
        PolicyError::Locked {
            holder_id,
            holder_display,
            expires_at_secs,
        } => Problem {
            status: StatusCode::LOCKED,
            slug: "locked",
            title: "Policy locked",
            detail: format!("policy is checked out by {holder_display}"),
            extensions: Map::new(),
        }
        .with_extension("holder_id", json!(holder_id))
        .with_extension("expires_at_secs", json!(expires_at_secs))
        .into_response(),
        PolicyError::ReviewRequired(m) => problem_resp(
            StatusCode::CONFLICT,
            "review-required",
            "Review required",
            m,
        ),
        PolicyError::Conflict {
            message,
            references,
        } => Problem {
            status: StatusCode::CONFLICT,
            slug: "in-use",
            title: "Conflict",
            detail: message,
            extensions: Map::new(),
        }
        .with_extension("references", json!(references))
        .into_response(),
        PolicyError::OwnershipDenied(m) => {
            problem_resp(StatusCode::FORBIDDEN, "forbidden", "Forbidden", m)
        }
    }
}

// ============================================================================
// Deployments, Rings & Emergency Lockdown (#135)
// ============================================================================

async fn deploy_queue(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("deploy.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let items = state.deploy.list_pending(&principal.acting_tenant);
    axum::Json(json!({ "pending_count": items.len(), "items": items })).into_response()
}

async fn deploy_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("deploy.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let items = state.deploy.list_deployments(&principal.acting_tenant);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartDeployRequest {
    items: Vec<DeployItem>,
    strategy: RolloutStrategy,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ticket_ref: Option<String>,
}

async fn deploy_start(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("deploy.execute"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: StartDeployRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };

    if state.fleet.get().is_some_and(|f| !f.can_publish()) {
        return problem_resp(
            StatusCode::CONFLICT,
            "no-policy-signing-key",
            "Policy cannot be signed",
            "Computers accept only signed policy, and this server has no enrol.policy_key_file.",
        );
    }

    // Verify every deployment item references a live policy in this tenant,
    // an already-published revision, and the policy's real active revision as
    // its rollback baseline.
    let mut seen_policies = BTreeSet::new();
    for item in &req.items {
        if !seen_policies.insert(item.policy_id.as_str()) {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                format!("duplicate policy '{}' in deployment items", item.policy_id),
            );
        }
        let Some(policy) = state
            .policies
            .get_policy(&principal.acting_tenant, &item.policy_id)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                format!("policy '{}' not found in tenant", item.policy_id),
            );
        };
        if policy.deleted_at_secs.is_some() {
            return problem_resp(
                StatusCode::CONFLICT,
                "conflict",
                "Conflict",
                format!("cannot deploy soft-deleted policy '{}'", item.policy_id),
            );
        }
        if state
            .policies
            .get_revision(&principal.acting_tenant, &item.policy_id, item.revision_no)
            .is_none()
        {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                format!(
                    "policy '{}' revision {} is not published",
                    item.policy_id, item.revision_no
                ),
            );
        }
        if item.previous_revision_no != policy.active_revision_no {
            return problem_resp(
                StatusCode::CONFLICT,
                "conflict",
                "Conflict",
                format!(
                    "previous_revision_no {:?} does not match policy '{}' active revision {:?}",
                    item.previous_revision_no, item.policy_id, policy.active_revision_no
                ),
            );
        }
    }

    let dep_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let corr_id = match next_id_or_500(&state) {
        Ok(id) => id.to_string(),
        Err(r) => return *r,
    };
    match state.deploy.start_deployment(
        dep_id,
        principal.acting_tenant.clone(),
        req.items,
        req.strategy,
        principal.id.clone(),
        req.reason.clone(),
        req.ticket_ref.clone(),
        corr_id,
        state.now_secs(),
    ) {
        Ok(dep) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.start",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "deployment",
                &dep.id,
                &dep.id,
                None,
                serde_json::to_value(&dep).ok(),
                Some(req.reason),
                req.ticket_ref,
            )
            .await;
            state.publish_live_event(
                &principal.acting_tenant,
                "deployment.started",
                json!({
                    "deployment_id": dep.id,
                    "items": dep.items.len(),
                }),
            );
            (StatusCode::CREATED, axum::Json(dep)).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn deploy_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("deploy.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let Some(dep) = state.deploy.get_deployment(&principal.acting_tenant, &id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "deployment not found",
        );
    };
    axum::Json(dep).into_response()
}

#[derive(Debug, Deserialize)]
struct EvaluateRingRequest {
    #[serde(default)]
    ring_index: Option<usize>,
    /// Ignored once computers report for themselves, except the approval.
    #[serde(flatten)]
    metrics: RingMetrics,
}

async fn deploy_evaluate(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("deploy.pause_resume"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: EvaluateRingRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let metrics = state
        .deploy
        .get_deployment(&principal.acting_tenant, &id)
        .and_then(|dep| state.ring_metrics(&dep))
        .map_or(req.metrics.clone(), |measured| RingMetrics {
            manual_approved: req.metrics.manual_approved,
            ..measured
        });
    match state.deploy.evaluate_ring_checked(
        &principal.acting_tenant,
        &id,
        req.ring_index,
        metrics,
        state.now_secs(),
    ) {
        Ok((dep, eval)) => {
            axum::Json(json!({ "deployment": dep, "evaluation": eval })).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn deploy_pause(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("deploy.pause_resume"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.deploy.pause(&principal.acting_tenant, &id) {
        Ok(dep) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.pause",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "deployment",
                &dep.id,
                &dep.id,
                None,
                Some(json!({ "state": dep.state, "current_ring": dep.current_ring })),
                None,
                None,
            )
            .await;
            axum::Json(dep).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn deploy_resume(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("deploy.pause_resume"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.deploy.resume(&principal.acting_tenant, &id) {
        Ok(dep) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.resume",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Notice,
                "deployment",
                &dep.id,
                &dep.id,
                None,
                Some(json!({ "state": dep.state, "current_ring": dep.current_ring })),
                None,
                None,
            )
            .await;
            axum::Json(dep).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn deploy_abort(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("deploy.pause_resume"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .deploy
        .abort(&principal.acting_tenant, &id, state.now_secs())
    {
        Ok(dep) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.abort",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "deployment",
                &dep.id,
                &dep.id,
                None,
                Some(json!({ "state": dep.state, "current_ring": dep.current_ring })),
                None,
                None,
            )
            .await;
            axum::Json(dep).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn deploy_advance(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("deploy.pause_resume"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .deploy
        .advance_now(&principal.acting_tenant, &id, state.now_secs())
    {
        Ok(dep) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.advance",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Warning,
                "deployment",
                &dep.id,
                &dep.id,
                None,
                Some(json!({ "state": dep.state, "current_ring": dep.current_ring })),
                None,
                None,
            )
            .await;
            axum::Json(dep).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn lockdown_status(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("deploy.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let status = state.deploy.lockdown_status(&principal.acting_tenant);
    axum::Json(json!({
        "active": status.as_ref().is_some_and(|l| l.active),
        "lockdown": status,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateLockdownRequest {
    reason: String,
    confirm: String,
    #[serde(default = "default_true_bool")]
    suspend_windows: bool,
    #[serde(default = "default_true_bool")]
    disable_self_approval: bool,
}

fn require_interactive_mfa_step_up(principal: &Principal) -> Result<(), Box<Response>> {
    if !principal.is_cookie_auth {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "step-up-required",
            "Step-up MFA required",
            "emergency lockdown operations require an interactive session with recent MFA step-up; bearer tokens cannot bypass MFA",
        )));
    }
    if principal.auth_method != AuthMethod::PasswordTotp {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "mfa-required",
            "MFA required",
            "emergency lockdown operations require a verified MFA (TOTP) step-up authentication",
        )));
    }
    Ok(())
}

async fn lockdown_activate(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("deploy.emergency_lockdown"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_interactive_mfa_step_up(&principal) {
        return *r;
    }
    let req: ActivateLockdownRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.confirm != "LOCKDOWN" {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Confirmation required",
            "typed confirmation must equal \"LOCKDOWN\"",
        );
    }
    if req.reason.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "lockdown reason must not be empty",
        );
    }
    let ld_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };

    // Serialize activation and restoration so mode snapshotting and lockdown
    // state transitions never race or leave partially switched modes on error.
    let activation = {
        let _guard = state
            .lockdown_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .deploy
            .lockdown_status(&principal.acting_tenant)
            .is_some_and(|l| l.active)
        {
            Err(DeployError::Conflict(
                "emergency lockdown is already active for this tenant".to_owned(),
            ))
        } else {
            let (group_snap, computer_snap) = state
                .groups
                .apply_lockdown_snapshot(&principal.acting_tenant);
            match state.deploy.activate_lockdown(
                ld_id,
                principal.acting_tenant.clone(),
                req.reason.clone(),
                principal.id.clone(),
                req.suspend_windows,
                req.disable_self_approval,
                group_snap.clone(),
                computer_snap.clone(),
                state.now_secs(),
            ) {
                Ok(ld) => Ok(ld),
                Err(e) => {
                    // Roll back the mode switches if activation failed.
                    state.groups.restore_lockdown_snapshot(
                        &principal.acting_tenant,
                        &group_snap,
                        &computer_snap,
                    );
                    Err(e)
                }
            }
        }
    };

    match activation {
        Ok(ld) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.emergency_lockdown",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Critical,
                "emergency_lockdown",
                &ld.id,
                &principal.acting_tenant,
                None,
                serde_json::to_value(&ld).ok(),
                Some(req.reason),
                None,
            )
            .await;
            (StatusCode::CREATED, axum::Json(ld)).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

async fn lockdown_restore(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("deploy.restore_from_lockdown"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_interactive_mfa_step_up(&principal) {
        return *r;
    }
    let restored = {
        let _guard = state
            .lockdown_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match state.deploy.restore_lockdown(
            &principal.acting_tenant,
            principal.id.clone(),
            state.now_secs(),
        ) {
            Ok(ld) => {
                state.groups.restore_lockdown_snapshot(
                    &principal.acting_tenant,
                    &ld.group_modes_snapshot,
                    &ld.computer_modes_snapshot,
                );
                Ok(ld)
            }
            Err(e) => Err(e),
        }
    };
    match restored {
        Ok(ld) => {
            audit_action(
                &state,
                &principal,
                &headers,
                "deploy.restore_from_lockdown",
                AuditCategory::Deploy,
                AuditOutcome::Success,
                AuditSeverity::Critical,
                "emergency_lockdown",
                &ld.id,
                &principal.acting_tenant,
                None,
                serde_json::to_value(&ld).ok(),
                None,
                None,
            )
            .await;
            axum::Json(ld).into_response()
        }
        Err(e) => deploy_err_response(e),
    }
}

fn deploy_err_response(err: DeployError) -> Response {
    match err {
        DeployError::Validation(m) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            m,
        ),
        DeployError::NotFound(m) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m)
        }
        DeployError::Conflict(m) => problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m),
    }
}

// ============================================================================
// Jobs, Events Search, Saved Searches, Privacy & Server Health
// ============================================================================

async fn jobs_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("instance.health_view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.jobs.list(&principal.acting_tenant);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnqueueJobRequest {
    job_type: String,
}

const ALLOWED_JOB_TYPES: &[&str] = &[
    "export",
    "audit_verify",
    "policy_diff",
    "deployment_reconcile",
];

fn required_permission_for_job_type(job_type: &str) -> Option<&'static str> {
    match job_type {
        "export" => Some("event.export"),
        "audit_verify" => Some("audit.verify_chain"),
        "policy_diff" => Some("policy.view_history"),
        "deployment_reconcile" => Some("deploy.view"),
        _ => None,
    }
}

fn principal_can_access_job(
    state: &MgmtState,
    principal: &Principal,
    job: &BackgroundJob,
    for_cancel: bool,
) -> bool {
    let is_owner = job.created_by == principal.id
        || state.api_auth.person_behind(&job.created_by)
            == state.api_auth.person_behind(&principal.id);
    if is_owner {
        return true;
    }
    if for_cancel {
        principal.permissions.contains("tenant.update")
            || principal.permissions.contains("instance.settings_manage")
    } else {
        principal.permissions.contains("instance.health_view")
            || principal.permissions.contains("tenant.update")
            || principal.permissions.contains("instance.settings_manage")
    }
}

async fn jobs_create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::POST, perm("api.use"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let req: EnqueueJobRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(required_perm) = required_permission_for_job_type(req.job_type.as_str()) else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!(
                "unsupported job_type '{}'; allowed values: {}",
                req.job_type,
                ALLOWED_JOB_TYPES.join(", ")
            ),
        );
    };
    if !principal.permissions.contains(required_perm) {
        return forbidden_missing_perm(required_perm);
    }
    let job_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let Some(job) = state.jobs.try_enqueue(
        job_id,
        principal.acting_tenant.clone(),
        req.job_type.clone(),
        principal.id.clone(),
        state.now_secs(),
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

    // Execute the queued job asynchronously while respecting cancellation.
    let bg_state = state.clone();
    let bg_tenant = principal.acting_tenant.clone();
    let bg_job_id = job.id.clone();
    let bg_job_type = req.job_type;
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        if bg_state.jobs.mark_running(&bg_job_id, 10).is_none() {
            return;
        }
        let result = match bg_job_type.as_str() {
            "audit_verify" => match verify_audit_chain(&bg_state, &bg_tenant).await {
                Ok(verdict) => serde_json::to_value(verdict).unwrap_or(Value::Null),
                Err(e) => {
                    bg_state.jobs.fail(
                        &bg_job_id,
                        format!("audit verification failed: {e}"),
                        bg_state.now_secs(),
                    );
                    return;
                }
            },
            "deployment_reconcile" => {
                let active = bg_state.deploy.list_deployments(&bg_tenant).len();
                let pending = bg_state.deploy.list_pending(&bg_tenant).len();
                json!({ "deployments": active, "pending_queue": pending })
            }
            _ => json!({ "job_type": bg_job_type, "completed": true }),
        };
        bg_state
            .jobs
            .complete(&bg_job_id, result, bg_state.now_secs());
    });

    let loc = format!("/api/v1/jobs/{}", job.id);
    let mut res = (StatusCode::ACCEPTED, axum::Json(job)).into_response();
    if let Ok(v) = HeaderValue::from_str(&loc) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res
}

async fn jobs_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("api.use"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let Some(job) = state.jobs.get(&principal.acting_tenant, &id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "job not found",
        );
    };
    if !principal_can_access_job(&state, &principal, &job, false) {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "only the job creator or a tenant administrator may view this job",
        );
    }
    axum::Json(job).into_response()
}

async fn jobs_cancel(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::DELETE, perm("api.use"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let Some(existing) = state.jobs.get(&principal.acting_tenant, &id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "job not found",
        );
    };
    if !principal_can_access_job(&state, &principal, &existing, true) {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "only the job creator or a tenant administrator may cancel this job",
        );
    }
    let Some(job) = state
        .jobs
        .cancel(&principal.acting_tenant, &id, state.now_secs())
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "job not found",
        );
    };
    axum::Json(job).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventSearchRequest {
    #[serde(default)]
    query: String,
}

async fn events_search(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::POST, perm("event.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let req: EventSearchRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state
        .search_events(&principal.acting_tenant, &req.query, &principal.permissions)
        .await
    {
        Ok(resp) => {
            // Every event search is audited (#202).
            audit_action(
                &state,
                &principal,
                &headers,
                "admin.events.searched",
                AuditCategory::Audit,
                AuditOutcome::Success,
                AuditSeverity::Info,
                "events",
                &principal.acting_tenant,
                "event_search",
                None,
                Some(json!({ "query": req.query, "total": resp.total })),
                None,
                None,
            )
            .await;
            axum::Json(resp).into_response()
        }
        Err(e) => search_err_response(e),
    }
}

/// The answer to a search that failed.
pub(crate) fn search_err_response(e: super::fleet::events::SearchError) -> Response {
    match e {
        super::fleet::events::SearchError::Query(e) => pql_err_response(e),
        super::fleet::events::SearchError::Db(e) => {
            tracing::warn!(error = %e, "an event search failed");
            problem_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                "search-failed",
                "Search failed",
                "The events could not be searched in time. Narrow the time range or the query.",
            )
        }
    }
}

async fn saved_searches_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("event.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let items = state
        .events
        .list_saved_searches(&principal.acting_tenant, &principal.id);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSavedSearchRequest {
    domain: PqlDomain,
    name: String,
    #[serde(default)]
    description: String,
    query_text: String,
    #[serde(default)]
    shared: bool,
    #[serde(default)]
    pinned: bool,
}

async fn saved_searches_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("event.saved_search_manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateSavedSearchRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(e) = pql::parse_and_validate(&req.query_text, req.domain, &principal.permissions) {
        return pql_err_response(e);
    }
    let search_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let saved = state.events.save_search(super::api::SavedSearch {
        id: search_id.to_string(),
        tenant_id: principal.acting_tenant.clone(),
        domain: req.domain,
        name: req.name,
        description: req.description,
        query_text: req.query_text,
        owner_id: principal.id.clone(),
        shared: req.shared,
        pinned: req.pinned,
    });
    (StatusCode::CREATED, axum::Json(saved)).into_response()
}

async fn saved_searches_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("event.saved_search_manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !state
        .events
        .delete_saved_search_for_principal(&principal.acting_tenant, &principal.id, &id)
    {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "saved search not found",
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivacySubjectRequest {
    subject_kind: String,
    subject_id: String,
    #[serde(default)]
    reason: String,
}

async fn privacy_export(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("privacy.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PrivacySubjectRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if !matches!(req.subject_kind.as_str(), "user" | "device") {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "subject_kind must be 'user' or 'device'",
        );
    }
    let records =
        state
            .events
            .export_subject(&principal.acting_tenant, &req.subject_kind, &req.subject_id);
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "privacy.export",
        AuditCategory::Export,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        &req.subject_kind,
        &req.subject_id,
        &req.subject_id,
        None,
        Some(json!({ "exported_events": records.len() })),
        Some(req.reason),
        None,
    )
    .await
    {
        return *r;
    }
    axum::Json(json!({
        "tenant_id": principal.acting_tenant,
        "subject_kind": req.subject_kind,
        "subject_id": req.subject_id,
        "events": records,
    }))
    .into_response()
}

async fn privacy_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("privacy.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PrivacySubjectRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let hold_kind = match req.subject_kind.as_str() {
        "user" => LegalHoldTargetKind::User,
        "device" => LegalHoldTargetKind::Device,
        _ => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "subject_kind must be 'user' or 'device'",
            );
        }
    };
    let cert_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };

    // Events that agents uploaded are hash-chained evidence, which this
    // cannot remove. Saying it did would be worse than refusing.
    match state
        .fleet_events_match(&principal.acting_tenant, &req.subject_kind, &req.subject_id)
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            return problem_resp(
                StatusCode::CONFLICT,
                "evidence-retained",
                "Events cannot be erased",
                "Events uploaded by enrolled computers name this subject. They are hash-chained evidence and are not erased. Nothing was deleted.",
            );
        }
        Err(e) => return search_err_response(super::fleet::events::SearchError::Db(e)),
    }

    // Serialize legal-hold evaluation and erasure so a concurrently created
    // hold cannot be bypassed mid-delete.
    let deletion = {
        let _guard = state
            .privacy_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (equivalent_ids, group_ids) = state.events.subject_hold_identifiers(
            &principal.acting_tenant,
            &req.subject_kind,
            &req.subject_id,
        );
        if let Some(hold) = state.legal_holds.active_hold_for_subject_and_rows(
            &principal.acting_tenant,
            hold_kind,
            &req.subject_id,
            &equivalent_ids,
            &group_ids,
        ) {
            Err(hold)
        } else {
            let removed = state.events.delete_subject(
                &principal.acting_tenant,
                &req.subject_kind,
                &req.subject_id,
            );
            state
                .siem_export
                .delete_where(&principal.acting_tenant, |r| {
                    r.body.as_object().is_some_and(|m| {
                        super::api::match_subject(m, &req.subject_kind, &req.subject_id)
                    })
                });
            Ok(removed)
        }
    };

    let removed = match deletion {
        Ok(n) => n,
        Err(hold) => {
            return Problem {
                status: StatusCode::CONFLICT,
                slug: "legal-hold-active",
                title: "Legal hold active",
                detail: format!("deletion blocked by active legal hold {}", hold.id),
                extensions: Map::new(),
            }
            .with_extension("legal_hold_id", json!(hold.id))
            .into_response();
        }
    };

    let cert = super::api::DeletionCertificate {
        certificate_id: cert_id.to_string(),
        tenant_id: principal.acting_tenant.clone(),
        subject_kind: req.subject_kind.clone(),
        subject_id: req.subject_id.clone(),
        events_removed: removed,
        admin_audit_preserved: true,
        completed_at_secs: state.now_secs(),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "privacy.delete",
        AuditCategory::Audit,
        AuditOutcome::Success,
        AuditSeverity::Critical,
        &req.subject_kind,
        &req.subject_id,
        &req.subject_id,
        None,
        serde_json::to_value(&cert).ok(),
        Some(req.reason),
        None,
    )
    .await
    {
        return *r;
    }
    axum::Json(cert).into_response()
}

async fn legal_holds_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("privacy.manage"), None).await
        {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let items = state.legal_holds.list(&principal.acting_tenant);
    axum::Json(json!({ "items": items })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateLegalHoldRequest {
    target_kind: LegalHoldTargetKind,
    target_id: String,
    reason: String,
}

async fn legal_holds_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("privacy.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateLegalHoldRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let hold_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let hold = {
        let _guard = state
            .privacy_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.legal_holds.create(
            hold_id,
            principal.acting_tenant.clone(),
            req.target_kind,
            req.target_id,
            req.reason.clone(),
            principal.id.clone(),
            state.now_secs(),
        )
    };
    audit_action(
        &state,
        &principal,
        &headers,
        "privacy.legal_hold.create",
        AuditCategory::Audit,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "legal_hold",
        &hold.id,
        &hold.target_id,
        None,
        serde_json::to_value(&hold).ok(),
        Some(req.reason),
        None,
    )
    .await;
    (StatusCode::CREATED, axum::Json(hold)).into_response()
}

async fn legal_holds_release(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("privacy.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(hold) = state
        .legal_holds
        .release(&principal.acting_tenant, &id, &principal.id)
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "legal hold not found",
        );
    };
    audit_action(
        &state,
        &principal,
        &headers,
        "privacy.legal_hold.release",
        AuditCategory::Audit,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "legal_hold",
        &hold.id,
        &hold.target_id,
        None,
        serde_json::to_value(&hold).ok(),
        None,
        None,
    )
    .await;
    axum::Json(hold).into_response()
}

async fn server_health(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("instance.health_view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let chain = match verify_audit_chain(&state, &principal.acting_tenant).await {
        Ok(v) => v,
        Err(e) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Health check failed",
                e.to_string(),
            );
        }
    };
    let muted = state
        .muted_health
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let snap = evaluate_server_health(
        state.process_health().map(std::sync::Arc::as_ref),
        &state.jobs,
        &chain,
        &muted,
    );
    axum::Json(snap).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MuteHealthRequest {
    reason: String,
}

async fn server_health_mute(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(indicator_id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("instance.settings_manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: MuteHealthRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.reason.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "mute reason must not be empty",
        );
    }
    state
        .muted_health
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(indicator_id.clone(), req.reason.clone());
    audit_action(
        &state,
        &principal,
        &headers,
        "health.indicator.muted",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "health_indicator",
        &indicator_id,
        &indicator_id,
        None,
        Some(json!({ "reason": req.reason })),
        Some(req.reason),
        None,
    )
    .await;
    axum::Json(json!({ "muted": true, "indicator_id": indicator_id })).into_response()
}

pub(crate) fn pql_err_response(err: PqlError) -> Response {
    match err {
        PqlError::ForbiddenField { field, permission } => Problem {
            status: StatusCode::FORBIDDEN,
            slug: "forbidden",
            title: "Forbidden",
            detail: format!("filtering on '{field}' requires permission '{permission}'"),
            extensions: Map::new(),
        }
        .with_extension("missing_permission", json!(permission))
        .into_response(),
        other => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Invalid PQL query",
            other.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mgmt::rbac::lookup_permission;
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::events::TenantId;
    use tower::ServiceExt;

    use crate::config::{BindTarget, ListenerKind, ListenerSettings};
    use crate::http::{AppState, apply_stack};
    use crate::token::CreateTokenRequest;

    fn test_app(state: MgmtState) -> Router {
        let settings = ListenerSettings {
            kind: ListenerKind::Admin,
            bind: BindTarget::Ip([127, 0, 0, 1].into()),
            port: 8443,
            public_url: None,
            body_limit: 16 * 1024 * 1024,
            request_timeout: std::time::Duration::from_secs(30),
            max_connections: 16,
            client_ca_file: None,
        };
        let health = std::sync::Arc::new(crate::health::Health::new([ListenerKind::Admin]));
        let base = crate::http::routes(AppState {
            health,
            detailed_health: false,
        });
        apply_stack(base.merge(router(state)), &settings)
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, headers, body)
    }

    fn issue_token(state: &MgmtState, scopes: Vec<&str>) -> String {
        let issued = state
            .api_tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(state.root_tenant_id),
                    env: "test".to_owned(),
                    scopes: scopes.into_iter().map(str::to_owned).collect(),
                    description: "test token".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    /// Router-walk test (#131, #185, #229):
    /// 1. Every route in `ROUTE_SPECS` declares a valid catalogue permission (or
    ///    belongs to the strict public/self-auth allowlist) and appears in
    ///    `/api/v1/openapi.json`.
    /// 2. Every non-public route rejects unauthenticated callers with 401.
    /// 3. Every permission-gated route rejects an unprivileged caller with 403
    ///    naming the exact `missing_permission`.
    #[tokio::test]
    async fn router_walk_enforces_explicit_permissions_and_openapi_coverage() {
        let state = MgmtState::for_tests();
        let no_perms_token = issue_token(&state, vec![]);
        let mut app = test_app(state.clone());

        // Fetch generated OpenAPI 3.1 document.
        let (st, hdrs, spec) = send(
            &app,
            Request::get("/api/v1/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(spec["openapi"], "3.1.0");
        // Security headers must be present on management responses (#229).
        assert!(hdrs.contains_key(header::CONTENT_SECURITY_POLICY));
        assert!(hdrs.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert_eq!(hdrs[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(hdrs["cross-origin-opener-policy"], "same-origin");
        assert!(hdrs.contains_key("permissions-policy"));

        let paths = spec["paths"].as_object().unwrap();

        for (idx, route) in ROUTE_SPECS.iter().enumerate() {
            // ROUTE_SPECS exceeds 300 routes (2 requests/route > 600/min per-IP
            // mgmt_api limit), so rotate the test RateLimiter every 100 routes
            // without weakening the production rate limit.
            if idx > 0 && idx % 100 == 0 {
                app = test_app(MgmtState {
                    rate_limiter: std::sync::Arc::new(crate::mgmt::api::RateLimiter::default()),
                    ..state.clone()
                });
            }
            let method_lower = route.method.to_ascii_lowercase();
            assert!(
                paths
                    .get(route.path)
                    .and_then(|v| v.get(&method_lower))
                    .is_some(),
                "route {} {} missing from /api/v1/openapi.json",
                route.method,
                route.path
            );

            let sample_uri = route
                .path
                .replace("{id}", "00000000-0000-7000-8000-000000000001")
                .replace("{group}", "00000000-0000-7000-8000-000000000001")
                .replace("{delivery_id}", "00000000-0000-7000-8000-000000000002")
                .replace("{section}", "smtp");

            match route.access {
                RouteAccess::Public => {
                    assert!(
                        matches!(
                            route.path,
                            "/.well-known/security.txt"
                                | "/.well-known/jwks.json"
                                | "/api/v1/about"
                                | "/api/v1/openapi.json"
                                | "/api/v1/auth/login"
                                | "/api/v1/oauth/token"
                                | "/api/v1/approvals/channels/chat/{id}/callback"
                                | "/api/v1/approvals/channels/inbound/{id}"
                                // Authenticated by the connector's HMAC
                                // signature, not a Palisade credential.
                                | "/api/v1/integrations/itsm/connectors/{id}/inbound"
                                // Authenticated by the GitOps source's HMAC
                                // webhook secret, not a Palisade credential.
                                | "/api/v1/gitops-sources/{id}/hooks"
                        ),
                        "unexpected public route {}",
                        route.path
                    );
                }
                RouteAccess::AuthenticatedSelf => {
                    let req = Request::builder()
                        .method(route.method)
                        .uri(&sample_uri)
                        .body(Body::empty())
                        .unwrap();
                    let (status, _, _) = send(&app, req).await;
                    assert_eq!(
                        status,
                        StatusCode::UNAUTHORIZED,
                        "route {} {} must reject unauthenticated requests",
                        route.method,
                        route.path
                    );
                }
                RouteAccess::Permission { perm, .. } => {
                    assert!(
                        lookup_permission(perm).is_some(),
                        "route {} {} declares unknown permission '{perm}'",
                        route.method,
                        route.path
                    );

                    // Unauthenticated -> 401.
                    let req_unauth = Request::builder()
                        .method(route.method)
                        .uri(&sample_uri)
                        .body(Body::empty())
                        .unwrap();
                    let (st_unauth, _, _) = send(&app, req_unauth).await;
                    assert_eq!(
                        st_unauth,
                        StatusCode::UNAUTHORIZED,
                        "route {} {} must return 401 without credentials",
                        route.method,
                        route.path
                    );

                    // Authenticated with zero permissions -> 403 naming exact missing_permission.
                    let req_forbid = Request::builder()
                        .method(route.method)
                        .uri(&sample_uri)
                        .header(header::AUTHORIZATION, &no_perms_token)
                        .body(Body::empty())
                        .unwrap();
                    let (st_forbid, _, body) = send(&app, req_forbid).await;
                    assert_eq!(
                        st_forbid,
                        StatusCode::FORBIDDEN,
                        "route {} {} must return 403 for unprivileged user, got {body}",
                        route.method,
                        route.path
                    );
                    assert_eq!(
                        body["missing_permission"], perm,
                        "route {} {} 403 body must name missing permission",
                        route.method, route.path
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn end_to_end_session_csrf_etag_idempotency_batch_jobs_privacy_and_audit() {
        let state = MgmtState::for_tests();
        // Bootstrap a Super Admin user.
        let user = state
            .auth
            .create_user(
                state.next_id(),
                state.root_tenant_id.to_string(),
                "admin".to_owned(),
                "admin@palisade.test".to_owned(),
                "Admin".to_owned(),
                "palisade-super-strong-passphrase",
                true,
                false,
            )
            .unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: user.id.clone(),
                    role_id: "Super Admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: state.root_tenant_id.to_string(),
                        scope_kind: ScopeKind::TenantAndDescendants,
                        group_ids: vec![],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();

        let app = test_app(state.clone());

        // 1. Login receives __Host-palisade_session & __Host-palisade_csrf cookies.
        let (st, hdrs, body) = send(
            &app,
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "admin",
                        "password": "palisade-super-strong-passphrase"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let cookies: Vec<String> = hdrs
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("__Host-palisade_session=")
                    && c.contains("HttpOnly")
                    && c.contains("SameSite=Strict"))
        );
        let sess_pair = cookies[0].split(';').next().unwrap();
        let csrf_pair = cookies[1].split(';').next().unwrap();
        let cookie_header = format!("{sess_pair}; {csrf_pair}");
        let csrf_token = body["csrf_token"].as_str().unwrap().to_owned();

        // 2. Cookie mutation without CSRF header is blocked (403).
        let (st, _, _) = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::COOKIE, &cookie_header)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "Engineering" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 3. Create group with CSRF + Idempotency-Key succeeds, replays identically, and returns 422 on mismatch.
        let payload = json!({ "name": "Engineering" }).to_string();
        let (st, g_hdrs, g_body) = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header("idempotency-key", "idem-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{g_body}");
        assert_eq!(g_hdrs[header::ETAG], "\"1\"");
        let group_id = g_body["id"].as_str().unwrap().to_owned();

        // Replay returns same ID.
        let (st_rep, _, rep_body) = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header("idempotency-key", "idem-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rep, StatusCode::CREATED);
        assert_eq!(rep_body["id"], group_id);

        // Different body with same Idempotency-Key -> 422.
        let (st_mis, _, _) = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header("idempotency-key", "idem-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "Different" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_mis, StatusCode::UNPROCESSABLE_ENTITY);

        // 4. Stale If-Match ETag returns 412 with current_revision.
        let (st_stale, _, stale_body) = send(
            &app,
            Request::patch(format!("/api/v1/groups/{group_id}"))
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header(header::IF_MATCH, "\"99\"")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "description": "updated" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_stale, StatusCode::PRECONDITION_FAILED);
        assert_eq!(stale_body["current_revision"], 1);

        // 5. Batch endpoint returns 207 Multi-Status.
        let (st_batch, _, batch_body) = send(
            &app,
            Request::post("/api/v1/groups/batch")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "atomic": false,
                        "items": [
                            { "name": "Sales" },
                            { "name": "" }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_batch, StatusCode::MULTI_STATUS);
        assert_eq!(batch_body["succeeded"], 1);
        assert_eq!(batch_body["failed"], 1);

        // 6. Async job returns 202 Accepted + Location header.
        let (st_job, job_hdrs, job_body) = send(
            &app,
            Request::post("/api/v1/jobs")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "job_type": "export" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_job, StatusCode::ACCEPTED);
        assert!(
            job_hdrs[header::LOCATION]
                .to_str()
                .unwrap()
                .starts_with("/api/v1/jobs/")
        );
        assert_eq!(job_body["status"], "queued");

        // 7. Legal hold blocks privacy deletion with 409; releasing allows deletion.
        let (_, _, hold_body) = send(
            &app,
            Request::post("/api/v1/privacy/legal-holds")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "target_kind": "user",
                        "target_id": "alice",
                        "reason": "litigation hold"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        let hold_id = hold_body["id"].as_str().unwrap().to_owned();

        let (st_blocked, _, _) = send(
            &app,
            Request::post("/api/v1/privacy/delete")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "subject_kind": "user",
                        "subject_id": "alice",
                        "reason": "GDPR erasure"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_blocked, StatusCode::CONFLICT);

        let (st_rel, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/privacy/legal-holds/{hold_id}"))
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_rel, StatusCode::OK);

        let (st_del, _, cert) = send(
            &app,
            Request::post("/api/v1/privacy/delete")
                .header(header::COOKIE, &cookie_header)
                .header(CSRF_HEADER_NAME, &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "subject_kind": "user",
                        "subject_id": "alice",
                        "reason": "GDPR erasure"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_del, StatusCode::OK, "{cert}");
        assert_eq!(cert["admin_audit_preserved"], true);

        // 8. Admin audit chain verifies cleanly and server health reports OK.
        let (st_ver, _, ver_body) = send(
            &app,
            Request::get("/api/v1/audit/verify")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ver, StatusCode::OK);
        assert_eq!(ver_body["valid"], true);
        assert!(ver_body["checked_count"].as_u64().unwrap() >= 4);

        let (st_hlth, _, hlth_body) = send(
            &app,
            Request::get("/api/v1/health/server")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_hlth, StatusCode::OK);
        assert_eq!(hlth_body["overall"], "ok");

        // 9. Public endpoints /.well-known/security.txt and /api/v1/about work unauthenticated.
        let (st_sec, _, sec_body) = send(
            &app,
            Request::get("/.well-known/security.txt")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_sec, StatusCode::OK);
        assert!(sec_body.as_str().unwrap().contains("Contact:"));

        let (st_about, _, about_body) = send(
            &app,
            Request::get("/api/v1/about").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(st_about, StatusCode::OK);
        assert_eq!(about_body["api_version"], "v1");
        assert!(about_body["schema_version"].as_i64().unwrap() >= 46);
    }

    fn issue_token_for_tenant(state: &MgmtState, tenant_id: Uuid7, scopes: Vec<&str>) -> String {
        let issued = state
            .api_tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(tenant_id),
                    env: "test".to_owned(),
                    scopes: scopes.into_iter().map(str::to_owned).collect(),
                    description: "test token".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    async fn login_session(
        app: &Router,
        tenant: &str,
        username: &str,
        password: &str,
    ) -> (String, String) {
        let (st, hdrs, body) = send(
            app,
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "tenant_id": tenant,
                        "username": username,
                        "password": password
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "login failed: {body}");
        let cookies: Vec<String> = hdrs
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let sess_pair = cookies[0].split(';').next().unwrap();
        let csrf_pair = cookies[1].split(';').next().unwrap();
        let cookie_header = format!("{sess_pair}; {csrf_pair}");
        let csrf_token = body["csrf_token"].as_str().unwrap().to_owned();
        (cookie_header, csrf_token)
    }

    /// Regression test: tenant routes MUST resolve `{id}` / `parent_id` /
    /// `template_id` to a canonical tenant and authorize that tenant for
    /// session principals, bearer tokens, AND impersonation sessions.
    #[tokio::test]
    async fn tenant_routes_enforce_cross_tenant_authorization_for_sessions_tokens_and_impersonation()
     {
        let state = MgmtState::for_tests();
        let root_id = state.root_tenant_id.to_string();

        // Create two sibling tenants A and B under Root, a child A1 under A,
        // and template tenants under A and B.
        let tenant_a_id = state.next_id();
        let tenant_a = state
            .tenants
            .create_tenant(
                tenant_a_id,
                Some(root_id.clone()),
                TenantKind::Organisation,
                "tenant-a".to_owned(),
                "Tenant A".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let tenant_b_id = state.next_id();
        let tenant_b = state
            .tenants
            .create_tenant(
                tenant_b_id,
                Some(root_id.clone()),
                TenantKind::Organisation,
                "tenant-b".to_owned(),
                "Tenant B".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let child_a1 = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(tenant_a.id.clone()),
                TenantKind::Organisation,
                "tenant-a1".to_owned(),
                "Tenant A1".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let tpl_a = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(tenant_a.id.clone()),
                TenantKind::Template,
                "tpl-a".to_owned(),
                "Template A".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let tpl_b = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(tenant_b.id.clone()),
                TenantKind::Template,
                "tpl-b".to_owned(),
                "Template B".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();

        // Session user: Tenant Admin on Tenant A (TenantAndDescendants on A).
        let admin_a = state
            .auth
            .create_user(
                state.next_id(),
                tenant_a.id.clone(),
                "admin-a".to_owned(),
                "admin-a@palisade.test".to_owned(),
                "Admin A".to_owned(),
                "tenant-a-strong-passphrase",
                false,
                false,
            )
            .unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: admin_a.id.clone(),
                    role_id: "Tenant Admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: tenant_a.id.clone(),
                        scope_kind: ScopeKind::TenantAndDescendants,
                        group_ids: vec![],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();

        // Session user: Root Super Admin (for impersonation test).
        let root_admin = state
            .auth
            .create_user(
                state.next_id(),
                root_id.clone(),
                "root-admin".to_owned(),
                "root-admin@palisade.test".to_owned(),
                "Root Admin".to_owned(),
                "root-admin-strong-passphrase",
                true,
                false,
            )
            .unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: root_admin.id.clone(),
                    role_id: "Super Admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: root_id.clone(),
                        scope_kind: ScopeKind::TenantAndDescendants,
                        group_ids: vec![],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();

        // Bearer tokens issued to Tenant A:
        // 1. Full admin:all token on Tenant A
        // 2. Scoped tenant.update-only token on Tenant A (no tenant.impersonate)
        let token_a_all = issue_token_for_tenant(&state, tenant_a_id, vec!["admin:all"]);
        let token_a_update_only =
            issue_token_for_tenant(&state, tenant_a_id, vec!["tenant.update"]);

        let app = test_app(state.clone());
        let (cookie_a, csrf_a) =
            login_session(&app, &tenant_a.id, "admin-a", "tenant-a-strong-passphrase").await;
        let (cookie_root, csrf_root) =
            login_session(&app, &root_id, "root-admin", "root-admin-strong-passphrase").await;

        // 1. Session principal in Tenant A CANNOT read/patch/suspend/resume/delete/
        //    set support-access/create-under/clone unrelated Tenant B (by ID OR slug)
        //    or ancestor Root.
        for target_ref in [&tenant_b.id, &tenant_b.slug, &root_id] {
            let (st_get, _, _) = send(
                &app,
                Request::get(format!("/api/v1/tenants/{target_ref}"))
                    .header(header::COOKIE, &cookie_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st_get, StatusCode::NOT_FOUND, "GET {target_ref}");

            let (st_patch, _, _) = send(
                &app,
                Request::patch(format!("/api/v1/tenants/{target_ref}"))
                    .header(header::COOKIE, &cookie_a)
                    .header(CSRF_HEADER_NAME, &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "display_name": "Hijacked" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(st_patch, StatusCode::NOT_FOUND, "PATCH {target_ref}");

            let (st_sus, _, _) = send(
                &app,
                Request::post(format!("/api/v1/tenants/{target_ref}/suspend"))
                    .header(header::COOKIE, &cookie_a)
                    .header(CSRF_HEADER_NAME, &csrf_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st_sus, StatusCode::NOT_FOUND, "suspend {target_ref}");

            let (st_res, _, _) = send(
                &app,
                Request::post(format!("/api/v1/tenants/{target_ref}/resume"))
                    .header(header::COOKIE, &cookie_a)
                    .header(CSRF_HEADER_NAME, &csrf_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st_res, StatusCode::NOT_FOUND, "resume {target_ref}");

            let (st_del, _, _) = send(
                &app,
                Request::delete(format!("/api/v1/tenants/{target_ref}"))
                    .header(header::COOKIE, &cookie_a)
                    .header(CSRF_HEADER_NAME, &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "confirm_slug": tenant_b.slug }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(st_del, StatusCode::NOT_FOUND, "DELETE {target_ref}");

            let (st_sup, _, _) = send(
                &app,
                Request::put(format!("/api/v1/tenants/{target_ref}/support-access"))
                    .header(header::COOKIE, &cookie_a)
                    .header(CSRF_HEADER_NAME, &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "level": "full" }).to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st_sup, StatusCode::NOT_FOUND, "support-access {target_ref}");
        }

        // Cross-tenant create under B and cross-tenant template clone MUST fail.
        let (st_create_b, _, _) = send(
            &app,
            Request::post("/api/v1/tenants")
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "parent_id": tenant_b.id,
                        "slug": "hijack-under-b",
                        "display_name": "Hijack"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_create_b, StatusCode::NOT_FOUND);

        let (st_clone_tpl_b, _, _) = send(
            &app,
            Request::post(format!("/api/v1/tenants/{}/clone-from-template", tpl_b.id))
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "slug": "cloned-from-b", "display_name": "Cloned" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_clone_tpl_b, StatusCode::NOT_FOUND);

        let (st_clone_into_b, _, _) = send(
            &app,
            Request::post(format!("/api/v1/tenants/{}/clone-from-template", tpl_a.id))
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "parent_id": tenant_b.id,
                        "slug": "cloned-into-b",
                        "display_name": "Cloned Into B"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_clone_into_b, StatusCode::NOT_FOUND);

        // Positive check: Admin A CAN update Tenant A (by slug) and descendant A1.
        let (st_own, _, own_body) = send(
            &app,
            Request::patch("/api/v1/tenants/tenant-a")
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Tenant A Updated" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_own, StatusCode::OK, "{own_body}");
        assert_eq!(own_body["display_name"], "Tenant A Updated");

        let (st_child, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", child_a1.id))
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Tenant A1 Updated" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_child, StatusCode::OK);

        // 2. Bearer API tokens issued to Tenant A (even with `admin:all`) CANNOT
        //    access or mutate unrelated Tenant B or ancestor Root.
        for target_ref in [&tenant_b.id, &tenant_b.slug, &root_id] {
            let (st_tok_get, _, _) = send(
                &app,
                Request::get(format!("/api/v1/tenants/{target_ref}"))
                    .header(header::AUTHORIZATION, &token_a_all)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st_tok_get, StatusCode::NOT_FOUND, "token GET {target_ref}");

            let (st_tok_patch, _, _) = send(
                &app,
                Request::patch(format!("/api/v1/tenants/{target_ref}"))
                    .header(header::AUTHORIZATION, &token_a_all)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "display_name": "Token Hijacked" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_tok_patch,
                StatusCode::NOT_FOUND,
                "token PATCH {target_ref}"
            );

            let (st_tok_del, _, _) = send(
                &app,
                Request::delete(format!("/api/v1/tenants/{target_ref}"))
                    .header(header::AUTHORIZATION, &token_a_all)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "confirm_slug": tenant_b.slug }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_tok_del,
                StatusCode::NOT_FOUND,
                "token DELETE {target_ref}"
            );

            let (st_tok_sup, _, _) = send(
                &app,
                Request::put(format!("/api/v1/tenants/{target_ref}/support-access"))
                    .header(header::AUTHORIZATION, &token_a_all)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "level": "full" }).to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_tok_sup,
                StatusCode::NOT_FOUND,
                "token support-access {target_ref}"
            );
        }

        // Token on A without `tenant.impersonate` CANNOT update child A1, while
        // `admin:all` token on A CAN update both A and child A1.
        let (st_tok_child_denied, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", child_a1.id))
                .header(header::AUTHORIZATION, &token_a_update_only)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "No Impersonate" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tok_child_denied, StatusCode::NOT_FOUND);

        let (st_tok_child_ok, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", child_a1.id))
                .header(header::AUTHORIZATION, &token_a_all)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Tenant A1 Token Updated" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tok_child_ok, StatusCode::OK);

        // 3. Impersonation session (Root admin impersonating Tenant A via
        //    Palisade-Tenant: A) MUST be confined to A and its descendants — it
        //    cannot escape to sibling Tenant B or back up to Root.
        for forbidden_ref in [&tenant_b.id, &root_id] {
            let (st_imp_get, _, _) = send(
                &app,
                Request::get(format!("/api/v1/tenants/{forbidden_ref}"))
                    .header(header::COOKIE, &cookie_root)
                    .header("palisade-tenant", &tenant_a.id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_imp_get,
                StatusCode::NOT_FOUND,
                "impersonation GET {forbidden_ref}"
            );

            let (st_imp_patch, _, _) = send(
                &app,
                Request::patch(format!("/api/v1/tenants/{forbidden_ref}"))
                    .header(header::COOKIE, &cookie_root)
                    .header(CSRF_HEADER_NAME, &csrf_root)
                    .header("palisade-tenant", &tenant_a.id)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "display_name": "Impersonation Escape" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st_imp_patch,
                StatusCode::NOT_FOUND,
                "impersonation PATCH {forbidden_ref}"
            );
        }

        // Impersonation session CAN act on impersonated Tenant A and its child A1.
        let (st_imp_a_ok, _, _) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", child_a1.id))
                .header(header::COOKIE, &cookie_root)
                .header("palisade-tenant", &tenant_a.id)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_imp_a_ok, StatusCode::OK);

        // Confirm Tenant B remained completely untouched throughout every attack.
        let b_after = state.tenants.get(&tenant_b.id).unwrap();
        assert_eq!(b_after.display_name, "Tenant B");
        assert_eq!(b_after.status, TenantStatus::Active);
        assert_eq!(b_after.settings.support_access, SupportAccessLevel::None);
    }

    /// Regression test: tenant routes apply the TARGET tenant's network (CIDR),
    /// support-access, and suspension policies rather than the acting tenant's.
    #[tokio::test]
    async fn tenant_routes_apply_target_tenant_network_support_access_and_suspension_rules() {
        let state = MgmtState::for_tests();
        let root_id = state.root_tenant_id.to_string();

        // Give Root `support_access = Full` and no IP restrictions.
        state
            .tenants
            .set_support_access(&root_id, SupportAccessLevel::Full, None, None)
            .unwrap();

        // Child C blocks client IP 127.0.0.1 and has `support_access = None`.
        let mut settings_ip_blocked = TenantSettings::default();
        settings_ip_blocked
            .ip_blocklist
            .push("127.0.0.1/32".to_owned());
        let tenant_ip_blocked = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(root_id.clone()),
                TenantKind::Organisation,
                "ip-blocked".to_owned(),
                "IP Blocked".to_owned(),
                settings_ip_blocked,
                None,
            )
            .unwrap();

        // Child D has `support_access = ReadOnly` (allows GET by instance_operator, blocks PATCH).
        let tenant_ro = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(root_id.clone()),
                TenantKind::Organisation,
                "support-ro".to_owned(),
                "Support RO".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        state
            .tenants
            .set_support_access(&tenant_ro.id, SupportAccessLevel::ReadOnly, None, None)
            .unwrap();

        // Child E has `support_access = None` (hidden from instance_operator even though Root is Full).
        let tenant_no_support = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(root_id.clone()),
                TenantKind::Organisation,
                "support-none".to_owned(),
                "Support None".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();

        // Normal Root Super Admin + Instance Operator on Root.
        let root_admin = state
            .auth
            .create_user(
                state.next_id(),
                root_id.clone(),
                "root-admin".to_owned(),
                "root@palisade.test".to_owned(),
                "Root".to_owned(),
                "root-policy-test-passphrase",
                true,
                false,
            )
            .unwrap();
        let inst_op = state
            .auth
            .create_user(
                state.next_id(),
                root_id.clone(),
                "inst-op".to_owned(),
                "op@palisade.test".to_owned(),
                "Operator".to_owned(),
                "inst-op-policy-test-passphrase",
                false,
                true,
            )
            .unwrap();
        for uid in [&root_admin.id, &inst_op.id] {
            state
                .rbac
                .grant_binding(
                    RoleBinding {
                        id: state.next_id().to_string(),
                        principal_id: uid.clone(),
                        role_id: "Super Admin".to_owned(),
                        scope: RoleScope {
                            tenant_id: root_id.clone(),
                            scope_kind: ScopeKind::TenantAndDescendants,
                            group_ids: vec![],
                            policy_ids: vec![],
                            rule_group_ids: vec![],
                        },
                        valid_from_secs: 0,
                        valid_until_secs: None,
                        source: BindingSource::Manual,
                        granted_by: None,
                    },
                    None,
                )
                .unwrap();
        }

        let app = test_app(state.clone());
        let (cookie_admin, csrf_admin) =
            login_session(&app, &root_id, "root-admin", "root-policy-test-passphrase").await;
        let (cookie_op, csrf_op) =
            login_session(&app, &root_id, "inst-op", "inst-op-policy-test-passphrase").await;

        // 1. Target tenant's IP blocklist blocks Root Super Admin from 127.0.0.1
        //    even though Root (acting tenant) permits 127.0.0.1.
        let (st_ip_get, _, ip_body) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", tenant_ip_blocked.id))
                .header(header::COOKIE, &cookie_admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ip_get, StatusCode::FORBIDDEN, "{ip_body}");
        assert!(ip_body["type"].as_str().unwrap().contains("ip-restricted"));

        // 2. Target tenant's `support_access = None` hides it from instance_operator
        //    even though Root (acting tenant) has `support_access = Full`.
        let (st_op_none, _, _) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", tenant_no_support.id))
                .header(header::COOKIE, &cookie_op)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_op_none, StatusCode::NOT_FOUND);

        // 3. Target tenant's `support_access = ReadOnly` allows GET and rejects PATCH
        //    even when Root has `support_access = None` (proving target policy wins).
        state
            .tenants
            .set_support_access(&root_id, SupportAccessLevel::None, None, None)
            .unwrap();

        let (st_op_ro_get, _, _) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", tenant_ro.id))
                .header(header::COOKIE, &cookie_op)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_op_ro_get, StatusCode::OK);

        let (st_op_ro_patch, _, ro_patch_body) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", tenant_ro.id))
                .header(header::COOKIE, &cookie_op)
                .header(CSRF_HEADER_NAME, &csrf_op)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Blocked Write" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_op_ro_patch, StatusCode::FORBIDDEN, "{ro_patch_body}");
        assert!(
            ro_patch_body["type"]
                .as_str()
                .unwrap()
                .contains("support-access-read-only")
        );

        // 4. Suspended target tenant blocks PATCH (403 tenant-suspended) while
        //    still allowing explicit resume back to Active.
        let (st_sus, _, _) = send(
            &app,
            Request::post(format!("/api/v1/tenants/{}/suspend", tenant_ro.id))
                .header(header::COOKIE, &cookie_admin)
                .header(CSRF_HEADER_NAME, &csrf_admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_sus, StatusCode::OK);

        let (st_patch_sus, _, sus_body) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", tenant_ro.id))
                .header(header::COOKIE, &cookie_admin)
                .header(CSRF_HEADER_NAME, &csrf_admin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "While Suspended" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_patch_sus, StatusCode::FORBIDDEN, "{sus_body}");
        assert!(
            sus_body["type"]
                .as_str()
                .unwrap()
                .contains("tenant-suspended")
        );

        let (st_resume, _, resumed) = send(
            &app,
            Request::post(format!("/api/v1/tenants/{}/resume", tenant_ro.id))
                .header(header::COOKIE, &cookie_admin)
                .header(CSRF_HEADER_NAME, &csrf_admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_resume, StatusCode::OK, "{resumed}");
        assert_eq!(resumed["status"], "active");
    }

    #[tokio::test]
    async fn overflow_security_regressions_ip_spoofing_support_pin_users_sessions_rbac_and_lockdown()
     {
        use crate::mgmt::auth::{base32_decode, totp_code};

        let state = MgmtState::for_tests();
        let root_id = state.root_tenant_id.to_string();

        // Create two sibling tenants A and B.
        let tenant_a = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(root_id.clone()),
                TenantKind::Organisation,
                "sec-a".to_owned(),
                "Sec A".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let tenant_b = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(root_id.clone()),
                TenantKind::Organisation,
                "sec-b".to_owned(),
                "Sec B".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        state.groups.seed_builtins_for_tenant(
            &tenant_a.id,
            [
                state.next_id(),
                state.next_id(),
                state.next_id(),
                state.next_id(),
                state.next_id(),
            ],
        );

        // Users: admin in A (with TOTP), admin in B, instance operator in Root,
        // and object-scoped user in A.
        let admin_a = state
            .auth
            .create_user(
                state.next_id(),
                tenant_a.id.clone(),
                "admin-a".to_owned(),
                "a@palisade.test".to_owned(),
                "Admin A".to_owned(),
                "admin-a-very-strong-passphrase",
                false,
                false,
            )
            .unwrap();
        let admin_b = state
            .auth
            .create_user(
                state.next_id(),
                tenant_b.id.clone(),
                "admin-b".to_owned(),
                "b@palisade.test".to_owned(),
                "Admin B".to_owned(),
                "admin-b-very-strong-passphrase",
                false,
                false,
            )
            .unwrap();
        let inst_op = state
            .auth
            .create_user(
                state.next_id(),
                root_id.clone(),
                "inst-op".to_owned(),
                "op@palisade.test".to_owned(),
                "Operator".to_owned(),
                "inst-op-very-strong-passphrase",
                false,
                true,
            )
            .unwrap();
        let scoped_user = state
            .auth
            .create_user(
                state.next_id(),
                tenant_a.id.clone(),
                "scoped-a".to_owned(),
                "scoped@palisade.test".to_owned(),
                "Scoped".to_owned(),
                "scoped-a-very-strong-passphrase",
                false,
                false,
            )
            .unwrap();

        for (uid, tid, role) in [
            (&admin_a.id, &tenant_a.id, "Super Admin"),
            (&admin_b.id, &tenant_b.id, "Super Admin"),
            (&inst_op.id, &root_id, "Super Admin"),
        ] {
            state
                .rbac
                .grant_binding(
                    RoleBinding {
                        id: state.next_id().to_string(),
                        principal_id: uid.clone(),
                        role_id: role.to_owned(),
                        scope: RoleScope {
                            tenant_id: tid.clone(),
                            scope_kind: ScopeKind::TenantAndDescendants,
                            group_ids: vec![],
                            policy_ids: vec![],
                            rule_group_ids: vec![],
                        },
                        valid_from_secs: 0,
                        valid_until_secs: None,
                        source: BindingSource::Manual,
                        granted_by: None,
                    },
                    None,
                )
                .unwrap();
        }

        // Create two groups in A and grant `scoped_user` access ONLY to g1.
        let g1 = state
            .groups
            .create_group(
                state.next_id(),
                tenant_a.id.clone(),
                None,
                "AllowedGroup".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let g2 = state
            .groups
            .create_group(
                state.next_id(),
                tenant_a.id.clone(),
                None,
                "HiddenGroup".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: scoped_user.id.clone(),
                    role_id: "Computer Manager".to_owned(),
                    scope: RoleScope {
                        tenant_id: tenant_a.id.clone(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: vec![g1.id.clone()],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();

        let token_root = issue_token(&state, vec!["admin:all"]);
        let app = test_app(state.clone());

        let (cookie_a, csrf_a) = login_session(
            &app,
            &tenant_a.id,
            "admin-a",
            "admin-a-very-strong-passphrase",
        )
        .await;
        let (cookie_b, _) = login_session(
            &app,
            &tenant_b.id,
            "admin-b",
            "admin-b-very-strong-passphrase",
        )
        .await;
        let (cookie_op, _) =
            login_session(&app, &root_id, "inst-op", "inst-op-very-strong-passphrase").await;
        let (cookie_scoped, csrf_scoped) = login_session(
            &app,
            &tenant_a.id,
            "scoped-a",
            "scoped-a-very-strong-passphrase",
        )
        .await;

        // 1. Spoofed X-Forwarded-For cannot bypass tenant IP blocklist on direct connection.
        state
            .tenants
            .update_tenant(
                &tenant_b.id,
                None,
                Some(TenantSettings {
                    ip_blocklist: vec!["127.0.0.1/32".to_owned()],
                    ..TenantSettings::default()
                }),
                None,
            )
            .unwrap();
        let (st_xff, _, xff_body) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", tenant_b.id))
                .header(header::COOKIE, &cookie_b)
                .header("x-forwarded-for", "198.51.100.77")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_xff, StatusCode::FORBIDDEN, "{xff_body}");
        assert!(xff_body["type"].as_str().unwrap().contains("ip-restricted"));

        // Clear blocklist on B for subsequent tests.
        state
            .tenants
            .update_tenant(&tenant_b.id, None, Some(TenantSettings::default()), None)
            .unwrap();

        // 2. Support PIN enforced for instance operator AND tenant PATCH rejects support_access.
        state
            .tenants
            .set_support_access(
                &tenant_a.id,
                SupportAccessLevel::ReadOnly,
                None,
                Some("PIN-9942"),
            )
            .unwrap();
        let (st_no_pin, _, no_pin_body) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", tenant_a.id))
                .header(header::COOKIE, &cookie_op)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_no_pin, StatusCode::FORBIDDEN, "{no_pin_body}");
        assert!(
            no_pin_body["type"]
                .as_str()
                .unwrap()
                .contains("support-pin-required")
        );

        let (st_ok_pin, _, _) = send(
            &app,
            Request::get(format!("/api/v1/tenants/{}", tenant_a.id))
                .header(header::COOKIE, &cookie_op)
                .header("x-palisade-support-pin", "PIN-9942")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok_pin, StatusCode::OK);

        // PATCH /api/v1/tenants/{id} rejects support_access field (400) and preserves PIN on normal PATCH.
        let (st_patch_sup, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", tenant_a.id))
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "settings": { "support_access": "full" } }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_patch_sup, StatusCode::BAD_REQUEST);

        let (st_patch_ok, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/tenants/{}", tenant_a.id))
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "settings": { "timezone": "Australia/Sydney" } }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_patch_ok, StatusCode::OK);
        assert!(state.tenants.verify_support_pin(&tenant_a.id, "PIN-9942"));

        // 3. POST /api/v1/users rejects `is_break_glass: true`.
        let (st_bg, _, _) = send(
            &app,
            Request::post("/api/v1/users")
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "sneaky",
                        "email": "s@palisade.test",
                        "display_name": "Sneaky",
                        "password": "very-long-sneaky-passphrase",
                        "is_break_glass": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bg, StatusCode::BAD_REQUEST);

        // 4. Cross-tenant session revocation is blocked even with `session.revoke_any`.
        let b_sess_id = state.auth.list_user_sessions(&admin_b.id)[0].id.clone();
        let (st_cross_rev, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/auth/sessions/{b_sess_id}"))
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_cross_rev, StatusCode::NOT_FOUND);
        assert!(!state.auth.list_user_sessions(&admin_b.id)[0].revoked);

        // 5. RBAC explain blocks cross-tenant queries and foreign principal IDs.
        let (st_exp_t, _, _) = send(
            &app,
            Request::get(format!(
                "/api/v1/rbac/explain?tenant_id={}&permission=group.view",
                tenant_b.id
            ))
            .header(header::COOKIE, &cookie_a)
            .body(Body::empty())
            .unwrap(),
        )
        .await;
        assert_eq!(st_exp_t, StatusCode::NOT_FOUND);
        let (st_exp_p, _, _) = send(
            &app,
            Request::get(format!(
                "/api/v1/rbac/explain?principal_id={}&permission=group.view",
                admin_b.id
            ))
            .header(header::COOKIE, &cookie_a)
            .body(Body::empty())
            .unwrap(),
        )
        .await;
        assert_eq!(st_exp_p, StatusCode::NOT_FOUND);

        // 6. Object-scoped RBAC filters list, allows g1, denies g2, denies tenant-wide create.
        let (st_list, _, list_body) = send(
            &app,
            Request::get("/api/v1/groups")
                .header(header::COOKIE, &cookie_scoped)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_list, StatusCode::OK, "{list_body}");
        let ids: Vec<&str> = list_body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec![g1.id.as_str()]);

        let (st_g1, _, _) = send(
            &app,
            Request::get(format!("/api/v1/groups/{}", g1.id))
                .header(header::COOKIE, &cookie_scoped)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_g1, StatusCode::OK);

        let (st_g2, _, _) = send(
            &app,
            Request::get(format!("/api/v1/groups/{}", g2.id))
                .header(header::COOKIE, &cookie_scoped)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_g2, StatusCode::FORBIDDEN);

        let (st_create_scoped, _, _) = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::COOKIE, &cookie_scoped)
                .header(CSRF_HEADER_NAME, &csrf_scoped)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "TenantWide" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_create_scoped, StatusCode::FORBIDDEN);

        // 7. Emergency lockdown requires interactive MFA step-up (rejects bearer token & password-only)
        //    and never mutates group modes on rejected requests.
        let (st_ld_tok, _, ld_tok_body) = send(
            &app,
            Request::post("/api/v1/emergency-lockdown")
                .header(header::AUTHORIZATION, &token_root)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "confirm": "LOCKDOWN", "reason": "incident" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ld_tok, StatusCode::FORBIDDEN, "{ld_tok_body}");

        let (st_ld_pw, _, ld_pw_body) = send(
            &app,
            Request::post("/api/v1/emergency-lockdown")
                .header(header::COOKIE, &cookie_a)
                .header(CSRF_HEADER_NAME, &csrf_a)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "confirm": "LOCKDOWN", "reason": "incident" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ld_pw, StatusCode::FORBIDDEN, "{ld_pw_body}");

        // Enrol TOTP for admin_a and login with TOTP.
        let enrol = state
            .auth
            .enrol_totp(
                state.next_id(),
                &admin_a.id,
                "Palisade",
                "Key".to_owned(),
                TotpAlgorithm::Sha1,
            )
            .unwrap();
        let secret = base32_decode(&enrol.secret_base32).unwrap();
        let now_u64 = u64::try_from(state.now_secs().max(0)).unwrap_or(0);
        let code = format!(
            "{:06}",
            totp_code(&secret, now_u64, 30, 6, TotpAlgorithm::Sha1)
        );
        state
            .auth
            .verify_totp_enrolment(&admin_a.id, &enrol.factor_id, &code, now_u64)
            .unwrap();
        // Login using a recovery code (verifies MFA and sets AuthMethod::PasswordTotp).
        let login_code = enrol.recovery_codes[0].clone();
        let (st_mfa_login, mfa_hdrs, mfa_body) = send(
            &app,
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "tenant_id": tenant_a.id,
                        "username": "admin-a",
                        "password": "admin-a-very-strong-passphrase",
                        "totp_code": login_code
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_mfa_login, StatusCode::OK, "{mfa_body}");
        let mfa_cookies: Vec<String> = mfa_hdrs
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let mfa_cookie = format!(
            "{}; {}",
            mfa_cookies[0].split(';').next().unwrap(),
            mfa_cookies[1].split(';').next().unwrap()
        );
        let mfa_csrf = mfa_body["csrf_token"].as_str().unwrap().to_owned();

        // Empty reason is rejected WITHOUT changing g1's Audit mode.
        let (st_ld_bad, _, _) = send(
            &app,
            Request::post("/api/v1/emergency-lockdown")
                .header(header::COOKIE, &mfa_cookie)
                .header(CSRF_HEADER_NAME, &mfa_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "confirm": "LOCKDOWN", "reason": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ld_bad, StatusCode::BAD_REQUEST);
        assert_eq!(
            state.groups.get_group(&tenant_a.id, &g1.id).unwrap().mode,
            EnforcementMode::Audit
        );

        // Valid MFA lockdown succeeds, switches g1 to Enforce, and restore puts it back to Audit.
        let (st_ld_ok, _, _) = send(
            &app,
            Request::post("/api/v1/emergency-lockdown")
                .header(header::COOKIE, &mfa_cookie)
                .header(CSRF_HEADER_NAME, &mfa_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "confirm": "LOCKDOWN", "reason": "active incident" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ld_ok, StatusCode::CREATED);
        assert_eq!(
            state.groups.get_group(&tenant_a.id, &g1.id).unwrap().mode,
            EnforcementMode::Enforce
        );

        let (st_ld_restore, _, _) = send(
            &app,
            Request::post("/api/v1/emergency-lockdown/restore")
                .header(header::COOKIE, &mfa_cookie)
                .header(CSRF_HEADER_NAME, &mfa_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ld_restore, StatusCode::OK);
        assert_eq!(
            state.groups.get_group(&tenant_a.id, &g1.id).unwrap().mode,
            EnforcementMode::Audit
        );
    }

    #[tokio::test]
    async fn overflow_functional_regressions_groups_deploy_audit_jobs_saved_searches_and_openapi() {
        let state = MgmtState::for_tests();
        let root_id = state.root_tenant_id.to_string();
        let admin_tok = issue_token(&state, vec!["admin:all"]);
        let no_enforce_tok = issue_token(&state, vec!["group.create", "group.update"]);
        let user_a_tok = issue_token(&state, vec!["event.saved_search_manage", "event.view"]);
        let user_b_tok = issue_token(&state, vec!["event.saved_search_manage", "event.view"]);
        let app = test_app(state.clone());

        // 1. `policy.set_mode_enforce` required on BOTH single and batch group create.
        let (st_enf_single, _, body_enf) = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::AUTHORIZATION, &no_enforce_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "StrictOne", "mode": "enforce" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_enf_single, StatusCode::FORBIDDEN);
        assert_eq!(body_enf["missing_permission"], "policy.set_mode_enforce");

        let (st_enf_batch, _, body_enf_b) = send(
            &app,
            Request::post("/api/v1/groups/batch")
                .header(header::AUTHORIZATION, &no_enforce_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "atomic": false,
                        "items": [{ "name": "StrictBatch", "mode": "enforce" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_enf_batch, StatusCode::FORBIDDEN);
        assert_eq!(body_enf_b["missing_permission"], "policy.set_mode_enforce");

        // 2. Atomic group batch with missing parent_id rolls back ALL items.
        let (st_atomic, _, atomic_body) = send(
            &app,
            Request::post("/api/v1/groups/batch")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "atomic": true,
                        "items": [
                            { "name": "ShouldRollBack" },
                            { "name": "BadParent", "parent_id": "nonexistent-parent" }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_atomic, StatusCode::MULTI_STATUS);
        assert_eq!(atomic_body["succeeded"], 0);
        assert_eq!(atomic_body["results"][0]["status"], 424);
        assert_eq!(atomic_body["results"][1]["status"], 404);
        assert!(
            !state
                .groups
                .list_groups(&root_id)
                .iter()
                .any(|g| g.name == "ShouldRollBack")
        );

        // 3. Group PATCH validates assigned_policy_ids exist and are not soft-deleted.
        let g = state
            .groups
            .create_group(
                state.next_id(),
                root_id.clone(),
                None,
                "TargetGroup".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let (st_bad_pol, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/groups/{}", g.id))
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "assigned_policy_ids": ["nonexistent-policy-id"] }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_pol, StatusCode::BAD_REQUEST);

        // 4. Deployment rejects unpublished revisions and mismatched previous_revision_no.
        let pol = state
            .policies
            .create_policy(
                state.next_id(),
                root_id.clone(),
                "DeployPol".to_owned(),
                String::new(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::Full,
                false,
                1,
            )
            .unwrap();
        let (st_unpub, _, _) = send(
            &app,
            Request::post("/api/v1/deployments")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "items": [{ "policy_id": pol.id, "revision_no": 1 }],
                        "strategy": { "type": "immediate" },
                        "reason": "unpublished"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_unpub, StatusCode::BAD_REQUEST);

        // Publish rev 1, then reject fabricated previous_revision_no=99.
        state
            .policies
            .upsert_draft(
                state.next_id(),
                &root_id,
                &pol.id,
                "alice",
                PolicyDocument::default(),
                false,
                state.now_secs(),
            )
            .unwrap();
        state
            .policies
            .publish_draft(
                state.next_id(),
                &root_id,
                &pol.id,
                "alice",
                "v1".to_owned(),
                None,
                "api".to_owned(),
                state.now_secs(),
            )
            .unwrap();
        let (st_bad_prev, _, _) = send(
            &app,
            Request::post("/api/v1/deployments")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "items": [{ "policy_id": pol.id, "revision_no": 1, "previous_revision_no": 99 }],
                        "strategy": { "type": "immediate" },
                        "reason": "bad baseline"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_prev, StatusCode::CONFLICT);

        // 5. Filtered audit pagination advances checkpoint even when 0 entries match filter.
        let (st_aud, _, aud_body) = send(
            &app,
            Request::get("/api/v1/audit?filter=action%20%3D%20never.happens")
                .header(header::AUTHORIZATION, &admin_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_aud, StatusCode::OK, "{aud_body}");
        assert!(aud_body["items"].as_array().unwrap().is_empty());
        // Record at least one audit entry via group create and verify checkpoint advances.
        let _ = send(
            &app,
            Request::post("/api/v1/groups")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "AuditSeed" }).to_string()))
                .unwrap(),
        )
        .await;
        let (st_aud2, _, aud_body2) = send(
            &app,
            Request::get("/api/v1/audit?filter=action%20%3D%20never.happens")
                .header(header::AUTHORIZATION, &admin_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_aud2, StatusCode::OK);
        assert!(aud_body2["items"].as_array().unwrap().is_empty());
        assert!(aud_body2["checkpoint"].as_i64().unwrap() >= 1);

        // 6. Private saved search cannot be deleted by another principal.
        let (st_ss, _, ss_body) = send(
            &app,
            Request::post("/api/v1/saved-searches")
                .header(header::AUTHORIZATION, &user_a_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "domain": "event",
                        "name": "Private Search",
                        "query_text": "decision = block",
                        "shared": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ss, StatusCode::CREATED, "{ss_body}");
        let ss_id = ss_body["id"].as_str().unwrap();
        let (st_del_other, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/saved-searches/{ss_id}"))
                .header(header::AUTHORIZATION, &user_b_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_del_other, StatusCode::NOT_FOUND);

        // 7. Jobs reject unknown job_type and execute allowed `audit_verify` job asynchronously.
        let (st_bad_job, _, _) = send(
            &app,
            Request::post("/api/v1/jobs")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "job_type": "arbitrary_cmd" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_job, StatusCode::BAD_REQUEST);

        let (st_good_job, _, good_job) = send(
            &app,
            Request::post("/api/v1/jobs")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "job_type": "audit_verify" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_good_job, StatusCode::ACCEPTED);
        let jid = good_job["id"].as_str().unwrap();
        // Give spawned worker a few yields to complete.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let (st_poll, _, polled) = send(
            &app,
            Request::get(format!("/api/v1/jobs/{jid}"))
                .header(header::AUTHORIZATION, &admin_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_poll, StatusCode::OK);
        assert_eq!(polled["status"], "succeeded");

        // 8. OpenAPI documents required path parameters and actual success status codes.
        let (_, _, spec) = send(
            &app,
            Request::get("/api/v1/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let tenant_get_params = spec["paths"]["/api/v1/tenants/{id}"]["get"]["parameters"]
            .as_array()
            .expect("path parameters must be documented");
        assert_eq!(tenant_get_params[0]["name"], "id");
        assert_eq!(tenant_get_params[0]["in"], "path");
        assert_eq!(tenant_get_params[0]["required"], true);
        assert!(spec["paths"]["/api/v1/jobs"]["post"]["responses"]["202"].is_object());
        assert!(spec["paths"]["/api/v1/groups/batch"]["post"]["responses"]["207"].is_object());
        assert!(spec["paths"]["/api/v1/groups"]["post"]["responses"]["201"].is_object());
        assert!(spec["paths"]["/api/v1/groups/{group}"]["delete"]["responses"]["204"].is_object());
    }

    #[tokio::test]
    async fn w5_7_multi_header_xff_pat_checkout_locks_and_jobs_rbac_and_caps() {
        // 1. Multi-header X-Forwarded-For behind trusted proxy uses all headers in order.
        let mut xff_state = MgmtState::for_tests();
        xff_state.trusted_proxies = std::sync::Arc::new(vec!["127.0.0.1/32".to_owned()]);
        let xff_root = xff_state.root_tenant_id.to_string();
        let xff_admin_tok = issue_token(&xff_state, vec!["admin:all"]);
        xff_state
            .tenants
            .update_tenant(
                &xff_root,
                None,
                Some(TenantSettings {
                    ip_blocklist: vec!["203.0.113.5/32".to_owned()],
                    ..TenantSettings::default()
                }),
                None,
            )
            .unwrap();
        let xff_app = test_app(xff_state);
        // Client sends spoofed first XFF header; trusted proxy appends real IP in a second header.
        let (st_multi_xff, _, body_multi_xff) = send(
            &xff_app,
            Request::get(format!("/api/v1/tenants/{xff_root}"))
                .header(header::AUTHORIZATION, &xff_admin_tok)
                .header("x-forwarded-for", "198.51.100.77")
                .header("x-forwarded-for", "203.0.113.5")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_multi_xff, StatusCode::FORBIDDEN, "{body_multi_xff}");
        assert!(
            body_multi_xff["type"]
                .as_str()
                .unwrap()
                .contains("ip-restricted")
        );

        // 2. Policy checkout lock enforcement on submit_draft + PAT person_behind consistency.
        let state = MgmtState::for_tests();
        let root_id = state.root_tenant_id.to_string();
        let alice = state
            .auth
            .create_user(
                state.next_id(),
                root_id.clone(),
                "alice-w5".to_owned(),
                "alice-w5@example.com".to_owned(),
                "Alice W5".to_owned(),
                "Pass-W5-Alice-1234!",
                false,
                false,
            )
            .unwrap();
        let bob = state
            .auth
            .create_user(
                state.next_id(),
                root_id.clone(),
                "bob-w5".to_owned(),
                "bob-w5@example.com".to_owned(),
                "Bob W5".to_owned(),
                "Pass-W5-Bob-1234!",
                false,
                false,
            )
            .unwrap();
        // Give Alice & Bob policy + rule_group.manage_own permissions (no manage_any).
        let custom_role = state
            .rbac
            .create_role(
                state.next_id(),
                root_id.clone(),
                "PolicyAuthorOnly".to_owned(),
                String::new(),
                vec![
                    "api.use".to_owned(),
                    "policy.view".to_owned(),
                    "policy.edit_draft".to_owned(),
                    "policy.submit_for_review".to_owned(),
                    "policy.publish".to_owned(),
                    "rule_group.view".to_owned(),
                    "rule_group.manage_own".to_owned(),
                ],
                false,
                false,
                None,
            )
            .unwrap();
        for uid in [&alice.id, &bob.id] {
            state
                .rbac
                .grant_binding(
                    RoleBinding {
                        id: state.next_id().to_string(),
                        principal_id: uid.clone(),
                        role_id: custom_role.id.clone(),
                        scope: RoleScope {
                            tenant_id: root_id.clone(),
                            scope_kind: ScopeKind::TenantOnly,
                            group_ids: Vec::new(),
                            policy_ids: Vec::new(),
                            rule_group_ids: Vec::new(),
                        },
                        source: BindingSource::Manual,
                        valid_from_secs: 0,
                        valid_until_secs: None,
                        granted_by: Some("test".to_owned()),
                    },
                    None,
                )
                .unwrap();
        }
        let (_, alice_pat_raw) = state
            .api_auth
            .create_pat(
                &alice.id,
                &root_id,
                crate::api_auth::NewPersonalToken {
                    name: "alice-pat".to_owned(),
                    scopes: vec![
                        "api.use".to_owned(),
                        "policy.view".to_owned(),
                        "policy.edit_draft".to_owned(),
                        "policy.submit_for_review".to_owned(),
                        "policy.publish".to_owned(),
                        "rule_group.view".to_owned(),
                        "rule_group.manage_own".to_owned(),
                    ],
                    expires_in_days: Some(7),
                    ..crate::api_auth::NewPersonalToken::default()
                },
                state.now_secs(),
            )
            .unwrap();
        let alice_pat = format!("Bearer {}", alice_pat_raw.expose());
        let (_, bob_pat_raw) = state
            .api_auth
            .create_pat(
                &bob.id,
                &root_id,
                crate::api_auth::NewPersonalToken {
                    name: "bob-pat".to_owned(),
                    scopes: vec![
                        "api.use".to_owned(),
                        "policy.view".to_owned(),
                        "policy.edit_draft".to_owned(),
                        "policy.submit_for_review".to_owned(),
                        "policy.publish".to_owned(),
                        "rule_group.view".to_owned(),
                        "rule_group.manage_own".to_owned(),
                    ],
                    expires_in_days: Some(7),
                    ..crate::api_auth::NewPersonalToken::default()
                },
                state.now_secs(),
            )
            .unwrap();
        let bob_pat = format!("Bearer {}", bob_pat_raw.expose());

        let app = test_app(state.clone());
        let pol = state
            .policies
            .create_policy(
                state.next_id(),
                root_id.clone(),
                "LockedPol".to_owned(),
                String::new(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::Full,
                false,
                1,
            )
            .unwrap();
        // Alice locks and saves draft directly as her user ID.
        state
            .policies
            .acquire_lock(
                &root_id,
                &pol.id,
                &alice.id,
                &alice.display_name,
                state.now_secs(),
                DEFAULT_LOCK_TTL_SECS,
            )
            .unwrap();
        state
            .policies
            .upsert_draft(
                state.next_id(),
                &root_id,
                &pol.id,
                &alice.id,
                PolicyDocument::default(),
                true,
                state.now_secs(),
            )
            .unwrap();

        // Bob cannot submit Alice's locked draft (423 Locked).
        let (st_bob_submit, _, _) = send(
            &app,
            Request::post(format!("/api/v1/policies/{}/draft/submit", pol.id))
                .header(header::AUTHORIZATION, &bob_pat)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_bob_submit, StatusCode::LOCKED);

        // Alice CAN submit and publish her locked draft via her PAT (person_behind matches lock).
        let (st_alice_submit, _, _) = send(
            &app,
            Request::post(format!("/api/v1/policies/{}/draft/submit", pol.id))
                .header(header::AUTHORIZATION, &alice_pat)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_alice_submit, StatusCode::OK);
        let (st_alice_pub, _, _) = send(
            &app,
            Request::post(format!("/api/v1/policies/{}/publish", pol.id))
                .header(header::AUTHORIZATION, &alice_pat)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "reason": "PAT publish" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_alice_pub, StatusCode::CREATED);

        // Rule group created via Alice's PAT is owned by Alice (person_behind),
        // so Bob cannot edit/delete it while Alice's PAT can.
        let (st_rg_create, _, rg_body) = send(
            &app,
            Request::post("/api/v1/rule-groups")
                .header(header::AUTHORIZATION, &alice_pat)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "AliceRG" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rg_create, StatusCode::CREATED, "{rg_body}");
        assert_eq!(rg_body["owner_id"], alice.id);
        let rg_id = rg_body["id"].as_str().unwrap().to_owned();

        let (st_rg_bob_upd, _, _) = send(
            &app,
            Request::put(format!("/api/v1/rule-groups/{rg_id}"))
                .header(header::AUTHORIZATION, &bob_pat)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "entries": [] }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rg_bob_upd, StatusCode::FORBIDDEN);

        let (st_rg_alice_upd, _, _) = send(
            &app,
            Request::put(format!("/api/v1/rule-groups/{rg_id}"))
                .header(header::AUTHORIZATION, &alice_pat)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "entries": [] }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rg_alice_upd, StatusCode::OK);

        let (st_rg_alice_del, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/rule-groups/{rg_id}"))
                .header(header::AUTHORIZATION, &alice_pat)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_rg_alice_del, StatusCode::NO_CONTENT);

        // 3. /api/v1/jobs per-job-type RBAC, creator-or-admin checks, and per-tenant cap.
        let api_only_tok = issue_token(&state, vec!["api.use"]);
        let exporter_a_tok = issue_token(&state, vec!["api.use", "event.export"]);
        let exporter_b_tok = issue_token(&state, vec!["api.use", "event.export"]);
        let admin_tok = issue_token(&state, vec!["admin:all"]);

        for (job_type, expected_perm) in [
            ("export", "event.export"),
            ("audit_verify", "audit.verify_chain"),
            ("policy_diff", "policy.view_history"),
            ("deployment_reconcile", "deploy.view"),
        ] {
            let (st, _, body) = send(
                &app,
                Request::post("/api/v1/jobs")
                    .header(header::AUTHORIZATION, &api_only_tok)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "job_type": job_type }).to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "job_type={job_type}: {body}");
            assert_eq!(body["missing_permission"], expected_perm);
        }

        // Exporter A enqueues a job; Exporter B cannot view or cancel it, admin can.
        let (st_enq, _, job_body) = send(
            &app,
            Request::post("/api/v1/jobs")
                .header(header::AUTHORIZATION, &exporter_a_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "job_type": "export" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_enq, StatusCode::ACCEPTED, "{job_body}");
        let jid = job_body["id"].as_str().unwrap().to_owned();

        let (st_b_get, _, _) = send(
            &app,
            Request::get(format!("/api/v1/jobs/{jid}"))
                .header(header::AUTHORIZATION, &exporter_b_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_b_get, StatusCode::FORBIDDEN);

        let (st_b_del, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/jobs/{jid}"))
                .header(header::AUTHORIZATION, &exporter_b_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_b_del, StatusCode::FORBIDDEN);

        let (st_a_get, _, _) = send(
            &app,
            Request::get(format!("/api/v1/jobs/{jid}"))
                .header(header::AUTHORIZATION, &exporter_a_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_a_get, StatusCode::OK);

        let (st_adm_del, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/jobs/{jid}"))
                .header(header::AUTHORIZATION, &admin_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_adm_del, StatusCode::OK);

        // Fill active jobs to MAX_ACTIVE_JOBS_PER_TENANT and verify 429 on next POST.
        for _ in 0..MAX_ACTIVE_JOBS_PER_TENANT {
            state.jobs.enqueue(
                state.next_id(),
                root_id.clone(),
                "export".to_owned(),
                "seeder".to_owned(),
                state.now_secs(),
            );
        }
        let (st_cap, _, _) = send(
            &app,
            Request::post("/api/v1/jobs")
                .header(header::AUTHORIZATION, &admin_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "job_type": "export" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cap, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn user_and_password_lifecycle_enforces_security_invariants() {
        let state = MgmtState::for_tests();
        let root_id = state.root_tenant_id.to_string();
        let admin_id = state.next_id();
        state
            .auth
            .create_user(
                admin_id,
                root_id.clone(),
                "admin-life".to_owned(),
                "admin-life@palisade.test".to_owned(),
                "Admin Life".to_owned(),
                "InitialAdminPassphrase!2026",
                true,
                false,
            )
            .unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: admin_id.to_string(),
                    role_id: "builtin:super_admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: root_id.clone(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();
        use crate::mgmt::auth::TotpAlgorithm;
        let app = test_app(state.clone());

        // Login as admin (two sessions so we verify password rotation revokes the other).
        let login_body = |u: &str, p: &str| {
            json!({ "tenant_id": root_id, "username": u, "password": p }).to_string()
        };
        let (cookie_1, csrf_1) =
            login_session(&app, &root_id, "admin-life", "InitialAdminPassphrase!2026").await;
        let (cookie_2, _) =
            login_session(&app, &root_id, "admin-life", "InitialAdminPassphrase!2026").await;

        // Wrong current password rejected with 401.
        let (st_bad_pw, _, _) = send(
            &app,
            Request::post("/api/v1/auth/password")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "current_password": "WrongPassword!2026",
                        "new_password": "RotatedAdminPassphrase!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_pw, StatusCode::UNAUTHORIZED);

        // Self-service password rotation succeeds and revokes session 2 while keeping session 1.
        let (st_rot, _, rot_body) = send(
            &app,
            Request::post("/api/v1/auth/password")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "current_password": "InitialAdminPassphrase!2026",
                        "new_password": "RotatedAdminPassphrase!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_rot, StatusCode::OK, "{rot_body}");
        assert_eq!(rot_body["revoked_other_sessions"], 1);

        // Session 2 is now invalid; session 1 remains valid.
        let (st_s2, _, _) = send(
            &app,
            Request::get("/api/v1/auth/sessions")
                .header(header::COOKIE, &cookie_2)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_s2, StatusCode::UNAUTHORIZED);

        // Password history rejects reusing the previous password.
        let (st_reuse, _, _) = send(
            &app,
            Request::post("/api/v1/auth/password")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "current_password": "RotatedAdminPassphrase!2026",
                        "new_password": "InitialAdminPassphrase!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_reuse, StatusCode::BAD_REQUEST);

        // Enforce custom tenant password policy (require_symbol = true).
        let (st_pp, _, pp_body) = send(
            &app,
            Request::put("/api/v1/settings/password_policy")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "min_length": 15,
                        "require_uppercase": true,
                        "require_lowercase": true,
                        "require_digit": true,
                        "require_symbol": true,
                        "history_depth": 5,
                        "max_age_days": 0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pp, StatusCode::OK, "{pp_body}");

        // Creating a user without a symbol is now rejected.
        let (st_no_sym, _, _) = send(
            &app,
            Request::post("/api/v1/users")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "bob-life",
                        "email": "bob-life@palisade.test",
                        "display_name": "Bob Life",
                        "password": "NoSymbolPass12345"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_no_sym, StatusCode::BAD_REQUEST);

        // Creating bob with a compliant password succeeds.
        let (st_bob, _, bob) = send(
            &app,
            Request::post("/api/v1/users")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "bob-life",
                        "email": "bob-life@palisade.test",
                        "display_name": "Bob Life",
                        "password": "ValidSymbolPass!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bob, StatusCode::CREATED, "{bob}");
        let bob_id = bob["id"].as_str().unwrap().to_owned();

        // Grant bob a role + enrol TOTP + issue a PAT.
        let (st_bind, _, _) = send(
            &app,
            Request::post("/api/v1/rbac/bindings")
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "principal_id": bob_id, "role_id": "builtin:read_only" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bind, StatusCode::CREATED);
        let mfa = state
            .auth
            .enrol_totp(
                state.next_id(),
                &bob_id,
                "Palisade",
                "Phone".to_owned(),
                TotpAlgorithm::Sha1,
            )
            .unwrap();
        let now_u64 = u64::try_from(state.now_secs().max(0)).unwrap();
        let secret = crate::mgmt::auth::base32_decode(&mfa.secret_base32).unwrap();
        let code = format!(
            "{:06}",
            crate::mgmt::auth::totp_code(&secret, now_u64, 30, 6, TotpAlgorithm::Sha1)
        );
        state
            .auth
            .verify_totp_enrolment(&bob_id, &mfa.factor_id, &code, now_u64)
            .unwrap();
        assert!(state.auth.user_has_verified_mfa(&bob_id));
        let (bob_pat, _) = state
            .api_auth
            .create_pat(
                &bob_id,
                &root_id,
                crate::api_auth::NewPersonalToken {
                    name: "bob-cli".to_owned(),
                    scopes: vec!["*:read".to_owned()],
                    expires_in_days: Some(30),
                    inactivity_expiry_days: None,
                    allowed_cidrs: Vec::new(),
                },
                state.now_secs(),
            )
            .unwrap();

        // Admin cannot disable or delete self (409 Conflict).
        let (st_self_dis, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/users/{admin_id}"))
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "status": "disabled" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_self_dis, StatusCode::CONFLICT);

        // Disable bob -> revokes bob's PAT and sets status=disabled.
        let (st_dis, _, dis_body) = send(
            &app,
            Request::patch(format!("/api/v1/users/{bob_id}"))
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Robert Life", "status": "disabled" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_dis, StatusCode::OK, "{dis_body}");
        assert_eq!(dis_body["status"], "disabled");
        assert_eq!(dis_body["display_name"], "Robert Life");
        assert!(
            state
                .api_auth
                .list_pats(&bob_id)
                .iter()
                .find(|p| p.id == bob_pat.id)
                .unwrap()
                .revoked_at
                .is_some()
        );

        // Admin MFA reset clears bob's verified TOTP factors.
        let (st_mfa_rst, _, mfa_rst) = send(
            &app,
            Request::post(format!("/api/v1/users/{bob_id}/mfa/reset"))
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_mfa_rst, StatusCode::OK, "{mfa_rst}");
        assert_eq!(mfa_rst["removed_factors"], 1);
        assert!(!state.auth.user_has_verified_mfa(&bob_id));

        // Admin password reset sets new password and re-enabling lets bob log in with it.
        let (st_pw_rst, _, pw_rst) = send(
            &app,
            Request::post(format!("/api/v1/users/{bob_id}/reset-password"))
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "new_password": "ResetBobPassphrase!2027",
                        "force_password_change": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pw_rst, StatusCode::OK, "{pw_rst}");

        let (st_en, _, _) = send(
            &app,
            Request::patch(format!("/api/v1/users/{bob_id}"))
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "status": "active" }).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_en, StatusCode::OK);

        let (st_bob_login, _, _) = send(
            &app,
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(login_body(
                    "bob-life",
                    "ResetBobPassphrase!2027",
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bob_login, StatusCode::OK);

        // Delete bob -> 204, user removed, RBAC bindings cleaned up.
        let (st_del, _, _) = send(
            &app,
            Request::delete(format!("/api/v1/users/{bob_id}"))
                .header(header::COOKIE, &cookie_1)
                .header(CSRF_HEADER_NAME, &csrf_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_del, StatusCode::NO_CONTENT);
        assert!(state.auth.get_user(&bob_id).is_none());
        assert!(state.rbac.bindings_for_principal(&bob_id).is_empty());
    }
}
