//! Canonical #186 REST endpoint catalogue across all 12 resource families,
//! console-action to OpenAPI `operationId` mapping, RBAC cross-validation, and
//! deterministic Markdown coverage matrix renderer.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::confirm::{SENSITIVE_ENDPOINT_POLICIES, SensitiveEndpointPolicy};
use crate::mgmt::rbac::lookup_permission;
use crate::mgmt::routes::{ROUTE_SPECS, RouteAccess, RouteSpec, generate_openapi_spec};

/// Canonical 12 resource families specified by issue #186.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResourceFamily {
    /// Multi-tenant hierarchy, templates, suspension, and support access.
    Tenants,
    /// Managed endpoints, hardware posture, osquery nodes, and developer mode.
    Computers,
    /// Computer groups and dynamic assignment rules.
    Groups,
    /// Policies, revisions, staged deployments, governance, and promotions.
    PoliciesDeploymentsPromotions,
    /// Rules, reusable rule groups, alert rules, updaters, and categories.
    RulesRuleGroupsCategories,
    /// Blocklists, baselines, privilege discovery, and compliance posture.
    BlocklistsBaselines,
    /// Files, SHA-256 hash lists, certificates, publishers, signing, and inventory.
    FilesHashesCertificatesInventory,
    /// Execution events, saved searches, admin audit, SIEM, alerts, and privacy.
    EventsAuditPolicyChanges,
    /// Approvals, exceptions, override codes, maintenance windows, and elevation.
    ApprovalsExceptionsOverridesMaintenance,
    /// Self-service application catalogue, end-user messages, and branding.
    SelfServiceMessagesBranding,
    /// Users, RBAC roles, API clients, OAuth tokens, webhooks, integrations, and SCIM.
    UsersRolesClientsWebhooksScim,
    /// Agent packages, enrolment, scheduled tasks, settings, health, imports, exports, simulations, lint, and jobs.
    TasksSettingsHealthImportsExportsJobs,
}

impl ResourceFamily {
    /// All 12 canonical resource families in deterministic catalogue order.
    pub const ALL: &'static [Self] = &[
        Self::Tenants,
        Self::Computers,
        Self::Groups,
        Self::PoliciesDeploymentsPromotions,
        Self::RulesRuleGroupsCategories,
        Self::BlocklistsBaselines,
        Self::FilesHashesCertificatesInventory,
        Self::EventsAuditPolicyChanges,
        Self::ApprovalsExceptionsOverridesMaintenance,
        Self::SelfServiceMessagesBranding,
        Self::UsersRolesClientsWebhooksScim,
        Self::TasksSettingsHealthImportsExportsJobs,
    ];

    /// Stable slug identifier.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Tenants => "tenants",
            Self::Computers => "computers",
            Self::Groups => "groups",
            Self::PoliciesDeploymentsPromotions => "policies-deployments-promotions",
            Self::RulesRuleGroupsCategories => "rules-rule-groups-categories",
            Self::BlocklistsBaselines => "blocklists-baselines",
            Self::FilesHashesCertificatesInventory => "files-hashes-certificates-inventory",
            Self::EventsAuditPolicyChanges => "events-audit-policy-changes",
            Self::ApprovalsExceptionsOverridesMaintenance => {
                "approvals-exceptions-overrides-maintenance"
            }
            Self::SelfServiceMessagesBranding => "self-service-messages-branding",
            Self::UsersRolesClientsWebhooksScim => "users-roles-clients-webhooks-scim",
            Self::TasksSettingsHealthImportsExportsJobs => {
                "tasks-settings-health-imports-exports-jobs"
            }
        }
    }

    /// Human-readable title rendered in coverage matrices.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Tenants => "Tenants",
            Self::Computers => "Computers",
            Self::Groups => "Groups",
            Self::PoliciesDeploymentsPromotions => "Policies, Deployments & Promotions",
            Self::RulesRuleGroupsCategories => "Rules, Rule Groups & Categories",
            Self::BlocklistsBaselines => "Blocklists & Baselines",
            Self::FilesHashesCertificatesInventory => "Files, Hashes, Certificates & Inventory",
            Self::EventsAuditPolicyChanges => "Events, Audit & Policy Changes",
            Self::ApprovalsExceptionsOverridesMaintenance => {
                "Approvals, Exceptions, Overrides & Maintenance"
            }
            Self::SelfServiceMessagesBranding => "Self-Service, Messages & Branding",
            Self::UsersRolesClientsWebhooksScim => "Users, Roles, Clients, Webhooks & SCIM",
            Self::TasksSettingsHealthImportsExportsJobs => {
                "Agent Packages, Enrolment, Tasks, Settings, Health, Imports, Exports & Jobs"
            }
        }
    }
}

/// Maps any management route path to its canonical [`ResourceFamily`].
#[must_use]
pub fn classify_family(path: &str) -> ResourceFamily {
    if path.starts_with("/api/v1/tenants") {
        ResourceFamily::Tenants
    } else if path.starts_with("/api/v1/computers")
        || path.starts_with("/api/v1/dev-mode")
        || path.starts_with("/api/v1/osquery")
    {
        ResourceFamily::Computers
    } else if path.starts_with("/api/v1/groups") || path.starts_with("/api/v1/assignment-rules") {
        ResourceFamily::Groups
    } else if path.starts_with("/api/v1/policies")
        || path.starts_with("/api/v1/deployments")
        || path.starts_with("/api/v1/emergency-lockdown")
        || path.starts_with("/api/v1/governance")
        || path.starts_with("/api/v1/ci-signing/releases")
    {
        ResourceFamily::PoliciesDeploymentsPromotions
    } else if path.starts_with("/api/v1/rule-groups")
        || path.starts_with("/api/v1/categories")
        || path.starts_with("/api/v1/alert-rules")
        || path.starts_with("/api/v1/updaters")
    {
        ResourceFamily::RulesRuleGroupsCategories
    } else if path.starts_with("/api/v1/privilege-discovery")
        || path.starts_with("/api/v1/compliance")
    {
        ResourceFamily::BlocklistsBaselines
    } else if path.starts_with("/api/v1/hashes")
        || path.starts_with("/api/v1/inventory")
        || path.starts_with("/api/v1/certificates")
        || path.starts_with("/api/v1/publishers")
        || path.starts_with("/api/v1/signing")
        || path.starts_with("/api/v1/ci-signing")
    {
        ResourceFamily::FilesHashesCertificatesInventory
    } else if path.starts_with("/api/v1/events")
        || path.starts_with("/api/v1/saved-searches")
        || path.starts_with("/api/v1/audit")
        || path.starts_with("/api/v1/siem")
        || path.starts_with("/api/v1/alerts")
        || path.starts_with("/api/v1/incidents")
        || path.starts_with("/api/v1/privacy")
        || path == "/api/v1/stream"
        || path.starts_with("/api/v1/elevation/audit")
    {
        ResourceFamily::EventsAuditPolicyChanges
    } else if path.starts_with("/api/v1/approvals")
        || path.starts_with("/api/v1/challenge-response")
        || path.starts_with("/api/v1/armed-installs")
        || path.starts_with("/api/v1/override-codes")
        || path.starts_with("/api/v1/windows")
        || path.starts_with("/api/v1/exceptions")
        || path.starts_with("/api/v1/dev-exceptions")
        || path.starts_with("/api/v1/elevation")
    {
        ResourceFamily::ApprovalsExceptionsOverridesMaintenance
    } else if path.starts_with("/api/v1/self-service")
        || path.starts_with("/api/v1/messages")
        || path.starts_with("/api/v1/branding")
    {
        ResourceFamily::SelfServiceMessagesBranding
    } else if path.starts_with("/api/v1/auth")
        || path == "/api/v1/me"
        || path.starts_with("/api/v1/users")
        || path.starts_with("/api/v1/rbac")
        || path.starts_with("/api/v1/identity")
        || path.starts_with("/api/v1/scim")
        || path.starts_with("/api/v1/api-clients")
        || path.starts_with("/api/v1/tokens")
        || path.starts_with("/api/v1/oauth")
        || path == "/.well-known/jwks.json"
        || path.starts_with("/api/v1/webhooks")
        || path.starts_with("/api/v1/integrations")
    {
        ResourceFamily::UsersRolesClientsWebhooksScim
    } else {
        ResourceFamily::TasksSettingsHealthImportsExportsJobs
    }
}

/// Deterministically derives a stable, unique OpenAPI `operationId` from an
/// HTTP method and Axum path template.
#[must_use]
pub fn operation_id_for(method: &str, path: &str) -> String {
    let mut out = method.trim().to_ascii_lowercase();
    let trimmed = if let Some(rest) = path.strip_prefix("/api/v1/") {
        rest
    } else if let Some(rest) = path.strip_prefix("/.well-known/") {
        out.push_str("_well_known");
        rest
    } else {
        path.trim_start_matches('/')
    };

    for segment in trimmed.split('/') {
        if segment.is_empty() {
            continue;
        }
        out.push('_');
        if let Some(param) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            out.push_str("by_");
            push_ident_segment(&mut out, param);
        } else {
            push_ident_segment(&mut out, segment);
        }
    }
    out
}

fn push_ident_segment(out: &mut String, segment: &str) {
    let mut prev_underscore = out.ends_with('_');
    for ch in segment.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
}

/// Mapping from a server-rendered web console page action to its backing REST
/// API endpoint and OpenAPI `operationId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ConsoleActionMapping {
    /// Console page route (e.g. `/policies`, `/files`, `/settings`).
    pub console_page: &'static str,
    /// User-visible action in the console UI.
    pub action: &'static str,
    /// Canonical resource family.
    pub family: ResourceFamily,
    /// Backing HTTP method.
    pub method: &'static str,
    /// Backing REST path template.
    pub path: &'static str,
    /// Expected OpenAPI `operationId` derived via [`operation_id_for`].
    pub operation_id: &'static str,
}

/// Authoritative console page action to REST API `operationId` mapping (#186).
pub const CONSOLE_ACTION_MAPPINGS: &[ConsoleActionMapping] = &[
    // Login & Sessions
    ConsoleActionMapping {
        console_page: "/login",
        action: "Sign in with credentials and optional MFA",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "POST",
        path: "/api/v1/auth/login",
        operation_id: "post_auth_login",
    },
    ConsoleActionMapping {
        console_page: "/logout",
        action: "Sign out and revoke current session",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "POST",
        path: "/api/v1/auth/logout",
        operation_id: "post_auth_logout",
    },
    // Dashboard & Health
    ConsoleActionMapping {
        console_page: "/dashboard",
        action: "View server health indicators",
        family: ResourceFamily::TasksSettingsHealthImportsExportsJobs,
        method: "GET",
        path: "/api/v1/health/server",
        operation_id: "get_health_server",
    },
    ConsoleActionMapping {
        console_page: "/dashboard",
        action: "Subscribe to live console updates stream",
        family: ResourceFamily::EventsAuditPolicyChanges,
        method: "GET",
        path: "/api/v1/stream",
        operation_id: "get_stream",
    },
    ConsoleActionMapping {
        console_page: "/dashboard",
        action: "View tenant hierarchy and context switcher",
        family: ResourceFamily::Tenants,
        method: "GET",
        path: "/api/v1/tenants",
        operation_id: "get_tenants",
    },
    // Computers & Groups
    ConsoleActionMapping {
        console_page: "/computers",
        action: "List computer groups and enforcement modes",
        family: ResourceFamily::Groups,
        method: "GET",
        path: "/api/v1/groups",
        operation_id: "get_groups",
    },
    ConsoleActionMapping {
        console_page: "/computers",
        action: "Preview dynamic group assignment rules",
        family: ResourceFamily::Groups,
        method: "POST",
        path: "/api/v1/assignment-rules/preview",
        operation_id: "post_assignment_rules_preview",
    },
    ConsoleActionMapping {
        console_page: "/computers",
        action: "Inspect computer effective policy (RSoP)",
        family: ResourceFamily::Computers,
        method: "GET",
        path: "/api/v1/computers/{id}/effective-policy",
        operation_id: "get_computers_by_id_effective_policy",
    },
    // Policies, Rules, Categories & Deployments
    ConsoleActionMapping {
        console_page: "/policies",
        action: "List managed policies and draft status",
        family: ResourceFamily::PoliciesDeploymentsPromotions,
        method: "GET",
        path: "/api/v1/policies",
        operation_id: "get_policies",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "Publish reviewed policy revision",
        family: ResourceFamily::PoliciesDeploymentsPromotions,
        method: "POST",
        path: "/api/v1/policies/{id}/publish",
        operation_id: "post_policies_by_id_publish",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "Start staged ring deployment",
        family: ResourceFamily::PoliciesDeploymentsPromotions,
        method: "POST",
        path: "/api/v1/deployments",
        operation_id: "post_deployments",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "Manage reusable rule groups",
        family: ResourceFamily::RulesRuleGroupsCategories,
        method: "GET",
        path: "/api/v1/rule-groups",
        operation_id: "get_rule_groups",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "List and organise rule categories",
        family: ResourceFamily::RulesRuleGroupsCategories,
        method: "GET",
        path: "/api/v1/categories",
        operation_id: "get_categories",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "Delete category with destructive confirmation",
        family: ResourceFamily::RulesRuleGroupsCategories,
        method: "DELETE",
        path: "/api/v1/categories/{id}",
        operation_id: "delete_categories_by_id",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "Import multi-format policy bundle with fidelity report",
        family: ResourceFamily::TasksSettingsHealthImportsExportsJobs,
        method: "POST",
        path: "/api/v1/imports",
        operation_id: "post_imports",
    },
    ConsoleActionMapping {
        console_page: "/policies",
        action: "Export signed tenant policy bundle",
        family: ResourceFamily::TasksSettingsHealthImportsExportsJobs,
        method: "POST",
        path: "/api/v1/exports/bundles",
        operation_id: "post_exports_bundles",
    },
    // Files, Hashes, Certificates & Publishers
    ConsoleActionMapping {
        console_page: "/files",
        action: "Search fleet file inventory by name, hash, or path",
        family: ResourceFamily::FilesHashesCertificatesInventory,
        method: "GET",
        path: "/api/v1/inventory/search",
        operation_id: "get_inventory_search",
    },
    ConsoleActionMapping {
        console_page: "/files",
        action: "Batch query SHA-256 hashes across allow and block lists",
        family: ResourceFamily::FilesHashesCertificatesInventory,
        method: "POST",
        path: "/api/v1/hashes/query",
        operation_id: "post_hashes_query",
    },
    ConsoleActionMapping {
        console_page: "/files",
        action: "Batch add or remove allow/block hashes",
        family: ResourceFamily::FilesHashesCertificatesInventory,
        method: "POST",
        path: "/api/v1/hashes/batch",
        operation_id: "post_hashes_batch",
    },
    ConsoleActionMapping {
        console_page: "/files",
        action: "List and update observed signing certificate trust state",
        family: ResourceFamily::FilesHashesCertificatesInventory,
        method: "PATCH",
        path: "/api/v1/certificates/{id}",
        operation_id: "patch_certificates_by_id",
    },
    ConsoleActionMapping {
        console_page: "/files",
        action: "List and update observed software publisher trust state",
        family: ResourceFamily::FilesHashesCertificatesInventory,
        method: "PATCH",
        path: "/api/v1/publishers/{id}",
        operation_id: "patch_publishers_by_id",
    },
    // Osquery Companion
    ConsoleActionMapping {
        console_page: "/osquery",
        action: "List enrolled osquery companion nodes",
        family: ResourceFamily::Computers,
        method: "GET",
        path: "/api/v1/osquery/nodes",
        operation_id: "get_osquery_nodes",
    },
    ConsoleActionMapping {
        console_page: "/osquery/run",
        action: "Run ad-hoc osquery live query",
        family: ResourceFamily::Computers,
        method: "POST",
        path: "/api/v1/osquery/queries",
        operation_id: "post_osquery_queries",
    },
    // Events & Audit
    ConsoleActionMapping {
        console_page: "/events",
        action: "Search execution events with PQL",
        family: ResourceFamily::EventsAuditPolicyChanges,
        method: "POST",
        path: "/api/v1/events/search",
        operation_id: "post_events_search",
    },
    ConsoleActionMapping {
        console_page: "/events",
        action: "Manage saved PQL event searches",
        family: ResourceFamily::EventsAuditPolicyChanges,
        method: "GET",
        path: "/api/v1/saved-searches",
        operation_id: "get_saved_searches",
    },
    ConsoleActionMapping {
        console_page: "/events",
        action: "Inspect and verify hash-chained admin audit log",
        family: ResourceFamily::EventsAuditPolicyChanges,
        method: "GET",
        path: "/api/v1/audit/verify",
        operation_id: "get_audit_verify",
    },
    // Approvals, Exceptions, Overrides & Maintenance
    ConsoleActionMapping {
        console_page: "/approvals",
        action: "View pending approval request queue",
        family: ResourceFamily::ApprovalsExceptionsOverridesMaintenance,
        method: "GET",
        path: "/api/v1/approvals",
        operation_id: "get_approvals",
    },
    ConsoleActionMapping {
        console_page: "/approvals",
        action: "Approve a pending user execution request",
        family: ResourceFamily::ApprovalsExceptionsOverridesMaintenance,
        method: "POST",
        path: "/api/v1/approvals/{id}/approve",
        operation_id: "post_approvals_by_id_approve",
    },
    ConsoleActionMapping {
        console_page: "/approvals",
        action: "Issue scoped offline override code",
        family: ResourceFamily::ApprovalsExceptionsOverridesMaintenance,
        method: "POST",
        path: "/api/v1/override-codes",
        operation_id: "post_override_codes",
    },
    ConsoleActionMapping {
        console_page: "/approvals",
        action: "Manage maintenance windows",
        family: ResourceFamily::ApprovalsExceptionsOverridesMaintenance,
        method: "GET",
        path: "/api/v1/windows",
        operation_id: "get_windows",
    },
    ConsoleActionMapping {
        console_page: "/approvals",
        action: "Manage policy exceptions",
        family: ResourceFamily::ApprovalsExceptionsOverridesMaintenance,
        method: "GET",
        path: "/api/v1/exceptions",
        operation_id: "get_exceptions",
    },
    // Messages, Branding & Self-Service
    ConsoleActionMapping {
        console_page: "/messages",
        action: "View and customise end-user block/prompt message templates",
        family: ResourceFamily::SelfServiceMessagesBranding,
        method: "GET",
        path: "/api/v1/messages",
        operation_id: "get_messages",
    },
    ConsoleActionMapping {
        console_page: "/branding",
        action: "Update console and tray branding configuration",
        family: ResourceFamily::SelfServiceMessagesBranding,
        method: "PUT",
        path: "/api/v1/branding",
        operation_id: "put_branding",
    },
    ConsoleActionMapping {
        console_page: "/branding",
        action: "Manage self-service application catalogue items",
        family: ResourceFamily::SelfServiceMessagesBranding,
        method: "GET",
        path: "/api/v1/self-service/items",
        operation_id: "get_self_service_items",
    },
    // Reports & Compliance
    ConsoleActionMapping {
        console_page: "/reports",
        action: "List assessor compliance evidence packs",
        family: ResourceFamily::BlocklistsBaselines,
        method: "GET",
        path: "/api/v1/compliance/evidence-packs",
        operation_id: "get_compliance_evidence_packs",
    },
    ConsoleActionMapping {
        console_page: "/reports/executive",
        action: "Review privilege discovery and baseline applications",
        family: ResourceFamily::BlocklistsBaselines,
        method: "GET",
        path: "/api/v1/privilege-discovery/applications",
        operation_id: "get_privilege_discovery_applications",
    },
    ConsoleActionMapping {
        console_page: "/reports/readiness",
        action: "Review ruleset governance register and readiness",
        family: ResourceFamily::PoliciesDeploymentsPromotions,
        method: "GET",
        path: "/api/v1/governance/register",
        operation_id: "get_governance_register",
    },
    ConsoleActionMapping {
        console_page: "/reports/agents",
        action: "Schedule and trigger fleet operational tasks",
        family: ResourceFamily::TasksSettingsHealthImportsExportsJobs,
        method: "POST",
        path: "/api/v1/scheduled-tasks/{id}/actions/run-now",
        operation_id: "post_scheduled_tasks_by_id_actions_run_now",
    },
    ConsoleActionMapping {
        console_page: "/reports/e8",
        action: "Generate Essential Eight elevation evidence pack",
        family: ResourceFamily::EventsAuditPolicyChanges,
        method: "GET",
        path: "/api/v1/elevation/audit/evidence/e17",
        operation_id: "get_elevation_audit_evidence_e17",
    },
    // Settings, Users, RBAC, Webhooks & SCIM
    ConsoleActionMapping {
        console_page: "/settings",
        action: "List console user accounts",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "GET",
        path: "/api/v1/users",
        operation_id: "get_users",
    },
    ConsoleActionMapping {
        console_page: "/settings",
        action: "List RBAC roles and permission catalogue",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "GET",
        path: "/api/v1/rbac/roles",
        operation_id: "get_rbac_roles",
    },
    ConsoleActionMapping {
        console_page: "/settings",
        action: "Manage API clients and personal access tokens",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "GET",
        path: "/api/v1/api-clients",
        operation_id: "get_api_clients",
    },
    ConsoleActionMapping {
        console_page: "/settings",
        action: "Manage outbound webhook subscriptions",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "GET",
        path: "/api/v1/webhooks",
        operation_id: "get_webhooks",
    },
    ConsoleActionMapping {
        console_page: "/settings",
        action: "List SCIM 2.0 users and groups",
        family: ResourceFamily::UsersRolesClientsWebhooksScim,
        method: "GET",
        path: "/api/v1/scim/v2/Users",
        operation_id: "get_scim_v2_users",
    },
    ConsoleActionMapping {
        console_page: "/settings",
        action: "View and update typed server settings sections",
        family: ResourceFamily::TasksSettingsHealthImportsExportsJobs,
        method: "PUT",
        path: "/api/v1/settings/{section}",
        operation_id: "put_settings_by_section",
    },
    ConsoleActionMapping {
        console_page: "/settings",
        action: "Inspect REST API resource coverage matrix",
        family: ResourceFamily::TasksSettingsHealthImportsExportsJobs,
        method: "GET",
        path: "/api/v1/catalogue/coverage",
        operation_id: "get_catalogue_coverage",
    },
];

/// Single endpoint row included in [`CoverageReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CatalogueEndpointEntry {
    /// Canonical resource family.
    pub family: ResourceFamily,
    /// HTTP method.
    pub method: String,
    /// Axum path template.
    pub path: String,
    /// Deterministic OpenAPI `operationId`.
    pub operation_id: String,
    /// Access policy description (`public`, `authenticated_self`, or dotted permission ID).
    pub access: String,
    /// Whether step-up authentication is required.
    pub step_up: bool,
    /// Whether destructive confirmation (`Prefer: confirm` / `?confirm=true`) is enforced.
    pub requires_confirm: bool,
    /// OpenAPI summary.
    pub summary: String,
}

/// Per-family summary count inside [`CoverageReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FamilyCoverageSummary {
    /// Canonical resource family.
    pub family: ResourceFamily,
    /// Stable slug.
    pub slug: String,
    /// Display title.
    pub title: String,
    /// Number of live endpoints in this family.
    pub endpoint_count: usize,
    /// Number of mapped console actions in this family.
    pub console_action_count: usize,
}

/// Complete REST resource coverage report returned by
/// `GET /api/v1/catalogue/coverage` and verified in CI tests.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct CoverageReport {
    /// Total live endpoints in `ROUTE_SPECS`.
    pub total_endpoints: usize,
    /// Number of canonical resource families with at least one endpoint.
    pub covered_families: usize,
    /// Total canonical resource families (always 12).
    pub total_families: usize,
    /// Total mapped console page actions.
    pub total_console_actions: usize,
    /// Console page actions resolved to live OpenAPI `operationId`s.
    pub mapped_console_actions: usize,
    /// Console action coverage percentage (`100.0` when fully mapped).
    pub console_coverage_pct: f64,
    /// Whether every `ROUTE_SPECS` permission exists in `rbac::PERMISSION_CATALOGUE`.
    pub all_permissions_valid: bool,
    /// Per-family breakdown in canonical 12-family order.
    pub families: Vec<FamilyCoverageSummary>,
    /// Console page action mappings.
    pub console_actions: Vec<ConsoleActionMapping>,
    /// Sensitive and destructive endpoint security policies.
    pub sensitive_policies: Vec<SensitiveEndpointPolicy>,
    /// Complete endpoint catalogue entries.
    pub endpoints: Vec<CatalogueEndpointEntry>,
}

fn access_label(access: RouteAccess) -> (String, bool) {
    match access {
        RouteAccess::Public => ("public".to_owned(), false),
        RouteAccess::AuthenticatedSelf => ("authenticated_self".to_owned(), false),
        RouteAccess::Permission { perm, step_up } => (perm.to_owned(), step_up),
    }
}

fn route_requires_confirm(method: &str, path: &str) -> bool {
    SENSITIVE_ENDPOINT_POLICIES
        .iter()
        .any(|p| p.requires_confirm && p.method == method && p.path == path)
}

/// Builds the live [`CoverageReport`] directly from [`ROUTE_SPECS`].
#[must_use]
pub fn build_coverage_report() -> CoverageReport {
    let mut endpoints = Vec::with_capacity(ROUTE_SPECS.len());
    let mut family_counts: BTreeMap<ResourceFamily, usize> = BTreeMap::new();
    let mut console_counts: BTreeMap<ResourceFamily, usize> = BTreeMap::new();
    let mut all_permissions_valid = true;
    let mut live_ops: BTreeSet<(String, String, String)> = BTreeSet::new();

    for spec in ROUTE_SPECS {
        if let RouteAccess::Permission { perm, .. } = spec.access
            && lookup_permission(perm).is_none()
        {
            all_permissions_valid = false;
        }
        let family = classify_family(spec.path);
        let operation_id = operation_id_for(spec.method, spec.path);
        let (access, step_up) = access_label(spec.access);
        let requires_confirm = route_requires_confirm(spec.method, spec.path);

        *family_counts.entry(family).or_insert(0) += 1;
        live_ops.insert((
            spec.method.to_owned(),
            spec.path.to_owned(),
            operation_id.clone(),
        ));

        endpoints.push(CatalogueEndpointEntry {
            family,
            method: spec.method.to_owned(),
            path: spec.path.to_owned(),
            operation_id,
            access,
            step_up,
            requires_confirm,
            summary: spec.summary.to_owned(),
        });
    }

    let mut mapped_console_actions = 0usize;
    for mapping in CONSOLE_ACTION_MAPPINGS {
        *console_counts.entry(mapping.family).or_insert(0) += 1;
        if live_ops.contains(&(
            mapping.method.to_owned(),
            mapping.path.to_owned(),
            mapping.operation_id.to_owned(),
        )) {
            mapped_console_actions += 1;
        }
    }

    let families: Vec<FamilyCoverageSummary> = ResourceFamily::ALL
        .iter()
        .copied()
        .map(|family| FamilyCoverageSummary {
            family,
            slug: family.slug().to_owned(),
            title: family.title().to_owned(),
            endpoint_count: family_counts.get(&family).copied().unwrap_or(0),
            console_action_count: console_counts.get(&family).copied().unwrap_or(0),
        })
        .collect();

    let covered_families = families.iter().filter(|f| f.endpoint_count > 0).count();
    let total_console_actions = CONSOLE_ACTION_MAPPINGS.len();
    let console_coverage_pct = if total_console_actions == 0 {
        100.0
    } else {
        let mapped_u32 = u32::try_from(mapped_console_actions).unwrap_or(u32::MAX);
        let total_u32 = u32::try_from(total_console_actions).unwrap_or(1);
        (f64::from(mapped_u32) * 100.0) / f64::from(total_u32)
    };

    CoverageReport {
        total_endpoints: endpoints.len(),
        covered_families,
        total_families: ResourceFamily::ALL.len(),
        total_console_actions,
        mapped_console_actions,
        console_coverage_pct,
        all_permissions_valid,
        families,
        console_actions: CONSOLE_ACTION_MAPPINGS.to_vec(),
        sensitive_policies: SENSITIVE_ENDPOINT_POLICIES.to_vec(),
        endpoints,
    }
}

/// Cross-validates the live [`ROUTE_SPECS`] catalogue against:
/// 1. [`lookup_permission`] (every permission-gated route names a real permission),
/// 2. [`generate_openapi_spec`] (every route has a unique, matching `operationId`),
/// 3. All 12 canonical [`ResourceFamily`] groups (none empty),
/// 4. 100% of [`CONSOLE_ACTION_MAPPINGS`] resolving to live routes and OpenAPI operations, and
/// 5. 100% of [`SENSITIVE_ENDPOINT_POLICIES`] resolving to live routes.
pub fn validate_catalogue() -> Result<CoverageReport, Vec<String>> {
    let report = build_coverage_report();
    let openapi = generate_openapi_spec();
    let paths = openapi.get("paths").and_then(serde_json::Value::as_object);
    let mut errors = Vec::new();

    let mut seen_op_ids: BTreeMap<String, (&'static str, &'static str)> = BTreeMap::new();
    let mut live_by_method_path: BTreeMap<(&'static str, &'static str), &RouteSpec> =
        BTreeMap::new();

    for spec in ROUTE_SPECS {
        live_by_method_path.insert((spec.method, spec.path), spec);
        if let RouteAccess::Permission { perm, .. } = spec.access
            && lookup_permission(perm).is_none()
        {
            errors.push(format!(
                "route {} {} references unknown RBAC permission `{perm}`",
                spec.method, spec.path
            ));
        }

        let op_id = operation_id_for(spec.method, spec.path);
        if op_id.is_empty()
            || !op_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            errors.push(format!(
                "route {} {} generated invalid operationId `{op_id}`",
                spec.method, spec.path
            ));
        }
        if let Some((prev_m, prev_p)) = seen_op_ids.insert(op_id.clone(), (spec.method, spec.path))
        {
            errors.push(format!(
                "duplicate operationId `{op_id}` for {} {} and {} {}",
                prev_m, prev_p, spec.method, spec.path
            ));
        }

        let method_lower = spec.method.to_ascii_lowercase();
        let openapi_op_id = paths
            .and_then(|p| p.get(spec.path))
            .and_then(|v| v.get(&method_lower))
            .and_then(|op| op.get("operationId"))
            .and_then(serde_json::Value::as_str);
        if openapi_op_id != Some(op_id.as_str()) {
            errors.push(format!(
                "OpenAPI operationId mismatch for {} {}: expected `{op_id}`, found `{:?}`",
                spec.method, spec.path, openapi_op_id
            ));
        }
    }

    for family in &report.families {
        if family.endpoint_count == 0 {
            errors.push(format!(
                "resource family `{}` ({}) has zero live endpoints",
                family.slug, family.title
            ));
        }
    }

    for mapping in CONSOLE_ACTION_MAPPINGS {
        if !live_by_method_path.contains_key(&(mapping.method, mapping.path)) {
            errors.push(format!(
                "console action `{}` ({}) references missing route {} {}",
                mapping.action, mapping.console_page, mapping.method, mapping.path
            ));
            continue;
        }
        let expected = operation_id_for(mapping.method, mapping.path);
        if mapping.operation_id != expected {
            errors.push(format!(
                "console action `{}` ({}) operationId `{}` does not match computed `{expected}`",
                mapping.action, mapping.console_page, mapping.operation_id
            ));
        }
    }

    for policy in SENSITIVE_ENDPOINT_POLICIES {
        if !live_by_method_path.contains_key(&(policy.method, policy.path)) {
            errors.push(format!(
                "sensitive policy references missing route {} {}",
                policy.method, policy.path
            ));
        }
    }

    if errors.is_empty() {
        Ok(report)
    } else {
        Err(errors)
    }
}

/// Renders the deterministic Markdown REST API coverage matrix written to
/// `docs/api-coverage.md` and served by `GET /api/v1/catalogue/coverage?format=markdown`.
#[must_use]
pub fn render_coverage_markdown() -> String {
    let report = build_coverage_report();
    let mut out = String::with_capacity(64 * 1024);

    out.push_str("# Palisade REST API Resource Coverage Matrix (#186)\n\n");
    out.push_str(
        "<!-- Generated deterministically by `palisade_server::api_catalogue::inventory::render_coverage_markdown()`. Do not hand-edit. -->\n\n",
    );
    out.push_str(
        "This document maps every live management-plane REST endpoint in `ROUTE_SPECS` across all 12 canonical resource families, verifies every route's RBAC permission against the permission catalogue, and maps web console page actions to OpenAPI 3.1 `operationId`s.\n\n",
    );

    out.push_str("## Coverage Summary\n\n");
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(out, "| Live REST endpoints | {} |", report.total_endpoints);
    let _ = writeln!(
        out,
        "| Covered resource families | {} / {} |",
        report.covered_families, report.total_families
    );
    let _ = writeln!(
        out,
        "| Mapped console actions | {} / {} ({:.1}%) |",
        report.mapped_console_actions, report.total_console_actions, report.console_coverage_pct
    );
    let _ = writeln!(
        out,
        "| RBAC permission catalogue validation | {} |",
        if report.all_permissions_valid {
            "100% valid"
        } else {
            "invalid entries detected"
        }
    );
    let _ = writeln!(
        out,
        "| Sensitive & destructive endpoint policies | {} |",
        report.sensitive_policies.len()
    );
    out.push('\n');

    out.push_str("## Resource Families (12)\n\n");
    out.push_str("| # | Family | Slug | Live Endpoints | Mapped Console Actions |\n");
    out.push_str("| ---: | --- | --- | ---: | ---: |\n");
    for (idx, fam) in report.families.iter().enumerate() {
        let _ = writeln!(
            out,
            "| {} | {} | `{}` | {} | {} |",
            idx + 1,
            fam.title,
            fam.slug,
            fam.endpoint_count,
            fam.console_action_count
        );
    }
    out.push('\n');

    out.push_str("## Console Page Action to OpenAPI `operationId` Mapping\n\n");
    out.push_str("| Console Page | Action | Family | Method | Path | OpenAPI `operationId` |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for m in &report.console_actions {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | `{}` | `{}` | `{}` |",
            m.console_page,
            escape_md(m.action),
            m.family.title(),
            m.method,
            m.path,
            m.operation_id
        );
    }
    out.push('\n');

    out.push_str("## Destructive Confirmation & High-Severity Audit Controls\n\n");
    out.push_str(
        "Destructive operations marked **Yes** below enforce RFC 7240 `Prefer: confirm` (or `?confirm=true`) and return `428 Precondition Required` (RFC 9457 Problem Details) when absent.\n\n",
    );
    out.push_str(
        "| Method | Path | Classification | Confirm Required | Min Audit Severity | Rationale |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for pol in &report.sensitive_policies {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | {} | `{}` | {} |",
            pol.method,
            pol.path,
            pol.kind.as_str(),
            if pol.requires_confirm { "Yes" } else { "No" },
            pol.min_severity.as_str(),
            escape_md(pol.rationale)
        );
    }
    out.push('\n');

    out.push_str("## Endpoint Catalogue by Resource Family\n\n");
    for (idx, fam) in report.families.iter().enumerate() {
        let _ = writeln!(
            out,
            "### {}. {} ({} endpoints)\n",
            idx + 1,
            fam.title,
            fam.endpoint_count
        );
        out.push_str(
            "| Method | Path | OpenAPI `operationId` | Permission / Access | Confirm | Summary |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for ep in report.endpoints.iter().filter(|e| e.family == fam.family) {
            let access_cell = if ep.step_up {
                format!("`{}` (step-up)", ep.access)
            } else {
                format!("`{}`", ep.access)
            };
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} | {} | {} |",
                ep.method,
                ep.path,
                ep.operation_id,
                access_cell,
                if ep.requires_confirm { "Yes" } else { "-" },
                escape_md(&ep.summary)
            );
        }
        out.push('\n');
    }

    out
}

fn escape_md(input: &str) -> String {
    input.replace('|', "\\|")
}
