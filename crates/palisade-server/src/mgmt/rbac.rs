//! Granular RBAC permission catalogue, built-in roles, scoped bindings, grant
//! ceiling, separation of duties, field redaction, and permission explainer
//! (#131, #229).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Metadata for a single permission in the Palisade catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PermissionDef {
    /// Stable ordinal in [`PermSet`] (`0..256`).
    pub ordinal: usize,
    /// Stable dotted identifier (`resource.action`).
    pub id: &'static str,
    /// Logical category for console grouping.
    pub category: &'static str,
    /// Short human-readable explanation.
    pub description: &'static str,
    /// Whether exercising this permission requires step-up authentication (#130).
    pub sensitive: bool,
    /// Whether this permission may be granted to API bearer tokens.
    pub grantable_to_api: bool,
}

/// Permissions excluded even from the built-in `Super Admin` role (#131).
/// Must be granted explicitly through a custom role.
pub const EXCLUDED_FROM_SUPER_ADMIN: &[&str] = &[
    "instance.support_access_operate",
    "override.generate_unscoped",
    "audit.purge_request",
    "approval.approve_own_request",
];

macro_rules! define_catalogue {
    ($(($id:literal, $cat:literal, $desc:literal, $sens:literal, $api:literal)),* $(,)?) => {
        /// Complete published permission catalogue matching #131.
        pub const PERMISSION_CATALOGUE: &[PermissionDef] = &{
            const COUNT: usize = [$( { let _ = $id; } ),*].len();
            let mut defs = [PermissionDef {
                ordinal: 0,
                id: "",
                category: "",
                description: "",
                sensitive: false,
                grantable_to_api: true,
            }; COUNT];
            let mut idx = 0usize;
            $(
                defs[idx] = PermissionDef {
                    ordinal: idx,
                    id: $id,
                    category: $cat,
                    description: $desc,
                    sensitive: $sens,
                    grantable_to_api: $api,
                };
                idx += 1;
            )*
            let _ = idx;
            defs
        };
    };
}

define_catalogue!(
    // Tenant and instance (12)
    (
        "tenant.view",
        "tenant",
        "View tenants in scope",
        false,
        true
    ),
    (
        "tenant.create",
        "tenant",
        "Create child or template tenants",
        false,
        true
    ),
    (
        "tenant.update",
        "tenant",
        "Modify tenant metadata and settings",
        false,
        true
    ),
    (
        "tenant.move",
        "tenant",
        "Re-parent tenants within the hierarchy",
        true,
        true
    ),
    (
        "tenant.suspend",
        "tenant",
        "Suspend or resume tenants",
        true,
        true
    ),
    (
        "tenant.delete",
        "tenant",
        "Soft-delete tenants",
        true,
        false
    ),
    (
        "tenant.impersonate",
        "tenant",
        "Act on behalf of a child tenant",
        true,
        true
    ),
    (
        "tenant.support_access_manage",
        "tenant",
        "Change tenant support access dial",
        true,
        false
    ),
    (
        "instance.settings_view",
        "instance",
        "View global instance settings",
        false,
        true
    ),
    (
        "instance.settings_manage",
        "instance",
        "Modify global instance settings",
        true,
        false
    ),
    (
        "instance.support_access_operate",
        "instance",
        "Operate tenant via hosting support access",
        true,
        false
    ),
    (
        "instance.health_view",
        "instance",
        "View server health indicators",
        false,
        true
    ),
    // Computers (20)
    (
        "computer.view",
        "computer",
        "List and view computers in scope",
        false,
        true
    ),
    (
        "computer.view_details",
        "computer",
        "View full computer hardware and effective policy details",
        false,
        true
    ),
    (
        "computer.update",
        "computer",
        "Update computer attributes",
        false,
        true
    ),
    (
        "computer.move_group",
        "computer",
        "Move computers between groups",
        false,
        true
    ),
    (
        "computer.move_tenant",
        "computer",
        "Move computers between tenants",
        true,
        true
    ),
    (
        "computer.tag",
        "computer",
        "Add or remove computer tags",
        false,
        true
    ),
    (
        "computer.archive",
        "computer",
        "Archive inactive computers",
        false,
        true
    ),
    (
        "computer.delete",
        "computer",
        "Delete computer records",
        true,
        true
    ),
    (
        "computer.restore",
        "computer",
        "Restore archived or deleted computers",
        false,
        true
    ),
    (
        "computer.set_mode",
        "computer",
        "Override enforcement mode on computers",
        true,
        true
    ),
    (
        "computer.restart_agent",
        "computer",
        "Queue remote agent restart",
        false,
        true
    ),
    (
        "computer.rescan_baseline",
        "computer",
        "Trigger baseline rescan on computers",
        false,
        true
    ),
    (
        "computer.force_checkin",
        "computer",
        "Trigger immediate agent check-in",
        false,
        true
    ),
    (
        "computer.retrieve_logs",
        "computer",
        "Request diagnostic logs from computers",
        false,
        true
    ),
    (
        "computer.upgrade_agent",
        "computer",
        "Trigger agent software upgrade",
        false,
        true
    ),
    (
        "computer.uninstall_token",
        "computer",
        "Issue agent uninstall token",
        true,
        false
    ),
    (
        "computer.tamper_toggle",
        "computer",
        "Toggle tamper protection on a computer",
        true,
        false
    ),
    (
        "computer.execute_command",
        "computer",
        "Queue remote operational commands",
        true,
        true
    ),
    (
        "computer.view_checkin_history",
        "computer",
        "View computer check-in history",
        false,
        true
    ),
    (
        "computer.merge_duplicate",
        "computer",
        "Merge or remove duplicate computer records",
        false,
        true
    ),
    // Groups and assignment (10)
    ("group.view", "group", "View computer groups", false, true),
    (
        "group.create",
        "group",
        "Create computer groups",
        false,
        true
    ),
    (
        "group.update",
        "group",
        "Update computer groups",
        false,
        true
    ),
    (
        "group.delete",
        "group",
        "Delete computer groups",
        false,
        true
    ),
    ("group.clone", "group", "Clone computer groups", false, true),
    (
        "group.assign_policy",
        "group",
        "Assign or unassign policies on groups",
        false,
        true
    ),
    (
        "group.manage_settings",
        "group",
        "Edit group poll, proxy, and stale settings",
        false,
        true
    ),
    (
        "group.manage_enrolment_key",
        "group",
        "Rotate or revoke group enrolment keys",
        true,
        true
    ),
    (
        "assignment_rule.view",
        "group",
        "View dynamic assignment rules",
        false,
        true
    ),
    (
        "assignment_rule.manage",
        "group",
        "Create, reorder, and apply dynamic assignment rules",
        false,
        true
    ),
    // Policies (18)
    (
        "policy.view",
        "policy",
        "View policies and drafts",
        false,
        true
    ),
    (
        "policy.create",
        "policy",
        "Create new policies",
        false,
        true
    ),
    (
        "policy.edit_draft",
        "policy",
        "Edit policy drafts and acquire check-out locks",
        false,
        true
    ),
    (
        "policy.submit_for_review",
        "policy",
        "Submit policy drafts for review",
        false,
        true
    ),
    (
        "policy.approve_change",
        "policy",
        "Approve or reject submitted policy drafts",
        false,
        true
    ),
    (
        "policy.publish",
        "policy",
        "Publish immutable policy revisions",
        false,
        true
    ),
    (
        "policy.delete",
        "policy",
        "Soft-delete policies to recycle bin",
        true,
        true
    ),
    (
        "policy.restore",
        "policy",
        "Restore policies from recycle bin",
        false,
        true
    ),
    (
        "policy.rollback",
        "policy",
        "Roll back a policy to an earlier revision",
        true,
        true
    ),
    (
        "policy.lock_override",
        "policy",
        "Break another editor's check-out lock",
        true,
        false
    ),
    (
        "policy.promote_group",
        "policy",
        "Promote rules to group level",
        false,
        true
    ),
    (
        "policy.promote_tenant",
        "policy",
        "Promote rules to tenant level",
        false,
        true
    ),
    (
        "policy.promote_global",
        "policy",
        "Promote rules to global ancestor level",
        true,
        true
    ),
    (
        "policy.copy",
        "policy",
        "Copy policies across targets",
        false,
        true
    ),
    (
        "policy.import",
        "policy",
        "Import policy bundles",
        false,
        true
    ),
    (
        "policy.export",
        "policy",
        "Export policy bundles",
        false,
        true
    ),
    (
        "policy.view_history",
        "policy",
        "View revision history, diffs, and snapshots",
        false,
        true
    ),
    (
        "policy.set_mode_enforce",
        "policy",
        "Move a policy or group into enforce mode",
        true,
        true
    ),
    // Rules (16)
    ("rule.view", "rule", "View policy rules", false, true),
    (
        "rule.manage_hash",
        "rule",
        "Manage file hash rules",
        false,
        true
    ),
    (
        "rule.manage_publisher",
        "rule",
        "Manage publisher certificate rules",
        false,
        true
    ),
    ("rule.manage_path", "rule", "Manage path rules", false, true),
    (
        "rule.manage_process",
        "rule",
        "Manage parent/process rules",
        false,
        true
    ),
    (
        "rule.manage_script",
        "rule",
        "Manage script rules",
        false,
        true
    ),
    (
        "rule.manage_driver",
        "rule",
        "Manage kernel driver rules",
        false,
        true
    ),
    ("rule.manage_dll", "rule", "Manage DLL rules", false, true),
    (
        "rule.manage_deny",
        "rule",
        "Manage explicit deny rules",
        false,
        true
    ),
    (
        "rule.manage_trusted_source",
        "rule",
        "Manage trusted installer/source rules",
        false,
        true
    ),
    (
        "rule.manage_containment",
        "rule",
        "Manage containment rules",
        false,
        true
    ),
    (
        "rule.manage_elevation",
        "rule",
        "Manage elevation rules",
        false,
        true
    ),
    (
        "rule.manage_condition",
        "rule",
        "Manage rule conditions",
        false,
        true
    ),
    (
        "rule_group.view",
        "rule",
        "View reusable rule groups",
        false,
        true
    ),
    (
        "rule_group.manage_own",
        "rule",
        "Manage reusable rule groups owned by caller",
        false,
        true
    ),
    (
        "rule_group.manage_any",
        "rule",
        "Manage any reusable rule group in tenant",
        false,
        true
    ),
    // Blocklists and content (5)
    (
        "blocklist.view",
        "blocklist",
        "View blocklists",
        false,
        true
    ),
    (
        "blocklist.manage",
        "blocklist",
        "Modify blocklists",
        true,
        true
    ),
    (
        "content_feed.view",
        "blocklist",
        "View content feeds",
        false,
        true
    ),
    (
        "content_feed.manage",
        "blocklist",
        "Configure content feeds",
        false,
        true
    ),
    (
        "content_feed.pin_version",
        "blocklist",
        "Pin content feed version",
        false,
        true
    ),
    // Deployments (8)
    (
        "deploy.view",
        "deploy",
        "View deploy queue, rollouts, and rings",
        false,
        true
    ),
    (
        "deploy.queue",
        "deploy",
        "Queue published revisions for deployment",
        false,
        true
    ),
    (
        "deploy.execute",
        "deploy",
        "Execute tenant deployments",
        false,
        true
    ),
    (
        "deploy.execute_global",
        "deploy",
        "Execute global cross-tenant deployments",
        true,
        true
    ),
    (
        "deploy.pause_resume",
        "deploy",
        "Pause, resume, abort, or advance deployments",
        false,
        true
    ),
    (
        "deploy.emergency_lockdown",
        "deploy",
        "Trigger emergency lockdown",
        true,
        false
    ),
    (
        "deploy.restore_from_lockdown",
        "deploy",
        "Restore fleet from emergency lockdown",
        true,
        false
    ),
    (
        "agent_version.manage",
        "deploy",
        "Manage agent package versions and rollouts",
        false,
        true
    ),
    // Files and catalogue (12)
    (
        "file.view",
        "file",
        "View file inventory records",
        false,
        true
    ),
    (
        "file.view_instances",
        "file",
        "View per-computer file instances",
        false,
        true
    ),
    (
        "file.manage_state",
        "file",
        "Change tenant-wide file trust state",
        false,
        true
    ),
    (
        "file.manage_local_state",
        "file",
        "Change local file trust state",
        false,
        true
    ),
    (
        "file.upload_request",
        "file",
        "Request binary upload from endpoints",
        false,
        true
    ),
    (
        "file.download",
        "file",
        "Download archived binaries",
        true,
        true
    ),
    ("file.analyse", "file", "Run file analysis", false, true),
    (
        "file.reputation_lookup",
        "file",
        "Trigger reputation lookups",
        false,
        true
    ),
    (
        "certificate.view",
        "file",
        "View observed certificates",
        false,
        true
    ),
    (
        "certificate.manage",
        "file",
        "Manage trusted/blocked certificates",
        false,
        true
    ),
    (
        "application.view",
        "file",
        "View grouped applications",
        false,
        true
    ),
    (
        "application.manage",
        "file",
        "Manage grouped applications",
        false,
        true
    ),
    // Events (8)
    (
        "event.view",
        "event",
        "Search and view execution events",
        false,
        true
    ),
    (
        "event.view_command_line",
        "event",
        "View unredacted command lines in events",
        true,
        true
    ),
    (
        "event.view_user_identity",
        "event",
        "View unredacted usernames and emails in events",
        true,
        true
    ),
    (
        "event.export",
        "event",
        "Export execution events",
        true,
        true
    ),
    (
        "event.saved_search_manage",
        "event",
        "Create and manage saved PQL searches",
        false,
        true
    ),
    (
        "event.view_global",
        "event",
        "View events across descendant tenants",
        false,
        true
    ),
    (
        "event.view_process_tree",
        "event",
        "View process lineage trees",
        false,
        true
    ),
    (
        "event.retention_manage",
        "event",
        "Manage event retention settings",
        true,
        true
    ),
    // Approvals, requests and exceptions (20)
    (
        "approval.view",
        "approval",
        "View approval requests",
        false,
        true
    ),
    (
        "approval.approve_computer",
        "approval",
        "Approve requests scoped to one computer",
        false,
        true
    ),
    (
        "approval.approve_computer_app_only",
        "approval",
        "Approve application-only computer requests",
        false,
        true
    ),
    (
        "approval.approve_group",
        "approval",
        "Approve requests scoped to a group",
        false,
        true
    ),
    (
        "approval.approve_tenant",
        "approval",
        "Approve requests scoped to a tenant",
        false,
        true
    ),
    (
        "approval.approve_hash_only",
        "approval",
        "Approve hash-only rules from requests",
        false,
        true
    ),
    (
        "approval.approve_new_install",
        "approval",
        "Approve new software installation requests",
        false,
        true
    ),
    (
        "approval.approve_update_existing",
        "approval",
        "Approve updates to existing software",
        false,
        true
    ),
    (
        "approval.approve_with_elevation",
        "approval",
        "Approve requests with elevation",
        true,
        true
    ),
    (
        "approval.approve_with_containment",
        "approval",
        "Approve requests with containment",
        false,
        true
    ),
    (
        "approval.reject",
        "approval",
        "Reject approval requests",
        false,
        true
    ),
    (
        "approval.edit_actioned",
        "approval",
        "Edit already-actioned approval decisions",
        false,
        true
    ),
    (
        "approval.temporary_approve",
        "approval",
        "Grant temporary approvals pending review",
        false,
        true
    ),
    (
        "approval.review_temporary",
        "approval",
        "Review temporary approvals",
        false,
        true
    ),
    (
        "approval.escalation_required",
        "approval",
        "Escalate requests requiring second approval",
        false,
        true
    ),
    (
        "approval.escalation_optional",
        "approval",
        "Optionally escalate requests",
        false,
        true
    ),
    (
        "approval.approve_escalation",
        "approval",
        "Approve escalated requests",
        false,
        true
    ),
    (
        "approval.approve_own_request",
        "approval",
        "Approve caller's own request",
        true,
        false
    ),
    (
        "approval.manage_templates",
        "approval",
        "Manage approval templates",
        false,
        true
    ),
    (
        "approval.manage_triage_rules",
        "approval",
        "Manage automatic triage rules",
        false,
        true
    ),
    // Exceptions and overrides (10)
    (
        "exception.view",
        "override",
        "View policy exceptions",
        false,
        true
    ),
    (
        "exception.manage",
        "override",
        "Manage policy exceptions",
        false,
        true
    ),
    (
        "exception.attest_review",
        "override",
        "Attest exception reviews",
        false,
        true
    ),
    (
        "override.generate",
        "override",
        "Generate scoped offline override codes",
        true,
        true
    ),
    (
        "override.generate_unscoped",
        "override",
        "Generate unscoped offline override codes",
        true,
        false
    ),
    (
        "override.revoke",
        "override",
        "Revoke offline override codes",
        false,
        true
    ),
    (
        "override.view_usage",
        "override",
        "View override usage logs",
        false,
        true
    ),
    (
        "maintenance.start_end",
        "override",
        "Start or end unrestricted maintenance windows",
        false,
        true
    ),
    (
        "maintenance.start_le_1h",
        "override",
        "Start maintenance windows up to 1 hour",
        false,
        true
    ),
    (
        "maintenance.start_le_24h",
        "override",
        "Start maintenance windows up to 24 hours",
        false,
        true
    ),
    // Self-service, catalogue and UX (8)
    (
        "catalogue.view",
        "catalogue",
        "View self-service catalogue",
        false,
        true
    ),
    (
        "catalogue.manage",
        "catalogue",
        "Manage self-service catalogue",
        false,
        true
    ),
    (
        "catalogue.view_logs",
        "catalogue",
        "View catalogue install logs",
        false,
        true
    ),
    (
        "message.view",
        "catalogue",
        "View block and prompt messages",
        false,
        true
    ),
    (
        "message.manage",
        "catalogue",
        "Edit block and prompt messages",
        false,
        true
    ),
    (
        "branding.manage",
        "catalogue",
        "Edit console and tray branding",
        false,
        true
    ),
    (
        "self_approval.manage",
        "catalogue",
        "Configure end-user self-approval",
        true,
        true
    ),
    (
        "tray.manage_settings",
        "catalogue",
        "Manage tray client settings",
        false,
        true
    ),
    // Learning and baselines (6)
    ("baseline.view", "learning", "View baselines", false, true),
    (
        "baseline.manage",
        "learning",
        "Manage baselines",
        false,
        true
    ),
    (
        "learning.start_stop",
        "learning",
        "Start or stop learning mode windows",
        false,
        true
    ),
    (
        "recommendation.view",
        "learning",
        "View rule recommendations",
        false,
        true
    ),
    (
        "recommendation.apply",
        "learning",
        "Apply rule recommendations",
        false,
        true
    ),
    (
        "drift.view",
        "learning",
        "View baseline drift reports",
        false,
        true
    ),
    // Reports and compliance (7)
    ("report.view", "report", "View reports", false, true),
    (
        "report.manage",
        "report",
        "Manage custom reports",
        false,
        true
    ),
    (
        "report.schedule",
        "report",
        "Schedule recurring reports",
        false,
        true
    ),
    (
        "dashboard.manage_shared",
        "report",
        "Manage shared dashboards",
        false,
        true
    ),
    (
        "compliance.view",
        "report",
        "View compliance dashboards",
        false,
        true
    ),
    (
        "compliance.export_evidence",
        "report",
        "Export assessor evidence bundles",
        true,
        true
    ),
    (
        "simulation.run",
        "report",
        "Run policy impact simulations",
        false,
        true
    ),
    // Ruleset governance (#211)
    (
        "governance.view",
        "governance",
        "View review campaigns, stale rules and attestations",
        false,
        true
    ),
    (
        "governance.manage",
        "governance",
        "Create review campaigns and change governance settings",
        false,
        true
    ),
    (
        "governance.review",
        "governance",
        "Record review campaign decisions",
        false,
        true
    ),
    (
        "risk.accept",
        "governance",
        "Accept residual risk on high-risk exceptions",
        true,
        false
    ),
    // Administration and identity (16)
    (
        "user.view",
        "admin",
        "View console user accounts",
        false,
        true
    ),
    (
        "user.invite",
        "admin",
        "Create or invite user accounts",
        false,
        true
    ),
    ("user.update", "admin", "Update user accounts", false, true),
    (
        "user.disable",
        "admin",
        "Disable user accounts",
        false,
        true
    ),
    ("user.delete", "admin", "Delete user accounts", true, false),
    (
        "user.reset_mfa",
        "admin",
        "Reset user MFA factors",
        true,
        false
    ),
    (
        "role.view",
        "admin",
        "View RBAC roles and permission catalogue",
        false,
        true
    ),
    (
        "role.manage",
        "admin",
        "Create, edit, clone, and delete RBAC roles",
        true,
        true
    ),
    (
        "role_binding.view",
        "admin",
        "View RBAC role bindings",
        false,
        true
    ),
    (
        "role_binding.manage",
        "admin",
        "Grant and revoke RBAC role bindings",
        true,
        true
    ),
    (
        "idp.view",
        "admin",
        "View SSO identity providers",
        false,
        true
    ),
    (
        "idp.manage",
        "admin",
        "Configure SSO identity providers",
        true,
        false
    ),
    (
        "scim.manage",
        "admin",
        "Configure SCIM provisioning",
        true,
        false
    ),
    (
        "session.revoke_any",
        "admin",
        "Revoke active sessions for any user in scope",
        true,
        true
    ),
    (
        "login_security.manage",
        "admin",
        "Configure tenant login security and IP allowlists",
        true,
        true
    ),
    (
        "password_policy.manage",
        "admin",
        "Configure tenant password policy",
        true,
        true
    ),
    // Audit & Privacy (6)
    (
        "audit.view",
        "audit",
        "Search and view the admin audit log",
        false,
        true
    ),
    (
        "audit.export",
        "audit",
        "Export the admin audit log",
        true,
        true
    ),
    (
        "audit.verify_chain",
        "audit",
        "Run admin audit hash-chain verification",
        false,
        true
    ),
    (
        "audit.purge_request",
        "audit",
        "Request two-person purge of expired audit entries",
        true,
        false
    ),
    (
        "privacy.manage",
        "privacy",
        "Export or delete data-subject records and manage legal holds",
        true,
        true
    ),
    (
        "privacy.reidentify",
        "privacy",
        "Re-identify pseudonymised usernames",
        true,
        false
    ),
    // API and integrations (10)
    (
        "api_client.view",
        "api",
        "View API tokens and clients",
        false,
        true
    ),
    (
        "api_client.manage_own",
        "api",
        "Create and revoke own API tokens",
        true,
        true
    ),
    (
        "api_client.manage_any",
        "api",
        "Manage any API tokens in scope",
        true,
        true
    ),
    ("api.use", "api", "Use the REST API", false, true),
    (
        "webhook.view",
        "api",
        "View webhook subscriptions",
        false,
        true
    ),
    (
        "webhook.manage",
        "api",
        "Manage webhook subscriptions",
        false,
        true
    ),
    (
        "integration.view",
        "api",
        "View external integrations",
        false,
        true
    ),
    (
        "integration.manage",
        "api",
        "Manage external integrations",
        true,
        true
    ),
    (
        "directory_connector.manage",
        "api",
        "Manage directory sync connectors",
        true,
        true
    ),
    (
        "notification_rule.manage",
        "api",
        "Manage notification rules",
        false,
        true
    ),
    // Elevation and developer (6)
    (
        "elevation.view",
        "elevation",
        "View elevation requests and policies",
        false,
        true
    ),
    (
        "elevation.approve",
        "elevation",
        "Approve elevation requests",
        true,
        true
    ),
    (
        "elevation.challenge.generate",
        "elevation",
        "Generate offline challenge/response elevation codes",
        true,
        true
    ),
    (
        "elevation.manage_policy",
        "elevation",
        "Manage elevation policies",
        true,
        true
    ),
    (
        "jit_admin.approve",
        "elevation",
        "Approve JIT admin elevation",
        true,
        true
    ),
    (
        "developer_scope.manage",
        "elevation",
        "Manage developer scopes",
        false,
        true
    ),
    (
        "signing.manage",
        "elevation",
        "Manage signing certificates and keys",
        true,
        false
    ),
    // Containment and threat (4)
    (
        "containment.view",
        "containment",
        "View containment rules and alerts",
        false,
        true
    ),
    (
        "containment.manage",
        "containment",
        "Manage containment rules",
        false,
        true
    ),
    (
        "response.isolate",
        "containment",
        "Isolate compromised endpoints",
        true,
        true
    ),
    (
        "response.lockdown",
        "containment",
        "Engage threat containment lockdown",
        true,
        false
    ),
    // osquery companion (3, #370). Appended so existing ordinals never move.
    (
        "osquery.view",
        "osquery",
        "View osquery companion nodes, saved queries and live query results",
        false,
        true
    ),
    (
        "osquery.query",
        "osquery",
        "Run live osquery queries against endpoints",
        false,
        true
    ),
    (
        "osquery.manage",
        "osquery",
        "Manage osquery enrolment secrets, saved queries and node keys",
        true,
        true
    ),
    // Alerting and incidents (5, #201). Appended so existing ordinals never move.
    (
        "alert.view",
        "alerting",
        "View alerts, alert rules, incidents and host threat scores",
        false,
        true
    ),
    (
        "alert.triage",
        "alerting",
        "Acknowledge, resolve, suppress and assign alerts",
        false,
        true
    ),
    (
        "alert_rule.manage",
        "alerting",
        "Create, edit, import, back-test and evaluate alert rules",
        true,
        true
    ),
    (
        "alert.confirm_action",
        "alerting",
        "Confirm or decline automated response actions awaiting confirmation",
        true,
        true
    ),
    (
        "incident.manage",
        "alerting",
        "Create and update incidents, add notes and group alerts",
        false,
        true
    ),
    // Self-service catalogue (2, #145). Appended so existing ordinals never move.
    (
        "catalogue.install",
        "catalogue",
        "Browse and install self-service catalogue items for a device and user",
        false,
        true
    ),
    (
        "catalogue.licence.view_key",
        "catalogue",
        "View self-service catalogue licence keys",
        true,
        false
    ),
);

/// Looks up a permission definition by its dotted identifier.
#[must_use]
pub fn lookup_permission(id: &str) -> Option<&'static PermissionDef> {
    PERMISSION_CATALOGUE.iter().find(|p| p.id == id)
}

/// Compact 256-bit permission set indexed by [`PermissionDef::ordinal`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PermSet([u64; 4]);

impl PermSet {
    /// Empty permission set.
    #[must_use]
    pub const fn empty() -> Self {
        Self([0; 4])
    }

    /// All permissions in [`PERMISSION_CATALOGUE`].
    #[must_use]
    pub fn all() -> Self {
        let mut set = Self::empty();
        for def in PERMISSION_CATALOGUE {
            set.insert_ordinal(def.ordinal);
        }
        set
    }

    /// Inserts a permission by ordinal.
    pub fn insert_ordinal(&mut self, ordinal: usize) {
        let word = ordinal / 64;
        let bit = ordinal % 64;
        if let Some(slot) = self.0.get_mut(word) {
            *slot |= 1_u64 << bit;
        }
    }

    /// Inserts a permission by dotted ID. Returns `false` if unknown.
    pub fn insert(&mut self, id: &str) -> bool {
        if let Some(def) = lookup_permission(id) {
            self.insert_ordinal(def.ordinal);
            true
        } else {
            false
        }
    }

    /// Removes a permission by dotted ID.
    pub fn remove(&mut self, id: &str) {
        if let Some(def) = lookup_permission(id) {
            let word = def.ordinal / 64;
            let bit = def.ordinal % 64;
            if let Some(slot) = self.0.get_mut(word) {
                *slot &= !(1_u64 << bit);
            }
        }
    }

    /// Returns `true` if `id` is in the set.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        let Some(def) = lookup_permission(id) else {
            return false;
        };
        self.contains_ordinal(def.ordinal)
    }

    /// Returns `true` if `ordinal` is set.
    #[must_use]
    pub fn contains_ordinal(&self, ordinal: usize) -> bool {
        let word = ordinal / 64;
        let bit = ordinal % 64;
        self.0.get(word).is_some_and(|w| (*w & (1_u64 << bit)) != 0)
    }

    /// Union of two permission sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    /// Intersection of two permission sets.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    /// Returns `true` if no permission is set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    /// Returns `true` iff every permission in `self` is also in `superset`.
    #[must_use]
    pub const fn is_subset_of(self, superset: Self) -> bool {
        (self.0[0] & !superset.0[0]) == 0
            && (self.0[1] & !superset.0[1]) == 0
            && (self.0[2] & !superset.0[2]) == 0
            && (self.0[3] & !superset.0[3]) == 0
    }

    /// Returns the permission IDs present in `self` but absent from `other`.
    #[must_use]
    pub fn difference_names(&self, other: &Self) -> Vec<&'static str> {
        PERMISSION_CATALOGUE
            .iter()
            .filter(|p| self.contains_ordinal(p.ordinal) && !other.contains_ordinal(p.ordinal))
            .map(|p| p.id)
            .collect()
    }

    /// All permission IDs in this set.
    #[must_use]
    pub fn to_names(&self) -> Vec<&'static str> {
        PERMISSION_CATALOGUE
            .iter()
            .filter(|p| self.contains_ordinal(p.ordinal))
            .map(|p| p.id)
            .collect()
    }

    /// Builds a [`PermSet`] from permission IDs, returning any unknown IDs.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, Vec<String>> {
        let mut set = Self::empty();
        let mut unknown = Vec::new();
        for name in names {
            if !set.insert(name) {
                unknown.push(name.to_owned());
            }
        }
        if unknown.is_empty() {
            Ok(set)
        } else {
            Err(unknown)
        }
    }
}

/// Kind of RBAC role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleKind {
    /// Shipped built-in role (cannot be edited or deleted).
    Builtin,
    /// Tenant-defined custom role.
    Custom,
    /// Ancestor role shared down to descendant tenants.
    Shared,
}

/// An RBAC role definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Role {
    /// Role ID.
    pub id: String,
    /// Owning tenant ID (or `"builtin"` for global built-ins).
    pub tenant_id: String,
    /// Unique role name within tenant.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Role kind.
    pub kind: RoleKind,
    /// Granted permission IDs.
    pub permissions: Vec<String>,
    /// Whether descendant tenants may use this role.
    pub shareable: bool,
    /// Whether the role is enabled.
    pub enabled: bool,
    /// When true, holders cannot change which policy is assigned to groups.
    pub lock_policy_assignment: bool,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

impl Role {
    /// Compiles this role's permissions into a [`PermSet`].
    #[must_use]
    pub fn perm_set(&self) -> PermSet {
        let mut set = PermSet::empty();
        for p in &self.permissions {
            set.insert(p);
        }
        set
    }
}

/// Tenant subtree scope of a role binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    /// Only the binding's own tenant.
    TenantOnly,
    /// The binding's tenant and all descendant tenants.
    TenantAndDescendants,
    /// Only descendant tenants (not the binding's own tenant).
    DescendantsOnly,
}

/// Narrowing scope attached to a role binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RoleScope {
    /// Anchor tenant for this binding.
    pub tenant_id: String,
    /// Subtree behaviour.
    pub scope_kind: ScopeKind,
    /// Optional computer group restriction (empty = all groups in tenant).
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// Optional policy restriction (empty = all policies in tenant).
    #[serde(default)]
    pub policy_ids: Vec<String>,
    /// Optional rule group restriction (empty = all rule groups in tenant).
    #[serde(default)]
    pub rule_group_ids: Vec<String>,
}

/// How a role binding was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingSource {
    /// Granted manually by an admin.
    Manual,
    /// Mapped from an OIDC/SAML/LDAP group claim.
    Idp,
    /// Provisioned via SCIM 2.0.
    Scim,
}

/// A scoped role binding granting a role to a principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RoleBinding {
    /// Binding UUIDv7.
    pub id: String,
    /// Principal ID (user UUID or API token ID).
    pub principal_id: String,
    /// Role ID or built-in role name.
    pub role_id: String,
    /// Scope of this binding.
    pub scope: RoleScope,
    /// Effective start time (epoch seconds).
    pub valid_from_secs: i64,
    /// Optional expiry time (epoch seconds, ISM-1647).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until_secs: Option<i64>,
    /// Origin source.
    pub source: BindingSource,
    /// Actor who granted the binding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub granted_by: Option<String>,
}

/// Target object checked by [`RbacStore::authorize`].
#[derive(Debug, Clone, Default)]
pub struct ResourceRef {
    /// Owning tenant ID of the target resource.
    pub tenant_id: String,
    /// Optional computer group ID of the target resource.
    pub group_id: Option<String>,
    /// Optional policy ID of the target resource.
    pub policy_id: Option<String>,
    /// Optional rule group ID of the target resource.
    pub rule_group_id: Option<String>,
}

/// Result of an authorisation check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzDecision {
    /// Permitted by at least one matching binding.
    Allowed {
        /// Whether the permission is sensitive (step-up required).
        sensitive: bool,
    },
    /// Principal can see the tenant/object, but lacks the required permission.
    DeniedMissingPermission {
        /// Name of the missing permission for the 403 problem body.
        permission: &'static str,
    },
    /// Object lies outside the principal's scope (return 404 to avoid ID probing).
    DeniedOutOfScope,
}

/// Detailed explanation returned by `GET /api/v1/rbac/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PermissionExplanation {
    /// Principal queried.
    pub principal_id: String,
    /// Permission queried.
    pub permission: String,
    /// Target tenant queried.
    pub tenant_id: String,
    /// Final verdict.
    pub allowed: bool,
    /// Summary reason.
    pub reason: String,
    /// Bindings that matched and granted the permission.
    pub granting_bindings: Vec<String>,
    /// Bindings considered but rejected (with reasons).
    pub rejected_bindings: Vec<String>,
}

/// Returns the 10 built-in roles defined in #131.
#[must_use]
pub fn builtin_roles() -> Vec<Role> {
    let all = PermSet::all();

    let mut super_admin = all;
    for excluded in EXCLUDED_FROM_SUPER_ADMIN {
        super_admin.remove(excluded);
    }

    let mut tenant_admin = super_admin;
    tenant_admin.remove("instance.settings_view");
    tenant_admin.remove("instance.settings_manage");
    tenant_admin.remove("deploy.execute_global");
    tenant_admin.remove("policy.promote_global");

    let mut policy_manager = view_all_without_sensitive();
    for p in PERMISSION_CATALOGUE {
        if matches!(p.category, "policy" | "rule" | "blocklist" | "learning")
            && p.id != "policy.promote_global"
        {
            policy_manager.insert_ordinal(p.ordinal);
        }
    }
    for p in [
        "deploy.view",
        "deploy.queue",
        "deploy.execute",
        "deploy.pause_resume",
        "simulation.run",
        "group.assign_policy",
        "governance.review",
    ] {
        policy_manager.insert(p);
    }

    let mut request_manager = view_all_without_sensitive();
    for p in [
        "approval.view",
        "approval.approve_computer",
        "approval.approve_computer_app_only",
        "approval.approve_group",
        "approval.approve_hash_only",
        "approval.approve_new_install",
        "approval.approve_update_existing",
        "approval.reject",
        "approval.temporary_approve",
        "approval.review_temporary",
        "approval.escalation_required",
        "approval.escalation_optional",
        "file.analyse",
        "file.reputation_lookup",
        "file.upload_request",
    ] {
        request_manager.insert(p);
    }

    let mut temp_approver = PermSet::empty();
    temp_approver.insert("approval.view");
    temp_approver.insert("approval.temporary_approve");

    let mut computer_manager = view_all_without_sensitive();
    for p in [
        "computer.update",
        "computer.move_group",
        "computer.tag",
        "computer.archive",
        "computer.restore",
        "computer.restart_agent",
        "computer.rescan_baseline",
        "computer.force_checkin",
        "computer.retrieve_logs",
        "computer.upgrade_agent",
        "computer.merge_duplicate",
        "group.create",
        "group.update",
        "group.delete",
        "group.clone",
        "group.manage_settings",
        "assignment_rule.manage",
        "maintenance.start_le_1h",
        "maintenance.start_le_24h",
        "alert.triage",
        "incident.manage",
    ] {
        computer_manager.insert(p);
    }

    let mut helpdesk = view_all_without_sensitive();
    for p in [
        "override.generate",
        "elevation.challenge.generate",
        "maintenance.start_le_1h",
        "approval.approve_computer",
        "approval.approve_computer_app_only",
        "computer.force_checkin",
        "computer.rescan_baseline",
        "computer.retrieve_logs",
        "alert.triage",
    ] {
        helpdesk.insert(p);
    }

    let mut auditor = view_all_without_sensitive();
    for p in [
        "audit.view",
        "audit.verify_chain",
        "audit.export",
        "policy.view_history",
        "compliance.view",
        "compliance.export_evidence",
        "instance.health_view",
    ] {
        auditor.insert(p);
    }

    let read_only = view_all_without_sensitive();
    let integration = PermSet::empty();

    let defs = [
        (
            "builtin:super_admin",
            "Super Admin",
            "Full administrative permissions except explicitly excluded sensitive operations.",
            super_admin,
        ),
        (
            "builtin:tenant_admin",
            "Tenant Admin",
            "Full administrative permissions within a tenant.",
            tenant_admin,
        ),
        (
            "builtin:policy_manager",
            "Policy Manager",
            "Manage policies, rules, blocklists, simulations, and non-global deployments.",
            policy_manager,
        ),
        (
            "builtin:request_manager",
            "Request Manager",
            "Manage approval requests up to group scope with file research access.",
            request_manager,
        ),
        (
            "builtin:temporary_approver",
            "Temporary Approver",
            "Grant temporary single-computer approvals pending review.",
            temp_approver,
        ),
        (
            "builtin:computer_manager",
            "Computer Manager",
            "Manage computers, groups, dynamic assignment rules, and <=24h maintenance.",
            computer_manager,
        ),
        (
            "builtin:helpdesk",
            "Helpdesk",
            "Read-only visibility, scoped override codes, <=1h maintenance, and single-computer approvals.",
            helpdesk,
        ),
        (
            "builtin:auditor",
            "Auditor",
            "Read-only access including admin audit log, policy history, and compliance exports.",
            auditor,
        ),
        (
            "builtin:read_only",
            "Read Only",
            "Read-only access across the console without sensitive command lines or PII.",
            read_only,
        ),
        (
            "builtin:integration",
            "Integration",
            "Empty template role for least-privilege API automation tokens.",
            integration,
        ),
    ];

    defs.into_iter()
        .map(|(id, name, desc, set)| Role {
            id: id.to_owned(),
            tenant_id: "builtin".to_owned(),
            name: name.to_owned(),
            description: desc.to_owned(),
            kind: RoleKind::Builtin,
            permissions: set.to_names().into_iter().map(str::to_owned).collect(),
            shareable: true,
            enabled: true,
            lock_policy_assignment: false,
            revision: 1,
        })
        .collect()
}

fn view_all_without_sensitive() -> PermSet {
    let mut set = PermSet::empty();
    for p in PERMISSION_CATALOGUE {
        if (p.id.ends_with(".view")
            || p.id.ends_with(".view_details")
            || p.id.ends_with(".view_instances")
            || p.id.ends_with(".view_history")
            || p.id.ends_with(".view_checkin_history")
            || p.id.ends_with(".view_process_tree")
            || p.id.ends_with(".view_usage")
            || p.id.ends_with(".view_logs")
            || p.id == "api.use")
            && !p.sensitive
            && p.id != "event.view_command_line"
            && p.id != "event.view_user_identity"
            && p.id != "audit.view"
            // osquery results carry command lines, users and paths (#370).
            && p.id != "osquery.view"
        {
            set.insert_ordinal(p.ordinal);
        }
    }
    set
}

/// Checks separation of duties: an author may not approve their own change
/// unless `allow_self` is explicitly true.
#[must_use]
pub fn check_separation_of_duties(author_id: &str, actor_id: &str, allow_self: bool) -> bool {
    allow_self || author_id != actor_id
}

/// Redacts sensitive fields (`command_line`, `user_name`, `user`, `email`,
/// `secret*`) from a JSON object in-place according to the caller's
/// [`PermSet`] (#131, #185, #228).
pub fn redact_record_fields(record: &mut Map<String, Value>, perms: &PermSet) {
    let can_cmdline = perms.contains("event.view_command_line");
    let can_identity = perms.contains("event.view_user_identity");
    for (k, v) in record.iter_mut() {
        let lower = k.to_ascii_lowercase();
        if (lower == "command_line" && !can_cmdline)
            || (matches!(
                lower.as_str(),
                "user_name" | "username" | "user" | "user_sid" | "email"
            ) && !can_identity)
        {
            *v = Value::String("[redacted]".to_owned());
        } else if lower.contains("secret") || lower.contains("password") || lower == "override_code"
        {
            *v = Value::String("***".to_owned());
        }
    }
}

/// Error returned by RBAC mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacError {
    /// Referenced role or binding does not exist.
    NotFound(String),
    /// Attempted to edit or delete a built-in role.
    ImmutableBuiltin(String),
    /// Unknown permission identifiers supplied.
    UnknownPermissions(Vec<String>),
    /// Grant ceiling violated: caller attempted to grant permissions they do
    /// not hold.
    GrantCeilingViolated {
        /// Permissions the granter is missing.
        missing: Vec<String>,
    },
    /// Duplicate role name in tenant.
    DuplicateName(String),
}

impl std::fmt::Display for RbacError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(msg) => f.write_str(msg),
            Self::ImmutableBuiltin(name) => {
                write!(f, "built-in role '{name}' cannot be edited or deleted")
            }
            Self::UnknownPermissions(p) => {
                write!(f, "unknown permission(s): {}", p.join(", "))
            }
            Self::GrantCeilingViolated { missing } => {
                write!(
                    f,
                    "grant ceiling violated; caller lacks: {}",
                    missing.join(", ")
                )
            }
            Self::DuplicateName(name) => write!(f, "role '{name}' already exists"),
        }
    }
}

#[derive(Debug)]
struct RbacInner {
    roles: BTreeMap<String, Role>,
    bindings: BTreeMap<String, RoleBinding>,
}

/// Thread-safe in-memory RBAC store seeded with all 10 built-in roles.
#[derive(Debug)]
pub struct RbacStore {
    inner: Tracked<RbacInner>,
}

impl Default for RbacStore {
    fn default() -> Self {
        let mut roles = BTreeMap::new();
        for role in builtin_roles() {
            roles.insert(role.id.clone(), role);
        }
        Self {
            inner: Tracked::new(RbacInner {
                roles,
                bindings: BTreeMap::new(),
            }),
        }
    }
}

impl RbacStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(
                self.inner,
                "role",
                roles,
                |_, v| Some(v.tenant_id.clone()),
                keep = |r| r.kind != RoleKind::Builtin
            )
            .readable(),
            part!(self.inner, "role_binding", bindings, |_, b| Some(
                b.scope.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, RbacInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hydrates a persisted role from PostgreSQL into the in-memory RBAC store.
    ///
    /// Built-in roles created by an earlier server release can hold a stale
    /// permission snapshot in PostgreSQL; merge any newly added canonical
    /// permissions for the matching built-in role so upgrades do not lock out
    /// existing built-in administrators.
    pub fn upsert_hydrated_role(&self, mut role: Role) {
        let mut inner = self.lock();
        if role.kind == RoleKind::Builtin
            && let Some(canonical) = inner.roles.values().find(|r| {
                r.kind == RoleKind::Builtin
                    && r.id.starts_with("builtin:")
                    && r.name.eq_ignore_ascii_case(&role.name)
            })
        {
            let mut merged: BTreeSet<String> = role.permissions.into_iter().collect();
            merged.extend(canonical.permissions.iter().cloned());
            role.permissions = merged.into_iter().collect();
        }
        inner.roles.insert(role.id.clone(), role);
    }

    /// Hydrates a persisted role binding from PostgreSQL into the in-memory RBAC store.
    pub fn upsert_hydrated_binding(&self, binding: RoleBinding) {
        self.lock().bindings.insert(binding.id.clone(), binding);
    }

    /// Lists all visible roles (built-ins + roles owned by `tenant_id` +
    /// shareable roles owned by an ancestor of `tenant_id`).
    #[must_use]
    pub fn list_roles_in_scope(
        &self,
        tenant_id: &str,
        tenant_ancestors: &BTreeSet<String>,
    ) -> Vec<Role> {
        self.lock()
            .roles
            .values()
            .filter(|r| role_visible_to_tenant(r, tenant_id, tenant_ancestors))
            .cloned()
            .collect()
    }

    /// Lists visible roles for `tenant_id` (built-ins + tenant-owned roles).
    #[must_use]
    pub fn list_roles(&self, tenant_id: &str) -> Vec<Role> {
        self.list_roles_in_scope(tenant_id, &BTreeSet::new())
    }

    /// Looks up a role by ID or built-in name.
    #[must_use]
    pub fn get_role(&self, role_id_or_name: &str) -> Option<Role> {
        let guard = self.lock();
        if let Some(r) = guard.roles.get(role_id_or_name) {
            return Some(r.clone());
        }
        guard
            .roles
            .values()
            .find(|r| r.name.eq_ignore_ascii_case(role_id_or_name))
            .cloned()
    }

    /// Creates a custom or shared role, enforcing the granter's permission
    /// ceiling when `granter_perms` is `Some`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_role(
        &self,
        id: Uuid7,
        tenant_id: String,
        name: String,
        description: String,
        permissions: Vec<String>,
        shareable: bool,
        lock_policy_assignment: bool,
        granter_perms: Option<&PermSet>,
    ) -> Result<Role, RbacError> {
        let perm_set = PermSet::from_names(permissions.iter().map(String::as_str))
            .map_err(RbacError::UnknownPermissions)?;
        if let Some(ceiling) = granter_perms
            && !perm_set.is_subset_of(*ceiling)
        {
            let missing = perm_set
                .difference_names(ceiling)
                .into_iter()
                .map(str::to_owned)
                .collect();
            return Err(RbacError::GrantCeilingViolated { missing });
        }
        let mut guard = self.lock();
        if guard
            .roles
            .values()
            .any(|r| r.tenant_id == tenant_id && r.name.eq_ignore_ascii_case(&name))
        {
            return Err(RbacError::DuplicateName(name));
        }
        let role = Role {
            id: id.to_string(),
            tenant_id,
            name,
            description,
            kind: if shareable {
                RoleKind::Shared
            } else {
                RoleKind::Custom
            },
            permissions: perm_set.to_names().into_iter().map(str::to_owned).collect(),
            shareable,
            enabled: true,
            lock_policy_assignment,
            revision: 1,
        };
        guard.roles.insert(role.id.clone(), role.clone());
        Ok(role)
    }

    /// Updates a custom role owned by `acting_tenant`; built-in roles cannot
    /// be edited, and roles owned by another tenant return `NotFound`.
    pub fn update_role_for_tenant(
        &self,
        acting_tenant: &str,
        role_id: &str,
        permissions: Vec<String>,
        description: Option<String>,
        granter_perms: Option<&PermSet>,
    ) -> Result<Role, RbacError> {
        let perm_set = PermSet::from_names(permissions.iter().map(String::as_str))
            .map_err(RbacError::UnknownPermissions)?;
        if let Some(ceiling) = granter_perms
            && !perm_set.is_subset_of(*ceiling)
        {
            let missing = perm_set
                .difference_names(ceiling)
                .into_iter()
                .map(str::to_owned)
                .collect();
            return Err(RbacError::GrantCeilingViolated { missing });
        }
        let mut guard = self.lock();
        let role = guard
            .roles
            .get_mut(role_id)
            .ok_or_else(|| RbacError::NotFound(format!("role {role_id} not found")))?;
        if role.kind == RoleKind::Builtin {
            return Err(RbacError::ImmutableBuiltin(role.name.clone()));
        }
        if role.tenant_id != acting_tenant {
            return Err(RbacError::NotFound(format!("role {role_id} not found")));
        }
        role.permissions = perm_set.to_names().into_iter().map(str::to_owned).collect();
        if let Some(desc) = description {
            role.description = desc;
        }
        role.revision += 1;
        Ok(role.clone())
    }

    /// Updates a custom role; built-in roles cannot be edited.
    pub fn update_role(
        &self,
        role_id: &str,
        permissions: Vec<String>,
        description: Option<String>,
        granter_perms: Option<&PermSet>,
    ) -> Result<Role, RbacError> {
        let owner = self
            .lock()
            .roles
            .get(role_id)
            .map(|r| (r.kind, r.tenant_id.clone(), r.name.clone()));
        match owner {
            None => Err(RbacError::NotFound(format!("role {role_id} not found"))),
            Some((RoleKind::Builtin, _, name)) => Err(RbacError::ImmutableBuiltin(name)),
            Some((_, tenant_id, _)) => self.update_role_for_tenant(
                &tenant_id,
                role_id,
                permissions,
                description,
                granter_perms,
            ),
        }
    }

    /// Deletes a custom role owned by `acting_tenant`; built-in roles cannot be
    /// deleted, and roles owned by another tenant return `NotFound`.
    pub fn delete_role_for_tenant(
        &self,
        acting_tenant: &str,
        role_id: &str,
    ) -> Result<(), RbacError> {
        let mut guard = self.lock();
        let Some(role) = guard.roles.get(role_id) else {
            return Err(RbacError::NotFound(format!("role {role_id} not found")));
        };
        if role.kind == RoleKind::Builtin {
            return Err(RbacError::ImmutableBuiltin(role.name.clone()));
        }
        if role.tenant_id != acting_tenant {
            return Err(RbacError::NotFound(format!("role {role_id} not found")));
        }
        guard.roles.remove(role_id);
        Ok(())
    }

    /// Deletes a custom role; built-in roles cannot be deleted.
    pub fn delete_role(&self, role_id: &str) -> Result<(), RbacError> {
        let owner = self
            .lock()
            .roles
            .get(role_id)
            .map(|r| (r.kind, r.tenant_id.clone(), r.name.clone()));
        match owner {
            None => Err(RbacError::NotFound(format!("role {role_id} not found"))),
            Some((RoleKind::Builtin, _, name)) => Err(RbacError::ImmutableBuiltin(name)),
            Some((_, tenant_id, _)) => self.delete_role_for_tenant(&tenant_id, role_id),
        }
    }

    /// Grants a scoped role binding, enforcing:
    /// 1. Role visibility: only built-ins, roles owned by `binding.scope.tenant_id`,
    ///    or shareable roles owned by an ancestor of `binding.scope.tenant_id`
    ///    may be bound (name resolution searches only this eligible set).
    /// 2. Permission grant ceiling against `granter_perms`.
    /// 3. Scope grant ceiling against `granter_id`'s active delegable bindings
    ///    when `granter_id` is provided (so a `TenantOnly` or object-restricted
    ///    caller cannot delegate wider tenant or object scopes). Only the
    ///    bindings that cover the requested scope count towards the
    ///    permission ceiling: a permission held for one group cannot be
    ///    granted tenant-wide on the strength of another, wider binding.
    pub fn grant_binding_in_scope(
        &self,
        binding: RoleBinding,
        binding_tenant_ancestors: &BTreeSet<String>,
        granter_perms: Option<&PermSet>,
        granter_id: Option<&str>,
        now_secs: i64,
    ) -> Result<RoleBinding, RbacError> {
        let mut guard = self.lock();
        let role = guard
            .roles
            .get(&binding.role_id)
            .filter(|r| {
                role_visible_to_tenant(r, &binding.scope.tenant_id, binding_tenant_ancestors)
            })
            .or_else(|| {
                guard.roles.values().find(|r| {
                    role_visible_to_tenant(r, &binding.scope.tenant_id, binding_tenant_ancestors)
                        && r.name.eq_ignore_ascii_case(&binding.role_id)
                })
            })
            .cloned()
            .ok_or_else(|| RbacError::NotFound(format!("role {} not found", binding.role_id)))?;

        let target_perms = role.perm_set();
        if let Some(ceiling) = granter_perms
            && !target_perms.is_subset_of(*ceiling)
        {
            let missing = target_perms
                .difference_names(ceiling)
                .into_iter()
                .map(str::to_owned)
                .collect();
            return Err(RbacError::GrantCeilingViolated { missing });
        }

        if let Some(caller_id) = granter_id
            && !scope_within_granter(
                &guard,
                caller_id,
                &binding.scope,
                binding_tenant_ancestors,
                now_secs,
            )
        {
            return Err(RbacError::GrantCeilingViolated {
                missing: vec!["scope_exceeds_granter_bindings".to_owned()],
            });
        }
        if let Some(caller_id) = granter_id
            && let Some(held) = delegable_perms(
                &guard,
                caller_id,
                &binding.scope,
                binding_tenant_ancestors,
                now_secs,
            )
            && !target_perms.is_subset_of(held)
        {
            return Err(RbacError::GrantCeilingViolated {
                missing: target_perms
                    .difference_names(&held)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            });
        }

        let mut stored = binding;
        stored.role_id = role.id;
        guard.bindings.insert(stored.id.clone(), stored.clone());
        Ok(stored)
    }

    /// Grants a scoped role binding, enforcing grant ceiling against
    /// `granter_perms` when provided.
    pub fn grant_binding(
        &self,
        binding: RoleBinding,
        granter_perms: Option<&PermSet>,
    ) -> Result<RoleBinding, RbacError> {
        self.grant_binding_in_scope(binding, &BTreeSet::new(), granter_perms, None, 0)
    }

    /// Revokes a role binding only if it belongs to `acting_tenant`.
    pub fn revoke_binding_for_tenant(&self, acting_tenant: &str, binding_id: &str) -> bool {
        let mut guard = self.lock();
        if guard
            .bindings
            .get(binding_id)
            .is_some_and(|b| b.scope.tenant_id == acting_tenant)
        {
            guard.bindings.remove(binding_id);
            true
        } else {
            false
        }
    }

    /// Revokes a role binding by ID.
    pub fn revoke_binding(&self, binding_id: &str) -> bool {
        self.lock().bindings.remove(binding_id).is_some()
    }

    /// Revokes every role binding for `principal_id` anchored in `tenant_id`.
    /// Returns the number of bindings removed.
    pub fn revoke_bindings_for_principal_in_tenant(
        &self,
        tenant_id: &str,
        principal_id: &str,
    ) -> usize {
        let mut guard = self.lock();
        let before = guard.bindings.len();
        guard
            .bindings
            .retain(|_, b| !(b.principal_id == principal_id && b.scope.tenant_id == tenant_id));
        before.saturating_sub(guard.bindings.len())
    }

    /// Atomically replaces every binding of `principal_id` in `tenant_id`
    /// whose source is `source` (directory-managed: [`BindingSource::Idp`] or
    /// [`BindingSource::Scim`]) with `bindings` (#204). Manual bindings are
    /// never touched. Each new binding's role must be visible to its scope
    /// tenant. Returns the stored bindings.
    pub fn replace_managed_bindings(
        &self,
        principal_id: &str,
        tenant_id: &str,
        source: BindingSource,
        bindings: Vec<RoleBinding>,
        tenant_ancestors: &BTreeSet<String>,
    ) -> Result<Vec<RoleBinding>, RbacError> {
        if source == BindingSource::Manual {
            return Err(RbacError::NotFound(
                "manual bindings cannot be replaced by directory sync".to_owned(),
            ));
        }
        let mut guard = self.lock();
        let mut resolved = Vec::with_capacity(bindings.len());
        for mut b in bindings {
            if b.principal_id != principal_id || b.source != source {
                return Err(RbacError::NotFound(
                    "managed binding does not match its principal or source".to_owned(),
                ));
            }
            let role =
                resolve_enabled_role(&guard, &b.role_id, &b.scope.tenant_id, tenant_ancestors)
                    .ok_or_else(|| RbacError::NotFound(format!("role {} not found", b.role_id)))?;
            b.role_id = role.id.clone();
            resolved.push(b);
        }
        guard.bindings.retain(|_, b| {
            !(b.principal_id == principal_id
                && b.scope.tenant_id == tenant_id
                && b.source == source)
        });
        for b in &resolved {
            guard.bindings.insert(b.id.clone(), b.clone());
        }
        Ok(resolved)
    }

    /// Resolves `id_or_name` to the enabled role a managed binding in
    /// `tenant_id` would receive: an exact visible ID first, else a visible
    /// role with that name (case-insensitive). Role-mapping saves and
    /// sign-in share this, so the ceiling check sees the role that is
    /// actually granted.
    #[must_use]
    pub fn resolve_enabled_role(
        &self,
        id_or_name: &str,
        tenant_id: &str,
        tenant_ancestors: &BTreeSet<String>,
    ) -> Option<Role> {
        resolve_enabled_role(&self.lock(), id_or_name, tenant_id, tenant_ancestors).cloned()
    }

    /// Whether `principal_id`'s active bindings let them delegate `scope`
    /// (the scope grant ceiling used for manual grants). Fails closed (`false`)
    /// when `principal_id` holds no covering bindings in the tenant.
    #[must_use]
    pub fn scope_within_principal_bindings(
        &self,
        principal_id: &str,
        scope: &RoleScope,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> bool {
        scope_within_granter(
            &self.lock(),
            principal_id,
            scope,
            tenant_ancestors,
            now_secs,
        )
    }

    /// The permissions `principal_id` may delegate at `scope`: the union over
    /// their active bindings that cover it. Fails closed (`Some(PermSet::empty())`)
    /// when `principal_id` holds no covering bindings in the tenant.
    #[must_use]
    pub fn delegable_permissions(
        &self,
        principal_id: &str,
        scope: &RoleScope,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> Option<PermSet> {
        delegable_perms(
            &self.lock(),
            principal_id,
            scope,
            tenant_ancestors,
            now_secs,
        )
    }

    /// Lists every binding held by `principal_id`.
    #[must_use]
    pub fn bindings_for_principal(&self, principal_id: &str) -> Vec<RoleBinding> {
        self.lock()
            .bindings
            .values()
            .filter(|b| b.principal_id == principal_id)
            .cloned()
            .collect()
    }

    /// Lists all role bindings for a tenant.
    #[must_use]
    pub fn list_bindings(&self, tenant_id: &str) -> Vec<RoleBinding> {
        self.lock()
            .bindings
            .values()
            .filter(|b| b.scope.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Returns `true` if `principal_id` holds at least one active binding
    /// covering `tenant_id` (via `tenant_ancestors`) at `now_secs`.
    #[must_use]
    pub fn principal_has_binding_in_tenant(
        &self,
        principal_id: &str,
        tenant_id: &str,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> bool {
        self.lock().bindings.values().any(|b| {
            b.principal_id == principal_id
                && binding_is_active(b, now_secs)
                && scope_matches_tenant(&b.scope, tenant_id, tenant_ancestors)
        })
    }

    /// Computes effective tenant-wide permissions for `principal_id` acting on
    /// `tenant_id` (excluding object-restricted bindings that only apply to
    /// specific group/policy/rule-group IDs).
    #[must_use]
    pub fn effective_tenant_permissions(
        &self,
        principal_id: &str,
        tenant_id: &str,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> PermSet {
        let guard = self.lock();
        let mut total = PermSet::empty();
        for binding in guard.bindings.values() {
            if binding.principal_id != principal_id || !binding_is_active(binding, now_secs) {
                continue;
            }
            if is_object_scoped(&binding.scope) {
                continue;
            }
            if !scope_matches_tenant(&binding.scope, tenant_id, tenant_ancestors) {
                continue;
            }
            if let Some(role) = guard.roles.get(&binding.role_id)
                && role.enabled
                && role_visible_to_tenant(role, tenant_id, tenant_ancestors)
            {
                let mut rp = role.perm_set();
                if role.lock_policy_assignment {
                    rp.remove("group.assign_policy");
                }
                total = total.union(rp);
            }
        }
        total
    }

    /// Computes effective permissions for `principal_id` acting on `tenant_id`
    /// given the ancestor chain of `tenant_id` at `now_secs` (including
    /// object-scoped bindings — use [`Self::authorize`] with an explicit
    /// [`ResourceRef`] for object-level access decisions).
    #[must_use]
    pub fn effective_permissions(
        &self,
        principal_id: &str,
        tenant_id: &str,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> PermSet {
        let guard = self.lock();
        let mut total = PermSet::empty();
        for binding in guard.bindings.values() {
            if binding.principal_id != principal_id {
                continue;
            }
            if !binding_is_active(binding, now_secs) {
                continue;
            }
            if !scope_matches_tenant(&binding.scope, tenant_id, tenant_ancestors) {
                continue;
            }
            if let Some(role) = guard.roles.get(&binding.role_id)
                && role.enabled
                && role_visible_to_tenant(role, tenant_id, tenant_ancestors)
            {
                let mut rp = role.perm_set();
                if role.lock_policy_assignment {
                    rp.remove("group.assign_policy");
                }
                total = total.union(rp);
            }
        }
        total
    }

    /// Single server-side authorization entry point (#131).
    #[must_use]
    pub fn authorize(
        &self,
        principal_id: &str,
        permission: &'static str,
        resource: &ResourceRef,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> AuthzDecision {
        let Some(def) = lookup_permission(permission) else {
            return AuthzDecision::DeniedOutOfScope;
        };
        let guard = self.lock();
        let mut saw_tenant_scope = false;
        for binding in guard.bindings.values() {
            if binding.principal_id != principal_id || !binding_is_active(binding, now_secs) {
                continue;
            }
            if !scope_matches_tenant(&binding.scope, &resource.tenant_id, tenant_ancestors) {
                continue;
            }
            saw_tenant_scope = true;
            if !scope_matches_object(&binding.scope, resource) {
                continue;
            }
            if let Some(role) = guard.roles.get(&binding.role_id)
                && role.enabled
                && role_visible_to_tenant(role, &resource.tenant_id, tenant_ancestors)
            {
                if role.lock_policy_assignment && permission == "group.assign_policy" {
                    continue;
                }
                if role.perm_set().contains_ordinal(def.ordinal) {
                    return AuthzDecision::Allowed {
                        sensitive: def.sensitive,
                    };
                }
            }
        }
        if saw_tenant_scope {
            AuthzDecision::DeniedMissingPermission { permission: def.id }
        } else {
            AuthzDecision::DeniedOutOfScope
        }
    }

    /// Explains why `principal_id` can or cannot exercise `permission` on
    /// `resource` (`GET /api/v1/rbac/explain`).
    #[must_use]
    pub fn explain_permission(
        &self,
        principal_id: &str,
        permission: &str,
        resource: &ResourceRef,
        tenant_ancestors: &BTreeSet<String>,
        now_secs: i64,
    ) -> PermissionExplanation {
        let Some(def) = lookup_permission(permission) else {
            return PermissionExplanation {
                principal_id: principal_id.to_owned(),
                permission: permission.to_owned(),
                tenant_id: resource.tenant_id.clone(),
                allowed: false,
                reason: format!("unknown permission '{permission}'"),
                granting_bindings: Vec::new(),
                rejected_bindings: Vec::new(),
            };
        };

        let guard = self.lock();
        let mut granting = Vec::new();
        let mut rejected = Vec::new();

        for binding in guard.bindings.values() {
            if binding.principal_id != principal_id {
                continue;
            }
            let role_name = guard
                .roles
                .get(&binding.role_id)
                .map_or(binding.role_id.as_str(), |r| r.name.as_str());
            if !binding_is_active(binding, now_secs) {
                rejected.push(format!(
                    "binding {} ({role_name}): expired or not yet active",
                    binding.id
                ));
                continue;
            }
            if !scope_matches_tenant(&binding.scope, &resource.tenant_id, tenant_ancestors) {
                rejected.push(format!(
                    "binding {} ({role_name}): tenant scope {:?} on {} does not cover {}",
                    binding.id,
                    binding.scope.scope_kind,
                    binding.scope.tenant_id,
                    resource.tenant_id
                ));
                continue;
            }
            if !scope_matches_object(&binding.scope, resource) {
                rejected.push(format!(
                    "binding {} ({role_name}): narrowed group/policy/rule_group scope excludes target",
                    binding.id
                ));
                continue;
            }
            let Some(role) = guard.roles.get(&binding.role_id) else {
                rejected.push(format!("binding {}: role missing", binding.id));
                continue;
            };
            if !role.enabled {
                rejected.push(format!(
                    "binding {} ({role_name}): role disabled",
                    binding.id
                ));
                continue;
            }
            if role.lock_policy_assignment && permission == "group.assign_policy" {
                rejected.push(format!(
                    "binding {} ({role_name}): lock_policy_assignment blocks group.assign_policy",
                    binding.id
                ));
                continue;
            }
            if role.perm_set().contains_ordinal(def.ordinal) {
                granting.push(format!(
                    "binding {} via role '{}' ({:?})",
                    binding.id, role.name, binding.source
                ));
            } else {
                rejected.push(format!(
                    "binding {} ({role_name}): role does not include '{}'",
                    binding.id, def.id
                ));
            }
        }

        let allowed = !granting.is_empty();
        let reason = if allowed {
            format!("granted by {} active binding(s)", granting.len())
        } else if rejected.is_empty() {
            "principal has no role bindings".to_owned()
        } else {
            format!("missing permission '{}' in scope", def.id)
        };

        PermissionExplanation {
            principal_id: principal_id.to_owned(),
            permission: def.id.to_owned(),
            tenant_id: resource.tenant_id.clone(),
            allowed,
            reason,
            granting_bindings: granting,
            rejected_bindings: rejected,
        }
    }
}

fn binding_is_active(binding: &RoleBinding, now_secs: i64) -> bool {
    now_secs >= binding.valid_from_secs
        && binding
            .valid_until_secs
            .is_none_or(|until| now_secs < until)
}

fn scope_matches_tenant(
    scope: &RoleScope,
    target_tenant: &str,
    target_ancestors: &BTreeSet<String>,
) -> bool {
    match scope.scope_kind {
        ScopeKind::TenantOnly => scope.tenant_id == target_tenant,
        ScopeKind::TenantAndDescendants => {
            scope.tenant_id == target_tenant || target_ancestors.contains(&scope.tenant_id)
        }
        ScopeKind::DescendantsOnly => {
            scope.tenant_id != target_tenant && target_ancestors.contains(&scope.tenant_id)
        }
    }
}

fn role_visible_to_tenant(
    role: &Role,
    tenant_id: &str,
    tenant_ancestors: &BTreeSet<String>,
) -> bool {
    role.kind == RoleKind::Builtin
        || role.tenant_id == tenant_id
        || (role.shareable && tenant_ancestors.contains(&role.tenant_id))
}

fn resolve_enabled_role<'a>(
    inner: &'a RbacInner,
    id_or_name: &str,
    tenant_id: &str,
    tenant_ancestors: &BTreeSet<String>,
) -> Option<&'a Role> {
    let eligible = |r: &&Role| r.enabled && role_visible_to_tenant(r, tenant_id, tenant_ancestors);
    inner.roles.get(id_or_name).filter(eligible).or_else(|| {
        inner
            .roles
            .values()
            .filter(eligible)
            .find(|r| r.name.eq_ignore_ascii_case(id_or_name))
    })
}

fn granter_bindings<'a>(
    inner: &'a RbacInner,
    granter_id: &str,
    tenant_id: &str,
    tenant_ancestors: &BTreeSet<String>,
    now_secs: i64,
) -> Vec<&'a RoleBinding> {
    inner
        .bindings
        .values()
        .filter(|b| {
            b.principal_id == granter_id
                && binding_is_active(b, now_secs)
                && scope_matches_tenant(&b.scope, tenant_id, tenant_ancestors)
        })
        .collect()
}

fn scope_within_granter(
    inner: &RbacInner,
    granter_id: &str,
    scope: &RoleScope,
    tenant_ancestors: &BTreeSet<String>,
    now_secs: i64,
) -> bool {
    // Check scope ceiling against the granter's active bindings in this
    // tenant; fails closed when no active binding covers the requested scope.
    let caller_bindings = granter_bindings(
        inner,
        granter_id,
        &scope.tenant_id,
        tenant_ancestors,
        now_secs,
    );
    caller_bindings
        .iter()
        .any(|cb| binding_covers_scope(cb, scope))
}

fn delegable_perms(
    inner: &RbacInner,
    granter_id: &str,
    scope: &RoleScope,
    tenant_ancestors: &BTreeSet<String>,
    now_secs: i64,
) -> Option<PermSet> {
    let caller_bindings = granter_bindings(
        inner,
        granter_id,
        &scope.tenant_id,
        tenant_ancestors,
        now_secs,
    );
    if caller_bindings.is_empty() {
        return Some(PermSet::empty());
    }
    let mut held = PermSet::empty();
    for cb in caller_bindings {
        if binding_covers_scope(cb, scope)
            && let Some(role) = inner.roles.get(&cb.role_id)
            && role.enabled
            && role_visible_to_tenant(role, &scope.tenant_id, tenant_ancestors)
        {
            let mut perms = role.perm_set();
            if role.lock_policy_assignment {
                perms.remove("group.assign_policy");
            }
            held = held.union(perms);
        }
    }
    Some(held)
}

fn is_object_scoped(scope: &RoleScope) -> bool {
    !scope.group_ids.is_empty() || !scope.policy_ids.is_empty() || !scope.rule_group_ids.is_empty()
}

/// Whether `cb` covers the requested [`ScopeKind`] and every requested object
/// dimension (a tenant-only caller cannot grant descendant scopes; an
/// object-restricted caller cannot grant unrestricted or out-of-scope object
/// IDs).
fn binding_covers_scope(cb: &RoleBinding, requested: &RoleScope) -> bool {
    let kind_ok = if cb.scope.tenant_id == requested.tenant_id {
        matches!(
            (cb.scope.scope_kind, requested.scope_kind),
            (ScopeKind::TenantAndDescendants, _)
                | (ScopeKind::DescendantsOnly, ScopeKind::DescendantsOnly)
                | (ScopeKind::TenantOnly, ScopeKind::TenantOnly)
        )
    } else {
        // `cb` is anchored on a strict ancestor of `requested.tenant_id`, so a
        // descendant-covering binding covers `requested.tenant_id` and every
        // descendant beneath it.
        matches!(
            cb.scope.scope_kind,
            ScopeKind::TenantAndDescendants | ScopeKind::DescendantsOnly
        )
    };
    let dim_ok = |caller_ids: &[String], req_ids: &[String]| -> bool {
        caller_ids.is_empty()
            || (!req_ids.is_empty() && req_ids.iter().all(|id| caller_ids.contains(id)))
    };
    kind_ok
        && dim_ok(&cb.scope.group_ids, &requested.group_ids)
        && dim_ok(&cb.scope.policy_ids, &requested.policy_ids)
        && dim_ok(&cb.scope.rule_group_ids, &requested.rule_group_ids)
}

fn scope_matches_object(scope: &RoleScope, resource: &ResourceRef) -> bool {
    if !scope.group_ids.is_empty() {
        let Some(gid) = &resource.group_id else {
            return false;
        };
        if !scope.group_ids.iter().any(|g| g == gid) {
            return false;
        }
    }
    if !scope.policy_ids.is_empty() {
        let Some(pid) = &resource.policy_id else {
            return false;
        };
        if !scope.policy_ids.iter().any(|p| p == pid) {
            return false;
        }
    }
    if !scope.rule_group_ids.is_empty() {
        let Some(rgid) = &resource.rule_group_id else {
            return false;
        };
        if !scope.rule_group_ids.iter().any(|rg| rg == rgid) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uuid(n: u8) -> Uuid7 {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(bytes).unwrap()
    }

    #[test]
    fn catalogue_has_expected_granularity_and_super_admin_exclusions() {
        assert!(
            PERMISSION_CATALOGUE.len() >= 190,
            "catalogue has {} permissions",
            PERMISSION_CATALOGUE.len()
        );
        assert!(PERMISSION_CATALOGUE.len() <= 256);

        // No duplicate IDs.
        let unique: BTreeSet<&str> = PERMISSION_CATALOGUE.iter().map(|p| p.id).collect();
        assert_eq!(unique.len(), PERMISSION_CATALOGUE.len());

        let store = RbacStore::default();
        let sa = store.get_role("Super Admin").unwrap().perm_set();
        for excluded in EXCLUDED_FROM_SUPER_ADMIN {
            assert!(
                !sa.contains(excluded),
                "Super Admin must exclude {excluded}"
            );
        }
        assert!(sa.contains("policy.publish"));
        assert!(sa.contains("deploy.emergency_lockdown"));
    }

    #[test]
    fn grant_ceiling_and_scoped_bindings_enforced() {
        let store = RbacStore::default();
        let pm = store.get_role("Policy Manager").unwrap().perm_set();

        // Policy Manager cannot grant Tenant Admin.
        let err = store
            .grant_binding(
                RoleBinding {
                    id: "b1".to_owned(),
                    principal_id: "u2".to_owned(),
                    role_id: "Tenant Admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: "t1".to_owned(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: vec![],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: Some("u1".to_owned()),
                },
                Some(&pm),
            )
            .unwrap_err();
        assert!(matches!(err, RbacError::GrantCeilingViolated { .. }));

        // Scoped Policy Manager limited to group "finance" cannot touch "engineering".
        store
            .grant_binding(
                RoleBinding {
                    id: "b2".to_owned(),
                    principal_id: "u2".to_owned(),
                    role_id: "Policy Manager".to_owned(),
                    scope: RoleScope {
                        tenant_id: "t1".to_owned(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: vec!["finance".to_owned()],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: Some(2000),
                    source: BindingSource::Manual,
                    granted_by: Some("root".to_owned()),
                },
                None,
            )
            .unwrap();

        let ancestors = BTreeSet::new();
        assert!(matches!(
            store.authorize(
                "u2",
                "policy.publish",
                &ResourceRef {
                    tenant_id: "t1".to_owned(),
                    group_id: Some("finance".to_owned()),
                    ..ResourceRef::default()
                },
                &ancestors,
                1000,
            ),
            AuthzDecision::Allowed { .. }
        ));
        assert!(matches!(
            store.authorize(
                "u2",
                "policy.publish",
                &ResourceRef {
                    tenant_id: "t1".to_owned(),
                    group_id: Some("engineering".to_owned()),
                    ..ResourceRef::default()
                },
                &ancestors,
                1000,
            ),
            AuthzDecision::DeniedMissingPermission { .. }
        ));
        // Expired binding denied.
        assert!(matches!(
            store.authorize(
                "u2",
                "policy.publish",
                &ResourceRef {
                    tenant_id: "t1".to_owned(),
                    group_id: Some("finance".to_owned()),
                    ..ResourceRef::default()
                },
                &ancestors,
                2001,
            ),
            AuthzDecision::DeniedOutOfScope
        ));

        // Explainer reports why.
        let exp = store.explain_permission(
            "u2",
            "policy.publish",
            &ResourceRef {
                tenant_id: "t1".to_owned(),
                group_id: Some("finance".to_owned()),
                ..ResourceRef::default()
            },
            &ancestors,
            1000,
        );
        assert!(exp.allowed);
        assert_eq!(exp.granting_bindings.len(), 1);
    }

    #[test]
    fn field_redaction_respects_view_permissions() {
        let mut row: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "command_line": "app.exe --password hunter2",
            "user_name": "alice",
            "email": "alice@example.test",
            "file_name": "app.exe",
            "webhook_secret": "s3cr3t"
        }))
        .unwrap();
        let ro = RbacStore::default()
            .get_role("Read Only")
            .unwrap()
            .perm_set();
        redact_record_fields(&mut row, &ro);
        assert_eq!(row["command_line"], "[redacted]");
        assert_eq!(row["user_name"], "[redacted]");
        assert_eq!(row["email"], "[redacted]");
        assert_eq!(row["file_name"], "app.exe");
        assert_eq!(row["webhook_secret"], "***");

        let mut with_both = ro;
        with_both.insert("event.view_command_line");
        with_both.insert("event.view_user_identity");
        let mut row2: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "command_line": "app.exe --ok",
            "user_name": "alice"
        }))
        .unwrap();
        redact_record_fields(&mut row2, &with_both);
        assert_eq!(row2["command_line"], "app.exe --ok");
        assert_eq!(row2["user_name"], "alice");
    }

    #[test]
    fn custom_role_lifecycle_and_builtin_protection() {
        let store = RbacStore::default();
        let sa = store.get_role("Super Admin").unwrap().perm_set();
        let created = store
            .create_role(
                test_uuid(1),
                "t1".to_owned(),
                "Custom Auditor".to_owned(),
                "Read events".to_owned(),
                vec!["event.view".to_owned(), "audit.view".to_owned()],
                false,
                false,
                Some(&sa),
            )
            .unwrap();
        assert_eq!(created.permissions.len(), 2);

        // Builtin cannot be modified or deleted.
        assert!(matches!(
            store.delete_role("builtin:super_admin"),
            Err(RbacError::ImmutableBuiltin(_))
        ));
    }

    #[test]
    fn rbac_tenant_isolation_shared_role_visibility_scope_ceiling_and_user_sid_redaction() {
        let store = RbacStore::default();
        let sa = store.get_role("Super Admin").unwrap().perm_set();

        // Shareable role created in tenant A is visible in A and child A1, NOT sibling B.
        let shared_a = store
            .create_role(
                test_uuid(10),
                "tenant-a".to_owned(),
                "Shared Ops".to_owned(),
                "desc".to_owned(),
                vec!["group.view".to_owned()],
                true,
                false,
                Some(&sa),
            )
            .unwrap();
        let ancestors_a = BTreeSet::from(["tenant-a".to_owned()]);
        let ancestors_root = BTreeSet::from(["root".to_owned()]);
        let ancestors_empty = BTreeSet::new();

        let visible_a1 = store.list_roles_in_scope("tenant-a1", &ancestors_a);
        assert!(visible_a1.iter().any(|r| r.id == shared_a.id));
        let visible_b = store.list_roles_in_scope("tenant-b", &ancestors_root);
        assert!(!visible_b.iter().any(|r| r.id == shared_a.id));

        // Cross-tenant role update/delete is rejected.
        assert!(matches!(
            store.update_role_for_tenant("tenant-b", &shared_a.id, vec![], None, Some(&sa)),
            Err(RbacError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_role_for_tenant("tenant-b", &shared_a.id),
            Err(RbacError::NotFound(_))
        ));

        // Binding a foreign tenant's role in tenant B fails.
        let foreign_bind = store.grant_binding_in_scope(
            RoleBinding {
                id: test_uuid(11).to_string(),
                principal_id: "u-b".to_owned(),
                role_id: shared_a.id.clone(),
                scope: RoleScope {
                    tenant_id: "tenant-b".to_owned(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: Some("admin-b".to_owned()),
            },
            &ancestors_root,
            Some(&sa),
            None,
            100,
        );
        assert!(matches!(foreign_bind, Err(RbacError::NotFound(_))));

        // Scope grant ceiling: a TenantOnly caller cannot grant TenantAndDescendants.
        let caller_binding = store
            .grant_binding(
                RoleBinding {
                    id: test_uuid(12).to_string(),
                    principal_id: "caller-a".to_owned(),
                    role_id: "Tenant Admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: "tenant-a".to_owned(),
                        scope_kind: ScopeKind::TenantOnly,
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
        let caller_perms =
            store.effective_permissions("caller-a", "tenant-a", &ancestors_empty, 100);
        let wider = store.grant_binding_in_scope(
            RoleBinding {
                id: test_uuid(13).to_string(),
                principal_id: "target-a".to_owned(),
                role_id: "Read Only".to_owned(),
                scope: RoleScope {
                    tenant_id: "tenant-a".to_owned(),
                    scope_kind: ScopeKind::TenantAndDescendants,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: Some("caller-a".to_owned()),
            },
            &ancestors_empty,
            Some(&caller_perms),
            Some("caller-a"),
            100,
        );
        assert!(matches!(wider, Err(RbacError::GrantCeilingViolated { .. })));

        // Cross-tenant binding revoke fails.
        assert!(!store.revoke_binding_for_tenant("tenant-b", &caller_binding.id));

        // Object-scoped binding does NOT match a tenant-wide ResourceRef with group_id=None.
        store
            .grant_binding(
                RoleBinding {
                    id: test_uuid(14).to_string(),
                    principal_id: "scoped-u".to_owned(),
                    role_id: shared_a.id,
                    scope: RoleScope {
                        tenant_id: "tenant-a".to_owned(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: vec!["g1".to_owned()],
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
        let tenant_wide = ResourceRef {
            tenant_id: "tenant-a".to_owned(),
            ..ResourceRef::default()
        };
        assert!(matches!(
            store.authorize(
                "scoped-u",
                "group.view",
                &tenant_wide,
                &ancestors_empty,
                100
            ),
            AuthzDecision::DeniedMissingPermission { .. } | AuthzDecision::DeniedOutOfScope
        ));

        // `user_sid` is redacted when `event.view_user_identity` is absent.
        let ro = store.get_role("Read Only").unwrap().perm_set();
        let mut row: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "user_sid": "S-1-5-21-1001",
            "user_name": "alice"
        }))
        .unwrap();
        redact_record_fields(&mut row, &ro);
        assert_eq!(row["user_sid"], "[redacted]");
        assert_eq!(row["user_name"], "[redacted]");
    }

    #[test]
    fn hydrated_builtin_role_merges_new_canonical_permissions() {
        let store = RbacStore::default();
        store.upsert_hydrated_role(Role {
            id: "01a255bf-4099-7792-a0ef-02c05f07f988".to_owned(),
            tenant_id: "tenant-a".to_owned(),
            name: "Super Admin".to_owned(),
            description: "Hydrated older Super Admin snapshot".to_owned(),
            kind: RoleKind::Builtin,
            permissions: vec!["group.view".to_owned()],
            shareable: false,
            enabled: true,
            lock_policy_assignment: false,
            revision: 1,
        });
        let hydrated = store
            .get_role("01a255bf-4099-7792-a0ef-02c05f07f988")
            .expect("hydrated role present");
        let perms = hydrated.perm_set();
        assert!(perms.contains("group.view"));
        assert!(perms.contains("osquery.view"));
        assert!(perms.contains("alert.view"));
        assert!(perms.contains("alert_rule.manage"));
    }

    #[test]
    fn scope_ceiling_and_delegable_permissions_fail_closed_without_covering_bindings() {
        let store = RbacStore::default();
        let sa = store.get_role("Super Admin").unwrap().perm_set();
        let empty = BTreeSet::new();
        let req_scope = RoleScope {
            tenant_id: "tenant-a".to_owned(),
            scope_kind: ScopeKind::TenantOnly,
            group_ids: vec![],
            policy_ids: vec![],
            rule_group_ids: vec![],
        };

        // A principal with zero bindings must fail closed.
        assert!(!store.scope_within_principal_bindings("unbound", &req_scope, &empty, 100));
        assert_eq!(
            store.delegable_permissions("unbound", &req_scope, &empty, 100),
            Some(PermSet::empty())
        );
        let denied = store.grant_binding_in_scope(
            RoleBinding {
                id: test_uuid(20).to_string(),
                principal_id: "target".to_owned(),
                role_id: "Read Only".to_owned(),
                scope: req_scope,
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: Some("unbound".to_owned()),
            },
            &empty,
            Some(&sa),
            Some("unbound"),
            100,
        );
        assert!(matches!(
            denied,
            Err(RbacError::GrantCeilingViolated { .. })
        ));

        // A strict-ancestor DescendantsOnly binding covers child tenant grants.
        store
            .grant_binding(
                RoleBinding {
                    id: test_uuid(21).to_string(),
                    principal_id: "parent-desc".to_owned(),
                    role_id: "Tenant Admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: "parent".to_owned(),
                        scope_kind: ScopeKind::DescendantsOnly,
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
        let child_ancestors = BTreeSet::from(["parent".to_owned()]);
        let child_scope = RoleScope {
            tenant_id: "child".to_owned(),
            scope_kind: ScopeKind::TenantOnly,
            group_ids: vec![],
            policy_ids: vec![],
            rule_group_ids: vec![],
        };
        assert!(store.scope_within_principal_bindings(
            "parent-desc",
            &child_scope,
            &child_ancestors,
            100
        ));
        assert!(
            store
                .delegable_permissions("parent-desc", &child_scope, &child_ancestors, 100)
                .unwrap()
                .contains("group.view")
        );
    }
}
