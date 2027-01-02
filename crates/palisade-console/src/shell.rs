//! Console application shell, permission-filtered navigation, global top bar,
//! shared UI primitives, modals, and QR SVG rendering (#136, #148).

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::pki::qr::{QrCode, QrError};
use serde::{Deserialize, Serialize};

use crate::assets::AssetRegistry;
use crate::branding::{BrandingConfig, parse_hex_color};
use crate::html::{
    Element, Html, el, has_dot_segment, render_svg_matrix, sanitize_asset_src, sanitize_href,
    url_encode,
};
use crate::i18n::{LocaleCatalogue, TextDirection, normalize_locale, text_direction_for_locale};

/// Visual theme preference for the console UI (#136, #148).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsoleTheme {
    /// Light surface theme.
    #[default]
    Light,
    /// Dark surface theme.
    Dark,
    /// Follow OS `prefers-color-scheme`.
    System,
    /// High-contrast accessibility theme.
    HighContrast,
}

impl ConsoleTheme {
    /// Returns the `data-theme` HTML attribute value.
    #[must_use]
    pub const fn as_attr(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::System => "system",
            Self::HighContrast => "high-contrast",
        }
    }
}

/// Built-in RBAC role presets mirroring `palisade-server` (#131) for testing
/// and previewing permission-filtered console surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolePreset {
    /// Full tenant administration (excluding the 4 explicitly gated permissions).
    SuperAdmin,
    /// Policy authoring, review, publishing, blocklists, deployments, and messages.
    PolicyManager,
    /// Approval workbench, temporary approvals, overrides, exceptions, and computers view.
    RequestManager,
    /// Read-only access to events (with command lines), admin audit, chain verify, and compliance.
    Auditor,
    /// Read-only visibility across fleet/policies/files/events without command lines or mutations.
    ReadOnly,
}

impl RolePreset {
    /// Human-readable role name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::SuperAdmin => "Super Admin",
            Self::PolicyManager => "Policy Manager",
            Self::RequestManager => "Request Manager",
            Self::Auditor => "Auditor",
            Self::ReadOnly => "Read Only",
        }
    }

    /// Returns the permission set granted by this built-in role preset.
    #[must_use]
    pub fn permissions(self) -> BTreeSet<String> {
        let list: &[&str] = match self {
            Self::SuperAdmin => &[
                "osquery.view",
                "osquery.query",
                "osquery.manage",
                "tenant.view",
                "tenant.create",
                "tenant.update",
                "tenant.impersonate",
                "tenant.support_access_manage",
                "instance.settings_view",
                "instance.settings_manage",
                "instance.health_view",
                "computer.view",
                "computer.view_details",
                "computer.update",
                "computer.move_group",
                "computer.set_mode",
                "computer.restart_agent",
                "computer.rescan_baseline",
                "computer.force_checkin",
                "computer.retrieve_logs",
                "computer.archive",
                "computer.delete",
                "group.create",
                "group.update",
                "group.delete",
                "group.assign_policy",
                "group.manage_settings",
                "assignment_rule.view",
                "assignment_rule.manage",
                "policy.view",
                "policy.create",
                "policy.edit_draft",
                "policy.submit_for_review",
                "policy.approve_change",
                "policy.publish",
                "policy.rollback",
                "policy.view_history",
                "policy.set_mode_enforce",
                "rule_group.view",
                "rule_group.manage_any",
                "blocklist.view",
                "blocklist.manage",
                "content_feed.view",
                "content_feed.manage",
                "deploy.view",
                "deploy.queue",
                "deploy.execute",
                "deploy.pause_resume",
                "deploy.emergency_lockdown",
                "deploy.restore_from_lockdown",
                "simulation.run",
                "file.view",
                "file.view_instances",
                "file.manage_state",
                "file.upload_request",
                "file.download",
                "file.reputation_lookup",
                "certificate.view",
                "certificate.manage",
                "application.view",
                "application.manage",
                "event.view",
                "event.view_command_line",
                "event.view_user_identity",
                "event.export",
                "event.saved_search_manage",
                "event.view_process_tree",
                "event.retention_manage",
                "audit.view",
                "audit.export",
                "audit.verify_chain",
                "approval.view",
                "approval.approve_computer",
                "approval.approve_group",
                "approval.approve_tenant",
                "approval.reject",
                "approval.temporary_approve",
                "approval.review_temporary",
                "approval.approve_escalation",
                "exception.view",
                "exception.manage",
                "override.generate",
                "override.revoke",
                "maintenance.start_end",
                "catalogue.view",
                "catalogue.manage",
                "message.view",
                "message.manage",
                "branding.manage",
                "dashboard.manage_shared",
                "compliance.view",
                "compliance.export_evidence",
                "user.view",
                "user.invite",
                "user.update",
                "user.disable",
                "user.delete",
                "user.reset_mfa",
                "role.view",
                "role.manage",
                "role_binding.view",
                "role_binding.manage",
                "idp.view",
                "idp.manage",
                "scim.manage",
                "session.revoke_any",
                "login_security.manage",
                "password_policy.manage",
                "privacy.manage",
                "privacy.reidentify",
                "api.use",
                "api_client.view",
                "api_client.manage_own",
                "api_client.manage_any",
                "webhook.view",
                "webhook.manage",
                "integration.view",
                "integration.manage",
            ],
            Self::PolicyManager => &[
                "tenant.view",
                "computer.view",
                "computer.view_details",
                "group.assign_policy",
                "assignment_rule.view",
                "policy.view",
                "policy.create",
                "policy.edit_draft",
                "policy.submit_for_review",
                "policy.approve_change",
                "policy.publish",
                "policy.rollback",
                "policy.view_history",
                "rule_group.view",
                "rule_group.manage_any",
                "blocklist.view",
                "blocklist.manage",
                "content_feed.view",
                "content_feed.manage",
                "deploy.view",
                "deploy.queue",
                "deploy.execute",
                "deploy.pause_resume",
                "simulation.run",
                "file.view",
                "file.view_instances",
                "certificate.view",
                "certificate.manage",
                "application.view",
                "application.manage",
                "event.view",
                "event.view_process_tree",
                "message.view",
                "message.manage",
            ],
            Self::RequestManager => &[
                "tenant.view",
                "computer.view",
                "computer.view_details",
                "file.view",
                "file.view_instances",
                "file.reputation_lookup",
                "certificate.view",
                "application.view",
                "event.view",
                "approval.view",
                "approval.approve_computer",
                "approval.approve_group",
                "approval.reject",
                "approval.temporary_approve",
                "approval.review_temporary",
                "exception.view",
                "exception.manage",
                "override.generate",
                "maintenance.start_end",
                "catalogue.view",
            ],
            Self::Auditor => &[
                "tenant.view",
                "instance.health_view",
                "computer.view",
                "computer.view_details",
                "policy.view",
                "policy.view_history",
                "rule_group.view",
                "blocklist.view",
                "deploy.view",
                "file.view",
                "file.view_instances",
                "certificate.view",
                "application.view",
                "event.view",
                "event.view_command_line",
                "event.view_user_identity",
                "event.export",
                "event.view_process_tree",
                "audit.view",
                "audit.export",
                "audit.verify_chain",
                "approval.view",
                "exception.view",
                "compliance.view",
                "compliance.export_evidence",
            ],
            Self::ReadOnly => &[
                "tenant.view",
                "computer.view",
                "policy.view",
                "policy.view_history",
                "file.view",
                "certificate.view",
                "application.view",
                "event.view",
                "approval.view",
                "exception.view",
                "catalogue.view",
                "message.view",
            ],
        };
        list.iter().map(|s| (*s).to_owned()).collect()
    }
}

/// A tenant entry in the global top-bar tenant tree switcher (#128, #136).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantNode {
    /// Tenant identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Hierarchy indentation depth (`0` = root).
    pub depth: usize,
    /// Optional data classification label.
    pub classification: Option<String>,
}

/// Single breadcrumb trail entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breadcrumb {
    /// Visible label.
    pub label: String,
    /// Optional target URL (`None` for current page).
    pub href: Option<String>,
}

impl Breadcrumb {
    /// Creates a clickable breadcrumb item.
    #[must_use]
    pub fn link(label: impl Into<String>, href: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            href: Some(href.into()),
        }
    }

    /// Creates the terminal (current page) breadcrumb item.
    #[must_use]
    pub fn current(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            href: None,
        }
    }
}

/// Active request / user context passed to every pure-Rust console page renderer (#136).
#[derive(Clone, Debug)]
pub struct ConsoleContext {
    /// Authenticated username / UPN.
    pub username: String,
    /// Display name for the top-bar user menu.
    pub display_name: String,
    /// Human-readable role label.
    pub role_name: String,
    /// Effective RBAC permissions granted to this caller.
    pub permissions: BTreeSet<String>,
    /// Active tenant identifier.
    pub active_tenant_id: String,
    /// Active tenant display name.
    pub active_tenant_name: String,
    /// Tenants visible in the tenant switcher tree.
    pub tenant_tree: Vec<TenantNode>,
    /// When `Some`, displays the prominent "Viewing as" impersonation banner (#128).
    pub impersonating_tenant: Option<String>,
    /// When `Some`, displays the emergency lockdown banner with reason (#135).
    pub lockdown_banner: Option<String>,
    /// Optional data-classification header banner (e.g. `"OFFICIAL: Sensitive"`).
    pub data_classification_banner: Option<String>,
    /// User's chosen BCP-47 locale (e.g. `"en-AU"`, `"ar"`).
    pub locale: String,
    /// User's chosen IANA timezone (e.g. `"Australia/Melbourne"`).
    pub timezone: String,
    /// Active visual theme.
    pub theme: ConsoleTheme,
    /// Resolved tenant/group branding configuration (#148).
    pub branding: BrandingConfig,
    /// Double-submit CSRF token placed in `<meta name="palisade-csrf">` and hidden inputs.
    pub csrf_token: String,
    /// Number of pending deployments shown on the red deploy badge (#135).
    pub pending_deploys: u64,
    /// Number of pending approval requests shown on the approvals badge.
    pub pending_approvals: u64,
    /// Number of unread in-app notifications.
    pub unread_notifications: u64,
    /// Optional per-request CSP nonce for the tenant-accent `<style>` tag.
    pub csp_nonce: Option<String>,
    /// Content-hashed embedded static assets.
    pub assets: AssetRegistry,
    /// Localisation catalogue.
    pub i18n: LocaleCatalogue,
    /// Current route path (e.g. `"/computers"`, `"/policies/123"`).
    pub current_path: String,
    /// Active URL query parameters preserved across filter/sort/pagination links.
    pub query_params: BTreeMap<String, String>,
    /// Breadcrumb trail for the current page.
    pub breadcrumbs: Vec<Breadcrumb>,
}

impl ConsoleContext {
    /// Creates a ready-to-render context for a given [`RolePreset`].
    #[must_use]
    pub fn for_role(role: RolePreset) -> Self {
        Self {
            username: "admin@example.com".to_owned(),
            display_name: format!("Alex ({})", role.display_name()),
            role_name: role.display_name().to_owned(),
            permissions: role.permissions(),
            active_tenant_id: "tenant-root".to_owned(),
            active_tenant_name: "Acme Australia".to_owned(),
            tenant_tree: vec![
                TenantNode {
                    id: "tenant-root".to_owned(),
                    name: "Acme Australia".to_owned(),
                    depth: 0,
                    classification: Some("OFFICIAL".to_owned()),
                },
                TenantNode {
                    id: "tenant-mel".to_owned(),
                    name: "Melbourne Operations".to_owned(),
                    depth: 1,
                    classification: None,
                },
            ],
            impersonating_tenant: None,
            lockdown_banner: None,
            data_classification_banner: None,
            locale: "en-AU".to_owned(),
            timezone: "Australia/Melbourne".to_owned(),
            theme: ConsoleTheme::Light,
            branding: BrandingConfig::default(),
            csrf_token: "csrf-token-placeholder".to_owned(),
            pending_deploys: 0,
            pending_approvals: 0,
            unread_notifications: 0,
            csp_nonce: None,
            assets: AssetRegistry::new(),
            i18n: LocaleCatalogue::embedded(),
            current_path: "/dashboard".to_owned(),
            query_params: BTreeMap::new(),
            breadcrumbs: vec![Breadcrumb::current("Dashboard")],
        }
    }

    /// Returns `true` if the active user holds `permission`.
    #[must_use]
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }

    /// Returns `true` if the active user holds at least one permission in `perms`.
    #[must_use]
    pub fn can_any(&self, perms: &[&str]) -> bool {
        perms.iter().any(|p| self.permissions.contains(*p))
    }

    /// Returns the text direction (`Ltr` or `Rtl`) for the active locale.
    #[must_use]
    pub fn text_direction(&self) -> TextDirection {
        text_direction_for_locale(&self.locale)
    }

    /// Resolves a localised UI string with fallback to tenant default and `en-AU`.
    #[must_use]
    pub fn t(&self, key: &str) -> String {
        self.i18n
            .text(&self.locale, &self.branding.default_locale, key)
    }

    /// Resolves a localised UI string with named arguments.
    #[must_use]
    pub fn t_args(&self, key: &str, args: &[(&str, &str)]) -> String {
        self.i18n
            .t(&self.locale, &self.branding.default_locale, key, args)
    }

    /// Builds a deep-linkable URL preserving active query parameters plus overrides.
    #[must_use]
    pub fn link_with_query(&self, base_path: &str, overrides: &[(&str, &str)]) -> String {
        let mut merged = self.query_params.clone();
        for (k, v) in overrides {
            if v.is_empty() {
                merged.remove(*k);
            } else {
                merged.insert((*k).to_owned(), (*v).to_owned());
            }
        }
        if merged.is_empty() {
            return base_path.to_owned();
        }
        let qs: Vec<String> = merged
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect();
        format!("{base_path}?{}", qs.join("&"))
    }
}

/// A single item in the permission-filtered left navigation sidebar (#136).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavItem {
    /// Route href.
    pub href: &'static str,
    /// Localised label.
    pub label: String,
    /// Optional live badge count (and element ID for SSE updates).
    pub badge: Option<(u64, &'static str, &'static str)>,
}

/// A collapsible navigation group in the left sidebar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavGroup {
    /// Localised group heading.
    pub title: String,
    /// Visible items within this group.
    pub items: Vec<NavItem>,
}

/// Computes the permission-filtered left navigation groups for `ctx` (#136).
///
/// Any item the caller lacks permission for is omitted; empty groups are omitted.
#[must_use]
pub fn visible_nav_groups(ctx: &ConsoleContext) -> Vec<NavGroup> {
    let mut groups = Vec::new();

    // Overview
    groups.push(NavGroup {
        title: ctx.t("nav-dashboard"),
        items: vec![NavItem {
            href: "/dashboard",
            label: ctx.t("nav-dashboard"),
            badge: None,
        }],
    });

    // Computers
    let mut comp_items = Vec::new();
    if ctx.can("computer.view") {
        comp_items.push(NavItem {
            href: "/computers",
            label: ctx.t("nav-computers"),
            badge: None,
        });
        comp_items.push(NavItem {
            href: "/computers/groups",
            label: ctx.t("nav-groups"),
            badge: None,
        });
    }
    if ctx.can_any(&["assignment_rule.view", "assignment_rule.manage"]) {
        comp_items.push(NavItem {
            href: "/computers/assignment-rules",
            label: ctx.t("nav-assignment-rules"),
            badge: None,
        });
    }
    if ctx.can("group.manage_enrolment_key") {
        comp_items.push(NavItem {
            href: "/computers/enrolment",
            label: ctx.t("nav-enrolment"),
            badge: None,
        });
    }
    if !comp_items.is_empty() {
        groups.push(NavGroup {
            title: ctx.t("nav-computers-group"),
            items: comp_items,
        });
    }

    // Policies
    let mut pol_items = Vec::new();
    if ctx.can("policy.view") {
        pol_items.push(NavItem {
            href: "/policies",
            label: ctx.t("nav-policies"),
            badge: None,
        });
    }
    if ctx.can_any(&[
        "rule_group.view",
        "rule_group.manage_own",
        "rule_group.manage_any",
    ]) {
        pol_items.push(NavItem {
            href: "/policies/rule-groups",
            label: ctx.t("nav-rule-groups"),
            badge: None,
        });
    }
    if ctx.can_any(&["blocklist.view", "blocklist.manage"]) {
        pol_items.push(NavItem {
            href: "/policies/blocklists",
            label: ctx.t("nav-blocklists"),
            badge: None,
        });
    }
    if ctx.can_any(&["message.view", "message.manage"]) {
        pol_items.push(NavItem {
            href: "/policies/messages",
            label: ctx.t("nav-messages"),
            badge: None,
        });
    }
    if ctx.can_any(&["deploy.view", "deploy.queue", "deploy.execute"]) {
        pol_items.push(NavItem {
            href: "/policies/deployments",
            label: ctx.t("nav-deployments"),
            badge: Some((
                ctx.pending_deploys,
                "nav-badge-deploys",
                "badge badge-danger",
            )),
        });
    }
    if !pol_items.is_empty() {
        groups.push(NavGroup {
            title: ctx.t("nav-policies-group"),
            items: pol_items,
        });
    }

    // Files & Catalogue
    let mut file_items = Vec::new();
    if ctx.can("file.view") {
        file_items.push(NavItem {
            href: "/files",
            label: ctx.t("nav-files"),
            badge: None,
        });
    }
    if ctx.can_any(&["certificate.view", "certificate.manage"]) {
        file_items.push(NavItem {
            href: "/files/publishers",
            label: ctx.t("nav-publishers"),
            badge: None,
        });
    }
    if ctx.can_any(&["application.view", "application.manage"]) {
        file_items.push(NavItem {
            href: "/files/applications",
            label: ctx.t("nav-applications"),
            badge: None,
        });
    }
    if ctx.can("osquery.view") {
        file_items.push(NavItem {
            href: "/osquery",
            label: ctx.t("nav-osquery"),
            badge: None,
        });
    }
    if !file_items.is_empty() {
        groups.push(NavGroup {
            title: ctx.t("nav-files-group"),
            items: file_items,
        });
    }

    // Events
    let mut evt_items = Vec::new();
    if ctx.can("event.view") {
        evt_items.push(NavItem {
            href: "/events",
            label: ctx.t("nav-executions"),
            badge: None,
        });
        evt_items.push(NavItem {
            href: "/events/saved-searches",
            label: ctx.t("nav-saved-searches"),
            badge: None,
        });
    }
    if ctx.can("audit.view") {
        evt_items.push(NavItem {
            href: "/events/audit",
            label: ctx.t("nav-admin-audit"),
            badge: None,
        });
    }
    if !evt_items.is_empty() {
        groups.push(NavGroup {
            title: ctx.t("nav-events-group"),
            items: evt_items,
        });
    }

    // Approvals
    let mut appr_items = Vec::new();
    if ctx.can("approval.view") {
        appr_items.push(NavItem {
            href: "/approvals",
            label: ctx.t("nav-requests"),
            badge: Some((
                ctx.pending_approvals,
                "nav-badge-approvals",
                "badge badge-warn",
            )),
        });
    }
    if ctx.can_any(&["exception.view", "exception.manage", "override.generate"]) {
        appr_items.push(NavItem {
            href: "/approvals/exceptions",
            label: ctx.t("nav-exceptions"),
            badge: None,
        });
    }
    if ctx.can_any(&["override.generate", "override.view_usage"]) {
        appr_items.push(NavItem {
            href: "/approvals/challenge-response",
            label: ctx.t("nav-overrides"),
            badge: None,
        });
    }
    if ctx.can_any(&["catalogue.view", "catalogue.manage"]) {
        appr_items.push(NavItem {
            href: "/approvals/catalogue",
            label: ctx.t("nav-self-service"),
            badge: None,
        });
    }
    if !appr_items.is_empty() {
        groups.push(NavGroup {
            title: ctx.t("nav-approvals-group"),
            items: appr_items,
        });
    }

    // Reports (#214)
    let report_items: Vec<NavItem> = crate::pages::reports::ReportTab::ALL
        .into_iter()
        .filter(|tab| ctx.can(tab.required_permission()))
        .map(|tab| NavItem {
            href: tab.path(),
            label: ctx.t(tab.title_key()),
            badge: None,
        })
        .collect();
    if !report_items.is_empty() {
        groups.push(NavGroup {
            title: ctx.t("nav-reports"),
            items: report_items,
        });
    }

    // Settings
    if ctx.can_any(&[
        "tenant.update",
        "user.view",
        "role.view",
        "api_client.view",
        "privacy.manage",
        "branding.manage",
        "instance.health_view",
        "instance.settings_view",
    ]) {
        groups.push(NavGroup {
            title: ctx.t("nav-settings"),
            items: vec![NavItem {
                href: "/settings",
                label: ctx.t("nav-settings"),
                badge: None,
            }],
        });
    }

    groups
}

/// Renders a complete HTML5 console page wrapped in the authenticated app shell (#136).
#[must_use]
pub fn render_app_shell(ctx: &ConsoleContext, page_title: &str, body_content: Html) -> Html {
    let full_title = format!("{page_title} — {}", ctx.branding.product_name);
    let head = render_html_head(ctx, &full_title);

    let mut body = el("body")
        .elem(
            el("a")
                .class("skip-link")
                .attr("href", "#main-content")
                .text(&ctx.t("app-skip-to-content")),
        )
        .opt_child(ctx.data_classification_banner.as_deref().map(|label| {
            el("div")
                .class("classification-banner")
                .attr("role", "banner")
                .attr("aria-label", "Data classification")
                .text(label)
                .build()
        }))
        .opt_child(ctx.lockdown_banner.as_deref().map(|reason| {
            el("div")
                .id("banner-lockdown")
                .class("lockdown-banner")
                .attr("role", "alert")
                .elem(el("span").text(&format!("{}: {reason}", ctx.t("banner-lockdown-active"))))
                .opt_child(ctx.can("deploy.restore_from_lockdown").then(|| {
                    el("a")
                        .class("btn")
                        .attr("href", "/policies/deployments#lockdown")
                        .text("Manage Lockdown")
                        .build()
                }))
                .build()
        }))
        .opt_child(ctx.impersonating_tenant.as_deref().map(|tenant| {
            el("div")
                .class("impersonation-banner")
                .attr("role", "status")
                .elem(el("span").text(&ctx.t_args("banner-impersonating", &[("tenant", tenant)])))
                .elem(
                    el("form")
                        .attr("method", "post")
                        .attr("action", "/tenant")
                        .elem(
                            el("input")
                                .attr("type", "hidden")
                                .attr("name", "csrf_token")
                                .attr("value", &ctx.csrf_token),
                        )
                        .elem(
                            el("button")
                                .class("btn")
                                .attr("type", "submit")
                                .text("Exit Impersonation"),
                        ),
                )
                .build()
        }));

    let shell_grid = el("div")
        .class("app-shell")
        .child(render_sidebar(ctx))
        .elem(
            el("div")
                .class("workspace-main")
                .child(render_topbar(ctx))
                .child(render_breadcrumbs(ctx))
                .elem(
                    el("main")
                        .id("main-content")
                        .class("page-content")
                        .attr("tabindex", "-1")
                        .child(body_content),
                ),
        )
        .build();

    body = body
        .child(shell_grid)
        .child(render_step_up_modal(ctx))
        .child(render_conflict_modal())
        .child(render_reason_modal(ctx))
        .child(render_shortcuts_modal())
        .child(render_toast_region());

    let html_root = el("html")
        .attr("lang", &normalize_locale(&ctx.locale))
        .attr("dir", ctx.text_direction().as_html_attr())
        .attr("data-theme", ctx.theme.as_attr())
        .child(head)
        .elem(body)
        .build();

    Html::document(&html_root)
}

/// Renders a standalone authentication page (login, TOTP enrolment, step-up MFA).
#[must_use]
pub fn render_auth_shell(ctx: &ConsoleContext, page_title: &str, card_content: Html) -> Html {
    let full_title = format!("{page_title} — {}", ctx.branding.product_name);
    let head = render_html_head(ctx, &full_title);

    let body = el("body")
        .opt_child(ctx.data_classification_banner.as_deref().map(|label| {
            el("div")
                .class("classification-banner")
                .attr("role", "banner")
                .text(label)
                .build()
        }))
        .elem(
            el("main")
                .id("main-content")
                .class("auth-shell")
                .elem(el("section").class("auth-card").child(card_content)),
        )
        .child(render_toast_region())
        .build();

    let html_root = el("html")
        .attr("lang", &normalize_locale(&ctx.locale))
        .attr("dir", ctx.text_direction().as_html_attr())
        .attr("data-theme", ctx.theme.as_attr())
        .child(head)
        .child(body)
        .build();

    Html::document(&html_root)
}

fn render_html_head(ctx: &ConsoleContext, title: &str) -> Html {
    let mut head = el("head")
        .elem(el("meta").attr("charset", "utf-8"))
        .elem(
            el("meta")
                .attr("name", "viewport")
                .attr("content", "width=device-width, initial-scale=1"),
        )
        .elem(
            el("meta")
                .attr("name", "palisade-csrf")
                .attr("content", &ctx.csrf_token),
        )
        .elem(
            el("meta")
                .attr("name", "palisade-tenant")
                .attr("content", &ctx.active_tenant_id),
        )
        .elem(el("title").text(title))
        .elem(
            el("link")
                .attr("rel", "stylesheet")
                .attr("href", &ctx.assets.css.hashed_path)
                .attr("integrity", &ctx.assets.css.sri_integrity),
        )
        .opt_child(
            ctx.branding
                .favicon_uri
                .as_deref()
                .and_then(sanitize_asset_src)
                .map(|fav| el("link").attr("rel", "icon").attr("href", fav).build()),
        );

    // Safe tenant accent colour override (validated #RRGGBB only). Without a
    // nonce the strict CSP blocks inline styles, so it is not emitted at all.
    if let Some(nonce) = ctx.csp_nonce.as_deref().filter(|n| !n.is_empty())
        && parse_hex_color(&ctx.branding.colours.accent.background).is_some()
        && parse_hex_color(&ctx.branding.colours.accent.foreground).is_some()
    {
        let css_override = format!(
            ":root {{ --tenant-accent: {}; --accent-fg: {}; }}",
            ctx.branding.colours.accent.background.trim(),
            ctx.branding.colours.accent.foreground.trim()
        );
        head = head.elem(el("style").attr("nonce", nonce).text(&css_override));
    }

    head = head.elem(
        el("script")
            .bool_attr("defer", true)
            .attr("src", &ctx.assets.js.hashed_path)
            .attr("integrity", &ctx.assets.js.sri_integrity),
    );

    head.build()
}

fn render_sidebar(ctx: &ConsoleContext) -> Html {
    let mut brand_box = el("div").class("sidebar-brand");
    if !ctx.branding.suppress_product_logo
        && let Some(logo) = ctx
            .branding
            .console_logo_uri
            .as_deref()
            .and_then(sanitize_asset_src)
            .or_else(|| {
                ctx.branding
                    .logo_uri
                    .as_deref()
                    .and_then(sanitize_asset_src)
            })
    {
        brand_box = brand_box.elem(
            el("img")
                .attr("src", logo)
                .attr("alt", &ctx.branding.product_name)
                .attr("width", "28")
                .attr("height", "28"),
        );
    }
    brand_box = brand_box.elem(
        el("div")
            .elem(
                el("a")
                    .class("sidebar-brand-title")
                    .attr("href", "/dashboard")
                    .text(&ctx.branding.product_name),
            )
            .elem(
                el("div")
                    .class("sidebar-org")
                    .text(&ctx.branding.organisation_name),
            ),
    );

    // Shown on small screens only, where the menu starts closed.
    brand_box = brand_box.elem(
        el("button")
            .class("btn nav-toggle")
            .attr("type", "button")
            .attr("aria-expanded", "false")
            .attr("aria-controls", "primary-nav")
            .text(&ctx.t("nav-menu")),
    );

    let mut nav = el("nav")
        .id("primary-nav")
        .attr("aria-label", "Primary navigation");

    let groups = visible_nav_groups(ctx);
    // `/events/audit` is under `/events` too: only the closest entry is current.
    // `/policies/messages` redirects to `/messages`.
    let path = match ctx.current_path.as_str() {
        "/messages" => "/policies/messages",
        other => other,
    };
    let current = groups
        .iter()
        .flat_map(|g| &g.items)
        .map(|i| i.href)
        .filter(|href| path == *href || path.starts_with(&format!("{href}/")))
        .max_by_key(|href| href.len());
    for (index, group) in groups.into_iter().enumerate() {
        // A section with one page of the same name needs no heading above it.
        let single = matches!(group.items.as_slice(), [only] if only.label == group.title);
        let title_id = format!("nav-group-{index}");
        let mut list = el("ul").class("nav-list");
        if !single {
            list = list.attr("aria-labelledby", &title_id);
        }
        for item in group.items {
            let is_current = current == Some(item.href);
            let mut link = el("a")
                .class(if single {
                    "nav-link nav-link-section"
                } else {
                    "nav-link"
                })
                .attr("href", item.href)
                .elem(el("span").text(&item.label));
            if is_current {
                link = link.attr("aria-current", "page");
            }
            if let Some((count, badge_id, cls)) = item.badge {
                link = link.elem(
                    el("span")
                        .id(badge_id)
                        .class(cls)
                        .bool_attr("hidden", count == 0)
                        .text(&count.to_string()),
                );
            }
            list = list.elem(el("li").elem(link));
        }
        let mut section = el("div").class("nav-group");
        if !single {
            section = section.elem(
                el("div")
                    .id(&title_id)
                    .class("nav-group-title")
                    .text(&group.title),
            );
        }
        nav = nav.elem(section.elem(list));
    }

    el("aside")
        .class("sidebar")
        .elem(brand_box)
        .elem(nav)
        .build()
}

/// Nothing pending needs no alarm colour. `console.js` applies the same rule to
/// live updates.
fn pending_class(count: u64, class: &'static str) -> &'static str {
    if count == 0 {
        "badge badge-neutral"
    } else {
        class
    }
}

fn render_topbar(ctx: &ConsoleContext) -> Html {
    // Tenant switcher
    let mut tenant_select = el("select")
        .id("palisade-tenant-switcher")
        .class("select")
        .attr("name", "tenant_id")
        .attr("aria-label", &ctx.t("topbar-tenant-switcher"));
    for node in &ctx.tenant_tree {
        let indent = "— ".repeat(node.depth);
        let label = format!("{indent}{}", node.name);
        let mut opt = el("option").attr("value", &node.id).text(&label);
        if node.id == ctx.active_tenant_id {
            opt = opt.bool_attr("selected", true);
        }
        tenant_select = tenant_select.elem(opt);
    }

    let tenant_switcher = if ctx.tenant_tree.len() > 1 {
        el("form")
            .class("global-search-form")
            .attr("method", "post")
            .attr("action", "/tenant")
            .elem(
                el("input")
                    .attr("type", "hidden")
                    .attr("name", "csrf_token")
                    .attr("value", &ctx.csrf_token),
            )
            .elem(tenant_select)
            .elem(
                el("button")
                    .class("btn")
                    .attr("type", "submit")
                    .text("Switch"),
            )
    } else {
        el("strong").text(&ctx.active_tenant_name)
    };

    // List pages keep their own filter in `q`; only the search page owns this box.
    let search_q = if ctx.current_path == "/search" {
        ctx.query_params.get("q").map_or("", String::as_str)
    } else {
        ""
    };

    let search_form = el("form")
        .class("global-search-form")
        .attr("role", "search")
        .attr("method", "get")
        .attr("action", "/search")
        .elem(
            el("input")
                .id("palisade-global-search")
                .class("input")
                .attr("type", "search")
                .attr("name", "q")
                .attr("value", search_q)
                .attr("placeholder", &ctx.t("topbar-search-placeholder"))
                .attr("aria-label", "Global search"),
        )
        .elem(
            el("button")
                .class("btn")
                .attr("type", "submit")
                .text("Search"),
        );

    let mut right = el("div").class("topbar-right");
    if ctx.can_any(&["deploy.view", "deploy.queue", "deploy.execute"]) {
        right = right.elem(
            el("a")
                .class(pending_class(ctx.pending_deploys, "badge badge-danger"))
                .attr("data-pending-class", "badge badge-danger")
                .attr("href", "/policies/deployments")
                .attr("title", &ctx.t("topbar-pending-deploys"))
                .text(&format!("{}: ", ctx.t("topbar-pending-deploys")))
                .elem(
                    el("span")
                        .id("badge-pending-deploys")
                        .text(&ctx.pending_deploys.to_string()),
                ),
        );
    }
    if ctx.can("approval.view") {
        right = right.elem(
            el("a")
                .class(pending_class(ctx.pending_approvals, "badge badge-warn"))
                .attr("data-pending-class", "badge badge-warn")
                .attr("href", "/approvals")
                .attr("title", &ctx.t("topbar-pending-approvals"))
                .text(&format!("{}: ", ctx.t("topbar-pending-approvals")))
                .elem(
                    el("span")
                        .id("badge-pending-approvals")
                        .text(&ctx.pending_approvals.to_string()),
                ),
        );
    }

    right = right
        .elem(
            el("button")
                .class("btn")
                .attr("type", "button")
                .attr("data-open-modal", "palisade-shortcuts-modal")
                .attr("aria-label", &ctx.t("topbar-shortcuts-help"))
                .text("?"),
        )
        .elem(
            el("span")
                .class("badge badge-neutral")
                .text(&format!("{} · {}", ctx.display_name, ctx.role_name)),
        )
        .elem(
            el("form")
                .attr("method", "post")
                .attr("action", "/logout")
                .elem(
                    el("input")
                        .attr("type", "hidden")
                        .attr("name", "csrf_token")
                        .attr("value", &ctx.csrf_token),
                )
                .elem(
                    el("button")
                        .class("btn")
                        .attr("type", "submit")
                        .text(&ctx.t("topbar-sign-out")),
                ),
        );

    el("header")
        .class("topbar")
        .elem(
            el("div")
                .class("topbar-left")
                .elem(tenant_switcher)
                .elem(search_form),
        )
        .elem(right)
        .build()
}

fn render_breadcrumbs(ctx: &ConsoleContext) -> Html {
    let mut ol = el("ol");
    for crumb in &ctx.breadcrumbs {
        let item = match &crumb.href {
            Some(href) => el("li").elem(el("a").attr("href", href).text(&crumb.label)),
            None => el("li").attr("aria-current", "page").text(&crumb.label),
        };
        ol = ol.elem(item);
    }
    el("nav")
        .class("breadcrumbs")
        .attr("aria-label", "Breadcrumb")
        .elem(ol)
        .build()
}

/// Renders a semantic pill badge (`ok`, `warn`, `danger`, `info`, `neutral`).
#[must_use]
pub fn render_badge(label: &str, tone: &str) -> Html {
    let cls = match tone {
        "ok" => "badge badge-ok",
        "warn" => "badge badge-warn",
        "danger" => "badge badge-danger",
        "info" => "badge badge-info",
        _ => "badge badge-neutral",
    };
    el("span").class(cls).text(label).build()
}

/// Renders the standard lock indicator for redacted fields (#131, #136).
#[must_use]
pub fn render_redacted_lock(missing_permission: &str) -> Html {
    el("span")
        .class("redacted-lock")
        .attr(
            "title",
            &format!("Redacted — missing permission: {missing_permission}"),
        )
        .attr(
            "aria-label",
            &format!("Redacted, requires {missing_permission}"),
        )
        .text(&format!("[Locked: {missing_permission}]"))
        .build()
}

/// Renders a permission-gated action button (`<Can perm="...">` convention).
///
/// When the caller holds `required_perm`, renders an enabled button/link;
/// otherwise returns `None` so Read Only users see no mutate controls (#137).
#[must_use]
pub fn render_can_button(
    ctx: &ConsoleContext,
    required_perm: &str,
    label: &str,
    css_class: &str,
    modal_or_href: Option<&str>,
    is_modal: bool,
) -> Option<Html> {
    if !ctx.can(required_perm) {
        return None;
    }
    if is_modal {
        let mut btn = el("button")
            .class(css_class)
            .attr("type", "button")
            .text(label);
        if let Some(m) = modal_or_href {
            btn = btn.attr("data-open-modal", m);
        }
        Some(btn.build())
    } else if let Some(href) = modal_or_href {
        Some(
            el("a")
                .class(css_class)
                .attr("href", href)
                .text(label)
                .build(),
        )
    } else {
        Some(
            el("button")
                .class(css_class)
                .attr("type", "submit")
                .text(label)
                .build(),
        )
    }
}

/// A management REST call wired to a console button. The strict-CSP client
/// script sends it with the CSRF header and active tenant, handles step-up
/// MFA, and shows the server's error text when it is refused.
#[derive(Clone, Copy, Debug)]
pub struct ApiAction<'a> {
    /// Visible button label.
    pub label: &'a str,
    /// CSS classes.
    pub class: &'a str,
    /// HTTP method.
    pub method: &'a str,
    /// Same-origin path.
    pub path: &'a str,
    /// JSON object body, or `""` for none.
    pub body: &'a str,
    /// Body field filled from the reason dialog, when the action needs one.
    pub reason_field: Option<&'a str>,
    /// What happens to people or computers, asked for confirmation before the
    /// action runs. `""` when it is harmless or easily undone.
    pub consequence: &'a str,
    /// Message shown once the call succeeds.
    pub done: &'a str,
}

/// Renders `action` as a button when the caller holds `required_perm`.
#[must_use]
pub fn render_api_button(
    ctx: &ConsoleContext,
    required_perm: &str,
    action: &ApiAction<'_>,
) -> Option<Html> {
    render_api_button_to(ctx, required_perm, action, "")
}

/// Validates a `data-api-path` target for [`api_form`] and [`render_api_button_to`].
///
/// Permits `/api/...` management paths (and the console rule-creation endpoint
/// `/policies/<id>/rules`) while rejecting `..` dot-segments, backslashes,
/// query/fragment delimiters, whitespace, and control characters.
#[must_use]
pub fn sanitize_api_path(path: &str) -> Option<&str> {
    if path.is_empty()
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path.chars().any(char::is_whitespace)
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains("//")
        || has_dot_segment(path)
    {
        return None;
    }
    let is_api = path.starts_with("/api/") && path.len() > "/api/".len();
    let is_policy_rules = path
        .strip_prefix("/policies/")
        .and_then(|rest| rest.strip_suffix("/rules"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'));
    if is_api || is_policy_rules {
        Some(path)
    } else {
        None
    }
}

/// As [`render_api_button`], for an action after which the current page is
/// gone: `next` is the page to go to instead, or `""`.
#[must_use]
pub fn render_api_button_to(
    ctx: &ConsoleContext,
    required_perm: &str,
    action: &ApiAction<'_>,
    next: &str,
) -> Option<Html> {
    if !ctx.can(required_perm) {
        return None;
    }
    let safe_path = sanitize_api_path(action.path)?;
    let mut btn = el("button")
        .class(action.class)
        .attr("type", "button")
        .attr("data-api-method", action.method)
        .attr("data-api-path", safe_path)
        .attr("data-api-done", action.done);
    if !next.is_empty()
        && let Some(safe_next) = sanitize_href(next).filter(|n| n.starts_with('/'))
    {
        btn = btn.attr("data-api-next", safe_next);
    }
    if !action.body.is_empty() {
        btn = btn.attr("data-api-body", action.body);
    }
    if let Some(field) = action.reason_field {
        btn = btn.attr("data-api-reason", field);
    }
    if !action.consequence.is_empty() {
        btn = btn.attr("data-api-confirm", action.consequence);
    }
    Some(btn.text(action.label).build())
}

/// The tone of a rule's action: a deny stands out from an allow.
#[must_use]
pub fn action_tone(action: &str) -> &'static str {
    match action {
        "deny" | "block" => "danger",
        "allow" => "ok",
        _ => "info",
    }
}

/// Starts a form the client script submits as JSON to a management endpoint.
/// Dots in field names nest objects.
#[must_use]
pub fn api_form(method: &str, path: &str, done: &str) -> Element {
    let mut form = el("form")
        .class("form-grid")
        .attr("method", "post")
        .attr("data-api-method", method)
        .attr("data-api-done", done);
    if let Some(safe_path) = sanitize_api_path(path) {
        form = form.attr("data-api-path", safe_path);
    }
    form
}

/// Renders a labelled text input for an [`api_form`].
#[must_use]
pub fn form_field(label: &str, name: &str, value: &str, required: bool) -> Html {
    el("label")
        .text(label)
        .elem(
            el("input")
                .class("input")
                .attr("type", "text")
                .attr("name", name)
                .attr("value", value)
                .bool_attr("required", required),
        )
        .build()
}

/// Renders a labelled select for an [`api_form`] from `(value, label)` pairs.
#[must_use]
pub fn form_select(label: &str, name: &str, options: &[(&str, &str)], selected: &str) -> Html {
    let mut sel = el("select").class("select").attr("name", name);
    for (value, text) in options {
        sel = sel.elem(
            el("option")
                .attr("value", value)
                .bool_attr("selected", *value == selected)
                .text(text),
        );
    }
    el("label").text(label).elem(sel).build()
}

/// A choice in [`form_select_confirming`].
#[derive(Clone, Debug)]
pub struct Choice<'a> {
    /// The value to submit.
    pub value: &'a str,
    /// What it is called.
    pub label: &'a str,
    /// What choosing it does to people, asked for confirmation when the form is
    /// sent. `""` when nothing.
    pub consequence: &'a str,
    /// The button that confirms it.
    pub confirm: &'a str,
}

/// As [`form_select`], for choices that can stop people working.
#[must_use]
pub fn form_select_confirming(
    label: &str,
    name: &str,
    options: &[Choice<'_>],
    selected: &str,
) -> Html {
    let mut sel = el("select").class("select").attr("name", name);
    for c in options {
        let mut option = el("option")
            .attr("value", c.value)
            .bool_attr("selected", c.value == selected);
        if !c.consequence.is_empty() {
            option = option
                .attr("data-confirm", c.consequence)
                .attr("data-confirm-label", c.confirm);
        }
        sel = sel.elem(option.text(c.label));
    }
    el("label").text(label).elem(sel).build()
}

/// Renders a full-width table row saying why the table is empty.
#[must_use]
pub fn render_empty_row(columns: usize, message: &str) -> Html {
    el("tr")
        .elem(
            el("td")
                .class("empty-cell")
                .attr("colspan", &columns.to_string())
                .text(message),
        )
        .build()
}

/// Renders the reason a filter could not be applied.
#[must_use]
pub fn render_query_error(error: Option<&str>) -> Html {
    error.map_or_else(Html::empty, |e| {
        el("p")
            .class("form-error")
            .attr("role", "alert")
            .text(&format!("The filter was not applied: {e}"))
            .build()
    })
}

/// Renders a console error page with a way back, as `(href, label)`.
#[must_use]
pub fn render_error_page(
    ctx: &ConsoleContext,
    title: &str,
    detail: &str,
    back: (&str, &str),
) -> Html {
    render_auth_shell(
        ctx,
        title,
        el("div")
            .elem(el("h1").class("page-title").text(title))
            .elem(el("p").text(detail))
            .elem(
                el("a")
                    .class("btn btn-primary")
                    .attr("href", back.0)
                    .text(back.1),
            )
            .build(),
    )
}

/// Renders a reusable PQL filter bar with query preservation and optional time-range selector (#136).
#[must_use]
pub fn render_pql_bar(
    action_path: &str,
    current_pql: &str,
    placeholder: &str,
    time_range: Option<&str>,
    group_by: Option<&str>,
) -> Html {
    let mut form = el("form")
        .class("pql-bar")
        .attr("method", "get")
        .attr("action", action_path)
        .elem(
            el("input")
                .class("input pql-input")
                .attr("type", "search")
                .attr("name", "pql")
                .attr("value", current_pql)
                .attr("placeholder", placeholder)
                .attr("aria-label", "PQL filter query"),
        );

    if let Some(selected_range) = time_range {
        let mut sel = el("select")
            .class("select")
            .attr("name", "range")
            .attr("aria-label", "Time range");
        for (val, label) in [
            ("15m", "Last 15m"),
            ("1h", "Last 1h"),
            ("24h", "Last 24h"),
            ("7d", "Last 7d"),
            ("30d", "Last 30d"),
        ] {
            let mut opt = el("option").attr("value", val).text(label);
            if val == selected_range {
                opt = opt.bool_attr("selected", true);
            }
            sel = sel.elem(opt);
        }
        form = form.elem(sel);
    }

    if let Some(selected_group) = group_by {
        let mut sel = el("select")
            .class("select")
            .attr("name", "group_by")
            .attr("aria-label", "Group by");
        for (val, label) in [
            ("none", "No grouping"),
            ("file", "Group by file"),
            ("rule", "Group by rule"),
            ("computer", "Group by computer"),
        ] {
            let mut opt = el("option").attr("value", val).text(label);
            if val == selected_group {
                opt = opt.bool_attr("selected", true);
            }
            sel = sel.elem(opt);
        }
        form = form.elem(sel);
    }

    form.elem(
        el("button")
            .class("btn btn-primary")
            .attr("type", "submit")
            .text("Filter"),
    )
    .build()
}

/// Renders a high-impact action modal that posts JSON to `action_url` (#136).
///
/// `typed_phrase` is the phrase to type, with the body field it is sent in
/// when the endpoint checks it too. The last argument is the submit label and
/// the message shown on success.
#[must_use]
pub fn render_confirm_modal(
    modal_id: &str,
    title: &str,
    impact_summary: &str,
    typed_phrase: Option<(&str, Option<&str>)>,
    fields: &[Html],
    action_url: &str,
    (submit_label, done): (&str, &str),
) -> Html {
    let submit_id = format!("{modal_id}-submit");
    let mut form = api_form("POST", action_url, done).children(fields.iter().cloned());

    if let Some((phrase, field)) = typed_phrase {
        let mut input = el("input")
            .class("input")
            .attr("type", "text")
            .attr("aria-label", "Confirmation phrase")
            .attr("autocomplete", "off")
            .attr("data-confirm-phrase", phrase)
            .attr("data-confirm-submit", &submit_id)
            .attr("placeholder", phrase);
        if let Some(name) = field {
            input = input.attr("name", name);
        }
        form = form
            .elem(el("p").text(&format!(
                "Type '{phrase}' below to confirm this high-impact action:"
            )))
            .elem(input);
    }

    let submit_btn = el("button")
        .id(&submit_id)
        .class("btn btn-danger")
        .attr("type", "submit")
        .bool_attr("disabled", typed_phrase.is_some())
        .text(submit_label);

    form = form.elem(
        el("div")
            .class("btn-group")
            .elem(
                el("button")
                    .class("btn")
                    .attr("type", "button")
                    .attr("data-close-modal", "true")
                    .text("Cancel"),
            )
            .elem(submit_btn),
    );

    el("div")
        .id(modal_id)
        .class("modal-backdrop")
        .attr("role", "dialog")
        .attr("aria-modal", "true")
        .attr("aria-labelledby", &format!("{modal_id}-title"))
        .bool_attr("hidden", true)
        .elem(
            el("div")
                .class("modal-dialog")
                .elem(el("h2").id(&format!("{modal_id}-title")).text(title))
                .elem(el("p").text(impact_summary))
                .elem(form),
        )
        .build()
}

/// Renders the shared step-up MFA modal triggered on `401 step_up_required` (#130, #136).
#[must_use]
pub fn render_step_up_modal(ctx: &ConsoleContext) -> Html {
    el("div")
        .id("palisade-step-up-modal")
        .class("modal-backdrop")
        .attr("role", "dialog")
        .attr("aria-modal", "true")
        .attr("aria-labelledby", "step-up-title")
        .bool_attr("hidden", true)
        .elem(
            el("div")
                .class("modal-dialog")
                .elem(
                    el("h2")
                        .id("step-up-title")
                        .text(&ctx.t("auth-step-up-title")),
                )
                .elem(el("p").text(&ctx.t("auth-step-up-desc")))
                .elem(
                    el("form")
                        .id("step-up-form")
                        .class("form-grid")
                        .attr("method", "post")
                        .elem(
                            el("p")
                                .id("step-up-error")
                                .class("form-error")
                                .attr("role", "alert")
                                .bool_attr("hidden", true),
                        )
                        .elem(
                            el("label").text(&ctx.t("auth-password")).elem(
                                el("input")
                                    .id("step-up-password")
                                    .class("input")
                                    .attr("type", "password")
                                    .attr("name", "password")
                                    .attr("autocomplete", "current-password")
                                    .bool_attr("required", true),
                            ),
                        )
                        .elem(
                            el("label").text(&ctx.t("auth-totp-code")).elem(
                                el("input")
                                    .id("step-up-totp")
                                    .class("input")
                                    .attr("type", "text")
                                    .attr("name", "totp_code")
                                    .attr("inputmode", "numeric")
                                    .attr("autocomplete", "one-time-code"),
                            ),
                        )
                        .elem(
                            el("div")
                                .class("btn-group")
                                .elem(
                                    el("button")
                                        .class("btn")
                                        .attr("type", "button")
                                        .attr("data-close-modal", "true")
                                        .text(&ctx.t("action-cancel")),
                                )
                                .elem(
                                    el("button")
                                        .class("btn btn-primary")
                                        .attr("type", "submit")
                                        .text(&ctx.t("action-confirm")),
                                ),
                        ),
                ),
        )
        .build()
}

/// Renders the dialog that collects a reason before an audited action.
fn render_reason_modal(ctx: &ConsoleContext) -> Html {
    el("div")
        .id("palisade-reason-modal")
        .class("modal-backdrop")
        .attr("role", "dialog")
        .attr("aria-modal", "true")
        .attr("aria-labelledby", "reason-modal-title")
        .bool_attr("hidden", true)
        .elem(
            el("div")
                .class("modal-dialog")
                .elem(el("h2").id("reason-modal-title").text("Confirm"))
                .elem(
                    el("p")
                        .id("reason-modal-text")
                        .bool_attr("hidden", true)
                        .text(""),
                )
                .elem(
                    el("form")
                        .id("reason-form")
                        .class("form-grid")
                        .attr("method", "post")
                        .elem(
                            el("label")
                                .id("reason-modal-label")
                                .text("Reason (recorded in the audit log)")
                                .elem(
                                    el("textarea")
                                        .id("reason-modal-input")
                                        .class("textarea")
                                        .attr("rows", "3")
                                        .attr("maxlength", "1000")
                                        .bool_attr("required", true),
                                ),
                        )
                        .elem(
                            el("div")
                                .class("btn-group")
                                .elem(
                                    el("button")
                                        .class("btn")
                                        .attr("type", "button")
                                        .attr("data-close-modal", "true")
                                        .text(&ctx.t("action-cancel")),
                                )
                                .elem(
                                    el("button")
                                        .id("reason-modal-submit")
                                        .class("btn btn-primary")
                                        .attr("type", "submit")
                                        .text(&ctx.t("action-confirm")),
                                ),
                        ),
                ),
        )
        .build()
}

fn render_conflict_modal() -> Html {
    el("div")
        .id("palisade-conflict-modal")
        .class("modal-backdrop")
        .attr("role", "dialog")
        .attr("aria-modal", "true")
        .attr("aria-labelledby", "conflict-modal-title")
        .bool_attr("hidden", true)
        .elem(
            el("div")
                .class("modal-dialog")
                .elem(
                    el("h2")
                        .id("conflict-modal-title")
                        .text("That was not done"),
                )
                .elem(el("p").id("conflict-modal-text").text(
                    "This item changed since the page was loaded, or is no longer in a state that allows this action. Reload to see the latest version.",
                ))
                .elem(
                    el("div")
                        .class("btn-group")
                        .elem(
                            el("button")
                                .class("btn")
                                .attr("type", "button")
                                .attr("data-close-modal", "true")
                                .text("Close"),
                        )
                        .elem(
                            el("button")
                                .class("btn btn-primary")
                                .attr("type", "button")
                                .attr("data-reload", "true")
                                .text("Reload Latest"),
                        ),
                ),
        )
        .build()
}

fn render_shortcuts_modal() -> Html {
    let shortcuts = [
        ("/", "Focus global search"),
        ("?", "Open keyboard shortcuts help"),
        ("g d", "Go to Dashboard"),
        ("g c", "Go to Computers"),
        ("g p", "Go to Policies"),
        ("g f", "Go to Files"),
        ("g e", "Go to Events"),
        ("g a", "Go to Approvals"),
        ("g s", "Go to Settings"),
        ("Esc", "Close active modal"),
    ];
    let mut tbody = el("tbody");
    for (key, desc) in shortcuts {
        tbody = tbody.elem(
            el("tr")
                .elem(el("td").elem(el("kbd").text(key)))
                .elem(el("td").text(desc)),
        );
    }
    el("div")
        .id("palisade-shortcuts-modal")
        .class("modal-backdrop")
        .attr("role", "dialog")
        .attr("aria-modal", "true")
        .attr("aria-labelledby", "shortcuts-modal-title")
        .bool_attr("hidden", true)
        .elem(
            el("div")
                .class("modal-dialog")
                .elem(
                    el("h2")
                        .id("shortcuts-modal-title")
                        .text("Keyboard Shortcuts"),
                )
                .elem(el("table").class("data-table").elem(tbody))
                .elem(
                    el("div").class("btn-group").elem(
                        el("button")
                            .class("btn")
                            .attr("type", "button")
                            .attr("data-close-modal", "true")
                            .text("Close"),
                    ),
                ),
        )
        .build()
}

fn render_toast_region() -> Html {
    el("div")
        .id("palisade-toast-region")
        .attr("aria-live", "polite")
        .attr("aria-atomic", "true")
        .build()
}

/// Encodes `payload` into a deterministic inline SVG QR code using
/// [`palisade_proto::pki::qr::QrCode`] (#130, #136).
pub fn render_qr_svg(payload: &str, aria_label: &str) -> Result<Html, QrError> {
    let qr = QrCode::encode_text(payload)?;
    Ok(render_svg_matrix(qr.size(), 4, aria_label, |x, y| {
        qr.module(x, y)
    }))
}
