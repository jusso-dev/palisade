//! Fleet Overview Dashboard (#136, #137).
//!
//! Displays enforcement coverage KPIs with explicit coverage-gap flags
//! (counting audit-mode, `Default`/unmanaged, stale, outdated-policy,
//! outdated-agent, and self-approval computers as gaps, never as covered),
//! execution activity, workflow/SLA tiles, deployment/content version %,
//! and server health summary.

use serde::{Deserialize, Serialize};

use crate::html::{Html, bidi_ltr_code, el};
use crate::i18n::format_number;
use crate::shell::{ConsoleContext, render_app_shell, render_badge};

/// Top-N ranked item for dashboard activity tables.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedCount {
    /// Label (file name, rule name, or computer hostname).
    pub label: String,
    /// Optional secondary detail (hash prefix, group name, etc.).
    pub detail: String,
    /// Block or event count.
    pub count: u64,
    /// Optional drill-down href.
    pub href: String,
}

/// Complete view model for the default system dashboard (#137).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardView {
    /// Total enrolled computers in scope.
    pub total_computers: u64,
    /// Computers that sent at least one event in the last 24 hours.
    pub online_24h: u64,
    /// Computers in enforced mode.
    pub mode_enforced: u64,
    /// Computers in audit mode (explicitly counted as a coverage gap!).
    pub mode_audit: u64,
    /// Computers with enforcement disabled.
    pub mode_disabled: u64,
    /// Workstations count.
    pub workstations: u64,
    /// Internet-facing servers count.
    pub internet_facing_servers: u64,
    /// Other servers count.
    pub other_servers: u64,
    /// Coverage gap: computers sitting in `Default` or `Unmanaged` group.
    pub gap_default_or_unmanaged: u64,
    /// Coverage gap: stale computers exceeding check-in threshold.
    pub gap_stale: u64,
    /// Coverage gap: computers running an outdated policy revision.
    pub gap_outdated_policy: u64,
    /// Coverage gap: computers running an agent below minimum supported version.
    pub gap_outdated_agent: u64,
    /// Coverage gap: computers with self-approval enabled.
    pub gap_self_approval_enabled: u64,
    /// Total real blocks in the last 24h.
    pub blocks_24h: u64,
    /// Audit-mode "would block" events in the last 24h.
    pub audit_would_block_24h: u64,
    /// New unsigned binaries observed in the last 24h.
    pub new_unsigned_24h: u64,
    /// New unsigned binaries observed specifically on servers (highlighted).
    pub new_unsigned_servers_24h: u64,
    /// Top blocked files.
    pub top_blocked_files: Vec<RankedCount>,
    /// Top blocking rules.
    pub top_blocking_rules: Vec<RankedCount>,
    /// Top computers by blocks.
    pub top_blocked_computers: Vec<RankedCount>,
    /// Pending approval requests.
    pub pending_requests: u64,
    /// Pending requests breaching SLA.
    pub sla_breached_requests: u64,
    /// Exceptions expiring within 7 days.
    pub expiring_exceptions: u64,
    /// Active maintenance windows or override codes in use.
    pub active_windows_and_overrides: u64,
    /// Policy rules due for periodic review (#133, ISM-1582).
    pub rules_due_for_review: u64,
    /// Pending policy deployments in queue.
    pub pending_deploys: u64,
    /// Active staged rollouts.
    pub active_rollouts: u64,
    /// Percentage of fleet on the latest blocklist content version (`0..=100`).
    pub latest_blocklist_fleet_pct: u8,
    /// Latest blocklist content version label (empty when none is published).
    pub latest_blocklist_version: String,
    /// Server health status (`"healthy"`, `"degraded"`, `"unhealthy"`).
    pub server_health_status: String,
    /// Server health summary note.
    pub server_health_summary: String,
    /// Essential Eight maturity summary label (e.g. `"Level 2 — 94% aligned"`).
    pub e8_maturity_summary: String,
}

impl DashboardView {
    /// Total number of computers with at least one coverage gap indicator.
    ///
    /// Per #137 acceptance criteria, computers in `audit` mode are counted as
    /// a coverage gap, never as enforced coverage.
    #[must_use]
    pub const fn total_coverage_gap_flags(&self) -> u64 {
        self.mode_audit
            .saturating_add(self.mode_disabled)
            .saturating_add(self.gap_default_or_unmanaged)
            .saturating_add(self.gap_stale)
            .saturating_add(self.gap_outdated_policy)
            .saturating_add(self.gap_outdated_agent)
            .saturating_add(self.gap_self_approval_enabled)
    }
}

/// Renders the Fleet Overview Dashboard page (#136, #137).
#[must_use]
pub fn render_dashboard_page(ctx: &ConsoleContext, view: &DashboardView) -> Html {
    let loc = &ctx.locale;
    let enforced_pct = view
        .mode_enforced
        .saturating_mul(100)
        .checked_div(view.total_computers)
        .unwrap_or(0);

    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&ctx.t("dashboard-title")))
                .elem(el("p").class("page-subtitle").text(&format!(
                    "Tenant: {} · Timezone: {}",
                    ctx.active_tenant_name, ctx.timezone
                ))),
        )
        .elem(
            el("div")
                .class("btn-group")
                .child(render_badge(&view.e8_maturity_summary, "info")),
        );

    // Coverage KPIs
    let kpis = el("section")
        .attr("aria-label", &ctx.t("dashboard-coverage-title"))
        .class("kpi-grid")
        .elem(
            el("div")
                .class("kpi-card")
                .elem(el("div").class("kpi-label").text("Total Computers"))
                .elem(
                    el("div")
                        .class("kpi-value")
                        .text(&format_number(view.total_computers, loc)),
                )
                .elem(el("div").class("kpi-meta").text(&format!(
                    "{} active (24h) · {} workstations · {} internet servers · {} other servers",
                    format_number(view.online_24h, loc),
                    view.workstations,
                    view.internet_facing_servers,
                    view.other_servers
                ))),
        )
        .elem(
            el("div")
                .class("kpi-card")
                .elem(el("div").class("kpi-label").text("Enforced Coverage"))
                .elem(
                    el("div")
                        .class("kpi-value")
                        .text(&format!("{enforced_pct}%")),
                )
                .elem(
                    el("div")
                        .class("kpi-meta")
                        .child(render_badge(
                            &format!("Enforced: {}", view.mode_enforced),
                            "ok",
                        ))
                        .text(" ")
                        .child(render_badge(
                            &format!("Audit: {}", view.mode_audit),
                            if view.mode_audit > 0 { "warn" } else { "neutral" },
                        ))
                        .text(" ")
                        .child(render_badge(
                            &format!("Disabled: {}", view.mode_disabled),
                            if view.mode_disabled > 0 { "danger" } else { "neutral" },
                        )),
                ),
        )
        .elem(
            el("div")
                .class("kpi-card")
                .elem(
                    el("div")
                        .class("kpi-label")
                        .text(&ctx.t("dashboard-coverage-gaps")),
                )
                .elem(
                    el("div")
                        .class("kpi-value")
                        .text(&format_number(view.total_coverage_gap_flags(), loc)),
                )
                .elem(el("div").class("kpi-meta").text(&format!(
                    "In the default group: {} · In audit mode: {} · Waiting for a policy update: {} · Can approve their own requests: {}",
                    view.gap_default_or_unmanaged,
                    view.mode_audit,
                    view.gap_outdated_policy,
                    view.gap_self_approval_enabled
                ))),
        )
        .elem(
            el("div")
                .class("kpi-card")
                .elem(el("div").class("kpi-label").text("Blocked (24h)"))
                .elem(
                    el("div")
                        .class("kpi-value")
                        .text(&format_number(view.blocks_24h, loc)),
                )
                .elem(
                    el("div")
                        .class("kpi-meta")
                        .text(&format!(
                            "Would be blocked in audit mode: {} · New unsigned files: {} ",
                            view.audit_would_block_24h, view.new_unsigned_24h
                        ))
                        .child(render_badge(
                            &format!("On servers: {}", view.new_unsigned_servers_24h),
                            if view.new_unsigned_servers_24h > 0 {
                                "danger"
                            } else {
                                "neutral"
                            },
                        )),
                ),
        );

    // Workflow, Deploy, and Server Health tiles
    let ops_grid = el("section")
        .class("kpi-grid")
        .elem(
            el("div")
                .class("card")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text(&ctx.t("dashboard-workflow-title")),
                )
                .elem(
                    el("ul")
                        .elem(
                            el("li")
                                .text(&format!("Pending approvals: {} ", view.pending_requests))
                                .child(render_badge(
                                    &format!("SLA breaches: {}", view.sla_breached_requests),
                                    if view.sla_breached_requests > 0 {
                                        "danger"
                                    } else {
                                        "ok"
                                    },
                                )),
                        )
                        .elem(el("li").text(&format!(
                            "Expiring exceptions (7d): {}",
                            view.expiring_exceptions
                        )))
                        .elem(el("li").text(&format!(
                            "Active maintenance / override windows: {}",
                            view.active_windows_and_overrides
                        )))
                        .elem(el("li").text(&format!(
                            "Policy rules due for review: {}",
                            view.rules_due_for_review
                        ))),
                ),
        )
        .elem(
            el("div")
                .class("card")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text(&ctx.t("dashboard-deploy-title")),
                )
                .elem(el("p").text(&format!(
                    "Pending deploys: {} · Active rollouts: {}",
                    view.pending_deploys, view.active_rollouts
                )))
                .elem(if view.latest_blocklist_version.is_empty() {
                    el("p").text("No blocklist content has been published.")
                } else {
                    el("p")
                        .text("Latest blocklist ")
                        .child(bidi_ltr_code(&view.latest_blocklist_version))
                        .text(&format!(
                            ": {}% of fleet applied",
                            view.latest_blocklist_fleet_pct
                        ))
                }),
        )
        .elem(
            el("div")
                .class("card")
                .elem(
                    el("div")
                        .class("card-header")
                        .elem(
                            el("h2")
                                .class("card-title")
                                .text(&ctx.t("dashboard-health-title")),
                        )
                        .child(render_badge(
                            &view.server_health_status,
                            if view.server_health_status == "healthy" {
                                "ok"
                            } else {
                                "warn"
                            },
                        )),
                )
                .elem(el("p").text(&view.server_health_summary))
                .opt_child(ctx.can("instance.health_view").then(|| {
                    el("a")
                        .class("btn")
                        .attr("href", "/settings#health")
                        .text("Inspect Server Health")
                        .build()
                })),
        );

    // Top-N activity cards
    let top_grid = el("section")
        .class("two-col")
        .child(render_ranked_card(
            "Top Blocked Files (24h)",
            &view.top_blocked_files,
        ))
        .child(render_ranked_card(
            "Top Blocking Rules (24h)",
            &view.top_blocking_rules,
        ))
        .child(render_ranked_card(
            "Top Computers by Blocks (24h)",
            &view.top_blocked_computers,
        ));

    let content = Html::join(&[
        header.build(),
        kpis.build(),
        ops_grid.build(),
        top_grid.build(),
    ]);
    render_app_shell(ctx, &ctx.t("dashboard-title"), content)
}

fn render_ranked_card(title: &str, items: &[RankedCount]) -> Html {
    let max_count = items.iter().map(|i| i.count).max().unwrap_or(1).max(1);
    let mut chart = el("div").class("bar-chart");
    if items.is_empty() {
        chart = chart.elem(
            el("p")
                .class("page-subtitle")
                .text("No activity recorded in period."),
        );
    } else {
        for item in items {
            let pct = (item.count.saturating_mul(100)) / max_count;
            chart = chart.elem(
                el("div")
                    .class("bar-row")
                    .elem(
                        el("a")
                            .attr("href", &item.href)
                            .attr("title", &item.detail)
                            .text(&item.label),
                    )
                    .elem(
                        el("svg")
                            .class("bar-svg")
                            .attr("viewBox", "0 0 100 8")
                            .attr("preserveAspectRatio", "none")
                            .attr("aria-hidden", "true")
                            .elem(
                                el("rect")
                                    .class("bar-svg-track")
                                    .attr("width", "100")
                                    .attr("height", "8"),
                            )
                            .elem(
                                el("rect")
                                    .class("bar-svg-fill")
                                    .attr("width", &pct.to_string())
                                    .attr("height", "8"),
                            ),
                    )
                    .elem(el("span").text(&item.count.to_string())),
            );
        }
    }
    el("div")
        .class("card")
        .elem(el("h2").class("card-title").text(title))
        .elem(chart)
        .build()
}
