//! Computers list, detail tabs (Overview, Effective Policy RSoP, Events,
//! Inventory, Check-ins, Commands, Requests, Audit), Groups hierarchy tree,
//! and Assignment Rules pages (#129, #136, #137, #239).

use serde::{Deserialize, Serialize};

use crate::html::{Html, bidi_ltr_code, el};
use crate::shell::{
    ConsoleContext, render_app_shell, render_badge, render_can_button, render_pql_bar,
};

/// Single computer row in the fleet table (#137, #239).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerRow {
    /// Device UUID.
    pub id: String,
    /// Hostname.
    pub name: String,
    /// Tenant display name.
    pub tenant: String,
    /// Assigned computer group name.
    pub group: String,
    /// Enforcement mode (`enforce`, `audit`, `disabled`).
    pub mode: String,
    /// Machine type (`workstation`, `internet_server`, `server`).
    pub machine_type: String,
    /// OS version string.
    pub os_version: String,
    /// Installed agent version.
    pub agent_version: String,
    /// Connectivity state (`online`, `polling`, `offline`, `stale`) + transport (`direct`, `overlay`, `relay`).
    pub connectivity: String,
    /// Last check-in formatted timestamp.
    pub last_checkin: String,
    /// Applied vs assigned policy revision summary.
    pub policy_sync: String,
    /// Health/warning flags (e.g. `clock_skew`, `stale`, `self_approval`).
    pub health_flags: Vec<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Last observed IP address.
    pub ip_address: String,
    /// AD domain / OU.
    pub domain_ou: String,
    /// Blocks in the last 24 hours.
    pub blocks_24h: u64,
}

/// View model for the Computers list page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputersListView {
    /// Active PQL filter query.
    pub pql_query: String,
    /// Estimated total matching rows.
    pub total_estimate: u64,
    /// Next cursor token for cursor pagination.
    pub next_cursor: Option<String>,
    /// Rows on the current page (<= 1,000 per #136).
    pub rows: Vec<ComputerRow>,
}

/// Renders the PQL-filtered, cursor-paginated Computers list with bulk actions bar (#137).
#[must_use]
pub fn render_computers_list_page(ctx: &ConsoleContext, view: &ComputersListView) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&ctx.t("computers-title")))
                .elem(el("p").class("page-subtitle").text(&format!(
                    "Showing {} of ~{} computers",
                    view.rows.len(),
                    view.total_estimate
                ))),
        )
        .elem(
            el("div")
                .class("btn-group")
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/computers/groups")
                        .text("Groups Tree"),
                )
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/computers/assignment-rules")
                        .text("Assignment Rules"),
                ),
        );

    let toolbar = el("div").class("table-toolbar").child(render_pql_bar(
        "/computers",
        &view.pql_query,
        "mode = \"enforce\" AND group = \"Workstations\"",
        None,
        None,
    ));

    // Bulk actions bar (only shown if caller holds at least one bulk mutation permission)
    let bulk_bar = ctx
        .can_any(&[
            "computer.set_mode",
            "computer.move_group",
            "computer.force_checkin",
            "computer.rescan_baseline",
            "computer.restart_agent",
            "computer.archive",
        ])
        .then(|| {
            el("div")
                .class("bulk-bar")
                .attr("role", "region")
                .attr("aria-label", &ctx.t("computers-bulk-actions"))
                .elem(el("strong").text(&ctx.t("computers-bulk-actions")))
                .elem(
                    el("div")
                        .class("btn-group")
                        .opt_child(render_can_button(
                            ctx,
                            "computer.set_mode",
                            "Set Mode",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "computer.move_group",
                            "Move Group",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "computer.force_checkin",
                            "Check-in Now",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "computer.rescan_baseline",
                            "Rescan Baseline",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "computer.restart_agent",
                            "Restart Agent",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "computer.archive",
                            "Archive",
                            "btn btn-danger",
                            None,
                            false,
                        )),
                )
                .build()
        });

    let mut tbody = el("tbody");
    for row in &view.rows {
        let mode_tone = match row.mode.as_str() {
            "enforce" => "ok",
            "audit" => "warn",
            _ => "danger",
        };
        let mut flags_cell = el("td");
        for flag in &row.health_flags {
            flags_cell = flags_cell.child(render_badge(flag, "warn")).text(" ");
        }
        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/computers/{}", row.id))
                            .text(&row.name),
                    ),
                )
                .elem(el("td").text(&row.tenant))
                .elem(el("td").text(&row.group))
                .elem(el("td").child(render_badge(&row.mode, mode_tone)))
                .elem(el("td").text(&row.machine_type))
                .elem(el("td").text(&row.os_version))
                .elem(el("td").child(bidi_ltr_code(&row.agent_version)))
                .elem(el("td").text(&format!("{} ({})", row.last_checkin, row.connectivity)))
                .elem(el("td").text(&row.policy_sync))
                .elem(flags_cell)
                .elem(el("td").child(bidi_ltr_code(&row.ip_address)))
                .elem(el("td").text(&row.domain_ou))
                .elem(el("td").text(&row.blocks_24h.to_string())),
        );
    }

    let table = el("div").class("card").elem(
        el("div").class("table-wrap").elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Computer"))
                            .elem(el("th").text("Tenant"))
                            .elem(el("th").text("Group"))
                            .elem(el("th").text("Mode"))
                            .elem(el("th").text("Type"))
                            .elem(el("th").text("OS"))
                            .elem(el("th").text("Agent"))
                            .elem(el("th").text("Last Check-in"))
                            .elem(el("th").text("Policy Sync"))
                            .elem(el("th").text("Health Flags"))
                            .elem(el("th").text("IP"))
                            .elem(el("th").text("Domain / OU"))
                            .elem(el("th").text("Blocks (24h)")),
                    ),
                )
                .elem(tbody),
        ),
    );

    let pager = view.next_cursor.as_deref().map(|cursor| {
        el("div")
            .class("btn-group")
            .elem(
                el("a")
                    .class("btn")
                    .attr(
                        "href",
                        &ctx.link_with_query("/computers", &[("cursor", cursor)]),
                    )
                    .text("Next Page"),
            )
            .build()
    });

    let mut parts = vec![header.build(), toolbar.build()];
    if let Some(b) = bulk_bar {
        parts.push(b);
    }
    parts.push(table.build());
    if let Some(p) = pager {
        parts.push(p);
    }

    render_app_shell(ctx, &ctx.t("computers-title"), Html::join(&parts))
}

/// Active tab on the Computer Detail page (#137).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputerDetailTab {
    /// Host facts, health, clock skew, mode, maintenance, override state, groups.
    #[default]
    Overview,
    /// Resultant Set of Policy (RSoP) showing the source of each rule.
    EffectivePolicy,
    /// Execution events scoped to this computer.
    Events,
    /// File instances discovered on this computer.
    Inventory,
    /// Check-in history.
    CheckIns,
    /// Queued and completed remote commands + downloadable log bundles.
    Commands,
    /// Approval requests from this computer.
    Requests,
    /// Admin audit actions targeting this computer.
    Audit,
}

impl ComputerDetailTab {
    const ALL: &'static [(Self, &'static str, &'static str)] = &[
        (Self::Overview, "overview", "Overview"),
        (
            Self::EffectivePolicy,
            "effective-policy",
            "Effective Policy (RSoP)",
        ),
        (Self::Events, "events", "Events"),
        (Self::Inventory, "inventory", "Inventory"),
        (Self::CheckIns, "check-ins", "Check-ins"),
        (Self::Commands, "commands", "Commands"),
        (Self::Requests, "requests", "Requests"),
        (Self::Audit, "audit", "Audit"),
    ];
}

/// Single effective rule entry in the computer's RSoP view (#129, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRuleEntry {
    /// Rule name.
    pub rule_name: String,
    /// Rule action (`allow`, `deny`, `audit`, `prompt`).
    pub action: String,
    /// Source policy & group/tenant that contributed this rule.
    pub source_policy: String,
    /// Evaluation precedence rank.
    pub precedence: u32,
}

/// View model for the Computer Detail page (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerDetailView {
    /// Core computer summary.
    pub computer: ComputerRow,
    /// Active tab.
    pub active_tab: ComputerDetailTab,
    /// Clock skew readout (e.g. `"+120 ms"`).
    pub clock_skew: String,
    /// Maintenance / override status summary.
    pub maintenance_state: String,
    /// Effective policy (RSoP) entries.
    pub effective_rules: Vec<EffectiveRuleEntry>,
    /// Recent check-in summaries.
    pub checkin_history: Vec<String>,
    /// Recent remote commands and statuses.
    pub commands: Vec<(String, String, String)>,
}

/// Renders the Computer Detail page with all 8 tabs (#137).
#[must_use]
pub fn render_computer_detail_page(ctx: &ConsoleContext, view: &ComputerDetailView) -> Html {
    let base = format!("/computers/{}", view.computer.id);
    let mut tabs = el("nav").class("tabs").attr("role", "tablist");
    for &(tab, slug, label) in ComputerDetailTab::ALL {
        let mut a = el("a")
            .class("tab-link")
            .attr("role", "tab")
            .attr("href", &format!("{base}?tab={slug}"))
            .text(label);
        if tab == view.active_tab {
            a = a.attr("aria-selected", "true");
        }
        tabs = tabs.elem(a);
    }

    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&view.computer.name))
                .elem(el("p").class("page-subtitle").text(&format!(
                    "{} · {} · {}",
                    view.computer.os_version, view.computer.group, view.computer.connectivity
                ))),
        )
        .elem(
            el("div")
                .class("btn-group")
                .opt_child(render_can_button(
                    ctx,
                    "computer.force_checkin",
                    "Check-in Now",
                    "btn btn-primary",
                    None,
                    false,
                ))
                .opt_child(render_can_button(
                    ctx,
                    "computer.retrieve_logs",
                    "Retrieve Diagnostics",
                    "btn",
                    None,
                    false,
                ))
                .opt_child(render_can_button(
                    ctx,
                    "computer.set_mode",
                    "Change Mode",
                    "btn",
                    None,
                    false,
                )),
        );

    let tab_body = match view.active_tab {
        ComputerDetailTab::Overview => el("section")
            .class("card")
            .elem(el("h2").class("card-title").text("Device Facts & State"))
            .elem(
                el("dl")
                    .elem(el("dt").text("Device ID"))
                    .elem(el("dd").child(bidi_ltr_code(&view.computer.id)))
                    .elem(el("dt").text("Clock Skew"))
                    .elem(el("dd").text(&view.clock_skew))
                    .elem(el("dt").text("Maintenance & Override"))
                    .elem(el("dd").text(&view.maintenance_state))
                    .elem(el("dt").text("Policy Sync"))
                    .elem(el("dd").text(&view.computer.policy_sync)),
            )
            .build(),
        ComputerDetailTab::EffectivePolicy => {
            let mut tbody = el("tbody");
            for r in &view.effective_rules {
                tbody = tbody.elem(
                    el("tr")
                        .elem(el("td").text(&r.precedence.to_string()))
                        .elem(el("td").text(&r.rule_name))
                        .elem(el("td").child(render_badge(&r.action, "info")))
                        .elem(el("td").text(&r.source_policy)),
                );
            }
            el("section")
                .class("card")
                .elem(el("h2").class("card-title").text("Effective Policy (RSoP)"))
                .elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("Rank"))
                                    .elem(el("th").text("Rule"))
                                    .elem(el("th").text("Action"))
                                    .elem(el("th").text("Inherited / Direct Source")),
                            ),
                        )
                        .elem(tbody),
                )
                .build()
        }
        ComputerDetailTab::CheckIns => {
            let mut ul = el("ul");
            for entry in &view.checkin_history {
                ul = ul.elem(el("li").text(entry));
            }
            el("section")
                .class("card")
                .elem(el("h2").class("card-title").text("Check-in History"))
                .elem(ul)
                .build()
        }
        ComputerDetailTab::Commands => {
            let mut tbody = el("tbody");
            for (cmd, status, output) in &view.commands {
                tbody = tbody.elem(
                    el("tr")
                        .elem(el("td").text(cmd))
                        .elem(el("td").child(render_badge(status, "info")))
                        .elem(el("td").child(bidi_ltr_code(output))),
                );
            }
            el("section")
                .class("card")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text("Remote Commands & Log Bundles"),
                )
                .elem(el("table").class("data-table").elem(tbody))
                .build()
        }
        ComputerDetailTab::Events
        | ComputerDetailTab::Inventory
        | ComputerDetailTab::Requests
        | ComputerDetailTab::Audit => el("section")
            .class("card")
            .elem(
                el("h2")
                    .class("card-title")
                    .text(&format!("{:?} — {}", view.active_tab, view.computer.name)),
            )
            .elem(el("p").text("Scoped records filtered to this device ID."))
            .build(),
    };

    render_app_shell(
        ctx,
        &view.computer.name,
        Html::join(&[header.build(), tabs.build(), tab_body]),
    )
}

/// Computer group hierarchy tree node (#129, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTreeNode {
    /// Group ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Tree indentation depth.
    pub depth: usize,
    /// Member computer count.
    pub member_count: u64,
    /// Assigned policy name.
    pub assigned_policy: String,
}

/// Dynamic assignment rule row (#129, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentRuleRow {
    /// Evaluation priority order.
    pub priority: u32,
    /// Rule name.
    pub name: String,
    /// Condition expression (e.g. `ou contains "Finance" AND os_type = "workstation"`).
    pub condition: String,
    /// Target group name.
    pub target_group: String,
    /// Preview count of computers that would move.
    pub preview_move_count: u64,
}

/// Renders the Computer Groups hierarchy and Assignment Rules page (#129, #137).
#[must_use]
pub fn render_groups_and_assignment_page(
    ctx: &ConsoleContext,
    groups: &[GroupTreeNode],
    assignment_rules: &[AssignmentRuleRow],
) -> Html {
    let mut g_rows = el("tbody");
    for g in groups {
        let indent = "— ".repeat(g.depth);
        g_rows = g_rows.elem(
            el("tr")
                .elem(el("td").text(&format!("{indent}{}", g.name)))
                .elem(el("td").text(&g.member_count.to_string()))
                .elem(el("td").text(&g.assigned_policy)),
        );
    }

    let mut r_rows = el("tbody");
    for r in assignment_rules {
        r_rows = r_rows.elem(
            el("tr")
                .elem(el("td").text(&r.priority.to_string()))
                .elem(el("td").text(&r.name))
                .elem(el("td").child(bidi_ltr_code(&r.condition)))
                .elem(el("td").text(&r.target_group))
                .elem(el("td").child(render_badge(
                    &format!("{} would move", r.preview_move_count),
                    "info",
                ))),
        );
    }

    let content = el("div")
        .class("two-col")
        .elem(
            el("section")
                .class("card")
                .elem(
                    el("div")
                        .class("card-header")
                        .elem(
                            el("h1")
                                .class("card-title")
                                .text(&ctx.t("computers-groups-title")),
                        )
                        .opt_child(render_can_button(
                            ctx,
                            "group.create",
                            "New Group",
                            "btn btn-primary",
                            None,
                            false,
                        )),
                )
                .elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("Group Hierarchy"))
                                    .elem(el("th").text("Members"))
                                    .elem(el("th").text("Assigned Policy")),
                            ),
                        )
                        .elem(g_rows),
                ),
        )
        .elem(
            el("section")
                .class("card")
                .elem(
                    el("div")
                        .class("card-header")
                        .elem(
                            el("h2")
                                .class("card-title")
                                .text(&ctx.t("computers-assignment-title")),
                        )
                        .opt_child(render_can_button(
                            ctx,
                            "assignment_rule.manage",
                            "Add Rule",
                            "btn btn-primary",
                            None,
                            false,
                        )),
                )
                .elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("#"))
                                    .elem(el("th").text("Rule"))
                                    .elem(el("th").text("Condition"))
                                    .elem(el("th").text("Target Group"))
                                    .elem(el("th").text("Move Preview")),
                            ),
                        )
                        .elem(r_rows),
                ),
        )
        .build();

    render_app_shell(ctx, &ctx.t("computers-groups-title"), content)
}
