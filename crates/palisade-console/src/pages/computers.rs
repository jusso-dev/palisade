//! Computers list, detail tabs (Overview, Effective Policy RSoP, Events,
//! Inventory, Check-ins, Commands, Requests, Audit), Groups hierarchy tree,
//! and Assignment Rules pages (#129, #136, #137, #239).

use serde::{Deserialize, Serialize};

use crate::html::{Element, Html, bidi_ltr_code, el};
use crate::shell::{
    ApiAction, ConsoleContext, api_form, form_field, form_select, render_api_button,
    render_api_button_to, render_app_shell, render_badge, render_empty_row, render_pql_bar,
    render_query_error,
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
    /// Why the filter was not applied, if it was refused.
    pub query_error: Option<String>,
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
                )
                .opt_child(ctx.can("group.manage_enrolment_key").then(|| {
                    el("a")
                        .class("btn btn-primary")
                        .attr("href", "/computers/enrolment")
                        .text("Enrol computers")
                        .build()
                })),
        );

    let toolbar = el("div").class("table-toolbar").child(render_pql_bar(
        "/computers",
        &view.pql_query,
        "mode = \"enforce\" AND group = \"Workstations\"",
        None,
        None,
    ));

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
                    el("td").class("nowrap").elem(
                        el("a")
                            .attr("href", &format!("/computers/{}", row.id))
                            .text(&row.name),
                    ),
                )
                .elem(el("td").text(&row.tenant))
                .elem(el("td").text(&row.group))
                .elem(el("td").child(render_badge(&row.mode, mode_tone)))
                .elem(el("td").text(&row.machine_type))
                .elem(el("td").class("os-cell").text(&row.os_version))
                .elem(el("td").child(bidi_ltr_code(&row.agent_version)))
                .elem(
                    el("td")
                        .elem(el("span").class("nowrap").text(&row.last_checkin))
                        .text(&format!(" ({})", row.connectivity)),
                )
                .elem(el("td").text(&row.policy_sync))
                .elem(flags_cell)
                .elem(el("td").child(bidi_ltr_code(&row.ip_address)))
                .elem(el("td").text(&row.domain_ou))
                .elem(el("td").text(&row.blocks_24h.to_string())),
        );
    }

    if view.rows.is_empty() {
        tbody = tbody.child(render_empty_row(13, "No computers match."));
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
                            .elem(el("th").text("Last Activity"))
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

    let mut parts = vec![
        header.build(),
        toolbar.build(),
        render_query_error(view.query_error.as_deref()),
    ];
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

/// What an enrolled computer last reported, and what can be done to it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFacts {
    /// When it enrolled.
    pub enrolled_at: String,
    /// Health as the agent reported it.
    pub health: String,
    /// Why the agent is degraded.
    pub health_reasons: Vec<String>,
    /// The policy version it runs, and the one it should run.
    pub policy_versions: String,
    /// How it came to be in its group.
    pub placement: String,
    /// Whether it is in quarantine.
    pub quarantined: bool,
    /// Groups it can move to: `(ID, name)`.
    pub groups: Vec<(String, String)>,
    /// The group it is in.
    pub group_id: String,
}

/// View model for the Computer Detail page (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerDetailView {
    /// Set for an enrolled computer.
    pub device: Option<DeviceFacts>,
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
    /// Rows for the Events, Inventory, Requests and Audit tabs:
    /// `(when, what, result, link)`; an empty link renders plain text.
    pub records: Vec<(String, String, String, String)>,
}

/// Makes the token without which an enrolled agent cannot be stopped.
fn unlock_section(id: &str) -> Html {
    let operation = |label: &str, value: &str| {
        el("label")
            .class("check")
            .elem(
                el("input")
                    .attr("type", "checkbox")
                    .attr("name", "operations")
                    .attr("data-type", "list")
                    .attr("value", value)
                    .bool_attr("checked", true),
            )
            .text(&format!(" {label}"))
    };
    el("section")
        .class("card")
        .elem(
            el("h2")
                .class("card-title")
                .text("Upgrade or remove the agent"),
        )
        .elem(el("p").text(
            "The agent cannot be stopped, upgraded or removed without a token from this page. A \
             token works once, on this computer only, and expires after 4 hours.",
        ))
        .elem(
            api_form(
                "POST",
                &format!("/api/v1/computers/{id}/unlock-token"),
                "Token created",
            )
            .attr("data-api-result", "unlock-token")
            .attr("data-api-result-field", "token")
            .elem(
                el("fieldset")
                    .elem(el("legend").text("Allow"))
                    .elem(operation("Upgrade or repair", "stop"))
                    .elem(operation("Remove", "uninstall")),
            )
            .elem(
                el("label").text("Reason").elem(
                    el("input")
                        .class("input")
                        .attr("name", "reason")
                        .attr("maxlength", "128")
                        .bool_attr("required", true),
                ),
            )
            .elem(
                el("button")
                    .class("btn")
                    .attr("type", "submit")
                    .text("Create token"),
            ),
        )
        .elem(
            el("p")
                .bool_attr("hidden", true)
                .text("Token: ")
                .elem(el("code").id("unlock-token").attr("dir", "ltr")),
        )
        .elem(el("p").text("Then run one of these as an administrator on the computer:"))
        .elem(el("pre").elem(el("code").attr("dir", "ltr").text(
            "msiexec /i Palisade-x64.msi /qn UNLOCK_TOKEN=<token>\n\
             msiexec /x Palisade-x64.msi /qn UNLOCK_TOKEN=<token>",
        )))
        .build()
}

fn device_section(ctx: &ConsoleContext, id: &str, d: &DeviceFacts) -> Html {
    let api = |action: &str| format!("/api/v1/computers/{id}/{action}");
    let (checkin, quarantine, retire) = (api("check-in"), api("quarantine"), api("retire"));
    let (label, body, done) = if d.quarantined {
        (
            "Release from quarantine",
            "{\"quarantined\":false}",
            "Computer released",
        )
    } else {
        (
            "Quarantine",
            "{\"quarantined\":true}",
            "Computer quarantined",
        )
    };
    let actions = el("div")
        .class("btn-group")
        .opt_child(render_api_button(
            ctx,
            "computer.force_checkin",
            &ApiAction {
                label: "Check in now",
                class: "btn",
                method: "POST",
                path: &checkin,
                body: "",
                reason_field: None,
                done: "Check-in requested",
            },
        ))
        .opt_child(render_api_button(
            ctx,
            "computer.set_mode",
            &ApiAction {
                label,
                class: if d.quarantined {
                    "btn"
                } else {
                    "btn btn-danger"
                },
                method: "POST",
                path: &quarantine,
                body,
                reason_field: Some("reason"),
                done,
            },
        ))
        .opt_child(render_api_button_to(
            ctx,
            "computer.archive",
            &ApiAction {
                label: "Retire",
                class: "btn btn-danger",
                method: "POST",
                path: &retire,
                body: "",
                reason_field: Some("reason"),
                done: "Computer retired",
            },
            "/computers",
        ));
    let groups: Vec<(&str, &str)> = d
        .groups
        .iter()
        .map(|(id, name)| (id.as_str(), name.as_str()))
        .collect();
    let move_form = ctx.can("computer.move_group").then(|| {
        api_form("POST", "/api/v1/computers/move", "Computer moved")
            .attr("data-api-body", &format!("{{\"computer_ids\":[\"{id}\"]}}"))
            .child(form_select(
                "Move to group",
                "group_id",
                &groups,
                &d.group_id,
            ))
            .elem(
                el("button")
                    .class("btn")
                    .attr("type", "submit")
                    .text("Move"),
            )
            .build()
    });
    let mut facts = el("dl")
        .elem(el("dt").text("Health"))
        .elem(el("dd").text(&d.health));
    if !d.health_reasons.is_empty() {
        let mut reasons = el("ul");
        for reason in &d.health_reasons {
            reasons = reasons.elem(el("li").text(reason));
        }
        facts = facts
            .elem(el("dt").text("Reported problems"))
            .elem(el("dd").elem(reasons));
    }
    el("section")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(el("h2").class("card-title").text("Agent"))
                .elem(actions),
        )
        .elem(
            facts
                .elem(el("dt").text("Policy version"))
                .elem(el("dd").text(&d.policy_versions))
                .elem(el("dt").text("Enrolled"))
                .elem(el("dd").text(&d.enrolled_at))
                .elem(el("dt").text("In this group because of"))
                .elem(el("dd").text(&d.placement)),
        )
        .opt_child(move_form)
        .build()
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

    let header = el("div").class("page-header").elem(
        el("div")
            .elem(el("h1").class("page-title").text(&view.computer.name))
            .elem(el("p").class("page-subtitle").text(&format!(
                "{} · {} · {}",
                view.computer.os_version, view.computer.group, view.computer.connectivity
            ))),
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
                    .elem(el("dd").text(&view.computer.policy_sync))
                    .elem(el("dt").text("Mode"))
                    .elem(el("dd").text(&view.computer.mode))
                    .elem(el("dt").text("Agent Version"))
                    .elem(el("dd").child(bidi_ltr_code(&view.computer.agent_version)))
                    .elem(el("dt").text("IP Address"))
                    .elem(el("dd").child(bidi_ltr_code(&view.computer.ip_address)))
                    .elem(el("dt").text("Domain / OU"))
                    .elem(el("dd").text(&view.computer.domain_ou))
                    .elem(el("dt").text("Last Activity"))
                    .elem(el("dd").text(&view.computer.last_checkin))
                    .elem(el("dt").text("Tags"))
                    .elem(el("dd").text(&view.computer.tags.join(", "))),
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
            if view.effective_rules.is_empty() {
                tbody = tbody.child(render_empty_row(4, "No policy applies to this computer."));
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
            if view.checkin_history.is_empty() {
                ul = ul.elem(
                    el("li").text("The server does not keep check-in history for this computer."),
                );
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
            if view.commands.is_empty() {
                tbody = tbody.child(render_empty_row(3, "No remote commands have been sent."));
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
        | ComputerDetailTab::Audit => {
            let title = ComputerDetailTab::ALL
                .iter()
                .find(|(tab, _, _)| *tab == view.active_tab)
                .map_or("", |(_, _, label)| *label);
            let mut tbody = el("tbody");
            for (when, what, result, link) in &view.records {
                let what_cell = if link.is_empty() {
                    el("td").text(what)
                } else {
                    el("td").elem(el("a").attr("href", link).text(what))
                };
                tbody = tbody.elem(
                    el("tr")
                        .elem(el("td").text(when))
                        .elem(what_cell)
                        .elem(el("td").text(result)),
                );
            }
            if view.records.is_empty() {
                tbody = tbody.child(render_empty_row(3, "Nothing recorded for this computer."));
            }
            el("section")
                .class("card")
                .elem(el("h2").class("card-title").text(title))
                .elem(
                    el("div").class("table-wrap").elem(
                        el("table")
                            .class("data-table")
                            .elem(
                                el("thead").elem(
                                    el("tr")
                                        .elem(el("th").text("Time"))
                                        .elem(el("th").text("Record"))
                                        .elem(el("th").text("Result")),
                                ),
                            )
                            .elem(tbody),
                    ),
                )
                .build()
        }
    };

    let mut parts = vec![header.build(), tabs.build()];
    if view.active_tab == ComputerDetailTab::Overview {
        parts.extend(
            view.device
                .as_ref()
                .map(|d| device_section(ctx, &view.computer.id, d)),
        );
        if view.device.is_some() && ctx.can("computer.uninstall_token") {
            parts.push(unlock_section(&view.computer.id));
        }
    }
    parts.push(tab_body);
    render_app_shell(ctx, &view.computer.name, Html::join(&parts))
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
    /// Enforcement mode.
    pub mode: String,
    /// Member computer count.
    pub member_count: u64,
    /// Assigned policy name.
    pub assigned_policy: String,
}

/// Dynamic assignment rule row (#129, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentRuleRow {
    /// Evaluation priority order (`None` for the catch-all, which runs last).
    pub priority: Option<u32>,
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
                .elem(
                    el("td").text(&indent).elem(
                        el("a")
                            .attr("href", &format!("/computers/groups/{}", g.id))
                            .text(&g.name),
                    ),
                )
                .elem(el("td").text(&g.mode))
                .elem(el("td").text(&g.member_count.to_string()))
                .elem(el("td").text(&g.assigned_policy)),
        );
    }

    let mut r_rows = el("tbody");
    for r in assignment_rules {
        r_rows = r_rows.elem(
            el("tr")
                .elem(
                    el("td").text(
                        &r.priority
                            .map_or_else(|| "Last".to_owned(), |p| p.to_string()),
                    ),
                )
                .elem(el("td").text(&r.name))
                .elem(el("td").child(bidi_ltr_code(&r.condition)))
                .elem(el("td").text(&r.target_group))
                .elem(el("td").child(render_badge(
                    &format!("{} would move", r.preview_move_count),
                    "info",
                ))),
        );
    }

    if assignment_rules.is_empty() {
        r_rows = r_rows.child(render_empty_row(5, "No assignment rules."));
    }

    let header = el("div").class("page-header").elem(
        el("h1")
            .class("page-title")
            .text(&ctx.t("computers-groups-title")),
    );
    let content = el("div")
        .class("two-col")
        .elem(
            el("section")
                .class("card")
                .elem(
                    el("div")
                        .class("card-header")
                        .elem(el("h2").class("card-title").text(&ctx.t("nav-groups"))),
                )
                .elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("Group Hierarchy"))
                                    .elem(el("th").text("Mode"))
                                    .elem(el("th").text("Members"))
                                    .elem(el("th").text("Assigned Policy")),
                            ),
                        )
                        .elem(g_rows),
                )
                .opt_child(ctx.can("group.create").then(|| {
                    api_form("POST", "/api/v1/groups", "Group created")
                        .elem(el("h3").class("card-title").text("New group"))
                        .child(form_field("Name", "name", "", true))
                        .child(form_field("Description", "description", "", false))
                        .child(form_select(
                            "Mode",
                            "mode",
                            &[
                                ("audit", "Audit"),
                                ("enforce", "Enforce"),
                                ("pass_through", "Pass-through"),
                            ],
                            "audit",
                        ))
                        .elem(
                            el("button")
                                .class("btn btn-primary")
                                .attr("type", "submit")
                                .text("Create group"),
                        )
                        .build()
                })),
        )
        .elem(
            el("section")
                .class("card")
                .elem(
                    el("div").class("card-header").elem(
                        el("h2")
                            .class("card-title")
                            .text(&ctx.t("computers-assignment-title")),
                    ),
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

    render_app_shell(
        ctx,
        &ctx.t("computers-groups-title"),
        Html::join(&[header.build(), content]),
    )
}

/// A policy as one group's page shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPolicyRow {
    /// Policy ID.
    pub id: String,
    /// Policy name.
    pub name: String,
    /// Assigned to this group itself.
    pub assigned: bool,
    /// The group it comes from, if that is an ancestor.
    pub inherited_from: Option<String>,
    /// The revision the group's computers were given.
    pub given: Option<i64>,
    /// The newest published revision.
    pub published: Option<i64>,
    /// A revision that some of the computers have, with their share.
    pub canary: Option<(i64, u8)>,
}

/// View model for one group's page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDetailView {
    /// Group ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// The group's own mode: `audit`, `enforce` or `pass_through`.
    pub mode: String,
    /// The mode its computers get, which an ancestor can make stricter.
    pub effective_mode: String,
    /// Computers in it.
    pub member_count: u64,
    /// Computers in it that run the policy they should.
    pub current_count: u64,
    /// A built-in group cannot be deleted.
    pub built_in: bool,
    /// Why it enforces without a readiness report.
    pub readiness_override: Option<String>,
    /// Every policy of the tenant, and inherited ones.
    pub policies: Vec<GroupPolicyRow>,
}

fn group_policy_table(view: &GroupDetailView) -> Element {
    let mut rows = el("tbody");
    let mut any = false;
    for p in view
        .policies
        .iter()
        .filter(|p| p.assigned || p.inherited_from.is_some())
    {
        any = true;
        let revision = |r: Option<i64>| r.map_or_else(|| "None".to_owned(), |n| format!("r{n}"));
        let state = match (p.given, p.published, p.canary) {
            (_, None, _) => render_badge("Not published", "warn"),
            (_, _, Some((n, percent))) => {
                render_badge(&format!("r{n} on {percent}% of computers"), "info")
            }
            (Some(g), Some(n), None) if g >= n => render_badge("Up to date", "ok"),
            _ => render_badge("Waiting to be deployed", "warn"),
        };
        rows = rows.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/policies/{}", p.id))
                            .text(&p.name),
                    ),
                )
                .elem(el("td").text(p.inherited_from.as_deref().unwrap_or("This group")))
                .elem(el("td").text(&revision(p.given)))
                .elem(el("td").text(&revision(p.published)))
                .elem(el("td").child(state)),
        );
    }
    if !any {
        rows = rows.child(render_empty_row(
            5,
            "No policy is assigned, so computers in this group only report what runs.",
        ));
    }
    let mut head = el("tr");
    for title in [
        "Policy",
        "Assigned to",
        "On computers",
        "Published",
        "State",
    ] {
        head = head.elem(el("th").text(title));
    }
    el("div").class("table-wrap").elem(
        el("table")
            .class("data-table")
            .elem(el("thead").elem(head))
            .elem(rows),
    )
}

/// Renders one group: what its computers run, and the form that changes it.
#[must_use]
pub fn render_group_detail_page(ctx: &ConsoleContext, view: &GroupDetailView) -> Html {
    let path = format!("/api/v1/groups/{}", view.id);
    let effective = if view.effective_mode == view.mode {
        view.mode.replace('_', " ")
    } else {
        format!(
            "{} (inherited; set to {} here)",
            view.effective_mode.replace('_', " "),
            view.mode.replace('_', " ")
        )
    };
    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&view.name))
                .elem(el("p").class("page-subtitle").text(&view.description)),
        )
        .elem(
            el("div")
                .class("btn-group")
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", &format!("/computers?q=group+%3D+%22{}%22", view.id))
                        .text("Show computers"),
                )
                .opt_child(ctx.can("group.manage_enrolment_key").then(|| {
                    el("a")
                        .class("btn")
                        .attr("href", &format!("/computers/enrolment?group={}", view.id))
                        .text("Enrol computers")
                        .build()
                }))
                .opt_child(
                    (!view.built_in)
                        .then(|| {
                            render_api_button_to(
                                ctx,
                                "group.delete",
                                &ApiAction {
                                    label: "Delete group",
                                    class: "btn btn-danger",
                                    method: "DELETE",
                                    path: &path,
                                    body: "",
                                    reason_field: None,
                                    done: "Group deleted",
                                },
                                "/computers/groups",
                            )
                        })
                        .flatten(),
                ),
        );
    let mut facts = el("dl")
        .elem(el("dt").text("Mode"))
        .elem(el("dd").text(&effective))
        .elem(el("dt").text("Computers"))
        .elem(el("dd").text(&format!(
            "{} ({} run the policy they should)",
            view.member_count, view.current_count
        )));
    if let Some(reason) = &view.readiness_override {
        facts = facts
            .elem(el("dt").text("Enforcing without a readiness report"))
            .elem(el("dd").text(reason));
    }
    let policies = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Policy on its computers"))
        .elem(facts)
        .elem(group_policy_table(view));

    let settings = ctx.can("group.update").then(|| {
        let mut modes = vec![
            ("audit", "Audit: report, block nothing"),
            ("enforce", "Enforce: block what no rule allows"),
            ("pass_through", "Pass-through: do not evaluate"),
        ];
        if view.mode != "enforce" && !ctx.can("policy.set_mode_enforce") {
            modes.retain(|(mode, _)| *mode != "enforce");
        }
        let mut form = api_form("PATCH", &path, "Group saved")
            .child(form_select("Mode", "mode", &modes, &view.mode))
            .child(form_field(
                "Reason, to enforce without a readiness report",
                "readiness_override_reason",
                "",
                false,
            ));
        if ctx.can("group.assign_policy") {
            let mut list = el("fieldset").elem(el("legend").text("Assigned policies"));
            for p in view.policies.iter().filter(|p| p.inherited_from.is_none()) {
                list = list.elem(
                    el("label")
                        .class("check")
                        .elem(
                            el("input")
                                .attr("type", "checkbox")
                                .attr("name", "assigned_policy_ids")
                                .attr("data-type", "list")
                                .attr("value", &p.id)
                                .bool_attr("checked", p.assigned),
                        )
                        .text(&format!(" {}", p.name)),
                );
            }
            if view.policies.is_empty() {
                list = list.elem(el("p").text("There are no policies yet."));
            }
            form = form.elem(list);
        }
        el("section")
            .class("card")
            .elem(el("h2").class("card-title").text("Change"))
            .elem(
                form.elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Save"),
                ),
            )
            .build()
    });
    let mut parts = vec![header.build(), policies.build()];
    parts.extend(settings);
    render_app_shell(ctx, &view.name, Html::join(&parts))
}

/// An enrolment code in the list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolmentCodeRow {
    /// Identifies the code without revealing it.
    pub hash: String,
    /// The group's name.
    pub group: String,
    /// `active`, `expired`, `used_up` or `revoked`.
    pub status: String,
    /// `3 of 10`, or `3` without a limit.
    pub uses: String,
    /// When it expires.
    pub expires_at: String,
}

/// View model for the enrolment page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolmentView {
    /// Why computers cannot enrol, if they cannot.
    pub unavailable: Option<String>,
    /// Address of this server, as the browser reached it.
    pub server_url: String,
    /// The root CA pin that agents check.
    pub ca_pin: String,
    /// Groups to enrol into: `(ID, name)`.
    pub groups: Vec<(String, String)>,
    /// The group chosen in the form.
    pub selected_group: String,
    /// The codes that exist.
    pub codes: Vec<EnrolmentCodeRow>,
}

/// Renders the page that makes enrolment codes and says how to use them.
#[must_use]
pub fn render_enrolment_page(ctx: &ConsoleContext, view: &EnrolmentView) -> Html {
    let title = ctx.t("nav-enrolment");
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&title));
    if let Some(why) = &view.unavailable {
        let note = el("section").class("card").elem(el("p").text(why)).build();
        return render_app_shell(ctx, &title, Html::join(&[header.build(), note]));
    }
    let groups: Vec<(&str, &str)> = view
        .groups
        .iter()
        .map(|(id, name)| (id.as_str(), name.as_str()))
        .collect();
    let number = |label: &str, name: &str, value: &str| {
        el("label").text(label).elem(
            el("input")
                .class("input")
                .attr("type", "number")
                .attr("min", "1")
                .attr("name", name)
                .attr("data-type", "int")
                .attr("value", value),
        )
    };
    let create = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("New enrolment code"))
        .elem(el("p").text(
            "A code lets computers join one group. It is shown once. Treat it like a password.",
        ))
        .elem(
            api_form("POST", "/api/v1/enrolment-codes", "Code created")
                .attr("data-api-result", "enrolment-code")
                .attr("data-api-result-field", "code")
                .child(form_select(
                    "Group",
                    "group_id",
                    &groups,
                    &view.selected_group,
                ))
                .elem(number("Valid for (hours)", "expires_in_hours", "24"))
                .elem(number("Computers that may use it", "max_uses", "1"))
                .elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Create code"),
                ),
        )
        .elem(
            el("p")
                .bool_attr("hidden", true)
                .text("Code: ")
                .elem(el("code").id("enrolment-code").attr("dir", "ltr")),
        );
    let command = format!(
        "msiexec /i Palisade-x64.msi /qn SERVER_URL={} CA_PIN={} ENROLL_TOKEN=<code>",
        view.server_url, view.ca_pin
    );
    let install = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Install the agent"))
        .elem(el("p").text(
            "Run this as an administrator on the computer, with the code in place of <code>. The \
             pin makes the agent refuse any other server.",
        ))
        .elem(el("pre").elem(el("code").attr("dir", "ltr").text(&command)));

    let mut rows = el("tbody");
    for c in &view.codes {
        let tone = if c.status == "active" {
            "ok"
        } else {
            "neutral"
        };
        rows = rows.elem(
            el("tr")
                .elem(el("td").text(&c.group))
                .elem(el("td").child(render_badge(&c.status.replace('_', " "), tone)))
                .elem(el("td").text(&c.uses))
                .elem(el("td").class("nowrap").text(&c.expires_at))
                .elem(
                    el("td").opt_child(
                        (c.status == "active")
                            .then(|| {
                                render_api_button(
                                    ctx,
                                    "group.manage_enrolment_key",
                                    &ApiAction {
                                        label: "Revoke",
                                        class: "btn btn-danger",
                                        method: "DELETE",
                                        path: &format!("/api/v1/enrolment-codes/{}", c.hash),
                                        body: "",
                                        reason_field: None,
                                        done: "Code revoked",
                                    },
                                )
                            })
                            .flatten(),
                    ),
                ),
        );
    }
    if view.codes.is_empty() {
        rows = rows.child(render_empty_row(5, "No codes have been made."));
    }
    let mut head = el("tr");
    for title in ["Group", "Status", "Used", "Expires", "Action"] {
        head = head.elem(el("th").text(title));
    }
    let codes = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Codes"))
        .elem(
            el("div").class("table-wrap").elem(
                el("table")
                    .class("data-table")
                    .elem(el("thead").elem(head))
                    .elem(rows),
            ),
        );
    render_app_shell(
        ctx,
        &title,
        Html::join(&[
            header.build(),
            create.build(),
            install.build(),
            codes.build(),
        ]),
    )
}
