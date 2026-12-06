//! Execution Events PQL search (default 24h, command-line redaction lock icon
//! when caller lacks `event.view_command_line`), Event Detail (decision trace,
//! ±10m context, process tree), Tamper-Evident Admin Audit log viewer, and
//! Saved Searches (#131, #132, #136, #137, #202).

use serde::{Deserialize, Serialize};

use crate::html::{Html, bidi_ltr_code, el};
use crate::shell::{
    ConsoleContext, render_app_shell, render_badge, render_can_button, render_pql_bar,
    render_redacted_lock,
};

/// Single execution event row (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEventRow {
    /// Event UUID.
    pub id: String,
    /// Formatted event timestamp.
    pub timestamp: String,
    /// Computer hostname.
    pub computer: String,
    /// Username (may be pseudonymised).
    pub user: String,
    /// Decision (`allow`, `block`, `audit_block`, `simulated_block`, `prompt`).
    pub decision: String,
    /// Enforcement mode (`enforce`, `audit`).
    pub mode: String,
    /// File name / path.
    pub file: String,
    /// SHA-256 hash.
    pub sha256: String,
    /// Authenticode publisher.
    pub publisher: String,
    /// Parent process name.
    pub parent: String,
    /// Matching rule name.
    pub rule: String,
    /// Policy revision label.
    pub policy_revision: String,
    /// Command line (rendered ONLY if caller holds `event.view_command_line`).
    pub command_line: Option<String>,
}

/// View model for the Execution Events search page (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsSearchView {
    /// Active PQL query.
    pub pql_query: String,
    /// Active time range shortcut (defaults to `"24h"`).
    pub time_range: String,
    /// Active group-by column (`"none"`, `"file"`, `"rule"`, `"computer"`).
    pub group_by: String,
    /// Event rows.
    pub rows: Vec<ExecutionEventRow>,
}

impl Default for EventsSearchView {
    fn default() -> Self {
        Self {
            pql_query: String::new(),
            time_range: "24h".to_owned(),
            group_by: "none".to_owned(),
            rows: Vec::new(),
        }
    }
}

/// Renders the Execution Events PQL search page (#137).
///
/// **Security invariant (#131, #136):** If the active caller lacks
/// `event.view_command_line`, command lines are NEVER emitted in the HTML
/// output and are replaced with a lock badge naming the missing permission.
#[must_use]
pub fn render_events_page(ctx: &ConsoleContext, view: &EventsSearchView) -> Html {
    let can_view_cmdline = ctx.can("event.view_command_line");
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&ctx.t("events-title")))
        .elem(
            el("div")
                .class("btn-group")
                .opt_child(ctx.can("audit.view").then(|| {
                    el("a")
                        .class("btn")
                        .attr("href", "/events/audit")
                        .text(&ctx.t("nav-admin-audit"))
                        .build()
                }))
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/events/saved-searches")
                        .text(&ctx.t("nav-saved-searches")),
                )
                .opt_child(render_can_button(
                    ctx,
                    "event.export",
                    "Export CSV / NDJSON",
                    "btn",
                    None,
                    false,
                )),
        );

    let toolbar = el("div").class("table-toolbar").child(render_pql_bar(
        "/events",
        &view.pql_query,
        "decision = \"block\" AND file.signed = false",
        Some(&view.time_range),
        Some(&view.group_by),
    ));

    let mut tbody = el("tbody");
    for ev in &view.rows {
        let (badge_label, badge_tone) = match ev.decision.as_str() {
            "block" => ("Blocked", "danger"),
            "audit_block" => ("Audit (Would Block)", "warn"),
            "simulated_block" => ("Simulated Block", "info"),
            "allow" => ("Allowed", "ok"),
            other => (other, "neutral"),
        };

        let cmdline_cell = if can_view_cmdline {
            match &ev.command_line {
                Some(cmd) => el("td").child(bidi_ltr_code(cmd)),
                None => el("td").text("—"),
            }
        } else {
            el("td").child(render_redacted_lock("event.view_command_line"))
        };

        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/events/{}", ev.id))
                            .text(&ev.timestamp),
                    ),
                )
                .elem(el("td").text(&ev.computer))
                .elem(el("td").text(&ev.user))
                .elem(el("td").child(render_badge(badge_label, badge_tone)))
                .elem(el("td").text(&ev.mode))
                .elem(el("td").child(bidi_ltr_code(&ev.file)))
                .elem(el("td").text(&ev.publisher))
                .elem(el("td").text(&ev.parent))
                .elem(el("td").text(&ev.rule))
                .elem(el("td").text(&ev.policy_revision))
                .elem(cmdline_cell),
        );
    }

    let table = el("div").class("card").elem(
        el("div").class("table-wrap").elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Time"))
                            .elem(el("th").text("Computer"))
                            .elem(el("th").text("User"))
                            .elem(el("th").text("Decision"))
                            .elem(el("th").text("Mode"))
                            .elem(el("th").text("File"))
                            .elem(el("th").text("Publisher"))
                            .elem(el("th").text("Parent"))
                            .elem(el("th").text("Rule"))
                            .elem(el("th").text("Policy Rev"))
                            .elem(el("th").text("Command Line")),
                    ),
                )
                .elem(tbody),
        ),
    );

    render_app_shell(
        ctx,
        &ctx.t("events-title"),
        Html::join(&[header.build(), toolbar.build(), table.build()]),
    )
}

/// Node in a process lineage tree (#137, #202).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    /// Tree depth (`0` = root ancestor).
    pub depth: usize,
    /// Process ID.
    pub pid: u32,
    /// Process executable name.
    pub name: String,
    /// Decision badge for this node.
    pub decision: String,
}

/// View model for the Event Detail page (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDetailView {
    /// Primary event record.
    pub event: ExecutionEventRow,
    /// Step-by-step policy decision trace (#2).
    pub decision_trace: Vec<String>,
    /// ±10-minute same-host context events.
    pub context_window_events: Vec<(String, String, String)>,
    /// Process lineage tree (ancestors & descendants).
    pub process_tree: Vec<ProcessTreeNode>,
    /// Earlier allow/block history for the same SHA-256 across the fleet.
    pub file_history: Vec<String>,
}

/// Renders the Event Detail page with decision trace, ±10m context, and process tree (#137).
#[must_use]
pub fn render_event_detail_page(ctx: &ConsoleContext, view: &EventDetailView) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(
                    el("h1")
                        .class("page-title")
                        .text(&format!("Event {}", view.event.id)),
                )
                .elem(el("p").class("page-subtitle").text(&format!(
                    "{} · {} · {}",
                    view.event.computer, view.event.user, view.event.timestamp
                ))),
        )
        .elem(
            el("div")
                .class("btn-group")
                .opt_child(render_can_button(
                    ctx,
                    "policy.edit_draft",
                    "Create Allow Rule",
                    "btn btn-primary",
                    None,
                    false,
                ))
                .opt_child(render_can_button(
                    ctx,
                    "blocklist.manage",
                    "Add to Blocklist",
                    "btn btn-danger",
                    None,
                    false,
                ))
                .opt_child(render_can_button(
                    ctx,
                    "file.upload_request",
                    "Request File Upload",
                    "btn",
                    None,
                    false,
                )),
        );

    let cmdline_dd = if ctx.can("event.view_command_line") {
        el("dd").child(bidi_ltr_code(
            view.event.command_line.as_deref().unwrap_or("—"),
        ))
    } else {
        el("dd").child(render_redacted_lock("event.view_command_line"))
    };

    let mut trace_ol = el("ol");
    for step in &view.decision_trace {
        trace_ol = trace_ol.elem(el("li").text(step));
    }

    let mut tree_ul = el("ul");
    for node in &view.process_tree {
        let indent = "↳ ".repeat(node.depth);
        tree_ul = tree_ul.elem(
            el("li")
                .text(&format!("{indent}{} (PID {}) ", node.name, node.pid))
                .child(render_badge(&node.decision, "info")),
        );
    }

    let mut ctx_rows = el("tbody");
    for (ts, proc_name, dec) in &view.context_window_events {
        ctx_rows = ctx_rows.elem(
            el("tr")
                .elem(el("td").text(ts))
                .elem(el("td").text(proc_name))
                .elem(el("td").child(render_badge(dec, "neutral"))),
        );
    }

    let content = Html::join(&[
        header.build(),
        el("div")
            .class("two-col")
            .elem(
                el("section")
                    .class("card")
                    .elem(
                        el("h2")
                            .class("card-title")
                            .text("Event Record & Decision Trace"),
                    )
                    .elem(
                        el("dl")
                            .elem(el("dt").text("File"))
                            .elem(el("dd").child(bidi_ltr_code(&view.event.file)))
                            .elem(el("dt").text("SHA-256"))
                            .elem(el("dd").child(bidi_ltr_code(&view.event.sha256)))
                            .elem(el("dt").text("Command Line"))
                            .elem(cmdline_dd),
                    )
                    .elem(trace_ol),
            )
            .elem(
                el("section")
                    .class("card")
                    .elem(el("h2").class("card-title").text("Process Tree"))
                    .elem(tree_ul),
            )
            .build(),
        el("section")
            .class("card")
            .elem(el("h2").class("card-title").text("±10 Minute Host Context"))
            .elem(el("table").class("data-table").elem(ctx_rows))
            .build(),
    ]);

    render_app_shell(ctx, &format!("Event {}", view.event.id), content)
}

/// Single tamper-evident admin audit entry (#132, #229).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAuditRow {
    /// Sequence / record ID.
    pub id: String,
    /// UTC/local formatted timestamp.
    pub timestamp: String,
    /// Actor username.
    pub actor: String,
    /// Source IP address.
    pub source_ip: String,
    /// Action name (e.g. `policy.published`).
    pub action: String,
    /// Target object identifier.
    pub target: String,
    /// Reason / ticket reference.
    pub reason: String,
    /// Chain hash prefix.
    pub chain_hash: String,
    /// Optional before JSON snapshot.
    pub before_json: Option<String>,
    /// Optional after JSON snapshot.
    pub after_json: Option<String>,
}

/// Saved search row (#132, #136).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSearchRow {
    /// Search name.
    pub name: String,
    /// PQL query text.
    pub pql: String,
    /// Visibility (`private` or `shared`).
    pub scope: String,
    /// Whether pinned to dashboard.
    pub pinned_to_dashboard: bool,
}

/// Renders the Tamper-Evident Admin Audit log viewer with hash-chain status
/// badge, before/after JSON diff, and Saved Searches section (#132, #137, #202).
#[must_use]
pub fn render_admin_audit_page(
    ctx: &ConsoleContext,
    pql_query: &str,
    chain_verified: bool,
    chain_summary: &str,
    entries: &[AdminAuditRow],
    saved_searches: &[SavedSearchRow],
) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(
                    el("h1")
                        .class("page-title")
                        .text(&ctx.t("events-audit-title")),
                )
                .elem(
                    el("p")
                        .class("page-subtitle")
                        .child(render_badge(
                            if chain_verified {
                                "Hash Chain Verified"
                            } else {
                                "Chain Integrity Alert"
                            },
                            if chain_verified { "ok" } else { "danger" },
                        ))
                        .text(&format!(" {chain_summary}")),
                ),
        )
        .elem(
            el("div")
                .class("btn-group")
                .opt_child(render_can_button(
                    ctx,
                    "audit.verify_chain",
                    "Verify Hash Chain",
                    "btn btn-primary",
                    None,
                    false,
                ))
                .opt_child(render_can_button(
                    ctx,
                    "audit.export",
                    "Export Signed Audit",
                    "btn",
                    None,
                    false,
                )),
        );

    let toolbar = el("div").class("table-toolbar").child(render_pql_bar(
        "/events/audit",
        pql_query,
        "action startswith \"policy.\" AND actor = \"admin@example.com\"",
        None,
        None,
    ));

    let mut tbody = el("tbody");
    for row in entries {
        let mut diff_cell = el("td");
        if let Some(before) = &row.before_json {
            diff_cell = diff_cell.elem(
                el("div")
                    .class("diff-row diff-removed")
                    .child(bidi_ltr_code(&format!("- {before}"))),
            );
        }
        if let Some(after) = &row.after_json {
            diff_cell = diff_cell.elem(
                el("div")
                    .class("diff-row diff-added")
                    .child(bidi_ltr_code(&format!("+ {after}"))),
            );
        }
        tbody = tbody.elem(
            el("tr")
                .elem(el("td").text(&row.timestamp))
                .elem(el("td").text(&row.actor))
                .elem(el("td").child(bidi_ltr_code(&row.source_ip)))
                .elem(el("td").child(render_badge(&row.action, "info")))
                .elem(el("td").text(&row.target))
                .elem(el("td").text(&row.reason))
                .elem(el("td").child(bidi_ltr_code(&row.chain_hash)))
                .elem(diff_cell),
        );
    }

    let mut saved_ul = el("ul");
    for s in saved_searches {
        saved_ul = saved_ul.elem(
            el("li")
                .elem(el("strong").text(&s.name))
                .text(" · ")
                .child(bidi_ltr_code(&s.pql))
                .text(" ")
                .child(render_badge(&s.scope, "neutral")),
        );
    }

    let content = Html::join(&[
        header.build(),
        toolbar.build(),
        el("section")
            .class("card")
            .elem(
                el("div").class("table-wrap").elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("Time"))
                                    .elem(el("th").text("Actor"))
                                    .elem(el("th").text("Source IP"))
                                    .elem(el("th").text("Action"))
                                    .elem(el("th").text("Target"))
                                    .elem(el("th").text("Reason / Ticket"))
                                    .elem(el("th").text("Chain Hash"))
                                    .elem(el("th").text("Before / After Diff")),
                            ),
                        )
                        .elem(tbody),
                ),
            )
            .build(),
        el("section")
            .class("card")
            .elem(
                el("h2")
                    .class("card-title")
                    .text(&ctx.t("events-saved-title")),
            )
            .elem(saved_ul)
            .build(),
    ]);

    render_app_shell(ctx, &ctx.t("events-audit-title"), content)
}
