//! Execution Events PQL search (default 24h, command-line redaction lock icon
//! when caller lacks `event.view_command_line`), Event Detail (decision trace,
//! ±10m context, process tree), Tamper-Evident Admin Audit log viewer, and
//! Saved Searches (#131, #132, #136, #137, #202).

use serde::{Deserialize, Serialize};

use crate::html::{Element, Html, bidi_ltr_code, el, url_encode};
use crate::i18n::format_timestamp;
use crate::shell::{
    ApiAction, ConsoleContext, api_form, form_field, render_api_button, render_app_shell,
    render_badge, render_empty_row, render_pql_bar, render_query_error, render_redacted_lock,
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
    /// Why the query was not applied, if it was refused.
    pub query_error: Option<String>,
    /// Grouped counts `(field, buckets)` for a grouped or `| stats` query.
    pub stats: Option<(String, Vec<(String, u64)>)>,
}

impl Default for EventsSearchView {
    fn default() -> Self {
        Self {
            pql_query: String::new(),
            time_range: "24h".to_owned(),
            group_by: "none".to_owned(),
            rows: Vec::new(),
            query_error: None,
            stats: None,
        }
    }
}

/// A path in a table: the file's name, with the whole path as the tooltip.
fn file_cell(path: &str) -> Element {
    match path.rsplit(['\\', '/']).next() {
        Some(name) if !name.is_empty() && name != path => {
            el("td").elem(el("span").attr("title", path).child(bidi_ltr_code(name)))
        }
        _ if path == "—" => el("td").text(path),
        _ => el("td").child(bidi_ltr_code(path)),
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
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&ctx.t("events-title")))
                .opt_child(view.pql_query.is_empty().then(|| {
                    el("p")
                        .class("page-subtitle")
                        .text("When programs ended is left out. Filter on ")
                        .child(bidi_ltr_code("event_type = \"process.exited\""))
                        .text(" to see it.")
                        .build()
                })),
        )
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
                .opt_child(ctx.can("event.export").then(|| {
                    el("a")
                        .class("btn")
                        .attr(
                            "href",
                            &ctx.link_with_query("/events/export", &[("format", "csv")]),
                        )
                        .text("Export CSV")
                        .build()
                }))
                .opt_child(ctx.can("event.export").then(|| {
                    el("a")
                        .class("btn")
                        .attr(
                            "href",
                            &ctx.link_with_query("/events/export", &[("format", "ndjson")]),
                        )
                        .text("Export NDJSON")
                        .build()
                })),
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
            "would_block" => ("Audit (Would Block)", "warn"),
            "simulated_block" => ("Simulated Block", "info"),
            "allow" => ("Allowed", "ok"),
            "started" => ("Started", "neutral"),
            "ended" => ("Ended", "neutral"),
            other => (other, "neutral"),
        };

        let cmdline_cell = if can_view_cmdline {
            match &ev.command_line {
                Some(cmd) => el("td").class("wide-code").child(bidi_ltr_code(cmd)),
                None => el("td").text("—"),
            }
        } else {
            el("td").child(render_redacted_lock("event.view_command_line"))
        };

        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").class("nowrap").elem(
                        el("a")
                            .attr("href", &format!("/events/{}", url_encode(&ev.id)))
                            .text(&format_timestamp(&ev.timestamp, true)),
                    ),
                )
                .elem(el("td").class("nowrap").text(&ev.computer))
                .elem(el("td").text(&ev.user))
                .elem(el("td").child(render_badge(badge_label, badge_tone)))
                .elem(el("td").text(&ev.mode))
                .elem(file_cell(&ev.file))
                .elem(el("td").text(&ev.publisher))
                .elem(file_cell(&ev.parent))
                .elem(el("td").text(&ev.rule))
                .elem(el("td").text(&ev.policy_revision))
                .elem(cmdline_cell),
        );
    }

    if view.rows.is_empty() {
        tbody = tbody.child(render_empty_row(11, "No events match."));
    }

    if let Some((field, buckets)) = &view.stats {
        let mut rows = el("tbody");
        for (key, count) in buckets {
            rows = rows.elem(
                el("tr")
                    .elem(el("td").child(bidi_ltr_code(key)))
                    .elem(el("td").text(&count.to_string())),
            );
        }
        if buckets.is_empty() {
            rows = rows.child(render_empty_row(2, "No events match."));
        }
        let grouped = el("div").class("card").elem(
            el("div").class("table-wrap").elem(
                el("table")
                    .class("data-table")
                    .elem(
                        el("thead").elem(
                            el("tr")
                                .elem(el("th").text(field))
                                .elem(el("th").text("Events")),
                        ),
                    )
                    .elem(rows),
            ),
        );
        return render_app_shell(
            ctx,
            &ctx.t("events-title"),
            Html::join(&[header.build(), toolbar.build(), grouped.build()]),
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
        Html::join(&[
            header.build(),
            toolbar.build(),
            render_query_error(view.query_error.as_deref()),
            table.build(),
        ]),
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
    let header = el("div").class("page-header").elem(
        el("div")
            .elem(
                el("h1")
                    .class("page-title")
                    .text(&format!("Event {}", view.event.id)),
            )
            .elem(el("p").class("page-subtitle").text(&format!(
                "{} · {} · {}",
                view.event.computer,
                view.event.user,
                format_timestamp(&view.event.timestamp, true)
            ))),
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

    if view.process_tree.is_empty() {
        tree_ul = tree_ul.elem(el("li").text("No process lineage was recorded for this event."));
    }

    let mut ctx_rows = el("tbody");
    for (ts, proc_name, dec) in &view.context_window_events {
        ctx_rows = ctx_rows.elem(
            el("tr")
                .elem(el("td").class("nowrap").text(&format_timestamp(ts, true)))
                .elem(el("td").text(proc_name))
                .elem(el("td").child(render_badge(dec, "neutral"))),
        );
    }

    if view.context_window_events.is_empty() {
        ctx_rows = ctx_rows.child(render_empty_row(
            3,
            "No other events from this computer in the window.",
        ));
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
                            .elem(el("dt").text("Decision"))
                            .elem(el("dd").text(&format!(
                                "{} ({} mode)",
                                view.event.decision, view.event.mode
                            )))
                            .elem(el("dt").text("Publisher"))
                            .elem(el("dd").text(&view.event.publisher))
                            .elem(el("dt").text("Parent Process"))
                            .elem(el("dd").text(&view.event.parent))
                            .elem(el("dt").text("Matched Rule"))
                            .elem(el("dd").text(&format!(
                                "{} (policy {})",
                                view.event.rule, view.event.policy_revision
                            )))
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
    query_error: Option<&str>,
    chain_verified: bool,
    chain_summary: &str,
    entries: &[AdminAuditRow],
    saved_searches: &[SavedSearchRow],
) -> Html {
    let header = el("div").class("page-header").elem(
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
    );

    let toolbar = el("div").class("table-toolbar").child(render_pql_bar(
        "/events/audit",
        pql_query,
        "category = \"policy\" AND outcome = \"success\"",
        None,
        None,
    ));

    let mut tbody = el("tbody");
    for row in entries {
        let mut diff = Html::empty();
        for (sign, class, doc) in [
            ("-", "diff-row diff-removed", &row.before_json),
            ("+", "diff-row diff-added", &row.after_json),
        ] {
            if let Some(doc) = doc {
                diff.push(
                    &el("div")
                        .class(class)
                        .child(bidi_ltr_code(&format!("{sign} {doc}")))
                        .build(),
                );
            }
        }
        // Snapshots run to thousands of characters, so long ones start folded.
        let diff_cell = if diff.as_str().len() > 400 {
            el("td").elem(
                el("details")
                    .elem(el("summary").text("Show change"))
                    .child(diff),
            )
        } else {
            el("td").child(diff)
        };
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

    if entries.is_empty() {
        tbody = tbody.child(render_empty_row(8, "No audit entries match."));
    }

    let mut saved_ul = el("ul");
    if saved_searches.is_empty() {
        saved_ul = saved_ul.elem(el("li").text("No saved searches."));
    }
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
        render_query_error(query_error),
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

/// Renders the Saved Searches page: run, delete and create (#132).
#[must_use]
pub fn render_saved_searches_page(
    ctx: &ConsoleContext,
    searches: &[(String, SavedSearchRow)],
) -> Html {
    let can_manage = ctx.can("event.saved_search_manage");
    let mut tbody = el("tbody");
    for (id, s) in searches {
        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/events?pql={}", url_encode(&s.pql)))
                            .text(&s.name),
                    ),
                )
                .elem(el("td").child(bidi_ltr_code(&s.pql)))
                .elem(el("td").child(render_badge(&s.scope, "neutral")))
                .elem(el("td").opt_child(render_api_button(
                    ctx,
                    "event.saved_search_manage",
                    &ApiAction {
                        label: "Delete",
                        class: "btn btn-danger-quiet",
                        method: "DELETE",
                        path: &format!("/api/v1/saved-searches/{}", url_encode(id)),
                        body: "",
                        reason_field: None,
                        consequence: "This cannot be undone.",
                        done: "Saved search deleted",
                    },
                ))),
        );
    }
    if searches.is_empty() {
        tbody = tbody.child(render_empty_row(4, "No saved searches yet."));
    }
    let list = el("section")
        .class("card")
        .elem(
            el("h1")
                .class("card-title")
                .text(&ctx.t("events-saved-title")),
        )
        .elem(
            el("div").class("table-wrap").elem(
                el("table")
                    .class("data-table")
                    .elem(
                        el("thead").elem(
                            el("tr")
                                .elem(el("th").text("Name"))
                                .elem(el("th").text("Query"))
                                .elem(el("th").text("Visibility"))
                                .elem(el("th").text("Action")),
                        ),
                    )
                    .elem(tbody),
            ),
        );
    let create = can_manage.then(|| {
        el("section")
            .class("card")
            .elem(el("h2").class("card-title").text("New saved search"))
            .elem(
                api_form("POST", "/api/v1/saved-searches", "Search saved")
                    .attr("data-api-body", "{\"domain\":\"event\"}")
                    .child(form_field("Name", "name", "", true))
                    .child(form_field("PQL query", "query_text", "", true))
                    .elem(
                        el("label")
                            .class("check")
                            .elem(el("input").attr("type", "checkbox").attr("name", "shared"))
                            .text("Share with everyone in this tenant"),
                    )
                    .elem(
                        el("button")
                            .class("btn btn-primary")
                            .attr("type", "submit")
                            .text("Save search"),
                    ),
            )
            .build()
    });
    render_app_shell(
        ctx,
        &ctx.t("events-saved-title"),
        Html::join(&[list.build(), create.unwrap_or_default()]),
    )
}
