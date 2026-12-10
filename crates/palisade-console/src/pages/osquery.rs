//! Live Queries page for the optional osquery companion (#370): enrolled
//! nodes and the computers they map to, built-in and saved queries, a run
//! form targeting nodes, computers or groups, recent live queries, and one
//! query's result rows. Results are advisory evidence, labelled as such.

use serde::{Deserialize, Serialize};

use crate::html::{Html, bidi_ltr_code, el};
use crate::shell::{ConsoleContext, render_app_shell, render_badge};

/// An enrolled `osqueryd` node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsqueryNodeRow {
    /// Node ID.
    pub id: String,
    /// Reported host name (display only).
    pub hostname: String,
    /// SMBIOS system UUID.
    pub hardware_uuid: String,
    /// The mapped Palisade computer's name, if any.
    pub computer: Option<String>,
    /// Reported platform and `osqueryd` version.
    pub version: String,
    /// Last contact, formatted.
    pub last_seen: String,
    /// Whether the node key was revoked.
    pub revoked: bool,
}

/// A built-in or saved query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedQueryRow {
    /// Query ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// What it answers.
    pub description: String,
    /// SQL text.
    pub sql: String,
    /// Ships with Palisade.
    pub built_in: bool,
}

/// A target choice in the run form (computer group).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetOption {
    /// Value submitted.
    pub id: String,
    /// Label shown.
    pub label: String,
}

/// A recent live query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveQueryRow {
    /// Query ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Target summary.
    pub targets: String,
    /// `answered / targeted`.
    pub progress: String,
    /// Lifecycle state.
    pub status: String,
    /// Who queued it.
    pub created_by: String,
    /// When, formatted.
    pub created_at: String,
}

/// One node's answer in the result view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeResultView {
    /// Node host name and hardware UUID.
    pub node: String,
    /// The mapped computer, if any.
    pub computer: Option<String>,
    /// `osqueryd` status code.
    pub status: i64,
    /// Error message, if any.
    pub message: Option<String>,
    /// Column names, in order.
    pub columns: Vec<String>,
    /// Rows, aligned with `columns`.
    pub rows: Vec<Vec<String>>,
    /// Rows the node reported, kept or not.
    pub row_count: u64,
    /// Discovery evidence items the answer produced.
    pub evidence_items: u64,
}

/// One query's results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryResultView {
    /// The query.
    pub query: LiveQueryRow,
    /// Its SQL.
    pub sql: String,
    /// Answers by node.
    pub nodes: Vec<NodeResultView>,
}

/// Everything the Live Queries page shows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsqueryView {
    /// Enrolled nodes.
    pub nodes: Vec<OsqueryNodeRow>,
    /// Built-in and saved queries.
    pub saved: Vec<SavedQueryRow>,
    /// Computer groups for targeting.
    pub groups: Vec<TargetOption>,
    /// Recent live queries.
    pub recent: Vec<LiveQueryRow>,
    /// The selected query's results, if one is selected.
    pub selected: Option<QueryResultView>,
    /// A message after a run attempt (`(text, tone)`).
    pub flash: Option<(String, String)>,
}

fn status_tone(status: &str) -> &'static str {
    match status {
        "completed" => "ok",
        "failed" => "danger",
        "cancelled" => "neutral",
        _ => "warn",
    }
}

fn table(headers: &[&str], body: crate::html::Element) -> Html {
    let mut tr = el("tr");
    for h in headers {
        tr = tr.elem(el("th").text(h));
    }
    el("div")
        .class("table-wrap")
        .elem(
            el("table")
                .class("data-table")
                .elem(el("thead").elem(tr))
                .elem(body),
        )
        .build()
}

fn card(title: &str, body: Html) -> Html {
    el("section")
        .class("card")
        .elem(el("h2").class("card-title").text(title))
        .child(body)
        .build()
}

fn render_nodes(view: &OsqueryView) -> Html {
    let mut tbody = el("tbody");
    for n in &view.nodes {
        tbody = tbody.elem(
            el("tr")
                .elem(el("td").text(&n.hostname))
                .elem(el("td").child(bidi_ltr_code(&n.hardware_uuid)))
                .elem(el("td").child(match &n.computer {
                    Some(c) => Html::text(c),
                    None => render_badge("Not mapped", "warn"),
                }))
                .elem(el("td").text(&n.version))
                .elem(el("td").text(&n.last_seen))
                .elem(el("td").child(if n.revoked {
                    render_badge("Revoked", "danger")
                } else {
                    render_badge("Active", "ok")
                })),
        );
    }
    card(
        "Enrolled osquery nodes",
        Html::join(&[
            el("p")
                .class("muted")
                .text(
                    "Nodes map to computers by SMBIOS UUID, else serial number, never by host name.",
                )
                .build(),
            table(
                &[
                    "Host name",
                    "Hardware UUID",
                    "Palisade computer",
                    "Version",
                    "Last seen",
                    "Key",
                ],
                tbody,
            ),
        ]),
    )
}

fn render_run_form(ctx: &ConsoleContext, view: &OsqueryView) -> Option<Html> {
    if !ctx.can("osquery.query") {
        return None;
    }
    let mut saved = el("select")
        .class("select")
        .attr("name", "saved_query_id")
        .attr("aria-label", "Saved query")
        .elem(
            el("option")
                .attr("value", "custom")
                .text("Custom SQL below"),
        );
    for q in &view.saved {
        saved = saved.elem(el("option").attr("value", &q.id).text(&q.name));
    }
    let mut nodes = el("select")
        .class("select")
        .attr("name", "node_id")
        .attr("aria-label", "Target node")
        .elem(el("option").attr("value", "all").text("All active nodes"));
    for n in view.nodes.iter().filter(|n| !n.revoked) {
        nodes = nodes.elem(el("option").attr("value", &n.id).text(&n.hostname));
    }
    let mut groups = el("select")
        .class("select")
        .attr("name", "group_id")
        .attr("aria-label", "Target group")
        .elem(el("option").attr("value", "none").text("No group"));
    for g in &view.groups {
        groups = groups.elem(el("option").attr("value", &g.id).text(&g.label));
    }
    let form = el("form")
        .attr("method", "post")
        .attr("action", "/osquery/run")
        .elem(
            el("input")
                .attr("type", "hidden")
                .attr("name", "csrf_token")
                .attr("value", &ctx.csrf_token),
        )
        .elem(
            el("div")
                .class("form-row")
                .elem(el("label").text("Query "))
                .elem(saved),
        )
        .elem(
            el("div").class("form-row").elem(
                el("textarea")
                    .class("input mono")
                    .attr("name", "sql")
                    .attr("rows", "4")
                    .attr("maxlength", "8192")
                    .attr("aria-label", "Custom read-only SQL")
                    .attr("placeholder", "SELECT pid, name, path FROM processes"),
            ),
        )
        .elem(
            el("div")
                .class("form-row")
                .elem(el("label").text("Target node "))
                .elem(nodes)
                .elem(el("label").text(" or group "))
                .elem(groups),
        )
        .elem(
            el("button")
                .class("btn btn-primary")
                .attr("type", "submit")
                .text("Run live query"),
        );
    Some(card(
        "Run a live query",
        Html::join(&[
            el("p")
                .class("muted")
                .text(
                    "Read-only SELECT only. Every live query is recorded in the admin audit log. \
                     Results are advisory osquery evidence: they never allow or block anything \
                     and never approve a rule on their own.",
                )
                .build(),
            form.build(),
        ]),
    ))
}

fn render_saved(view: &OsqueryView) -> Html {
    let mut tbody = el("tbody");
    for q in &view.saved {
        tbody = tbody.elem(
            el("tr")
                .elem(el("td").text(&q.name).child(if q.built_in {
                    render_badge("Built-in", "info")
                } else {
                    Html::default()
                }))
                .elem(el("td").text(&q.description))
                .elem(el("td").child(bidi_ltr_code(&q.sql))),
        );
    }
    card(
        "Saved queries",
        table(&["Name", "Description", "SQL"], tbody),
    )
}

fn render_recent(view: &OsqueryView) -> Html {
    let mut tbody = el("tbody");
    for q in &view.recent {
        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/osquery?query={}", q.id))
                            .text(&q.name),
                    ),
                )
                .elem(el("td").text(&q.targets))
                .elem(el("td").text(&q.progress))
                .elem(el("td").child(render_badge(&q.status, status_tone(&q.status))))
                .elem(el("td").text(&q.created_by))
                .elem(el("td").text(&q.created_at)),
        );
    }
    card(
        "Recent live queries",
        table(
            &["Name", "Targets", "Answered", "Status", "Run by", "Queued"],
            tbody,
        ),
    )
}

fn render_result(sel: &QueryResultView) -> Html {
    let mut parts = vec![
        el("p")
            .child(render_badge("osquery advisory evidence", "warn"))
            .text(" ")
            .child(render_badge(
                &sel.query.status,
                status_tone(&sel.query.status),
            ))
            .build(),
        el("p").child(bidi_ltr_code(&sel.sql)).build(),
    ];
    for n in &sel.nodes {
        let mut head = el("h3").class("card-subtitle").text(&n.node);
        if let Some(c) = &n.computer {
            head = head.text(&format!(" → {c}"));
        }
        parts.push(head.build());
        if n.status != 0 {
            parts.push(
                el("p")
                    .child(render_badge(&format!("status {}", n.status), "danger"))
                    .text(" ")
                    .text(n.message.as_deref().unwrap_or(""))
                    .build(),
            );
            continue;
        }
        parts.push(
            el("p")
                .class("muted")
                .text(&format!(
                    "{} row(s) reported, {} shown; {} discovery item(s) added.",
                    n.row_count,
                    n.rows.len(),
                    n.evidence_items
                ))
                .build(),
        );
        let mut tbody = el("tbody");
        for r in &n.rows {
            let mut tr = el("tr");
            for v in r {
                tr = tr.elem(el("td").child(bidi_ltr_code(v)));
            }
            tbody = tbody.elem(tr);
        }
        let cols: Vec<&str> = n.columns.iter().map(String::as_str).collect();
        parts.push(table(&cols, tbody));
    }
    card(&format!("Results: {}", sel.query.name), Html::join(&parts))
}

/// Renders the Live Queries page.
#[must_use]
pub fn render_osquery_page(ctx: &ConsoleContext, view: &OsqueryView) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&ctx.t("osquery-title")));
    let mut parts = vec![header.build()];
    if let Some((msg, tone)) = &view.flash {
        parts.push(
            el("div")
                .attr("role", "status")
                .child(render_badge(msg, tone))
                .build(),
        );
    }
    if let Some(sel) = &view.selected {
        parts.push(render_result(sel));
    }
    if let Some(form) = render_run_form(ctx, view) {
        parts.push(form);
    }
    parts.push(render_recent(view));
    parts.push(render_nodes(view));
    parts.push(render_saved(view));
    render_app_shell(ctx, &ctx.t("osquery-title"), Html::join(&parts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::RolePreset;

    fn view() -> OsqueryView {
        OsqueryView {
            nodes: vec![OsqueryNodeRow {
                id: "n1".to_owned(),
                hostname: "<script>alert(1)</script>".to_owned(),
                hardware_uuid: "4c4c4544-0042".to_owned(),
                computer: None,
                version: "windows 5.12.1".to_owned(),
                last_seen: "now".to_owned(),
                revoked: false,
            }],
            saved: vec![SavedQueryRow {
                id: "builtin:running-processes".to_owned(),
                name: "Running processes".to_owned(),
                description: "d".to_owned(),
                sql: "SELECT 1".to_owned(),
                built_in: true,
            }],
            groups: vec![TargetOption {
                id: "g1".to_owned(),
                label: "Finance".to_owned(),
            }],
            recent: vec![LiveQueryRow {
                id: "q1".to_owned(),
                name: "Running processes".to_owned(),
                targets: "all nodes".to_owned(),
                progress: "1 / 1".to_owned(),
                status: "completed".to_owned(),
                created_by: "alice".to_owned(),
                created_at: "now".to_owned(),
            }],
            selected: Some(QueryResultView {
                query: LiveQueryRow {
                    id: "q1".to_owned(),
                    name: "Running processes".to_owned(),
                    targets: "all nodes".to_owned(),
                    progress: "1 / 1".to_owned(),
                    status: "completed".to_owned(),
                    created_by: "alice".to_owned(),
                    created_at: "now".to_owned(),
                },
                sql: "SELECT 1".to_owned(),
                nodes: vec![NodeResultView {
                    node: "ws-1".to_owned(),
                    computer: Some("WS-1".to_owned()),
                    status: 0,
                    message: None,
                    columns: vec!["path".to_owned()],
                    rows: vec![vec!["C:\\<b>x</b>.exe".to_owned()]],
                    row_count: 1,
                    evidence_items: 1,
                }],
            }),
            flash: None,
        }
    }

    #[test]
    fn renders_escaped_results_and_hides_run_form_without_permission() {
        let mut ctx = ConsoleContext::for_role(RolePreset::SuperAdmin);
        let html = render_osquery_page(&ctx, &view()).into_string();
        assert!(html.contains("Run live query"));
        assert!(html.contains("osquery advisory evidence"));
        assert!(html.contains("Not mapped"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<b>x</b>"));
        assert!(html.contains("action=\"/osquery/run\""));

        ctx.permissions.remove("osquery.query");
        let html = render_osquery_page(&ctx, &view()).into_string();
        assert!(!html.contains("Run live query"));
        assert!(html.contains("Recent live queries"));
    }

    #[test]
    fn nav_shows_live_queries_only_with_osquery_view() {
        let ctx = ConsoleContext::for_role(RolePreset::SuperAdmin);
        let has = |c: &ConsoleContext| {
            crate::shell::visible_nav_groups(c)
                .iter()
                .any(|g| g.items.iter().any(|i| i.href == "/osquery"))
        };
        assert!(has(&ctx));
        assert!(!has(&ConsoleContext::for_role(RolePreset::ReadOnly)));
    }
}
