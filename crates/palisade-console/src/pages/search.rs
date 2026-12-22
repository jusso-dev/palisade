//! Global search results and the self-service catalogue list.

use serde::{Deserialize, Serialize};

use crate::html::{Html, el};
use crate::shell::{ConsoleContext, render_app_shell, render_badge, render_empty_row};

/// One global search result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// What was found (`Computer`, `Policy`, `File`, `Request`).
    pub kind: String,
    /// Display label.
    pub label: String,
    /// Secondary detail.
    pub detail: String,
    /// Link to the item.
    pub href: String,
}

fn table_page(
    ctx: &ConsoleContext,
    title: &str,
    note: &str,
    headings: &[&str],
    rows: Html,
) -> Html {
    let mut head = el("tr");
    for h in headings {
        head = head.elem(el("th").text(h));
    }
    let content = el("section")
        .class("card")
        .elem(el("h1").class("card-title").text(title))
        .elem(el("p").class("form-note").text(note))
        .elem(
            el("div").class("table-wrap").elem(
                el("table")
                    .class("data-table")
                    .elem(el("thead").elem(head))
                    .elem(el("tbody").child(rows)),
            ),
        )
        .build();
    render_app_shell(ctx, title, content)
}

/// Renders global search results. `total` counts every match, shown or not.
#[must_use]
pub fn render_search_page(
    ctx: &ConsoleContext,
    query: &str,
    total: usize,
    hits: &[SearchHit],
) -> Html {
    let mut rows = Html::empty();
    for hit in hits {
        rows.push(
            &el("tr")
                .elem(el("td").child(render_badge(&hit.kind, "info")))
                .elem(el("td").elem(el("a").attr("href", &hit.href).text(&hit.label)))
                .elem(el("td").text(&hit.detail))
                .build(),
        );
    }
    let note = if query.is_empty() {
        "Search computers, files, policies and requests by name, address or hash.".to_owned()
    } else {
        if hits.is_empty() {
            rows.push(&render_empty_row(3, "Nothing matches."));
        }
        format!("{total} results for \"{query}\", showing {}", hits.len())
    };
    table_page(ctx, "Search", &note, &["Type", "Name", "Detail"], rows)
}

/// Renders the self-service catalogue list: name, publisher, version,
/// category and state per row.
#[must_use]
pub fn render_catalogue_page(ctx: &ConsoleContext, items: &[[String; 5]]) -> Html {
    let mut rows = Html::empty();
    for item in items {
        let mut tr = el("tr");
        for cell in item {
            tr = tr.elem(el("td").text(cell));
        }
        rows.push(&tr.build());
    }
    if items.is_empty() {
        rows.push(&render_empty_row(
            5,
            "No catalogue items have been published.",
        ));
    }
    table_page(
        ctx,
        &ctx.t("nav-self-service"),
        "Items people can install for themselves. Publish them with the management API.",
        &["Name", "Publisher", "Version", "Category", "State"],
        rows,
    )
}
