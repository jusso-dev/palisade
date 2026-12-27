//! Files & Catalogue, File Detail (all hashes, signer chain, instances,
//! matching rules), Certificates/Publishers, and Applications pages (#137).

use serde::{Deserialize, Serialize};

use crate::html::{Html, bidi_ltr_code, el, url_encode};
use crate::shell::{
    ApiAction, ConsoleContext, render_api_button, render_app_shell, render_badge, render_empty_row,
    render_pql_bar, render_query_error,
};

/// Row in the Files catalogue table (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRow {
    /// Full SHA-256 hex digest.
    pub sha256: String,
    /// File name.
    pub name: String,
    /// Authenticode publisher (or `"Unsigned"`).
    pub publisher: String,
    /// PE ProductName.
    pub product: String,
    /// PE FileVersion.
    pub version: String,
    /// Whether validly signed.
    pub signed: bool,
    /// First-seen timestamp.
    pub first_seen: String,
    /// Number of computers where this file was observed.
    pub prevalence: u64,
    /// Global state (`allowed`, `blocked`, `unknown`).
    pub global_state: String,
    /// Advisory reputation label.
    pub reputation: String,
}

/// Signer certificate link in a file's signature chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerChainCert {
    /// Subject CN.
    pub subject: String,
    /// Issuer CN.
    pub issuer: String,
    /// TBS certificate hash (SHA-256).
    pub tbs_sha256: String,
    /// Validity window & revocation state.
    pub validity: String,
}

/// View model for the File Detail page (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDetailView {
    /// Primary file summary.
    pub file: FileRow,
    /// SHA-1 digest.
    pub sha1: String,
    /// MD5 digest.
    pub md5: String,
    /// Authenticode digest.
    pub authenticode_hash: String,
    /// Page hashes summary.
    pub page_hashes: Vec<String>,
    /// Signer certificate chain.
    pub signer_chain: Vec<SignerChainCert>,
    /// Observed `(computer_name, path)` instances.
    pub instances: Vec<(String, String)>,
    /// Matching policy rules.
    pub matching_rules: Vec<String>,
    /// Recent event summaries.
    pub recent_events: Vec<String>,
}

/// Publisher / certificate catalogue row (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherRow {
    /// Certificate subject / publisher name.
    pub subject: String,
    /// Certificate thumbprint.
    pub thumbprint: String,
    /// Expiry and revocation status.
    pub status: String,
    /// Count of signed files in fleet.
    pub signed_file_count: u64,
    /// Count of policy rules referencing this publisher.
    pub rule_count: u64,
}

/// Grouped application row (#5, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationRow {
    /// Application name.
    pub name: String,
    /// Vendor / publisher.
    pub vendor: String,
    /// Distinct observed versions.
    pub versions: Vec<String>,
    /// Total file members.
    pub file_count: u64,
    /// Linked rule set summary.
    pub rule_set: String,
}

/// Renders the Files catalogue list page with Find Files bar (#137).
#[must_use]
pub fn render_files_list_page(
    ctx: &ConsoleContext,
    pql_query: &str,
    query_error: Option<&str>,
    files: &[FileRow],
) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&ctx.t("files-title")))
        .elem(
            el("div")
                .class("btn-group")
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/files/publishers")
                        .text("Publishers"),
                )
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/files/applications")
                        .text("Applications"),
                ),
        );

    let toolbar = el("div").class("table-toolbar").child(render_pql_bar(
        "/files",
        pql_query,
        "Find files by name, SHA-256, or path pattern…",
        None,
        None,
    ));

    let mut tbody = el("tbody");
    for f in files {
        let state_tone = match f.global_state.as_str() {
            "allowed" => "ok",
            "blocked" => "danger",
            _ => "neutral",
        };
        let short_hash: String = f.sha256.chars().take(16).collect();
        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/files/{}", url_encode(&f.sha256)))
                            .text(&f.name),
                    ),
                )
                .elem(el("td").child(bidi_ltr_code(&short_hash)))
                .elem(el("td").text(&f.publisher))
                .elem(el("td").text(&f.product))
                .elem(el("td").text(&f.version))
                .elem(el("td").child(render_badge(
                    if f.signed { "Signed" } else { "Unsigned" },
                    if f.signed { "ok" } else { "warn" },
                )))
                .elem(el("td").text(&f.prevalence.to_string()))
                .elem(el("td").child(render_badge(&f.global_state, state_tone)))
                .elem(el("td").text(&f.reputation)),
        );
    }

    if files.is_empty() {
        tbody = tbody.child(render_empty_row(9, "No files match."));
    }

    let table = el("div").class("card").elem(
        el("div").class("table-wrap").elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Name"))
                            .elem(el("th").text("SHA-256"))
                            .elem(el("th").text("Publisher"))
                            .elem(el("th").text("Product"))
                            .elem(el("th").text("Version"))
                            .elem(el("th").text("Signed"))
                            .elem(el("th").text("Prevalence"))
                            .elem(el("th").text("Global State"))
                            .elem(el("th").text("Reputation")),
                    ),
                )
                .elem(tbody),
        ),
    );

    render_app_shell(
        ctx,
        &ctx.t("files-title"),
        Html::join(&[
            header.build(),
            toolbar.build(),
            render_query_error(query_error),
            table.build(),
        ]),
    )
}

/// Renders the File Detail page with all hashes, signer chain, instances,
/// matching rules, and permission-gated actions (#137).
#[must_use]
pub fn render_file_detail_page(ctx: &ConsoleContext, view: &FileDetailView) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&view.file.name))
                .elem(el("p").class("page-subtitle").text(&format!(
                    "{} · {} {} · Observed on {} computers",
                    view.file.publisher, view.file.product, view.file.version, view.file.prevalence
                ))),
        )
        .elem(
            el("div").class("btn-group").opt_child(
                (view.file.global_state != "blocked")
                    .then(|| {
                        let block_body = serde_json::json!({
                            "action": "add",
                            "list": "block",
                            "hashes": [&view.file.sha256],
                        })
                        .to_string();
                        render_api_button(
                            ctx,
                            "rule.manage_hash",
                            &ApiAction {
                                label: "Block file",
                                class: "btn btn-danger",
                                method: "POST",
                                path: "/api/v1/hashes/batch",
                                body: &block_body,
                                reason_field: Some("reason"),
                                consequence: "",
                                done: "File added to the block list",
                            },
                        )
                    })
                    .flatten(),
            ),
        );

    let hashes_card = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Cryptographic Hashes"))
        .elem(
            el("dl")
                .elem(el("dt").text("SHA-256"))
                .elem(el("dd").child(bidi_ltr_code(&view.file.sha256)))
                .elem(el("dt").text("SHA-1"))
                .elem(el("dd").child(bidi_ltr_code(&view.sha1)))
                .elem(el("dt").text("MD5"))
                .elem(el("dd").child(bidi_ltr_code(&view.md5)))
                .elem(el("dt").text("Authenticode"))
                .elem(el("dd").child(bidi_ltr_code(&view.authenticode_hash))),
        );

    let mut chain_rows = el("tbody");
    for cert in &view.signer_chain {
        chain_rows = chain_rows.elem(
            el("tr")
                .elem(el("td").text(&cert.subject))
                .elem(el("td").text(&cert.issuer))
                .elem(el("td").child(bidi_ltr_code(&cert.tbs_sha256)))
                .elem(el("td").text(&cert.validity)),
        );
    }
    if view.signer_chain.is_empty() {
        chain_rows = chain_rows.child(render_empty_row(4, "No certificate chain recorded."));
    }
    let signer_card = el("section")
        .class("card")
        .elem(
            el("h2")
                .class("card-title")
                .text("Signer Certificate Chain"),
        )
        .elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Subject"))
                            .elem(el("th").text("Issuer"))
                            .elem(el("th").text("TBS SHA-256"))
                            .elem(el("th").text("Validity")),
                    ),
                )
                .elem(chain_rows),
        );

    let mut inst_rows = el("tbody");
    for (host, path) in &view.instances {
        inst_rows = inst_rows.elem(
            el("tr")
                .elem(el("td").text(host))
                .elem(el("td").child(bidi_ltr_code(path))),
        );
    }
    let instances_card = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Observed Instances"))
        .elem(el("table").class("data-table").elem(inst_rows));

    let mut rules_ul = el("ul");
    for r in &view.matching_rules {
        rules_ul = rules_ul.elem(el("li").text(r));
    }
    if view.matching_rules.is_empty() {
        rules_ul = rules_ul.elem(el("li").text("No published rule names this file."));
    }
    let rules_card = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Matching Policy Rules"))
        .elem(rules_ul);

    render_app_shell(
        ctx,
        &view.file.name,
        Html::join(&[
            header.build(),
            el("div")
                .class("two-col")
                .elem(hashes_card)
                .elem(signer_card)
                .build(),
            el("div")
                .class("two-col")
                .elem(instances_card)
                .elem(rules_card)
                .build(),
        ]),
    )
}

/// Renders the Publishers/Certificates and Applications catalogue views (#137).
#[must_use]
pub fn render_publishers_and_apps_page(
    ctx: &ConsoleContext,
    publishers: &[PublisherRow],
    applications: &[ApplicationRow],
) -> Html {
    let mut p_rows = el("tbody");
    for p in publishers {
        p_rows = p_rows.elem(
            el("tr")
                .elem(el("td").text(&p.subject))
                .elem(el("td").child(bidi_ltr_code(&p.thumbprint)))
                .elem(el("td").child(render_badge(
                    &p.status,
                    match p.status.as_str() {
                        "allowed" | "Valid" => "ok",
                        "blocked" => "danger",
                        _ => "neutral",
                    },
                )))
                .elem(el("td").text(&p.signed_file_count.to_string()))
                .elem(el("td").text(&p.rule_count.to_string())),
        );
    }

    if publishers.is_empty() {
        p_rows = p_rows.child(render_empty_row(5, "No publishers observed yet."));
    }

    let mut a_rows = el("tbody");
    for app in applications {
        a_rows = a_rows.elem(
            el("tr")
                .elem(el("td").text(&app.name))
                .elem(el("td").text(&app.vendor))
                .elem(el("td").text(&app.versions.join(", ")))
                .elem(el("td").text(&app.file_count.to_string()))
                .elem(el("td").text(&app.rule_set)),
        );
    }

    if applications.is_empty() {
        a_rows = a_rows.child(render_empty_row(5, "No applications observed yet."));
    }

    let content = Html::join(&[
        el("section")
            .class("card")
            .elem(
                el("h1")
                    .class("card-title")
                    .text(&ctx.t("files-publishers-title")),
            )
            .elem(
                el("table")
                    .class("data-table")
                    .elem(
                        el("thead").elem(
                            el("tr")
                                .elem(el("th").text("Publisher"))
                                .elem(el("th").text("Thumbprint"))
                                .elem(el("th").text("Status"))
                                .elem(el("th").text("Files"))
                                .elem(el("th").text("Rules")),
                        ),
                    )
                    .elem(p_rows),
            )
            .build(),
        el("section")
            .class("card")
            .elem(
                el("h2")
                    .class("card-title")
                    .text(&ctx.t("files-applications-title")),
            )
            .elem(
                el("table")
                    .class("data-table")
                    .elem(
                        el("thead").elem(
                            el("tr")
                                .elem(el("th").text("Application"))
                                .elem(el("th").text("Vendor"))
                                .elem(el("th").text("Versions"))
                                .elem(el("th").text("Files"))
                                .elem(el("th").text("Rule Set")),
                        ),
                    )
                    .elem(a_rows),
            )
            .build(),
    ]);

    render_app_shell(ctx, &ctx.t("files-publishers-title"), content)
}
