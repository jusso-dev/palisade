//! Mobile-friendly Approvals Queue, Approver Research Workbench,
//! Challenge/Response code generator, and Exceptions & Overrides views
//! (#121, #136, #137, #141, #142).

use serde::{Deserialize, Serialize};

use crate::html::{Html, bidi_ltr_code, el};
use crate::shell::{ConsoleContext, render_app_shell, render_badge, render_can_button};

/// Queue tab in the Approvals shell (#137, #141).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalQueueTab {
    /// Newly submitted pending requests.
    #[default]
    Pending,
    /// Two-person escalated requests.
    Escalated,
    /// Temporary approvals awaiting permanent review.
    PendingReview,
    /// Requests for files not yet learned in catalogue.
    NotLearned,
    /// Completed / closed requests.
    Closed,
    /// Requests claimed by or assigned to the current approver.
    Mine,
}

impl ApprovalQueueTab {
    const ALL: &'static [(Self, &'static str, &'static str)] = &[
        (Self::Pending, "pending", "Pending"),
        (Self::Escalated, "escalated", "Escalated"),
        (Self::PendingReview, "pending-review", "Pending Review"),
        (Self::NotLearned, "not-learned", "Not Learned"),
        (Self::Closed, "closed", "Closed"),
        (Self::Mine, "mine", "Mine"),
    ];
}

/// Single approval request row in the queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestRow {
    /// Request number (e.g. `REQ-2026-00412`).
    pub number: String,
    /// Requested file name.
    pub file_name: String,
    /// SHA-256 digest.
    pub sha256: String,
    /// Authenticode publisher (or `"Unsigned"`).
    pub publisher: String,
    /// Requesting user.
    pub requester: String,
    /// Source computer hostname.
    pub computer: String,
    /// User-supplied justification.
    pub justification: String,
    /// Current status (`pending`, `escalated`, `pending_review`, `approved`, `rejected`).
    pub status: String,
    /// Optional claim/lock holder username.
    pub claimed_by: Option<String>,
    /// Whether this request has breached SLA.
    pub sla_breached: bool,
    /// Fleet prevalence count for the requested file.
    pub prevalence: u64,
    /// Matching catalogue application name, if any.
    pub matching_app: Option<String>,
}

/// Active exception or override register row (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionOverrideRow {
    /// Identifier.
    pub id: String,
    /// Kind (`temporary_exception`, `override_code`, `maintenance_window`).
    pub kind: String,
    /// Target computer or group.
    pub scope: String,
    /// Issued by administrator.
    pub issued_by: String,
    /// Expiry timestamp.
    pub expires_at: String,
    /// Current state (`active`, `expiring`, `revoked`).
    pub state: String,
}

/// View model for the Approvals Queue & Research Workbench page (#137, #141).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalsView {
    /// Active queue tab.
    pub active_tab: ApprovalQueueTab,
    /// Requests matching the active tab.
    pub requests: Vec<ApprovalRequestRow>,
    /// Currently selected request in the Approver Research Workbench.
    pub selected_request: Option<ApprovalRequestRow>,
    /// Optional generated Challenge/Response authorisation code preview (#121).
    pub challenge_response_preview: Option<String>,
    /// Active exceptions, overrides, and maintenance windows.
    pub exceptions: Vec<ExceptionOverrideRow>,
}

/// Renders the mobile-responsive Approvals Queue, Approver Research Workbench,
/// Challenge/Response generator, and Exceptions & Overrides views (#137, #141).
#[must_use]
pub fn render_approvals_page(ctx: &ConsoleContext, view: &ApprovalsView) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&ctx.t("approvals-title")))
        .elem(
            el("div")
                .class("btn-group")
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/approvals/exceptions")
                        .text(&ctx.t("nav-exceptions")),
                )
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/approvals/challenge-response")
                        .text(&ctx.t("approvals-challenge-title")),
                ),
        );

    let mut tabs = el("nav").class("tabs").attr("role", "tablist");
    for &(tab, slug, label) in ApprovalQueueTab::ALL {
        let mut a = el("a")
            .class("tab-link")
            .attr("role", "tab")
            .attr("href", &format!("/approvals?tab={slug}"))
            .text(label);
        if tab == view.active_tab {
            a = a.attr("aria-selected", "true");
        }
        tabs = tabs.elem(a);
    }

    let mut tbody = el("tbody");
    for req in &view.requests {
        let mut status_cell = el("td").child(render_badge(&req.status, "info"));
        if req.sla_breached {
            status_cell = status_cell
                .text(" ")
                .child(render_badge("SLA Breach", "danger"));
        }
        let claim_cell = match &req.claimed_by {
            Some(holder) => el("td").child(render_badge(&format!("Claimed: {holder}"), "warn")),
            None => el("td").child(render_badge("Unclaimed", "neutral")),
        };
        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/approvals/{}", req.number))
                            .text(&req.number),
                    ),
                )
                .elem(el("td").text(&req.file_name))
                .elem(el("td").text(&req.publisher))
                .elem(el("td").text(&format!("{} @ {}", req.requester, req.computer)))
                .elem(status_cell)
                .elem(claim_cell),
        );
    }

    let queue_card = el("section").class("card").elem(
        el("div").class("table-wrap").elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Request"))
                            .elem(el("th").text("File"))
                            .elem(el("th").text("Publisher"))
                            .elem(el("th").text("Requester / Host"))
                            .elem(el("th").text("Status"))
                            .elem(el("th").text("Claim Lock")),
                    ),
                )
                .elem(tbody),
        ),
    );

    // Approver Research Workbench (#141)
    let workbench = view.selected_request.as_ref().map(|req| {
        el("section")
            .class("card")
            .elem(
                el("div")
                    .class("card-header")
                    .elem(el("h2").class("card-title").text(&format!(
                        "{}: {}",
                        ctx.t("approvals-workbench-title"),
                        req.number
                    )))
                    .child(render_badge(
                        req.claimed_by.as_deref().map_or("Unclaimed", |c| c),
                        if req.claimed_by.is_some() {
                            "warn"
                        } else {
                            "neutral"
                        },
                    )),
            )
            .elem(
                el("dl")
                    .elem(el("dt").text("File Identity"))
                    .elem(
                        el("dd")
                            .text(&format!("{} ({}) · ", req.file_name, req.publisher))
                            .child(bidi_ltr_code(&req.sha256)),
                    )
                    .elem(el("dt").text("Fleet Prevalence & Matching Application"))
                    .elem(el("dd").text(&format!(
                        "{} computers · Catalogue match: {}",
                        req.prevalence,
                        req.matching_app.as_deref().unwrap_or("None")
                    )))
                    .elem(el("dt").text("Requester Context & Justification"))
                    .elem(el("dd").text(&format!(
                        "{} on {} — \"{}\"",
                        req.requester, req.computer, req.justification
                    ))),
            )
            .elem(
                el("div")
                    .class("btn-group")
                    .opt_child(render_can_button(
                        ctx,
                        "approval.approve_computer",
                        "Approve (Publisher + Product Rule)",
                        "btn btn-primary",
                        None,
                        false,
                    ))
                    .opt_child(render_can_button(
                        ctx,
                        "approval.temporary_approve",
                        "Temporary Approve (24h)",
                        "btn",
                        None,
                        false,
                    ))
                    .opt_child(render_can_button(
                        ctx,
                        "approval.reject",
                        "Reject Request",
                        "btn btn-danger",
                        None,
                        false,
                    )),
            )
            .build()
    });

    // Challenge/Response Generator (#121)
    let cr_card = ctx.can("override.generate").then(|| {
        el("section")
            .class("card")
            .elem(
                el("h2")
                    .class("card-title")
                    .text(&ctx.t("approvals-challenge-title")),
            )
            .elem(
                el("form")
                    .attr("method", "post")
                    .attr("action", "/api/v1/overrides/challenge-response")
                    .elem(
                        el("input")
                            .attr("type", "hidden")
                            .attr("name", "csrf_token")
                            .attr("value", &ctx.csrf_token),
                    )
                    .elem(
                        el("input")
                            .class("input")
                            .attr("type", "text")
                            .attr("name", "challenge_code")
                            .attr("placeholder", "Enter endpoint challenge code…")
                            .attr("aria-label", "Endpoint challenge code"),
                    )
                    .text(" ")
                    .elem(
                        el("button")
                            .class("btn btn-primary")
                            .attr("type", "submit")
                            .text("Generate Signed Response"),
                    ),
            )
            .opt_child(view.challenge_response_preview.as_deref().map(|code| {
                el("p")
                    .text("Generated response code: ")
                    .child(bidi_ltr_code(code))
                    .build()
            }))
            .build()
    });

    // Exceptions & Overrides Register
    let mut exc_rows = el("tbody");
    for exc in &view.exceptions {
        exc_rows = exc_rows.elem(
            el("tr")
                .elem(el("td").text(&exc.id))
                .elem(el("td").child(render_badge(&exc.kind, "info")))
                .elem(el("td").text(&exc.scope))
                .elem(el("td").text(&exc.issued_by))
                .elem(el("td").text(&exc.expires_at))
                .elem(el("td").child(render_badge(&exc.state, "warn")))
                .elem(el("td").opt_child(render_can_button(
                    ctx,
                    "override.revoke",
                    "Revoke",
                    "btn btn-danger",
                    None,
                    false,
                ))),
        );
    }
    let exc_card = el("section")
        .class("card")
        .elem(
            el("h2")
                .class("card-title")
                .text(&ctx.t("approvals-exceptions-title")),
        )
        .elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("ID"))
                            .elem(el("th").text("Kind"))
                            .elem(el("th").text("Scope"))
                            .elem(el("th").text("Issued By"))
                            .elem(el("th").text("Expires"))
                            .elem(el("th").text("State"))
                            .elem(el("th").text("Action")),
                    ),
                )
                .elem(exc_rows),
        );

    let mut parts = vec![header.build(), tabs.build(), queue_card.build()];
    if let Some(w) = workbench {
        parts.push(w);
    }
    if let Some(cr) = cr_card {
        parts.push(cr);
    }
    parts.push(exc_card.build());

    render_app_shell(ctx, &ctx.t("approvals-title"), Html::join(&parts))
}
