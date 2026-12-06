//! Policies list, tabbed Policy Editor, Rule Creation Wizard, side-by-side
//! Policy Tester, Revision History & Semantic Diff Viewer, Rule Groups,
//! Blocklists, Staged Deployments & Lockdown, and Message & Dialog Designer
//! (#133, #134, #135, #137, #147).

use serde::{Deserialize, Serialize};

use crate::branding::contrast_ratio;
use crate::html::{Html, bidi_ltr_code, el};
use crate::messages::{
    BannerConfig, LintSeverity, MessageTemplate, PreviewScenario, VARIABLE_CATALOGUE,
    VariableContext, lint_template, render_message,
};
use crate::shell::{
    ConsoleContext, ConsoleTheme, render_app_shell, render_badge, render_can_button,
    render_confirm_modal,
};

/// Row in the Policies list table (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySummaryRow {
    /// Policy identifier.
    pub id: String,
    /// Policy display name.
    pub name: String,
    /// Scope (`global`, `tenant`, or `group:<name>`).
    pub scope: String,
    /// Mode summary per rule collection.
    pub mode_summary: String,
    /// Latest revision number.
    pub latest_revision: u32,
    /// Active deployed revision number.
    pub active_revision: u32,
    /// Draft state (`clean`, `draft`, `in_review`, `approved`).
    pub draft_state: String,
    /// Optional lock holder username.
    pub lock_holder: Option<String>,
    /// Whether a deploy is pending.
    pub pending_deploy: bool,
    /// Owner display name.
    pub owner: String,
    /// Number of rules due for review (ISM-1582).
    pub review_due_count: u64,
    /// Lint summary (`ok`, `warnings`, `errors`).
    pub lint_status: String,
}

/// Renders the Policies list page (#137).
#[must_use]
pub fn render_policies_list_page(ctx: &ConsoleContext, policies: &[PolicySummaryRow]) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&ctx.t("policies-title")))
        .elem(
            el("div")
                .class("btn-group")
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/policies/rule-groups")
                        .text(&ctx.t("nav-rule-groups")),
                )
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/policies/blocklists")
                        .text(&ctx.t("nav-blocklists")),
                )
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/policies/messages")
                        .text(&ctx.t("nav-messages")),
                )
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/policies/deployments")
                        .text(&ctx.t("nav-deployments")),
                )
                .opt_child(render_can_button(
                    ctx,
                    "policy.create",
                    "New Policy",
                    "btn btn-primary",
                    None,
                    false,
                )),
        );

    let mut tbody = el("tbody");
    for p in policies {
        let lint_tone = match p.lint_status.as_str() {
            "ok" => "ok",
            "warnings" => "warn",
            _ => "danger",
        };
        tbody = tbody.elem(
            el("tr")
                .elem(
                    el("td").elem(
                        el("a")
                            .attr("href", &format!("/policies/{}", p.id))
                            .text(&p.name),
                    ),
                )
                .elem(el("td").text(&p.scope))
                .elem(el("td").text(&p.mode_summary))
                .elem(el("td").text(&format!(
                    "r{} (active r{})",
                    p.latest_revision, p.active_revision
                )))
                .elem(el("td").child(render_badge(&p.draft_state, "info")))
                .elem(el("td").text(p.lock_holder.as_deref().unwrap_or("Unlocked")))
                .elem(el("td").text(&p.owner))
                .elem(el("td").text(&p.review_due_count.to_string()))
                .elem(el("td").child(render_badge(&p.lint_status, lint_tone))),
        );
    }

    let table = el("div").class("card").elem(
        el("div").class("table-wrap").elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Policy"))
                            .elem(el("th").text("Scope"))
                            .elem(el("th").text("Modes"))
                            .elem(el("th").text("Revisions"))
                            .elem(el("th").text("Draft"))
                            .elem(el("th").text("Lock"))
                            .elem(el("th").text("Owner"))
                            .elem(el("th").text("Review Due"))
                            .elem(el("th").text("Lint")),
                    ),
                )
                .elem(tbody),
        ),
    );

    render_app_shell(
        ctx,
        &ctx.t("policies-title"),
        Html::join(&[header.build(), table.build()]),
    )
}

/// Single rule row in the Policy Editor (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleRow {
    /// Rule ID.
    pub id: String,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// Rule action (`allow`, `deny`, `audit`, `prompt`).
    pub action: String,
    /// Human-readable criteria summary.
    pub criteria_summary: String,
    /// Optional conditions expression.
    pub conditions: String,
    /// Rule owner.
    pub owner: String,
    /// Review-by date (ISO date).
    pub review_by: Option<String>,
    /// Match hit count.
    pub hit_count: u64,
    /// Last match timestamp.
    pub last_match: String,
    /// When `Some`, this rule is inherited read-only from the named parent scope.
    pub inherited_from: Option<String>,
    /// Optional lint marker (e.g. `"Superseded by rule-004"`).
    pub shadowed_marker: Option<String>,
}

/// Side-by-side policy tester evaluation comparison (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTesterResult {
    /// Sample file or event label tested.
    pub subject: String,
    /// Active revision decision (`allow`, `deny`, `audit`).
    pub active_decision: String,
    /// Active matching rule trace summary.
    pub active_trace: String,
    /// Draft revision decision.
    pub draft_decision: String,
    /// Draft matching rule trace summary.
    pub draft_trace: String,
}

/// Semantic diff entry between two policy revisions (#133, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffItem {
    /// Change kind (`added`, `removed`, `changed`).
    pub kind: String,
    /// Rule or setting path.
    pub target: String,
    /// Summary of change.
    pub detail: String,
}

/// Revision history entry (#133, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRevisionEntry {
    /// Revision number.
    pub revision: u32,
    /// Author username.
    pub author: String,
    /// Approver usernames.
    pub approvers: Vec<String>,
    /// Change reason.
    pub reason: String,
    /// Optional ticket reference.
    pub ticket: Option<String>,
    /// Source (`console`, `api`, `rollback`).
    pub source: String,
}

/// View model for the tabbed Policy Editor + Wizard + Tester + History/Diff (#133, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEditorView {
    /// Policy metadata.
    pub policy: PolicySummaryRow,
    /// Active rule collection tab (e.g. `"hash"`, `"publisher"`, `"path"`, `"script"`, `"driver"`, `"deny"`).
    pub active_tab: String,
    /// Rules in the active tab (including inherited read-only rows).
    pub rules: Vec<PolicyRuleRow>,
    /// Inline lint warnings/errors for the current draft.
    pub lint_messages: Vec<String>,
    /// Optional side-by-side policy tester comparison.
    pub tester_result: Option<PolicyTesterResult>,
    /// Revision history rows.
    pub revisions: Vec<PolicyRevisionEntry>,
    /// Colour-coded semantic diff entries between two selected revisions.
    pub diff_items: Vec<PolicyDiffItem>,
}

const RULE_TABS: &[(&str, &str)] = &[
    ("hash", "Hash"),
    ("publisher", "Publisher"),
    ("path", "Path"),
    ("process", "Process / Parent"),
    ("script", "Script"),
    ("driver", "DLL / Driver"),
    ("deny", "Deny"),
    ("trusted_sources", "Trusted Sources"),
    ("containment", "Containment"),
    ("elevation", "Elevation"),
    ("settings", "Settings"),
    ("messages", "Messages"),
];

/// Renders the tabbed Policy Editor with inherited badges, inline lint panel,
/// rule creation wizard, side-by-side policy tester, and revision history/diff (#133, #137).
#[must_use]
pub fn render_policy_editor_page(ctx: &ConsoleContext, view: &PolicyEditorView) -> Html {
    let base = format!("/policies/{}", view.policy.id);

    // Draft & Lock Banner
    let draft_banner = el("section")
        .class("card")
        .attr("aria-label", "Draft and lock status")
        .elem(
            el("div")
                .class("page-header")
                .elem(
                    el("div")
                        .elem(el("h1").class("page-title").text(&view.policy.name))
                        .elem(el("p").class("page-subtitle").text(&format!(
                            "Scope: {} · Active: r{} · Draft: {} · Lock: {}",
                            view.policy.scope,
                            view.policy.active_revision,
                            view.policy.draft_state,
                            view.policy.lock_holder.as_deref().unwrap_or("Unlocked")
                        ))),
                )
                .elem(
                    el("div")
                        .class("btn-group")
                        .opt_child(render_can_button(
                            ctx,
                            "policy.edit_draft",
                            "Save Draft",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "simulation.run",
                            "Validate & Simulate",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "policy.submit_for_review",
                            "Submit for Review",
                            "btn",
                            None,
                            false,
                        ))
                        .opt_child(render_can_button(
                            ctx,
                            "policy.publish",
                            "Publish Revision",
                            "btn btn-primary",
                            Some("modal-publish-policy"),
                            true,
                        )),
                ),
        );

    // Rule-type tabs
    let mut tabs = el("nav").class("tabs").attr("role", "tablist");
    for &(slug, label) in RULE_TABS {
        let mut a = el("a")
            .class("tab-link")
            .attr("role", "tab")
            .attr("href", &format!("{base}?tab={slug}"))
            .text(label);
        if slug == view.active_tab {
            a = a.attr("aria-selected", "true");
        }
        tabs = tabs.elem(a);
    }

    // Rule table
    let mut r_rows = el("tbody");
    for r in &view.rules {
        let mut tr = el("tr");
        if r.inherited_from.is_some() {
            tr = tr.class("inherited-row");
        }
        let mut markers = el("td").text(&r.criteria_summary);
        if let Some(src) = &r.inherited_from {
            markers = markers.text(" ").child(render_badge(
                &format!("Inherited: {src} (Read-only)"),
                "neutral",
            ));
        }
        if let Some(shadow) = &r.shadowed_marker {
            markers = markers.text(" ").child(render_badge(shadow, "warn"));
        }
        r_rows = r_rows.elem(
            tr.elem(el("td").child(render_badge(
                if r.enabled { "Enabled" } else { "Disabled" },
                if r.enabled { "ok" } else { "neutral" },
            )))
            .elem(el("td").child(render_badge(&r.action, "info")))
            .elem(markers)
            .elem(el("td").child(bidi_ltr_code(&r.conditions)))
            .elem(el("td").text(&r.owner))
            .elem(el("td").text(r.review_by.as_deref().unwrap_or("—")))
            .elem(el("td").text(&format!("{} ({})", r.hit_count, r.last_match))),
        );
    }

    let rules_card = el("section").class("card").elem(
        el("div").class("table-wrap").elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("State"))
                            .elem(el("th").text("Action"))
                            .elem(el("th").text("Criteria & Inheritance"))
                            .elem(el("th").text("Conditions"))
                            .elem(el("th").text("Owner"))
                            .elem(el("th").text("Review By"))
                            .elem(el("th").text("Hits (Last Match)")),
                    ),
                )
                .elem(r_rows),
        ),
    );

    // Inline lint panel
    let mut lint_list = el("ul");
    if view.lint_messages.is_empty() {
        lint_list = lint_list.elem(el("li").text("No lint findings in current draft."));
    } else {
        for msg in &view.lint_messages {
            lint_list = lint_list.elem(el("li").text(msg));
        }
    }
    let lint_card = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Inline Policy Lint"))
        .elem(lint_list);

    // Rule Creation Wizard (hidden for read-only callers)
    let wizard_card = ctx.can("policy.edit_draft").then(|| {
        el("section")
            .class("card")
            .elem(el("h2").class("card-title").text("Rule Creation Wizard"))
            .elem(el("p").class("page-subtitle").text(
                "Create a governed rule from a catalogue file, blocked event, or approval request. Path rules warn when target directories are user-writable.",
            ))
            .elem(
                el("form")
                    .attr("method", "post")
                    .attr("action", &format!("/api/v1/policies/{}/rules", view.policy.id))
                    .elem(
                        el("input")
                            .attr("type", "hidden")
                            .attr("name", "csrf_token")
                            .attr("value", &ctx.csrf_token),
                    )
                    .elem(
                        el("select")
                            .class("select")
                            .attr("name", "rule_level")
                            .attr("aria-label", "Rule level")
                            .elem(el("option").attr("value", "publisher_product").text("Publisher + Product (Recommended)"))
                            .elem(el("option").attr("value", "hash").text("Exact SHA-256 Hash"))
                            .elem(el("option").attr("value", "path").text("Path (Requires ACL Safety Check)"))
                            .elem(el("option").attr("value", "parent").text("Parent Process")),
                    )
                    .text(" ")
                    .elem(
                        el("button")
                            .class("btn btn-primary")
                            .attr("type", "submit")
                            .text("Add Rule to Draft"),
                    ),
            )
            .build()
    });

    // Side-by-side Policy Tester
    let tester_card = view.tester_result.as_ref().map(|t| {
        el("section")
            .class("card")
            .elem(
                el("h2")
                    .class("card-title")
                    .text(&ctx.t("policies-tester-title")),
            )
            .elem(el("p").text(&format!("Evaluated subject: {}", t.subject)))
            .elem(
                el("div")
                    .class("two-col")
                    .elem(
                        el("div")
                            .class("card")
                            .elem(el("h3").class("card-title").text("Active Revision"))
                            .child(render_badge(&t.active_decision, "neutral"))
                            .elem(el("p").text(&t.active_trace)),
                    )
                    .elem(
                        el("div")
                            .class("card")
                            .elem(el("h3").class("card-title").text("Draft Revision"))
                            .child(render_badge(&t.draft_decision, "ok"))
                            .elem(el("p").text(&t.draft_trace)),
                    ),
            )
            .build()
    });

    // Revision History + Semantic Diff Viewer
    let mut rev_rows = el("tbody");
    for rev in &view.revisions {
        rev_rows = rev_rows.elem(
            el("tr")
                .elem(el("td").text(&format!("r{}", rev.revision)))
                .elem(el("td").text(&rev.source))
                .elem(el("td").text(&rev.author))
                .elem(el("td").text(&rev.approvers.join(", ")))
                .elem(el("td").text(&rev.reason))
                .elem(el("td").text(rev.ticket.as_deref().unwrap_or("—")))
                .elem(el("td").opt_child(render_can_button(
                    ctx,
                    "policy.rollback",
                    &ctx.t("action-rollback"),
                    "btn",
                    None,
                    false,
                ))),
        );
    }

    let mut diff_box = el("div")
        .id("policy-diff-container")
        .class("diff-view")
        .attr("data-view", "unified");
    for d in &view.diff_items {
        let cls = match d.kind.as_str() {
            "added" => "diff-row diff-added",
            "removed" => "diff-row diff-removed",
            _ => "diff-row diff-changed",
        };
        diff_box = diff_box.elem(el("div").class(cls).text(&format!(
            "[{}] {} — {}",
            d.kind.to_uppercase(),
            d.target,
            d.detail
        )));
    }

    let history_card = el("section")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text(&ctx.t("policies-history-title")),
                )
                .elem(
                    el("div")
                        .class("btn-group")
                        .elem(
                            el("button")
                                .class("btn")
                                .attr("type", "button")
                                .attr("data-diff-mode", "unified")
                                .text("Unified Diff"),
                        )
                        .elem(
                            el("button")
                                .class("btn")
                                .attr("type", "button")
                                .attr("data-diff-mode", "side-by-side")
                                .text("Side-by-Side Diff"),
                        ),
                ),
        )
        .elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Rev"))
                            .elem(el("th").text("Source"))
                            .elem(el("th").text("Author"))
                            .elem(el("th").text("Approvers"))
                            .elem(el("th").text("Reason"))
                            .elem(el("th").text("Ticket"))
                            .elem(el("th").text("Action")),
                    ),
                )
                .elem(rev_rows),
        )
        .elem(diff_box);

    let publish_modal = render_confirm_modal(
        "modal-publish-policy",
        "Publish Policy Revision",
        "Publishing creates an immutable signed revision and queues it for staged rollout.",
        Some("PUBLISH"),
        &format!("/api/v1/policies/{}/publish", view.policy.id),
        "Publish Revision",
        &ctx.csrf_token,
    );

    let mut parts = vec![
        draft_banner.build(),
        tabs.build(),
        rules_card.build(),
        lint_card.build(),
    ];
    if let Some(w) = wizard_card {
        parts.push(w);
    }
    if let Some(t) = tester_card {
        parts.push(t);
    }
    parts.push(history_card.build());
    parts.push(publish_modal);

    render_app_shell(ctx, &view.policy.name, Html::join(&parts))
}

/// Reusable Rule Group row (#134, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGroupRow {
    /// Group name.
    pub name: String,
    /// Rule count inside the group.
    pub rule_count: u64,
    /// Policies referencing this rule group.
    pub used_by: Vec<String>,
    /// Whether this is a built-in rule group.
    pub builtin: bool,
}

/// Content feed / blocklist row (#137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistFeedRow {
    /// Feed name (e.g. `"Recommended User-Mode Blocklist"`, `"Vulnerable Driver Blocklist"`).
    pub name: String,
    /// Current feed version.
    pub current_version: String,
    /// Percentage of fleet on the latest version.
    pub fleet_pct: u8,
    /// Update mode (`auto` or `pinned`).
    pub update_mode: String,
    /// Summary of diff from previous feed version.
    pub latest_diff_summary: String,
}

/// Deployment ring status (#135, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentRow {
    /// Deployment ID.
    pub id: String,
    /// Policy name and revision.
    pub policy_revision: String,
    /// Current ring (`Canary 5%`, `Pilot 25%`, `Broad 100%`).
    pub ring: String,
    /// Gate state (`passing`, `paused`, `aborted`, `completed`).
    pub gate_state: String,
    /// Progress percentage (`0..=100`).
    pub progress_pct: u8,
}

/// Renders Rule Groups, Blocklists, and Staged Deployments / Emergency Lockdown (#134, #135, #137).
#[must_use]
pub fn render_deployments_and_feeds_page(
    ctx: &ConsoleContext,
    rule_groups: &[RuleGroupRow],
    blocklists: &[BlocklistFeedRow],
    deployments: &[DeploymentRow],
) -> Html {
    let mut rg_rows = el("tbody");
    for rg in rule_groups {
        rg_rows = rg_rows.elem(
            el("tr")
                .elem(el("td").text(&rg.name))
                .elem(el("td").text(&rg.rule_count.to_string()))
                .elem(el("td").text(&rg.used_by.join(", ")))
                .elem(el("td").child(render_badge(
                    if rg.builtin { "Built-in" } else { "Custom" },
                    "neutral",
                ))),
        );
    }

    let mut bl_rows = el("tbody");
    for bl in blocklists {
        bl_rows = bl_rows.elem(
            el("tr")
                .elem(el("td").text(&bl.name))
                .elem(el("td").child(bidi_ltr_code(&bl.current_version)))
                .elem(el("td").text(&format!("{}%", bl.fleet_pct)))
                .elem(el("td").child(render_badge(&bl.update_mode, "info")))
                .elem(el("td").text(&bl.latest_diff_summary)),
        );
    }

    let mut dep_rows = el("tbody");
    for d in deployments {
        dep_rows = dep_rows.elem(
            el("tr")
                .elem(el("td").text(&d.policy_revision))
                .elem(el("td").text(&d.ring))
                .elem(el("td").child(render_badge(&d.gate_state, "info")))
                .elem(el("td").text(&format!("{}%", d.progress_pct)))
                .elem(
                    el("td").elem(
                        el("div")
                            .class("btn-group")
                            .opt_child(render_can_button(
                                ctx,
                                "deploy.pause_resume",
                                "Pause / Resume",
                                "btn",
                                None,
                                false,
                            ))
                            .opt_child(render_can_button(
                                ctx,
                                "policy.rollback",
                                "Abort & Rollback",
                                "btn btn-danger",
                                None,
                                false,
                            )),
                    ),
                ),
        );
    }

    let lockdown_modal = render_confirm_modal(
        "modal-emergency-lockdown",
        "Activate Emergency Lockdown",
        "Emergency lockdown immediately tightens enforcement across all targeted rings and suspends self-approval.",
        Some("LOCKDOWN"),
        "/api/v1/deployments/lockdown",
        "Activate Emergency Lockdown",
        &ctx.csrf_token,
    );

    let content = Html::join(&[
        el("section")
            .id("lockdown")
            .class("card")
            .elem(
                el("div")
                    .class("card-header")
                    .elem(
                        el("h1")
                            .class("card-title")
                            .text(&ctx.t("policies-deployments-title")),
                    )
                    .elem(
                        el("div")
                            .class("btn-group")
                            .opt_child(render_can_button(
                                ctx,
                                "deploy.emergency_lockdown",
                                "Emergency Lockdown",
                                "btn btn-danger",
                                Some("modal-emergency-lockdown"),
                                true,
                            ))
                            .opt_child(render_can_button(
                                ctx,
                                "deploy.restore_from_lockdown",
                                "Restore from Lockdown",
                                "btn",
                                None,
                                false,
                            )),
                    ),
            )
            .elem(
                el("table")
                    .class("data-table")
                    .elem(
                        el("thead").elem(
                            el("tr")
                                .elem(el("th").text("Policy Revision"))
                                .elem(el("th").text("Ring"))
                                .elem(el("th").text("Gate State"))
                                .elem(el("th").text("Progress"))
                                .elem(el("th").text("Controls")),
                        ),
                    )
                    .elem(dep_rows),
            )
            .build(),
        el("div")
            .class("two-col")
            .elem(
                el("section")
                    .class("card")
                    .elem(
                        el("h2")
                            .class("card-title")
                            .text(&ctx.t("policies-rule-groups-title")),
                    )
                    .elem(el("table").class("data-table").elem(rg_rows)),
            )
            .elem(
                el("section")
                    .class("card")
                    .elem(
                        el("h2")
                            .class("card-title")
                            .text(&ctx.t("policies-blocklists-title")),
                    )
                    .elem(el("table").class("data-table").elem(bl_rows)),
            )
            .build(),
        lockdown_modal,
    ]);

    render_app_shell(ctx, &ctx.t("policies-deployments-title"), content)
}

/// View model for the Message & Dialog Designer page (#147).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageDesignerView {
    /// Template currently being edited/previewed.
    pub template: MessageTemplate,
    /// Preview scenario selected in the designer.
    pub scenario: PreviewScenario,
    /// Preview theme (`light`, `dark`, `high-contrast`).
    pub preview_theme: ConsoleTheme,
    /// Preview scale percentage (`100` or `200`).
    pub preview_scale_pct: u16,
    /// Preview locale tag (e.g. `"en-AU"`, `"ar"`).
    pub preview_locale: String,
    /// Whether requests are enabled in the simulated policy (tests Hide-Request rule).
    pub requests_enabled: bool,
}

/// Renders the Customisable Block/Prompt Message & Dialog Designer (#147) with
/// variable picker, conditional snippets, WCAG contrast readout, linter, and
/// live light/dark/high-contrast/locale preview.
#[must_use]
pub fn render_message_designer_page(ctx: &ConsoleContext, view: &MessageDesignerView) -> Html {
    let sample_ctx = VariableContext::sample_scenario(view.scenario);
    let rendered = render_message(
        &view.template,
        &view.preview_locale,
        &sample_ctx,
        view.requests_enabled,
    );
    let diagnostics = lint_template(&view.template);
    let copy = view.template.copy_for_locale(&view.preview_locale);

    let (bg_hex, fg_hex) = match &view.template.banner {
        BannerConfig::Solid {
            background_hex,
            text_hex,
        } => (background_hex.as_str(), text_hex.as_str()),
        BannerConfig::Image { text_hex, .. } => ("#1e293b", text_hex.as_str()),
    };
    let ratio_label = match contrast_ratio(fg_hex, bg_hex) {
        Some(r) => format!("WCAG Contrast: {r:.2}:1"),
        None => "WCAG Contrast: invalid hex".to_owned(),
    };

    let header = el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&ctx.t("policies-messages-title")))
                .elem(el("p").class("page-subtitle").text(&format!(
                    "Editing '{}' ({}) · Silent mode suppresses UI only (audit logging always preserved)",
                    view.template.name,
                    view.template.message_type.label()
                ))),
        )
        .elem(
            el("div")
                .class("btn-group")
                .opt_child(render_can_button(
                    ctx,
                    "message.manage",
                    "Save Template",
                    "btn btn-primary",
                    None,
                    false,
                ))
                .opt_child(render_can_button(
                    ctx,
                    "message.manage",
                    "Send Test to Device",
                    "btn",
                    None,
                    false,
                )),
        );

    // Editor form
    let mut var_picker = el("div").class("btn-group");
    for spec in VARIABLE_CATALOGUE.iter().take(12) {
        let token = format!("{{{}}}", spec.key);
        var_picker = var_picker.elem(
            el("button")
                .class("btn")
                .attr("type", "button")
                .attr("data-insert-var", &token)
                .attr("title", spec.description)
                .text(&token),
        );
    }

    let editor_card =
        el("section")
            .class("card")
            .elem(
                el("h2")
                    .class("card-title")
                    .text("Message Editor & Variable Picker"),
            )
            .elem(
                el("div")
                    .elem(
                        el("label")
                            .attr("for", "designer-title-input")
                            .text("Dialog Title"),
                    )
                    .elem(
                        el("input")
                            .id("designer-title-input")
                            .class("input")
                            .attr("type", "text")
                            .attr("name", "title")
                            .attr("value", copy.map_or("", |c| c.title.as_str())),
                    ),
            )
            .elem(
                el("div")
                    .elem(el("label").attr("for", "designer-body-input").text(
                        "Restricted Markdown Body (max 4000 chars, https:/mailto: links only)",
                    ))
                    .elem(
                        el("textarea")
                            .id("designer-body-input")
                            .class("textarea")
                            .attr("name", "body_markdown")
                            .text(copy.map_or("", |c| c.body_markdown.as_str())),
                    ),
            )
            .elem(
                el("div")
                    .class("btn-group")
                    .elem(
                        el("input")
                            .id("designer-banner-bg")
                            .class("input")
                            .attr("type", "text")
                            .attr("value", bg_hex)
                            .attr("aria-label", "Banner background hex"),
                    )
                    .elem(
                        el("input")
                            .id("designer-banner-fg")
                            .class("input")
                            .attr("type", "text")
                            .attr("value", fg_hex)
                            .attr("aria-label", "Banner text hex"),
                    )
                    .child(render_badge(&ratio_label, "info")),
            )
            .elem(
                el("h3")
                    .class("card-title")
                    .text("Quick Variable & Conditional Snippets"),
            )
            .elem(var_picker);

    // Live Preview Card
    let mut preview_buttons = el("div").class("dialog-preview-actions");
    for btn in &rendered.buttons {
        let cls = if btn.is_default {
            "btn btn-primary"
        } else {
            "btn"
        };
        if let Some(href) = &btn.href {
            preview_buttons =
                preview_buttons.elem(el("a").class(cls).attr("href", href).text(&btn.label));
        } else {
            preview_buttons = preview_buttons.elem(
                el("button")
                    .class(cls)
                    .attr("type", "button")
                    .text(&btn.label),
            );
        }
    }

    let preview_dir = crate::i18n::text_direction_for_locale(&view.preview_locale).as_html_attr();
    let preview_card = el("section")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(el("h2").class("card-title").text("Live Dialog Preview"))
                .elem(
                    el("div")
                        .class("btn-group")
                        .elem(
                            el("select")
                                .id("designer-preview-theme")
                                .class("select")
                                .attr("aria-label", "Preview theme")
                                .elem(el("option").attr("value", "light").text("Light"))
                                .elem(el("option").attr("value", "dark").text("Dark"))
                                .elem(
                                    el("option")
                                        .attr("value", "high-contrast")
                                        .text("High Contrast"),
                                ),
                        )
                        .elem(
                            el("select")
                                .id("designer-preview-scale")
                                .class("select")
                                .attr("aria-label", "Preview scale")
                                .elem(el("option").attr("value", "100").text("100% Scale"))
                                .elem(el("option").attr("value", "200").text("200% Scale")),
                        ),
                ),
        )
        .elem(
            el("div")
                .id("designer-preview-stage")
                .class("dialog-preview-stage")
                .attr("data-theme", view.preview_theme.as_attr())
                .attr("data-scale", &view.preview_scale_pct.to_string())
                .attr("dir", preview_dir)
                .elem(
                    el("div")
                        .class("dialog-preview-card")
                        .elem(
                            el("div")
                                .id("designer-preview-banner")
                                .class("dialog-preview-banner")
                                .elem(
                                    el("span")
                                        .id("designer-preview-title")
                                        .text(&rendered.title),
                                ),
                        )
                        .elem(
                            el("div")
                                .id("designer-preview-body")
                                .class("dialog-preview-body")
                                .child(rendered.body_html),
                        )
                        .elem(preview_buttons),
                ),
        );

    // Linter results
    let mut lint_ul = el("ul");
    if diagnostics.is_empty() {
        lint_ul = lint_ul.elem(el("li").child(render_badge("All linter checks passed", "ok")));
    } else {
        for d in &diagnostics {
            let tone = match d.severity {
                LintSeverity::Error => "danger",
                LintSeverity::Warning => "warn",
            };
            lint_ul = lint_ul.elem(
                el("li")
                    .child(render_badge(d.code, tone))
                    .text(&format!(" {}", d.message)),
            );
        }
    }
    let lint_section = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Template Linter"))
        .elem(lint_ul);

    let root = el("div")
        .id("message-designer-root")
        .elem(header)
        .elem(
            el("div")
                .class("two-col")
                .elem(editor_card)
                .elem(preview_card),
        )
        .elem(lint_section)
        .build();

    render_app_shell(ctx, &ctx.t("policies-messages-title"), root)
}
