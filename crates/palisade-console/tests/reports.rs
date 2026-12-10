//! Rendering, accessibility and snapshot tests for the report dashboards (#214).

use palisade_console::assets::{CONSOLE_CSS, CONSOLE_JS};
use palisade_console::pages::reports::{
    AgentHealthView, AssetCoverage, ControlOutcome, ControlRow, CountRow, E8PostureView,
    EvidenceQuality, ExecutiveView, ReadinessDay, ReadinessRow, ReadinessThresholds, ReadinessView,
    ReportTab, RiskAcceptanceSummary, RiskItem, RiskSeverity, StrategyPosture, StrategySummary,
    render_agent_health_body, render_agent_health_page, render_e8_posture_body,
    render_e8_posture_page, render_executive_body, render_executive_page, render_readiness_body,
    render_readiness_page,
};
use palisade_console::shell::{ConsoleContext, RolePreset, visible_nav_groups};

const XSS: &str = "<script>alert(1)</script>";

fn settings() -> insta::Settings {
    let mut s = insta::Settings::clone_current();
    s.set_prepend_module_to_snapshot(false);
    s.set_omit_expression(true);
    s.set_snapshot_path("snapshots/reports");
    s
}

/// Puts one tag per line so snapshot diffs stay readable.
fn pretty(html: &str) -> String {
    html.replace("><", ">\n<")
}

fn ctx() -> ConsoleContext {
    ConsoleContext::for_role(RolePreset::SuperAdmin)
}

fn control(id: &str, level: u8, outcome: ControlOutcome, trend: Vec<u64>) -> ControlRow {
    ControlRow {
        ism_id: id.to_owned(),
        title: format!("Requirement {id}"),
        maturity_level: level,
        outcome,
        evidence_quality: EvidenceQuality::Good,
        last_evaluated: "2026-12-10T00:00:00Z".to_owned(),
        trend_pct: trend,
        evidence_href: format!("/compliance/controls/{id}"),
    }
}

fn e8_view() -> E8PostureView {
    E8PostureView {
        evaluated_at: "2026-12-10T00:00:00Z".to_owned(),
        strategies: vec![
            StrategyPosture {
                name: "Application control".to_owned(),
                target_ml: 2,
                controls: vec![
                    control("ISM-0843", 1, ControlOutcome::Effective, vec![80, 90, 100]),
                    control("ISM-1490", 2, ControlOutcome::NotEffective, vec![50, 40]),
                    control("ISM-1656", 3, ControlOutcome::NoVisibility, Vec::new()),
                ],
            },
            StrategyPosture {
                name: "Restrict administrative privileges".to_owned(),
                target_ml: 2,
                controls: Vec::new(),
            },
        ],
        acceptances: RiskAcceptanceSummary {
            open: 4,
            expiring: 1,
            expired: 2,
            href: "/approvals/exceptions".to_owned(),
        },
        source_note: String::new(),
    }
}

fn readiness_view() -> ReadinessView {
    let today = 20_432;
    ReadinessView {
        today_epoch_day: today,
        thresholds: ReadinessThresholds::default(),
        rows: vec![
            ReadinessRow {
                name: "Lab".to_owned(),
                href: "/computers?q=group".to_owned(),
                computers: 3,
                audit_since_epoch_day: today - 10,
                days: vec![ReadinessDay {
                    epoch_day: today - 9,
                    would_block: 500,
                    unapproved_files: 9,
                }],
                pending_approvals: 1,
            },
            ReadinessRow {
                name: "Finance".to_owned(),
                href: String::new(),
                computers: 12,
                audit_since_epoch_day: today - 4,
                days: vec![ReadinessDay {
                    epoch_day: today - 1,
                    would_block: 250,
                    unapproved_files: 1,
                }],
                pending_approvals: 0,
            },
        ],
    }
}

fn agent_view() -> AgentHealthView {
    let row = |label: &str, count: u64| CountRow {
        label: label.to_owned(),
        count,
        href: format!("/computers?q={label}"),
    };
    AgentHealthView {
        total_computers: 10,
        agent_versions: vec![row("1.2.0", 8), row("1.1.0", 2)],
        os_editions: vec![row("Windows 11 Enterprise", 10)],
        modes: vec![row("enforce", 7), row("audit", 3)],
        policy_lag: row("Policy revision behind", 2),
        disabled: row("Disabled or unmanaged agents", 0),
        maintenance_or_override: row("Override codes and maintenance windows active", 1),
    }
}

fn executive_view() -> ExecutiveView {
    ExecutiveView {
        period_label: "Last 30 days".to_owned(),
        generated_at: "2026-12-10T00:00:00Z".to_owned(),
        coverage: vec![
            AssetCoverage {
                asset_class: "Workstations".to_owned(),
                total: 8,
                enforced: 6,
                href: "/computers?q=ws".to_owned(),
            },
            AssetCoverage {
                asset_class: "Servers".to_owned(),
                total: 2,
                enforced: 2,
                href: "/computers?q=srv".to_owned(),
            },
        ],
        blocked_events: 1234,
        would_block_events: 56,
        exceptions_open: 4,
        exceptions_expiring: 1,
        exceptions_expired: 0,
        groups_in_audit: 2,
        groups_ready: 1,
        e8: vec![StrategySummary {
            name: "Application control".to_owned(),
            achieved_ml: 1,
            target_ml: 2,
        }],
        top_risks: vec![RiskItem {
            severity: RiskSeverity::Medium,
            label: "2 workstations not enforcing".to_owned(),
            detail: "Audit computers are coverage gaps.".to_owned(),
            href: "/computers?q=ws".to_owned(),
        }],
    }
}

/// The page has no inline script, style or handlers and one `h1`; in the
/// dashboard body every chart is hidden from assistive technology and every
/// data table has a caption and column headers.
fn assert_accessible(page: &str, body: &str) {
    let html = page;
    assert_eq!(html.matches("<h1").count(), 1, "exactly one h1");
    for (i, _) in html.match_indices("<script") {
        let tag_end = html[i..].find('>').unwrap_or(html.len() - i);
        assert!(html[i..i + tag_end].contains(" src="), "inline script");
    }
    assert!(!html.contains(" style="), "inline style attribute");
    assert!(!html.contains(" onclick"), "inline handler");
    let html = body;
    for (i, _) in html.match_indices("<svg") {
        let tag_end = html[i..].find('>').unwrap_or(html.len() - i);
        assert!(
            html[i..i + tag_end].contains("aria-hidden=\"true\""),
            "chart without aria-hidden"
        );
    }
    let tables = html.matches("<table class=").count();
    assert_eq!(
        tables,
        html.matches("<caption").count(),
        "table without caption"
    );
    if tables > 0 {
        assert!(html.contains("<th scope=\"col\">"));
    }
}

#[test]
fn e8_posture_shows_labels_not_colour_alone_and_links_evidence() {
    let html = render_e8_posture_page(&ctx(), &e8_view()).into_string();
    assert_accessible(&html, render_e8_posture_body(&ctx(), &e8_view()).as_str());
    for label in ["Effective", "Not effective", "No visibility"] {
        assert!(
            html.contains(&format!(">{label}</span>")),
            "{label} missing"
        );
    }
    assert!(html.contains("href=\"/compliance/controls/ISM-0843\""));
    assert!(html.contains("Achieved ML1 of target ML2"));
    assert!(html.contains("Past expiry: 2"));
    assert!(html.contains("notice-danger"));
    assert!(html.contains("No controls evaluated yet for this strategy."));
    // The sparkline's values are given as text for screen readers.
    assert!(html.contains("<span class=\"sr-only\">80%, 90%, 100%</span>"));
    assert!(html.contains("aria-current=\"page\""));
}

#[test]
fn readiness_marks_ready_groups_and_projects_dates() {
    let html = render_readiness_page(&ctx(), &readiness_view()).into_string();
    assert_accessible(
        &html,
        render_readiness_body(&ctx(), &readiness_view()).as_str(),
    );
    assert!(html.contains(">Ready to enforce</span>"));
    assert!(html.contains("Not ready: 0 of 7 quiet days"));
    assert!(html.contains("2025-12-17"), "projected date missing");
    assert!(html.contains("Over threshold"));
    assert!(html.contains("name=\"window\""));
    assert!(html.contains("<label for=\"readiness-window\">"));

    let empty = render_readiness_page(&ctx(), &ReadinessView::default()).into_string();
    assert!(empty.contains("No groups are in audit mode."));
}

#[test]
fn agent_health_charts_have_table_alternatives() {
    let html = render_agent_health_page(&ctx(), &agent_view()).into_string();
    assert_accessible(
        &html,
        render_agent_health_body(&ctx(), &agent_view()).as_str(),
    );
    assert_eq!(html.matches("<summary>Data table</summary>").count(), 3);
    assert!(html.contains("<rect class=\"bar-svg-fill\" width=\"100\""));
    assert!(html.contains("<rect class=\"bar-svg-fill\" width=\"25\""));
    assert!(html.contains(">Attention</span>"));
    assert!(html.contains(">Clear</span>"));
}

#[test]
fn executive_summary_is_printable_without_inline_script() {
    let html = render_executive_page(&ctx(), &executive_view()).into_string();
    assert_accessible(
        &html,
        render_executive_body(&ctx(), &executive_view()).as_str(),
    );
    assert!(html.contains("80%"), "enforced share");
    assert!(html.contains("1,234"));
    assert!(html.contains("data-print"));
    assert!(html.contains("1 of 2"));
    assert!(CONSOLE_JS.contains("[data-print]"));
    assert!(CONSOLE_JS.contains("window.print()"));
    assert!(CONSOLE_CSS.contains("@media print"));
}

#[test]
fn untrusted_text_is_escaped() {
    let mut view = e8_view();
    view.strategies[0].name = XSS.to_owned();
    view.strategies[0].controls[0].title = XSS.to_owned();
    view.strategies[0].controls[0].evidence_href = "javascript:alert(1)".to_owned();
    let html = render_e8_posture_body(&ctx(), &view).into_string();
    assert!(!html.contains(XSS));
    assert!(!html.contains("javascript:"));
    assert!(html.contains("&lt;script&gt;"));

    let mut exec = executive_view();
    exec.top_risks[0].label = XSS.to_owned();
    let html = render_executive_body(&ctx(), &exec).into_string();
    assert!(!html.contains(XSS));
}

#[test]
fn report_navigation_follows_permissions() {
    let hrefs = |role: RolePreset| -> Vec<&'static str> {
        visible_nav_groups(&ConsoleContext::for_role(role))
            .into_iter()
            .flat_map(|g| g.items.into_iter().map(|i| i.href))
            .filter(|h| h.starts_with("/reports"))
            .collect()
    };
    assert_eq!(
        hrefs(RolePreset::SuperAdmin),
        ReportTab::ALL.map(ReportTab::path).to_vec()
    );
    // Auditors hold compliance.view and computer.view.
    assert_eq!(hrefs(RolePreset::Auditor).len(), 4);
    // Read-only users see fleet reports but not compliance reports.
    assert_eq!(
        hrefs(RolePreset::ReadOnly),
        vec!["/reports/readiness", "/reports/agents"]
    );
    let html = render_readiness_body(
        &ConsoleContext::for_role(RolePreset::ReadOnly),
        &readiness_view(),
    )
    .into_string();
    assert!(!html.contains("href=\"/reports/e8\""));
}

#[test]
fn report_bodies_match_snapshots() {
    let c = ctx();
    settings().bind(|| {
        insta::assert_snapshot!(
            "e8_posture",
            pretty(render_e8_posture_body(&c, &e8_view()).as_str())
        );
        insta::assert_snapshot!(
            "readiness",
            pretty(render_readiness_body(&c, &readiness_view()).as_str())
        );
        insta::assert_snapshot!(
            "agent_health",
            pretty(render_agent_health_body(&c, &agent_view()).as_str())
        );
        insta::assert_snapshot!(
            "executive",
            pretty(render_executive_body(&c, &executive_view()).as_str())
        );
    });
}
