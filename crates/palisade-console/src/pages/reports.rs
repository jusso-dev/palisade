//! Compliance and fleet dashboards (#214): executive summary, enforcement
//! readiness, agent and fleet health, and Essential Eight posture.
//!
//! Every page is server-rendered with no inline script or style. Charts are
//! inline SVG sized only by presentation attributes, so they work under the
//! strict `style-src 'self'` policy. Each chart is decorative
//! (`aria-hidden`) next to visible text, and has a data-table alternative.
//! Every outcome shows a text label as well as a colour.

use serde::{Deserialize, Serialize};

use palisade_proto::events::Timestamp;

use crate::html::{Html, el, url_encode};
use crate::i18n::format_number;
use crate::shell::{ConsoleContext, render_app_shell, render_badge};

const SECONDS_PER_DAY: i64 = 86_400;

/// One of the report dashboards (#214).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportTab {
    /// Printable executive summary.
    Executive,
    /// Enforcement readiness of audit-mode groups.
    Readiness,
    /// Agent and fleet health.
    AgentHealth,
    /// Essential Eight posture per strategy and ISM control.
    E8Posture,
}

impl ReportTab {
    /// Every dashboard, in navigation order.
    pub const ALL: [Self; 4] = [
        Self::Executive,
        Self::Readiness,
        Self::AgentHealth,
        Self::E8Posture,
    ];

    /// Route path of the dashboard.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Executive => "/reports/executive",
            Self::Readiness => "/reports/readiness",
            Self::AgentHealth => "/reports/agents",
            Self::E8Posture => "/reports/e8",
        }
    }

    /// Localisation key of the dashboard title.
    #[must_use]
    pub const fn title_key(self) -> &'static str {
        match self {
            Self::Executive => "reports-executive-title",
            Self::Readiness => "reports-readiness-title",
            Self::AgentHealth => "reports-agents-title",
            Self::E8Posture => "reports-e8-title",
        }
    }

    /// Permission needed to view the dashboard.
    #[must_use]
    pub const fn required_permission(self) -> &'static str {
        match self {
            Self::Executive | Self::E8Posture => "compliance.view",
            Self::Readiness | Self::AgentHealth => "computer.view",
        }
    }
}

// ============================================================================
// Essential Eight posture
// ============================================================================

/// Assessment outcome of one ISM control, using the outcome names of the
/// ASD Essential Eight assessment process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlOutcome {
    /// The control is implemented and effective.
    Effective,
    /// An alternate control meets the intent.
    AlternateControl,
    /// Implemented, but not everywhere or not effectively.
    NotEffective,
    /// Not implemented at all.
    NotImplemented,
    /// Does not apply to this environment.
    NotApplicable,
    /// No evidence is available to decide.
    NoVisibility,
}

impl ControlOutcome {
    /// Text label shown next to the colour.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Effective => "Effective",
            Self::AlternateControl => "Alternate control",
            Self::NotEffective => "Not effective",
            Self::NotImplemented => "Not implemented",
            Self::NotApplicable => "Not applicable",
            Self::NoVisibility => "No visibility",
        }
    }

    /// Badge tone.
    #[must_use]
    pub const fn tone(self) -> &'static str {
        match self {
            Self::Effective | Self::AlternateControl => "ok",
            Self::NotEffective | Self::NotImplemented => "danger",
            Self::NoVisibility => "warn",
            Self::NotApplicable => "neutral",
        }
    }

    /// Whether the outcome satisfies the control for maturity purposes.
    #[must_use]
    pub const fn meets_requirement(self) -> bool {
        matches!(
            self,
            Self::Effective | Self::AlternateControl | Self::NotApplicable
        )
    }
}

/// Quality of the evidence behind an outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceQuality {
    /// Tested by a harness on the host.
    Excellent,
    /// Configuration reviewed in the system UI.
    Good,
    /// Indirect evidence, for example logs.
    Fair,
    /// Policy or interview only.
    Poor,
    /// No evidence.
    None,
}

impl EvidenceQuality {
    /// Text label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Excellent => "Excellent",
            Self::Good => "Good",
            Self::Fair => "Fair",
            Self::Poor => "Poor",
            Self::None => "None",
        }
    }
}

/// One ISM control row in the posture grid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRow {
    /// ISM identifier, for example `ISM-0843`.
    pub ism_id: String,
    /// Short requirement text.
    pub title: String,
    /// Lowest maturity level that requires the control (`1..=3`).
    pub maturity_level: u8,
    /// Current outcome.
    pub outcome: ControlOutcome,
    /// Quality of the evidence.
    pub evidence_quality: EvidenceQuality,
    /// When the outcome was evaluated (RFC 3339), or empty if never.
    pub last_evaluated: String,
    /// Share of in-scope hosts passing over recent evaluations, oldest first.
    pub trend_pct: Vec<u64>,
    /// Drill-down to the failing hosts or evidence, or empty for none.
    pub evidence_href: String,
}

/// One Essential Eight strategy with its controls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyPosture {
    /// Strategy name.
    pub name: String,
    /// Target maturity level (`1..=3`).
    pub target_ml: u8,
    /// Controls evaluated for the strategy.
    pub controls: Vec<ControlRow>,
}

impl StrategyPosture {
    /// Highest maturity level whose controls, and every lower level's, all
    /// meet the requirement. A level with no evaluated controls is not
    /// achieved, so a strategy with no evidence is at level 0.
    #[must_use]
    pub fn achieved_ml(&self) -> u8 {
        let mut achieved = 0;
        for level in 1..=3_u8 {
            let mut at_level = self
                .controls
                .iter()
                .filter(|c| c.maturity_level == level)
                .peekable();
            if at_level.peek().is_none() || !at_level.all(|c| c.outcome.meets_requirement()) {
                break;
            }
            achieved = level;
        }
        achieved
    }
}

/// Accepted risks (governed exceptions) shown in the posture banner.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAcceptanceSummary {
    /// Active accepted risks.
    pub open: u64,
    /// Active accepted risks that expire or are due for review within 30 days.
    pub expiring: u64,
    /// Accepted risks past expiry.
    pub expired: u64,
    /// Link to the exception register.
    pub href: String,
}

/// View model for the Essential Eight posture dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct E8PostureView {
    /// When the posture was evaluated (RFC 3339).
    pub evaluated_at: String,
    /// Strategies in display order.
    pub strategies: Vec<StrategyPosture>,
    /// Accepted risks banner.
    pub acceptances: RiskAcceptanceSummary,
    /// Optional note on the source of the evaluations.
    pub source_note: String,
}

// ============================================================================
// Enforcement readiness
// ============================================================================

/// Thresholds a group must stay under, every day of the window, to be ready
/// to enforce.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessThresholds {
    /// Consecutive quiet days required (`1..=30`).
    pub window_days: u32,
    /// Most distinct unapproved files per day.
    pub max_unapproved_per_day: u64,
    /// Most would-block events per day.
    pub max_would_block_per_day: u64,
}

impl Default for ReadinessThresholds {
    fn default() -> Self {
        Self {
            window_days: 7,
            max_unapproved_per_day: 2,
            max_would_block_per_day: 200,
        }
    }
}

impl ReadinessThresholds {
    /// Returns the thresholds with the window limited to `1..=30` days.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            window_days: self.window_days.clamp(1, 30),
            ..self
        }
    }
}

/// Activity for one completed day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessDay {
    /// Days since 1970-01-01 (UTC).
    pub epoch_day: i64,
    /// Would-block events that day.
    pub would_block: u64,
    /// Distinct unapproved files that day.
    pub unapproved_files: u64,
}

/// One audit-mode group (or policy scope) being tracked toward enforce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessRow {
    /// Group name.
    pub name: String,
    /// Drill-down to the group's computers.
    pub href: String,
    /// Computers in the group.
    pub computers: u64,
    /// Epoch day the group entered audit mode.
    pub audit_since_epoch_day: i64,
    /// Daily activity for completed days, any order; missing days are quiet.
    pub days: Vec<ReadinessDay>,
    /// Open approval requests from the group.
    pub pending_approvals: u64,
}

/// Result of [`evaluate_readiness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessVerdict {
    /// Ready to enforce now.
    pub ready: bool,
    /// Consecutive quiet completed days, up to the window.
    pub quiet_days: u32,
    /// Further quiet days needed; `0` when ready.
    pub days_to_ready: u32,
    /// Completed days in audit mode.
    pub days_in_audit: i64,
}

/// Decides whether `row` is ready to enforce on `today_epoch_day`.
///
/// Only completed days count: the streak walks back from yesterday to the
/// day the group entered audit, and a day over either threshold ends it.
/// Days with no recorded activity are quiet.
#[must_use]
pub fn evaluate_readiness(
    row: &ReadinessRow,
    today_epoch_day: i64,
    thresholds: ReadinessThresholds,
) -> ReadinessVerdict {
    let t = thresholds.clamped();
    let mut quiet = 0_u32;
    let mut day = today_epoch_day.saturating_sub(1);
    while quiet < t.window_days && day >= row.audit_since_epoch_day {
        let (would_block, unapproved) =
            row.days
                .iter()
                .filter(|d| d.epoch_day == day)
                .fold((0_u64, 0_u64), |(w, u), d| {
                    (
                        w.saturating_add(d.would_block),
                        u.saturating_add(d.unapproved_files),
                    )
                });
        if would_block > t.max_would_block_per_day || unapproved > t.max_unapproved_per_day {
            break;
        }
        quiet += 1;
        day = day.saturating_sub(1);
    }
    ReadinessVerdict {
        ready: quiet >= t.window_days,
        quiet_days: quiet,
        days_to_ready: t.window_days.saturating_sub(quiet),
        days_in_audit: today_epoch_day
            .saturating_sub(row.audit_since_epoch_day)
            .max(0),
    }
}

/// View model for the enforcement readiness dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessView {
    /// Today, as days since 1970-01-01 (UTC).
    pub today_epoch_day: i64,
    /// Thresholds in force.
    pub thresholds: ReadinessThresholds,
    /// Audit-mode groups.
    pub rows: Vec<ReadinessRow>,
}

// ============================================================================
// Agent and fleet health
// ============================================================================

/// A labelled count with an optional drill-down.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountRow {
    /// Label.
    pub label: String,
    /// Count.
    pub count: u64,
    /// Drill-down link, or empty.
    pub href: String,
}

/// View model for the agent and fleet health dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHealthView {
    /// Computers in scope.
    pub total_computers: u64,
    /// Computers per agent version, most common first.
    pub agent_versions: Vec<CountRow>,
    /// Computers per OS edition, most common first.
    pub os_editions: Vec<CountRow>,
    /// Computers per enforcement mode.
    pub modes: Vec<CountRow>,
    /// Computers whose applied policy revisions lag the desired ones.
    pub policy_lag: CountRow,
    /// Disabled or unmanaged agents.
    pub disabled: CountRow,
    /// Hosts with an active override code, plus active maintenance windows.
    pub maintenance_or_override: CountRow,
}

// ============================================================================
// Executive summary
// ============================================================================

/// Enforcement coverage of one asset class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetCoverage {
    /// Asset class label.
    pub asset_class: String,
    /// Computers in the class.
    pub total: u64,
    /// Computers enforcing.
    pub enforced: u64,
    /// Drill-down to the unenforced computers.
    pub href: String,
}

/// Severity of a top risk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskSeverity {
    /// High.
    High,
    /// Medium.
    Medium,
    /// Low.
    Low,
}

impl RiskSeverity {
    const fn label(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }

    const fn tone(self) -> &'static str {
        match self {
            Self::High => "danger",
            Self::Medium => "warn",
            Self::Low => "info",
        }
    }
}

/// One entry in the executive top-risks list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskItem {
    /// Severity.
    pub severity: RiskSeverity,
    /// Short headline.
    pub label: String,
    /// Supporting detail.
    pub detail: String,
    /// Drill-down link, or empty.
    pub href: String,
}

/// Achieved and target maturity of one strategy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategySummary {
    /// Strategy name.
    pub name: String,
    /// Achieved maturity level.
    pub achieved_ml: u8,
    /// Target maturity level.
    pub target_ml: u8,
}

/// View model for the printable executive summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutiveView {
    /// Reporting period label, for example `"Last 30 days"`.
    pub period_label: String,
    /// When the report was generated (RFC 3339).
    pub generated_at: String,
    /// Coverage by asset class.
    pub coverage: Vec<AssetCoverage>,
    /// Blocked executions in the period (block list and enforcement hits).
    pub blocked_events: u64,
    /// Audit-mode would-block events in the period.
    pub would_block_events: u64,
    /// Open governed exceptions.
    pub exceptions_open: u64,
    /// Exceptions expiring or due for review within 30 days.
    pub exceptions_expiring: u64,
    /// Exceptions past expiry.
    pub exceptions_expired: u64,
    /// Groups in audit mode.
    pub groups_in_audit: u64,
    /// Audit-mode groups that meet the readiness thresholds.
    pub groups_ready: u64,
    /// Essential Eight maturity per strategy.
    pub e8: Vec<StrategySummary>,
    /// Top risks, most severe first.
    pub top_risks: Vec<RiskItem>,
}

impl ExecutiveView {
    /// Enforced share of all computers, as a whole percentage.
    #[must_use]
    pub fn enforced_pct(&self) -> u64 {
        let (enforced, total) = self.coverage.iter().fold((0_u64, 0_u64), |(e, t), c| {
            (e.saturating_add(c.enforced), t.saturating_add(c.total))
        });
        pct(enforced, total)
    }
}

// ============================================================================
// Rendering
// ============================================================================

fn pct(part: u64, whole: u64) -> u64 {
    part.saturating_mul(100)
        .checked_div(whole)
        .unwrap_or(0)
        .min(100)
}

/// Formats an epoch day as `YYYY-MM-DD`.
#[must_use]
pub fn epoch_day_label(epoch_day: i64) -> String {
    epoch_day
        .checked_mul(SECONDS_PER_DAY)
        .and_then(|s| s.checked_mul(1_000_000))
        .and_then(Timestamp::from_unix_micros)
        .map(|t| t.to_string().chars().take(10).collect())
        .unwrap_or_default()
}

fn render_tabs(ctx: &ConsoleContext, active: ReportTab) -> Html {
    let mut tabs = el("nav")
        .class("tabs no-print")
        .attr("aria-label", &ctx.t("nav-reports"));
    for tab in ReportTab::ALL {
        if !ctx.can(tab.required_permission()) {
            continue;
        }
        let mut a = el("a")
            .class("tab-link")
            .attr("href", tab.path())
            .text(&ctx.t(tab.title_key()));
        if tab == active {
            a = a.attr("aria-current", "page");
        }
        tabs = tabs.elem(a);
    }
    tabs.build()
}

fn page_header(ctx: &ConsoleContext, tab: ReportTab, subtitle: &str, actions: Html) -> Html {
    el("div")
        .class("page-header")
        .elem(
            el("div")
                .elem(el("h1").class("page-title").text(&ctx.t(tab.title_key())))
                .elem(el("p").class("page-subtitle").text(subtitle)),
        )
        .opt_child(
            (!actions.is_empty())
                .then(|| el("div").class("btn-group no-print").child(actions).build()),
        )
        .build()
}

fn link_or_text(label: &str, href: &str) -> Html {
    if href.is_empty() {
        Html::text(label)
    } else {
        el("a").attr("href", href).text(label).build()
    }
}

fn kpi(label: &str, value: &str, meta: Html) -> Html {
    el("div")
        .class("kpi-card")
        .elem(el("div").class("kpi-label").text(label))
        .elem(el("div").class("kpi-value").text(value))
        .elem(el("div").class("kpi-meta").child(meta))
        .build()
}

/// Horizontal bar, decorative: the value is always shown as text beside it.
fn bar(value: u64, max: u64) -> Html {
    let width = pct(value, max.max(1));
    el("svg")
        .class("bar-svg")
        .attr("viewBox", "0 0 100 8")
        .attr("preserveAspectRatio", "none")
        .attr("aria-hidden", "true")
        .attr("focusable", "false")
        .elem(
            el("rect")
                .class("bar-svg-track")
                .attr("width", "100")
                .attr("height", "8"),
        )
        .elem(
            el("rect")
                .class("bar-svg-fill")
                .attr("width", &width.to_string())
                .attr("height", "8"),
        )
        .build()
}

/// Decorative sparkline over `values`, oldest first.
fn sparkline(values: &[u64]) -> Html {
    if values.len() < 2 {
        return el("span").class("kpi-meta").text("No history yet").build();
    }
    let max = values.iter().copied().max().unwrap_or(0).max(1);
    let last = u64::try_from(values.len() - 1).unwrap_or(1).max(1);
    let points: Vec<String> = values
        .iter()
        .zip(0_u64..)
        .map(|(v, i)| {
            let x = i.saturating_mul(100) / last;
            let y = 23_u64.saturating_sub(v.saturating_mul(22) / max);
            format!("{x},{y}")
        })
        .collect();
    el("svg")
        .class("sparkline")
        .attr("viewBox", "0 0 100 24")
        .attr("preserveAspectRatio", "none")
        .attr("aria-hidden", "true")
        .attr("focusable", "false")
        .elem(
            el("polyline")
                .attr("points", &points.join(" "))
                .attr("vector-effect", "non-scaling-stroke"),
        )
        .build()
}

/// Accessible data table with a caption and column headers.
fn data_table(caption: &str, headers: &[&str], rows: Vec<Vec<Html>>) -> Html {
    let mut head = el("tr");
    for h in headers {
        head = head.elem(el("th").attr("scope", "col").text(h));
    }
    let mut body = el("tbody");
    if rows.is_empty() {
        let span = headers.len().max(1).to_string();
        body = body.elem(el("tr").elem(el("td").attr("colspan", &span).text("No data")));
    }
    for row in rows {
        let mut tr = el("tr");
        for cell in row {
            tr = tr.elem(el("td").child(cell));
        }
        body = body.elem(tr);
    }
    el("div")
        .class("table-wrap")
        .elem(
            el("table")
                .class("data-table")
                .elem(el("caption").class("table-caption").text(caption))
                .elem(el("thead").elem(head))
                .elem(body),
        )
        .build()
}

/// A bar chart card with its data-table alternative.
fn count_chart_card(title: &str, rows: &[CountRow], value_header: &str) -> Html {
    let max = rows.iter().map(|r| r.count).max().unwrap_or(0);
    let mut chart = el("div").class("bar-chart").attr("aria-hidden", "true");
    for r in rows {
        chart = chart.elem(
            el("div")
                .class("bar-row")
                .elem(el("span").text(&r.label))
                .child(bar(r.count, max))
                .elem(el("span").text(&r.count.to_string())),
        );
    }
    let table_rows = rows
        .iter()
        .map(|r| {
            vec![
                link_or_text(&r.label, &r.href),
                Html::text(&r.count.to_string()),
            ]
        })
        .collect();
    el("section")
        .class("card")
        .elem(el("h2").class("card-title").text(title))
        .elem(chart)
        .elem(
            el("details")
                .elem(el("summary").text("Data table"))
                .child(data_table(title, &["Label", value_header], table_rows)),
        )
        .build()
}

// ---------------------------------------------------------------------------
// E8 posture
// ---------------------------------------------------------------------------

/// Renders the body of the Essential Eight posture dashboard.
#[must_use]
pub fn render_e8_posture_body(ctx: &ConsoleContext, view: &E8PostureView) -> Html {
    let header = page_header(
        ctx,
        ReportTab::E8Posture,
        &format!("Evaluated {}", view.evaluated_at),
        Html::empty(),
    );

    let a = &view.acceptances;
    let banner_tone = if a.expired > 0 {
        "danger"
    } else if a.expiring > 0 {
        "warn"
    } else {
        "info"
    };
    let banner = el("section")
        .class(&format!("card notice notice-{banner_tone}"))
        .attr("role", "status")
        .attr("aria-label", "Accepted risks")
        .elem(el("h2").class("card-title").text("Accepted risks"))
        .elem(
            el("p")
                .child(render_badge(&format!("Open: {}", a.open), "info"))
                .text(" ")
                .child(render_badge(
                    &format!("Expiring within 30 days: {}", a.expiring),
                    if a.expiring > 0 { "warn" } else { "ok" },
                ))
                .text(" ")
                .child(render_badge(
                    &format!("Past expiry: {}", a.expired),
                    if a.expired > 0 { "danger" } else { "ok" },
                ))
                .text(" ")
                .child(link_or_text("Review the exception register", &a.href)),
        );

    let mut summary_rows = Vec::new();
    for s in &view.strategies {
        let achieved = s.achieved_ml();
        let tone = if achieved >= s.target_ml {
            "ok"
        } else {
            "warn"
        };
        summary_rows.push(vec![
            Html::text(&s.name),
            render_badge(&format!("ML{achieved}"), tone),
            Html::text(&format!("ML{}", s.target_ml)),
            Html::text(&s.controls.len().to_string()),
        ]);
    }
    let summary = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Maturity by strategy"))
        .child(data_table(
            "Achieved and target maturity level per Essential Eight strategy",
            &["Strategy", "Achieved", "Target", "Controls evaluated"],
            summary_rows,
        ));

    let mut sections = vec![header, render_tabs(ctx, ReportTab::E8Posture)];
    sections.push(banner.build());
    if !view.source_note.is_empty() {
        sections.push(
            el("p")
                .class("page-subtitle")
                .text(&view.source_note)
                .build(),
        );
    }
    sections.push(summary.build());

    for s in &view.strategies {
        let mut rows = Vec::new();
        for c in &s.controls {
            let control_cell = if c.evidence_href.is_empty() {
                el("span").class("mono nowrap").text(&c.ism_id).build()
            } else {
                el("a")
                    .class("mono nowrap")
                    .attr("href", &c.evidence_href)
                    .attr("aria-label", &format!("{} evidence", c.ism_id))
                    .text(&c.ism_id)
                    .build()
            };
            let trend_text = c
                .trend_pct
                .iter()
                .map(|v| format!("{v}%"))
                .collect::<Vec<_>>()
                .join(", ");
            rows.push(vec![
                control_cell,
                Html::text(&c.title),
                Html::text(&format!("ML{}", c.maturity_level)),
                render_badge(c.outcome.label(), c.outcome.tone()),
                Html::text(c.evidence_quality.label()),
                el("span")
                    .class("nowrap")
                    .text(if c.last_evaluated.is_empty() {
                        "Never"
                    } else {
                        &c.last_evaluated
                    })
                    .build(),
                el("span")
                    .child(sparkline(&c.trend_pct))
                    .opt_child(
                        (!trend_text.is_empty())
                            .then(|| el("span").class("sr-only").text(&trend_text).build()),
                    )
                    .build(),
            ]);
        }
        let achieved = s.achieved_ml();
        let body = if s.controls.is_empty() {
            el("p")
                .class("page-subtitle")
                .text("No controls evaluated yet for this strategy.")
                .build()
        } else {
            data_table(
                &format!("{} ISM controls", s.name),
                &[
                    "Control",
                    "Requirement",
                    "Level",
                    "Outcome",
                    "Evidence",
                    "Last evaluated",
                    "Trend",
                ],
                rows,
            )
        };
        sections.push(
            el("section")
                .class("card")
                .elem(
                    el("div")
                        .class("card-header")
                        .elem(el("h2").class("card-title").text(&s.name))
                        .child(render_badge(
                            &format!("Achieved ML{achieved} of target ML{}", s.target_ml),
                            if achieved >= s.target_ml {
                                "ok"
                            } else {
                                "warn"
                            },
                        )),
                )
                .child(body)
                .build(),
        );
    }
    Html::join(&sections)
}

/// Renders the Essential Eight posture dashboard page.
#[must_use]
pub fn render_e8_posture_page(ctx: &ConsoleContext, view: &E8PostureView) -> Html {
    render_app_shell(
        ctx,
        &ctx.t(ReportTab::E8Posture.title_key()),
        render_e8_posture_body(ctx, view),
    )
}

// ---------------------------------------------------------------------------
// Readiness
// ---------------------------------------------------------------------------

/// Renders the body of the enforcement readiness dashboard.
#[must_use]
pub fn render_readiness_body(ctx: &ConsoleContext, view: &ReadinessView) -> Html {
    let t = view.thresholds.clamped();
    let header = page_header(
        ctx,
        ReportTab::Readiness,
        &format!(
            "Ready to enforce after {} consecutive days with at most {} new unapproved files and {} would-block events per day",
            t.window_days, t.max_unapproved_per_day, t.max_would_block_per_day
        ),
        Html::empty(),
    );

    let form = el("form")
        .class("table-toolbar no-print")
        .attr("method", "get")
        .attr("action", ReportTab::Readiness.path())
        .attr("aria-label", "Readiness thresholds")
        .child(number_field(
            "window",
            "Quiet days",
            u64::from(t.window_days),
        ))
        .child(number_field(
            "max_new",
            "Max unapproved files per day",
            t.max_unapproved_per_day,
        ))
        .child(number_field(
            "max_block",
            "Max would-block events per day",
            t.max_would_block_per_day,
        ))
        .elem(
            el("button")
                .class("btn")
                .attr("type", "submit")
                .text("Apply"),
        );

    let mut sections = vec![header, render_tabs(ctx, ReportTab::Readiness), form.build()];

    if view.rows.is_empty() {
        sections.push(
            el("section")
                .class("card")
                .elem(
                    el("p")
                        .class("page-subtitle")
                        .text("No groups are in audit mode."),
                )
                .build(),
        );
        return Html::join(&sections);
    }

    let mut overview = Vec::new();
    let mut detail_cards = Vec::new();
    for row in &view.rows {
        let v = evaluate_readiness(row, view.today_epoch_day, t);
        let status = if v.ready {
            render_badge("Ready to enforce", "ok")
        } else {
            render_badge(
                &format!(
                    "Not ready: {} of {} quiet days",
                    v.quiet_days, t.window_days
                ),
                "warn",
            )
        };
        let projected = if v.ready {
            "Now".to_owned()
        } else {
            epoch_day_label(
                view.today_epoch_day
                    .saturating_add(i64::from(v.days_to_ready)),
            )
        };

        // Completed days, oldest first, over at most twice the window.
        let span = i64::from(t.window_days).saturating_mul(2);
        let first = view
            .today_epoch_day
            .saturating_sub(span)
            .max(row.audit_since_epoch_day);
        let mut series = Vec::new();
        let mut day = first;
        while day < view.today_epoch_day {
            let (w, u) =
                row.days
                    .iter()
                    .filter(|d| d.epoch_day == day)
                    .fold((0_u64, 0_u64), |(w, u), d| {
                        (
                            w.saturating_add(d.would_block),
                            u.saturating_add(d.unapproved_files),
                        )
                    });
            series.push((day, w, u));
            day = day.saturating_add(1);
        }
        let wb: Vec<u64> = series.iter().map(|s| s.1).collect();

        overview.push(vec![
            link_or_text(&row.name, &row.href),
            Html::text(&row.computers.to_string()),
            Html::text(&v.days_in_audit.to_string()),
            sparkline(&wb),
            Html::text(&row.pending_approvals.to_string()),
            status,
            Html::text(&projected),
        ]);

        let day_rows = series
            .iter()
            .map(|(d, w, u)| {
                let over = *w > t.max_would_block_per_day || *u > t.max_unapproved_per_day;
                vec![
                    Html::text(&epoch_day_label(*d)),
                    Html::text(&w.to_string()),
                    Html::text(&u.to_string()),
                    if over {
                        render_badge("Over threshold", "danger")
                    } else {
                        render_badge("Quiet", "ok")
                    },
                ]
            })
            .collect();
        detail_cards.push(
            el("details")
                .class("card")
                .elem(el("summary").text(&format!("{}: daily activity", row.name)))
                .child(data_table(
                    &format!("{} daily would-block events and unapproved files", row.name),
                    &["Day", "Would-block events", "Unapproved files", "Status"],
                    day_rows,
                ))
                .build(),
        );
    }

    sections.push(
        el("section")
            .class("card")
            .elem(el("h2").class("card-title").text("Audit-mode groups"))
            .child(data_table(
                "Enforcement readiness per audit-mode group",
                &[
                    "Group",
                    "Computers",
                    "Days in audit",
                    "Would-block trend",
                    "Pending approvals",
                    "Status",
                    "Projected ready date",
                ],
                overview,
            ))
            .build(),
    );
    sections.extend(detail_cards);
    Html::join(&sections)
}

fn number_field(name: &str, label: &str, value: u64) -> Html {
    let id = format!("readiness-{name}");
    el("label")
        .attr("for", &id)
        .text(label)
        .text(" ")
        .elem(
            el("input")
                .class("input")
                .id(&id)
                .attr("type", "number")
                .attr("min", "0")
                .attr("name", name)
                .attr("value", &value.to_string()),
        )
        .build()
}

/// Renders the enforcement readiness dashboard page.
#[must_use]
pub fn render_readiness_page(ctx: &ConsoleContext, view: &ReadinessView) -> Html {
    render_app_shell(
        ctx,
        &ctx.t(ReportTab::Readiness.title_key()),
        render_readiness_body(ctx, view),
    )
}

// ---------------------------------------------------------------------------
// Agent health
// ---------------------------------------------------------------------------

/// Renders the body of the agent and fleet health dashboard.
#[must_use]
pub fn render_agent_health_body(ctx: &ConsoleContext, view: &AgentHealthView) -> Html {
    let loc = &ctx.locale;
    let header = page_header(
        ctx,
        ReportTab::AgentHealth,
        &format!(
            "{} computers in scope",
            format_number(view.total_computers, loc)
        ),
        Html::empty(),
    );
    let tile = |row: &CountRow, bad_tone: &str| {
        let tone = if row.count > 0 { bad_tone } else { "ok" };
        kpi(
            &row.label,
            &format_number(row.count, loc),
            el("span")
                .child(render_badge(
                    if row.count > 0 { "Attention" } else { "Clear" },
                    tone,
                ))
                .text(" ")
                .child(link_or_text(
                    "View computers",
                    if row.count > 0 { &row.href } else { "" },
                ))
                .build(),
        )
    };
    let kpis = el("section")
        .class("kpi-grid")
        .attr("aria-label", "Fleet health indicators")
        .child(tile(&view.policy_lag, "warn"))
        .child(tile(&view.disabled, "danger"))
        .child(tile(&view.maintenance_or_override, "warn"));

    let charts = el("div")
        .class("two-col")
        .child(count_chart_card(
            "Agent versions",
            &view.agent_versions,
            "Computers",
        ))
        .child(count_chart_card(
            "Operating systems",
            &view.os_editions,
            "Computers",
        ))
        .child(count_chart_card(
            "Enforcement modes",
            &view.modes,
            "Computers",
        ));

    Html::join(&[
        header,
        render_tabs(ctx, ReportTab::AgentHealth),
        kpis.build(),
        charts.build(),
    ])
}

/// Renders the agent and fleet health dashboard page.
#[must_use]
pub fn render_agent_health_page(ctx: &ConsoleContext, view: &AgentHealthView) -> Html {
    render_app_shell(
        ctx,
        &ctx.t(ReportTab::AgentHealth.title_key()),
        render_agent_health_body(ctx, view),
    )
}

// ---------------------------------------------------------------------------
// Executive summary
// ---------------------------------------------------------------------------

/// Renders the body of the printable executive summary.
#[must_use]
pub fn render_executive_body(ctx: &ConsoleContext, view: &ExecutiveView) -> Html {
    let loc = &ctx.locale;
    let print = el("button")
        .class("btn")
        .attr("type", "button")
        .attr("data-print", "")
        .text("Print")
        .build();
    let header = page_header(
        ctx,
        ReportTab::Executive,
        &format!(
            "{} · {} · Generated {}",
            ctx.active_tenant_name, view.period_label, view.generated_at
        ),
        print,
    );

    let enforced = view.enforced_pct();
    let kpis = el("section")
        .class("kpi-grid")
        .attr("aria-label", "Headline measures")
        .child(kpi(
            "Enforced coverage",
            &format!("{enforced}%"),
            Html::text("Computers enforcing application control"),
        ))
        .child(kpi(
            "Blocked executions",
            &format_number(view.blocked_events, loc),
            Html::text(&format!(
                "Audit would-block: {}",
                format_number(view.would_block_events, loc)
            )),
        ))
        .child(kpi(
            "Exceptions open",
            &format_number(view.exceptions_open, loc),
            el("span")
                .child(render_badge(
                    &format!("Expiring: {}", view.exceptions_expiring),
                    if view.exceptions_expiring > 0 {
                        "warn"
                    } else {
                        "ok"
                    },
                ))
                .text(" ")
                .child(render_badge(
                    &format!("Past expiry: {}", view.exceptions_expired),
                    if view.exceptions_expired > 0 {
                        "danger"
                    } else {
                        "ok"
                    },
                ))
                .build(),
        ))
        .child(kpi(
            "Ready to enforce",
            &format!("{} of {}", view.groups_ready, view.groups_in_audit),
            link_or_text(
                "Audit-mode groups meeting the readiness thresholds",
                ReportTab::Readiness.path(),
            ),
        ));

    let coverage_rows = view
        .coverage
        .iter()
        .map(|c| {
            let p = pct(c.enforced, c.total);
            vec![
                Html::text(&c.asset_class),
                Html::text(&c.total.to_string()),
                Html::text(&c.enforced.to_string()),
                el("span")
                    .class("bar-cell")
                    .child(bar(p, 100))
                    .text(&format!("{p}%"))
                    .build(),
                link_or_text(
                    &c.total.saturating_sub(c.enforced).to_string(),
                    if c.total > c.enforced { &c.href } else { "" },
                ),
            ]
        })
        .collect();
    let coverage = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Coverage by asset class"))
        .child(data_table(
            "Enforcement coverage by asset class",
            &["Asset class", "Computers", "Enforcing", "Coverage", "Gaps"],
            coverage_rows,
        ));

    let e8_rows = view
        .e8
        .iter()
        .map(|s| {
            vec![
                Html::text(&s.name),
                render_badge(
                    &format!("ML{}", s.achieved_ml),
                    if s.achieved_ml >= s.target_ml {
                        "ok"
                    } else {
                        "warn"
                    },
                ),
                Html::text(&format!("ML{}", s.target_ml)),
            ]
        })
        .collect();
    let e8 = el("section")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text("Essential Eight maturity"),
                )
                .opt_child(ctx.can("compliance.view").then(|| {
                    el("a")
                        .class("btn no-print")
                        .attr("href", ReportTab::E8Posture.path())
                        .text("Control detail")
                        .build()
                })),
        )
        .child(data_table(
            "Achieved and target maturity per strategy",
            &["Strategy", "Achieved", "Target"],
            e8_rows,
        ));

    let mut risks = el("ol").class("risk-list");
    if view.top_risks.is_empty() {
        risks = risks.elem(el("li").text("No open risks identified."));
    }
    for r in &view.top_risks {
        risks = risks.elem(
            el("li")
                .child(render_badge(r.severity.label(), r.severity.tone()))
                .text(" ")
                .child(link_or_text(&r.label, &r.href))
                .opt_child((!r.detail.is_empty()).then(|| {
                    el("span")
                        .class("kpi-meta")
                        .text(&format!(" — {}", r.detail))
                        .build()
                })),
        );
    }
    let risks_card = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Top risks"))
        .elem(risks);

    Html::join(&[
        header,
        render_tabs(ctx, ReportTab::Executive),
        kpis.build(),
        el("div")
            .class("two-col")
            .child(coverage.build())
            .child(e8.build())
            .build(),
        risks_card.build(),
    ])
}

/// Renders the printable executive summary page.
#[must_use]
pub fn render_executive_page(ctx: &ConsoleContext, view: &ExecutiveView) -> Html {
    render_app_shell(
        ctx,
        &ctx.t(ReportTab::Executive.title_key()),
        render_executive_body(ctx, view),
    )
}

/// Builds a `/computers` drill-down link for a PQL query.
#[must_use]
pub fn computers_query_href(pql: &str) -> String {
    format!("/computers?q={}", url_encode(pql))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(audit_since: i64, days: Vec<ReadinessDay>) -> ReadinessRow {
        ReadinessRow {
            name: "Lab".to_owned(),
            href: String::new(),
            computers: 3,
            audit_since_epoch_day: audit_since,
            days,
            pending_approvals: 0,
        }
    }

    fn day(epoch_day: i64, would_block: u64, unapproved_files: u64) -> ReadinessDay {
        ReadinessDay {
            epoch_day,
            would_block,
            unapproved_files,
        }
    }

    #[test]
    fn lab_group_turns_ready_after_seven_quiet_days_on_a_simulated_clock() {
        let start = 20_000;
        let r = row(start, vec![day(start, 150, 2), day(start + 3, 10, 1)]);
        let t = ReadinessThresholds::default();
        for today in start..start + 7 {
            let v = evaluate_readiness(&r, today, t);
            assert!(!v.ready, "day {today} should not be ready");
            assert_eq!(v.quiet_days, u32::try_from(today - start).unwrap());
        }
        let v = evaluate_readiness(&r, start + 7, t);
        assert!(v.ready);
        assert_eq!(v.days_to_ready, 0);
        assert_eq!(v.days_in_audit, 7);
    }

    #[test]
    fn a_noisy_day_restarts_the_streak_and_projects_a_date() {
        let start = 20_000;
        let r = row(start, vec![day(start + 5, 201, 0), day(start + 6, 0, 3)]);
        let t = ReadinessThresholds::default();
        let v = evaluate_readiness(&r, start + 9, t);
        assert!(!v.ready);
        assert_eq!(v.quiet_days, 2);
        assert_eq!(v.days_to_ready, 5);
        assert!(evaluate_readiness(&r, start + 14, t).ready);

        let lenient = ReadinessThresholds {
            max_unapproved_per_day: 5,
            max_would_block_per_day: 500,
            ..t
        };
        assert!(evaluate_readiness(&r, start + 9, lenient).ready);
    }

    #[test]
    fn thresholds_window_is_clamped() {
        let t = ReadinessThresholds {
            window_days: 0,
            ..ReadinessThresholds::default()
        };
        assert_eq!(t.clamped().window_days, 1);
        let t = ReadinessThresholds {
            window_days: 400,
            ..ReadinessThresholds::default()
        };
        assert_eq!(t.clamped().window_days, 30);
    }

    fn control(level: u8, outcome: ControlOutcome) -> ControlRow {
        ControlRow {
            ism_id: "ISM-0000".to_owned(),
            title: String::new(),
            maturity_level: level,
            outcome,
            evidence_quality: EvidenceQuality::Good,
            last_evaluated: String::new(),
            trend_pct: Vec::new(),
            evidence_href: String::new(),
        }
    }

    #[test]
    fn achieved_maturity_needs_every_lower_level() {
        let mut s = StrategyPosture {
            name: "Application control".to_owned(),
            target_ml: 2,
            controls: vec![
                control(1, ControlOutcome::Effective),
                control(2, ControlOutcome::AlternateControl),
                control(3, ControlOutcome::NotEffective),
            ],
        };
        assert_eq!(s.achieved_ml(), 2);
        s.controls[0].outcome = ControlOutcome::NoVisibility;
        assert_eq!(s.achieved_ml(), 0);
        s.controls.clear();
        assert_eq!(s.achieved_ml(), 0);
    }

    #[test]
    fn epoch_day_labels_are_iso_dates() {
        assert_eq!(epoch_day_label(0), "1970-01-01");
        assert_eq!(epoch_day_label(20_432), "2025-12-10");
    }
}
