//! Output formatters for policy simulation reports (#192).
//!
//! Renders [`SingleSimulationReport`] and [`DiffSimulationReport`] in five
//! formats:
//! - Human-readable text
//! - Deterministic pretty JSON
//! - GitHub-flavored Markdown (PR diff comments)
//! - RFC 4180 CSV of changed events
//! - Self-contained HTML summary report (inline CSS, zero external assets,
//!   HTML-escaped)

use std::fmt::Write as _;

use super::simulate::{
    ChangedEventRecord, DiffSimulationReport, SingleSimulationReport, ThresholdEvaluation,
};

/// Formats a [`SingleSimulationReport`] as human-readable plain text.
#[must_use]
pub fn format_single_text(report: &SingleSimulationReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Policy Simulation: {} (rev {})",
        report.policy_name, report.policy_revision
    );
    let s = &report.summary;
    let _ = writeln!(
        out,
        "Events: {} executions ({} unique tuples)",
        s.total_executions, s.unique_tuples
    );
    let _ = writeln!(
        out,
        "Verdicts: allowed={} blocked={} allowed_audit={} allowed_override={} indeterminate={} not_evaluated={}",
        s.allowed, s.blocked, s.allowed_audit, s.allowed_override, s.indeterminate, s.not_evaluated
    );
    if !report.per_group.is_empty() {
        out.push_str("\nPer-group breakdown:\n");
        for (grp, c) in &report.per_group {
            let _ = writeln!(
                out,
                "  {grp}: total={} allowed={} blocked={} audit={} indeterminate={}",
                c.total_executions, c.allowed, c.blocked, c.allowed_audit, c.indeterminate
            );
        }
    }
    if !report.top_blocked_files.is_empty() {
        out.push_str("\nTop blocked files:\n");
        for f in &report.top_blocked_files {
            let _ = writeln!(
                out,
                "  - {} (hosts={}, executions={}, paths={})",
                f.file_key,
                f.host_count,
                f.execution_count,
                f.sample_paths.join(", ")
            );
        }
    }
    if !report.zero_hit_rules.is_empty() {
        out.push_str("\nZero-hit rules:\n");
        for r in &report.zero_hit_rules {
            let id = r.display_id.as_deref().unwrap_or(&r.rule_id);
            let _ = writeln!(out, "  - {id} [{}] {}", r.action, r.rule_name);
        }
    }
    out
}

/// Formats a [`DiffSimulationReport`] as human-readable plain text.
#[must_use]
pub fn format_diff_text(
    report: &DiffSimulationReport,
    thresholds: Option<&ThresholdEvaluation>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Policy Impact Diff: {} (rev {}) -> {} (rev {})",
        report.baseline_policy_name,
        report.baseline_revision,
        report.candidate_policy_name,
        report.candidate_revision
    );
    let _ = writeln!(
        out,
        "Events: {} executions ({} unique tuples)",
        report.candidate_summary.total_executions, report.candidate_summary.unique_tuples
    );
    let _ = writeln!(
        out,
        "Impact: newly_blocked={} ({} hosts), newly_allowed={} (unsigned={}), rule_changed={}, candidate_indeterminate={}",
        report.newly_blocked_executions,
        report.newly_blocked_hosts,
        report.newly_allowed_executions,
        report.newly_allowed_unsigned_executions,
        report.rule_changed_executions,
        report.candidate_summary.indeterminate
    );
    if !report.per_group.is_empty() {
        out.push_str("\nPer-group breakdown:\n");
        for (grp, g) in &report.per_group {
            let _ = writeln!(
                out,
                "  {grp}: total={} newly_blocked={} ({} hosts) newly_allowed={} rule_changed={} indeterminate={}",
                g.total_executions,
                g.newly_blocked,
                g.newly_blocked_hosts,
                g.newly_allowed,
                g.rule_changed,
                g.indeterminate
            );
        }
    }
    if !report.top_newly_blocked.is_empty() {
        out.push_str("\nTop newly blocked files:\n");
        for f in &report.top_newly_blocked {
            let _ = writeln!(
                out,
                "  - {} (hosts={}, executions={}, rule={}, paths={})",
                f.file_key,
                f.host_count,
                f.execution_count,
                f.candidate_rule.as_deref().unwrap_or("<implicit>"),
                f.sample_paths.join(", ")
            );
        }
    }
    if !report.zero_hit_rules.is_empty() {
        out.push_str("\nZero-hit candidate rules:\n");
        for r in &report.zero_hit_rules {
            let id = r.display_id.as_deref().unwrap_or(&r.rule_id);
            let _ = writeln!(out, "  - {id} [{}] {}", r.action, r.rule_name);
        }
    }
    if let Some(t) = thresholds {
        let state = if t.passed { "PASSED" } else { "FAILED" };
        let _ = writeln!(out, "\nCI Gate: {state} (exit={})", t.exit_code);
        for v in &t.violations {
            let _ = writeln!(out, "  ! {}", v.message);
        }
    }
    out
}

/// Formats a [`SingleSimulationReport`] as deterministic pretty JSON.
#[must_use]
pub fn format_single_json(report: &SingleSimulationReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_owned())
}

/// Formats a [`DiffSimulationReport`] (with optional threshold evaluation) as
/// deterministic pretty JSON.
#[must_use]
pub fn format_diff_json(
    report: &DiffSimulationReport,
    thresholds: Option<&ThresholdEvaluation>,
) -> String {
    let payload = serde_json::json!({
        "report": report,
        "thresholds": thresholds,
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
}

/// Formats a [`SingleSimulationReport`] as Markdown.
#[must_use]
pub fn format_single_markdown(report: &SingleSimulationReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## Policy Simulation: `{}` (rev `{}`)\n",
        report.policy_name, report.policy_revision
    );
    let s = &report.summary;
    out.push_str("| Metric | Executions |\n|---|---:|\n");
    let _ = writeln!(out, "| Total | {} |", s.total_executions);
    let _ = writeln!(out, "| Allowed | {} |", s.allowed);
    let _ = writeln!(out, "| Blocked | {} |", s.blocked);
    let _ = writeln!(out, "| Allowed (Audit) | {} |", s.allowed_audit);
    let _ = writeln!(out, "| Indeterminate | {} |", s.indeterminate);
    if !report.top_blocked_files.is_empty() {
        out.push_str("\n### Top Blocked Files\n\n| File | Hosts | Executions | Sample Paths |\n|---|---:|---:|---|\n");
        for f in &report.top_blocked_files {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                md_escape(&f.file_key),
                f.host_count,
                f.execution_count,
                md_escape(&f.sample_paths.join(", "))
            );
        }
    }
    out
}

/// Formats a [`DiffSimulationReport`] as a GitHub-flavored Markdown PR diff comment.
#[must_use]
pub fn format_diff_markdown(
    report: &DiffSimulationReport,
    thresholds: Option<&ThresholdEvaluation>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## Policy Impact Simulation: `{}` (rev `{}`) -> `{}` (rev `{}`)\n",
        report.baseline_policy_name,
        report.baseline_revision,
        report.candidate_policy_name,
        report.candidate_revision
    );
    if let Some(t) = thresholds {
        let badge = if t.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "**CI Gate:** `{badge}` (exit code `{}`)\n",
            t.exit_code
        );
        for v in &t.violations {
            let _ = writeln!(out, "- **Violation:** {}", md_escape(&v.message));
        }
        if !t.violations.is_empty() {
            out.push('\n');
        }
    }
    out.push_str("| Impact Metric | Count |\n|---|---:|\n");
    let _ = writeln!(
        out,
        "| Total Executions | {} |",
        report.candidate_summary.total_executions
    );
    let _ = writeln!(
        out,
        "| Newly Blocked Executions | {} |",
        report.newly_blocked_executions
    );
    let _ = writeln!(
        out,
        "| Newly Blocked Hosts | {} |",
        report.newly_blocked_hosts
    );
    let _ = writeln!(
        out,
        "| Newly Allowed Executions | {} |",
        report.newly_allowed_executions
    );
    let _ = writeln!(
        out,
        "| Newly Allowed (Unsigned/Untrusted) | {} |",
        report.newly_allowed_unsigned_executions
    );
    let _ = writeln!(
        out,
        "| Rule Changed (Same Verdict) | {} |",
        report.rule_changed_executions
    );
    let _ = writeln!(
        out,
        "| Indeterminate (Candidate) | {} |",
        report.candidate_summary.indeterminate
    );

    if !report.per_group.is_empty() {
        out.push_str("\n### Per-Group Breakdown\n\n| Group | Total | Newly Blocked | Hosts | Newly Allowed | Rule Changed | Indeterminate |\n|---|---:|---:|---:|---:|---:|---:|\n");
        for (grp, g) in &report.per_group {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                md_escape(grp),
                g.total_executions,
                g.newly_blocked,
                g.newly_blocked_hosts,
                g.newly_allowed,
                g.rule_changed,
                g.indeterminate
            );
        }
    }

    if !report.top_newly_blocked.is_empty() {
        out.push_str("\n### Top Newly Blocked Files\n\n| File | Hosts | Executions | Candidate Rule | Sample Paths |\n|---|---:|---:|---|---|\n");
        for f in &report.top_newly_blocked {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | `{}` | {} |",
                md_escape(&f.file_key),
                f.host_count,
                f.execution_count,
                md_escape(f.candidate_rule.as_deref().unwrap_or("<implicit>")),
                md_escape(&f.sample_paths.join(", "))
            );
        }
    }

    if !report.zero_hit_rules.is_empty() {
        let _ = writeln!(
            out,
            "\n### Zero-Hit Candidate Rules ({})\n",
            report.zero_hit_rules.len()
        );
        for r in &report.zero_hit_rules {
            let id = r.display_id.as_deref().unwrap_or(&r.rule_id);
            let _ = writeln!(
                out,
                "- `{id}` (`{}`) — {}",
                r.action,
                md_escape(&r.rule_name)
            );
        }
    }

    out
}

/// Formats changed events from a diff simulation as RFC 4180 CSV.
#[must_use]
pub fn format_changed_events_csv(events: &[ChangedEventRecord]) -> String {
    let mut out = String::from(
        "event_id,change_kind,host,group,user,file_path,file_sha256,publisher,object_type,execution_count,unsigned_or_untrusted,baseline_verdict,baseline_rule,candidate_verdict,candidate_rule,unknown_fields\n",
    );
    for e in events {
        let cols = [
            e.event_id.as_str(),
            e.change_kind.as_str(),
            e.host.as_deref().unwrap_or(""),
            e.group.as_deref().unwrap_or(""),
            e.user.as_deref().unwrap_or(""),
            e.file_path.as_deref().unwrap_or(""),
            e.file_sha256.as_deref().unwrap_or(""),
            e.publisher.as_deref().unwrap_or(""),
            e.object_type.as_str(),
        ];
        for col in cols {
            out.push_str(&csv_escape(col));
            out.push(',');
        }
        let unknown_joined = e.unknown_fields.join(";");
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{}",
            e.execution_count,
            e.unsigned_or_untrusted,
            e.baseline_verdict.as_str(),
            csv_escape(e.baseline_rule.as_deref().unwrap_or("")),
            e.candidate_verdict.as_str(),
            csv_escape(e.candidate_rule.as_deref().unwrap_or("")),
            csv_escape(&unknown_joined)
        );
    }
    out
}

/// Formats a [`SingleSimulationReport`] as a self-contained HTML summary report.
#[must_use]
pub fn format_single_html(report: &SingleSimulationReport) -> String {
    let s = &report.summary;
    let mut body = format!(
        "<h1>Policy Simulation: {} (rev {})</h1>\
         <div class=\"cards\">\
           <div class=\"card\"><span>Total</span><strong>{}</strong></div>\
           <div class=\"card ok\"><span>Allowed</span><strong>{}</strong></div>\
           <div class=\"card bad\"><span>Blocked</span><strong>{}</strong></div>\
           <div class=\"card warn\"><span>Indeterminate</span><strong>{}</strong></div>\
         </div>",
        html_escape(&report.policy_name),
        report.policy_revision,
        s.total_executions,
        s.allowed,
        s.blocked,
        s.indeterminate
    );
    if !report.top_blocked_files.is_empty() {
        body.push_str("<h2>Top Blocked Files</h2><table><thead><tr><th>File</th><th>Hosts</th><th>Executions</th><th>Sample Paths</th></tr></thead><tbody>");
        for f in &report.top_blocked_files {
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&f.file_key),
                f.host_count,
                f.execution_count,
                html_escape(&f.sample_paths.join(", "))
            );
        }
        body.push_str("</tbody></table>");
    }
    wrap_html("Palisade Policy Simulation", &body)
}

/// Formats a [`DiffSimulationReport`] as a self-contained HTML summary report
/// with inline CSS and zero external network dependencies.
#[must_use]
pub fn format_diff_html(
    report: &DiffSimulationReport,
    thresholds: Option<&ThresholdEvaluation>,
) -> String {
    let mut body = format!(
        "<h1>Policy Impact Diff: {} (rev {}) &rarr; {} (rev {})</h1>",
        html_escape(&report.baseline_policy_name),
        report.baseline_revision,
        html_escape(&report.candidate_policy_name),
        report.candidate_revision
    );
    if let Some(t) = thresholds {
        let cls = if t.passed { "ok" } else { "bad" };
        let label = if t.passed { "PASS" } else { "FAIL" };
        let _ = write!(
            body,
            "<p class=\"gate {cls}\">CI Gate: <strong>{label}</strong> (exit {})</p>",
            t.exit_code
        );
        if !t.violations.is_empty() {
            body.push_str("<ul class=\"violations\">");
            for v in &t.violations {
                let _ = write!(body, "<li>{}</li>", html_escape(&v.message));
            }
            body.push_str("</ul>");
        }
    }
    let _ = write!(
        body,
        "<div class=\"cards\">\
           <div class=\"card\"><span>Executions</span><strong>{}</strong></div>\
           <div class=\"card bad\"><span>Newly Blocked</span><strong>{}</strong></div>\
           <div class=\"card bad\"><span>Impacted Hosts</span><strong>{}</strong></div>\
           <div class=\"card ok\"><span>Newly Allowed</span><strong>{}</strong></div>\
           <div class=\"card warn\"><span>Indeterminate</span><strong>{}</strong></div>\
         </div>",
        report.candidate_summary.total_executions,
        report.newly_blocked_executions,
        report.newly_blocked_hosts,
        report.newly_allowed_executions,
        report.candidate_summary.indeterminate
    );
    if !report.per_group.is_empty() {
        body.push_str("<h2>Per-Group Breakdown</h2><table><thead><tr><th>Group</th><th>Total</th><th>Newly Blocked</th><th>Hosts</th><th>Newly Allowed</th><th>Rule Changed</th><th>Indeterminate</th></tr></thead><tbody>");
        for (grp, g) in &report.per_group {
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(grp),
                g.total_executions,
                g.newly_blocked,
                g.newly_blocked_hosts,
                g.newly_allowed,
                g.rule_changed,
                g.indeterminate
            );
        }
        body.push_str("</tbody></table>");
    }
    if !report.top_newly_blocked.is_empty() {
        body.push_str("<h2>Top Newly Blocked Files</h2><table><thead><tr><th>File</th><th>Hosts</th><th>Executions</th><th>Rule</th><th>Sample Paths</th></tr></thead><tbody>");
        for f in &report.top_newly_blocked {
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(&f.file_key),
                f.host_count,
                f.execution_count,
                html_escape(f.candidate_rule.as_deref().unwrap_or("<implicit>")),
                html_escape(&f.sample_paths.join(", "))
            );
        }
        body.push_str("</tbody></table>");
    }
    wrap_html("Palisade Policy Impact Diff", &body)
}

fn wrap_html(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title>\
         <style>body{{font-family:system-ui,-apple-system,sans-serif;margin:2rem;color:#111;background:#fafafa;}}\
         .cards{{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0;}}\
         .card{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:.75rem 1.25rem;min-width:130px;}}\
         .card span{{display:block;font-size:.8rem;color:#555;}} .card strong{{font-size:1.5rem;}}\
         .ok{{border-left:4px solid #16a34a;}} .bad{{border-left:4px solid #dc2626;}} .warn{{border-left:4px solid #d97706;}}\
         table{{border-collapse:collapse;width:100%;background:#fff;margin:1rem 0;}}\
         th,td{{border:1px solid #ddd;padding:.5rem;text-align:left;font-size:.9rem;}} th{{background:#f3f4f6;}}\
         code{{background:#f3f4f6;padding:.1rem .3rem;border-radius:4px;}}</style>\
         </head><body>{body}</body></html>\n",
        html_escape(title)
    )
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}
