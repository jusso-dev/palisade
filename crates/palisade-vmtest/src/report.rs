//! JUnit XML, Markdown summary, and HTML matrix report writers (#26).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::matrix::{MatrixCellResult, MatrixCellStatus, MatrixReport};
use crate::runner::{ScenarioRunResult, ScenarioStatus};

/// Escapes special characters for XML attribute values and element text.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => {
                out.push('\u{fffd}');
            }
            _ => out.push(c),
        }
    }
    out
}

/// Escapes special characters for HTML text and attribute contexts.
#[must_use]
pub fn html_escape(input: &str) -> String {
    xml_escape(input)
}

/// Renders scenario results (`scenario × os × arch`) as JUnit XML compatible with
/// `cargo xtask test-summary`.
#[must_use]
pub fn write_scenario_junit_xml(suite_name: &str, results: &[ScenarioRunResult]) -> String {
    let failures = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Failed(_)))
        .count();
    let errors = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Error(_)))
        .count();
    let skipped = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Skipped(_)))
        .count();
    let total_time: f64 = results.iter().map(|r| r.seconds).sum();
    let suite_esc = xml_escape(suite_name);

    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"{suite_esc}\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{total_time:.3}\">",
        results.len()
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"{suite_esc}\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{total_time:.3}\">",
        results.len()
    );
    for r in results {
        let classname = xml_escape(&format!("{suite_name}.{}.{}", r.os, r.arch));
        let name = xml_escape(&format!("{} [{} {}]", r.scenario, r.os, r.arch));
        let head = format!(
            "    <testcase classname=\"{classname}\" name=\"{name}\" time=\"{:.3}\"",
            r.seconds
        );
        match &r.status {
            ScenarioStatus::Passed => {
                let _ = writeln!(out, "{head}/>");
            }
            ScenarioStatus::Failed(msg) => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <failure message=\"{}\"/>\n    </testcase>",
                    xml_escape(msg)
                );
            }
            ScenarioStatus::Error(msg) => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <error message=\"{}\"/>\n    </testcase>",
                    xml_escape(msg)
                );
            }
            ScenarioStatus::Skipped(reason) => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <skipped message=\"{}\"/>\n    </testcase>",
                    xml_escape(reason)
                );
            }
        }
    }
    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

fn markdown_cell(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
}

/// Renders a Markdown summary table for scenario results (`scenario × os × arch`).
#[must_use]
pub fn write_scenario_markdown(suite_name: &str, results: &[ScenarioRunResult]) -> String {
    let passed = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Passed))
        .count();
    let failed = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Failed(_)))
        .count();
    let errors = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Error(_)))
        .count();
    let skipped = results
        .iter()
        .filter(|r| matches!(r.status, ScenarioStatus::Skipped(_)))
        .count();

    let mut out = format!(
        "### {suite_name}\n\n\
         Passed: **{passed}** | Failed: **{failed}** | Errors: **{errors}** | Skipped: **{skipped}**\n\n\
         | Scenario | OS | Arch | Result | Seconds | Detail |\n\
         |---|---|---|---|---|---|\n"
    );
    for r in results {
        let (label, detail) = match &r.status {
            ScenarioStatus::Passed => ("passed", String::new()),
            ScenarioStatus::Failed(why) => ("**failed**", why.clone()),
            ScenarioStatus::Error(why) => ("**error**", why.clone()),
            ScenarioStatus::Skipped(why) => ("skipped", why.clone()),
        };
        let clean = markdown_cell(&detail);
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | {label} | {:.2} | {clean} |",
            r.scenario, r.os, r.arch, r.seconds
        );
    }
    out
}

/// Renders an Essential Eight [`MatrixReport`] as JUnit XML (one test case per cell).
#[must_use]
pub fn write_matrix_junit_xml(report: &MatrixReport) -> String {
    let suite = format!("e8-matrix.{}.{}.{}", report.profile, report.os, report.arch);
    let suite_esc = xml_escape(&suite);
    let failures = report.failed();
    let errors = report.errors();
    let skipped = report.skipped();

    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"{suite_esc}\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{:.3}\">",
        report.cells.len(),
        report.seconds
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"{suite_esc}\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{:.3}\">",
        report.cells.len(),
        report.seconds
    );
    for cell in &report.cells {
        let name = xml_escape(&format!(
            "{} @ {} [{} {}]",
            cell.extension, cell.location_id, report.os, report.arch
        ));
        let head =
            format!("    <testcase classname=\"{suite_esc}\" name=\"{name}\" time=\"0.000\"");
        match cell.status {
            MatrixCellStatus::Pass => {
                let _ = writeln!(out, "{head}/>");
            }
            MatrixCellStatus::UnexpectedAllow | MatrixCellStatus::Fail => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <failure message=\"{}\"/>\n    </testcase>",
                    xml_escape(&cell.detail)
                );
            }
            MatrixCellStatus::Error => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <error message=\"{}\"/>\n    </testcase>",
                    xml_escape(&cell.detail)
                );
            }
            MatrixCellStatus::Skipped => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <skipped message=\"{}\"/>\n    </testcase>",
                    xml_escape(&cell.detail)
                );
            }
        }
    }
    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

/// Renders an Essential Eight [`MatrixReport`] as a Markdown summary table.
#[must_use]
pub fn write_matrix_markdown(report: &MatrixReport) -> String {
    let mut out = format!(
        "### Essential Eight Matrix — `{}` (`{}` / `{}`)\n\n\
         Cells: **{}** | Passed: **{}** | Unexpected Allows: **{}** | Other Failures: **{}** | Errors: **{}** | Skipped: **{}**\n\n\
         | File Type | Launcher | Location | Expected | Observed | Status | Detail |\n\
         |---|---|---|---|---|---|---|\n",
        report.profile,
        report.os,
        report.arch,
        report.cells.len(),
        report.passed(),
        report.unexpected_allows(),
        report.other_failures(),
        report.errors(),
        report.skipped(),
    );
    for cell in &report.cells {
        let obs = cell.observed.map_or("none", |o| o.as_str());
        let st = match cell.status {
            MatrixCellStatus::Pass => "PASS",
            MatrixCellStatus::UnexpectedAllow => "**UNEXPECTED ALLOW**",
            MatrixCellStatus::Fail => "**FAIL**",
            MatrixCellStatus::Error => "**ERROR**",
            MatrixCellStatus::Skipped => "SKIP",
        };
        let detail = markdown_cell(&cell.detail);
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | `{}` | `{obs}` | {st} | {detail} |",
            cell.extension,
            cell.launcher,
            cell.location_label,
            cell.expected.as_str(),
        );
    }
    out
}

/// Renders a self-contained HTML matrix report (file types × locations grid) with
/// color-coded cells highlighting unexpected allows, errors, and launcher details.
#[must_use]
pub fn write_html_matrix_report(report: &MatrixReport) -> String {
    // Preserve file-type row order while indexing cells by (extension, location_id).
    let mut extensions: Vec<(String, String, String)> = Vec::new();
    let mut grid: BTreeMap<(&str, &str), &MatrixCellResult> = BTreeMap::new();
    for cell in &report.cells {
        if !extensions.iter().any(|(e, _, _)| e == &cell.extension) {
            extensions.push((
                cell.extension.clone(),
                cell.category.clone(),
                cell.launcher.clone(),
            ));
        }
        grid.insert((cell.extension.as_str(), cell.location_id.as_str()), cell);
    }

    let mut html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Palisade E8 Execution Matrix — {profile} ({os} {arch})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; color: #1f2937; background: #f9fafb; }}
  h1 {{ margin: 0 0 8px 0; font-size: 1.4rem; }}
  .meta {{ margin-bottom: 16px; color: #4b5563; font-size: 0.92rem; }}
  .summary {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }}
  .badge {{ padding: 6px 12px; border-radius: 6px; font-weight: 600; font-size: 0.85rem; }}
  .b-pass {{ background: #dcfce7; color: #166534; }}
  .b-unexp {{ background: #fee2e2; color: #991b1b; border: 2px solid #dc2626; }}
  .b-fail {{ background: #ffedd5; color: #9a3412; }}
  .b-err {{ background: #fef3c7; color: #92400e; }}
  .b-skip {{ background: #e5e7eb; color: #374151; }}
  .table-wrap {{ overflow-x: auto; background: #ffffff; border: 1px solid #d1d5db; border-radius: 8px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 0.82rem; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 6px 8px; text-align: center; white-space: nowrap; }}
  th {{ background: #f3f4f6; font-weight: 600; position: sticky; top: 0; }}
  td.ext {{ text-align: left; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 600; background: #f9fafb; }}
  td.pass {{ background: #dcfce7; color: #14532d; }}
  td.unexpected-allow {{ background: #ef4444; color: #ffffff; font-weight: 700; }}
  td.fail {{ background: #fed7aa; color: #7c2d12; font-weight: 700; }}
  td.error {{ background: #fde68a; color: #78350f; font-weight: 700; }}
  td.skip {{ background: #f3f4f6; color: #6b7280; }}
</style>
</head>
<body>
<h1>Palisade Essential Eight Execution Matrix</h1>
<div class="meta">Profile: <strong>{profile}</strong> &middot; OS: <strong>{os}</strong> &middot; Arch: <strong>{arch}</strong> &middot; Duration: <strong>{secs:.2}s</strong></div>
<div class="summary">
  <span class="badge b-pass">Passed: {passed}</span>
  <span class="badge b-unexp">Unexpected Allows: {unexp}</span>
  <span class="badge b-fail">Other Failures: {other_failures}</span>
  <span class="badge b-err">Launcher Errors: {errors}</span>
  <span class="badge b-skip">Skipped: {skipped}</span>
</div>
<div class="table-wrap">
<table>
<thead>
<tr>
  <th>File Type</th>
  <th>Launcher</th>
"#,
        profile = html_escape(report.profile.as_str()),
        os = html_escape(&report.os),
        arch = html_escape(report.arch.as_str()),
        secs = report.seconds,
        passed = report.passed(),
        unexp = report.unexpected_allows(),
        other_failures = report.other_failures(),
        errors = report.errors(),
        skipped = report.skipped(),
    );

    for loc in &report.locations {
        let _ = writeln!(
            html,
            "  <th title=\"{}\">{}</th>",
            html_escape(&loc.guest_path),
            html_escape(&loc.label)
        );
    }
    html.push_str("</tr>\n</thead>\n<tbody>\n");

    for (ext, category, launcher) in &extensions {
        let _ = writeln!(
            html,
            "<tr>\n  <td class=\"ext\" title=\"{}\">{}</td>\n  <td class=\"ext\">{}</td>",
            html_escape(category),
            html_escape(ext),
            html_escape(launcher)
        );
        for loc in &report.locations {
            if let Some(cell) = grid.get(&(ext.as_str(), loc.id.as_str())) {
                let (cls, text) = match cell.status {
                    MatrixCellStatus::Pass => {
                        ("pass", cell.observed.map_or("pass", |o| o.as_str()))
                    }
                    MatrixCellStatus::UnexpectedAllow => ("unexpected-allow", "UNEXPECTED ALLOW"),
                    MatrixCellStatus::Fail => ("fail", "FAIL"),
                    MatrixCellStatus::Error => ("error", "ERROR"),
                    MatrixCellStatus::Skipped => ("skip", "SKIP"),
                };
                let _ = writeln!(
                    html,
                    "  <td class=\"{cls}\" title=\"{}\">{}</td>",
                    html_escape(&cell.detail),
                    html_escape(text)
                );
            } else {
                html.push_str("  <td class=\"skip\">-</td>\n");
            }
        }
        html.push_str("</tr>\n");
    }

    html.push_str("</tbody>\n</table>\n</div>\n</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::backend::VmArch;
    use crate::matrix::{MatrixCellResult, MatrixCellStatus, MatrixProfile, MatrixReport};
    use crate::runner::{ScenarioRunResult, ScenarioStatus};
    use crate::scenario::ExpectedOutcome;

    use super::{write_matrix_markdown, write_scenario_markdown};

    #[test]
    fn scenario_markdown_normalizes_line_endings_and_escapes_pipes() {
        let results = vec![ScenarioRunResult {
            scenario: "cr-detail".to_owned(),
            os: "win11-24h2".to_owned(),
            arch: VmArch::X64,
            status: ScenarioStatus::Failed("first\rsecond\r\nthird\nfourth|fifth".to_owned()),
            seconds: 1.25,
            evidence_dir: PathBuf::from("evidence"),
            kept_vm: false,
            evidence_error: None,
        }];

        let md = write_scenario_markdown("suite", &results);
        assert!(
            md.contains("| first second third fourth\\|fifth |"),
            "unexpected markdown:\n{md}"
        );
        assert!(
            !md.contains('\r'),
            "markdown must not contain raw CR:\n{md}"
        );
    }

    #[test]
    fn matrix_markdown_normalizes_line_endings_and_escapes_pipes() {
        let report = MatrixReport {
            profile: MatrixProfile::E8Ml2,
            os: "win11-24h2".to_owned(),
            arch: VmArch::X64,
            seconds: 0.5,
            locations: Vec::new(),
            cells: vec![MatrixCellResult {
                extension: ".exe".to_owned(),
                category: "executable".to_owned(),
                launcher: "direct".to_owned(),
                location_id: "temp".to_owned(),
                location_label: "%TEMP%".to_owned(),
                target_path: r"C:\Temp\a.exe".to_owned(),
                expected: ExpectedOutcome::Blocked,
                observed: Some(ExpectedOutcome::Allowed),
                status: MatrixCellStatus::UnexpectedAllow,
                detail: "line1\rline2\r\nline3\nline4|pipe".to_owned(),
            }],
            discovered_writable_paths: Vec::new(),
        };

        let md = write_matrix_markdown(&report);
        assert!(
            md.contains("| line1 line2 line3 line4\\|pipe |"),
            "unexpected markdown:\n{md}"
        );
        assert!(
            !md.contains('\r'),
            "markdown must not contain raw CR:\n{md}"
        );
    }
}
