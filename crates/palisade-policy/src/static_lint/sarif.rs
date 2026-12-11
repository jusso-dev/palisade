//! Output formatters for static lint reports: miette-style human text,
//! JSON (`{summary, diagnostics[]}`), SARIF 2.1.0 (zero extra crates), and
//! JUnit XML (#191).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::registry::{LintSeverity, lookup_lint};
use super::{Diagnostic, LintReport};

/// SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Renders a human-readable miette-style diagnostic report with source spans,
/// code-line excerpts, rationale, fix hints, and optional suppressed entries.
#[must_use]
pub fn format_human(
    report: &LintReport,
    raw_source: Option<&str>,
    show_suppressed: bool,
) -> String {
    let lines: Vec<&str> = raw_source.map(|s| s.lines().collect()).unwrap_or_default();
    let mut out = String::new();

    for diag in &report.diagnostics {
        write_human_diagnostic(&mut out, diag, &lines, false);
    }

    if show_suppressed && !report.suppressed.is_empty() {
        let _ = writeln!(out, "--- Suppressed ({}) ---", report.suppressed.len());
        for diag in &report.suppressed {
            write_human_diagnostic(&mut out, diag, &lines, true);
        }
    }

    let s = &report.summary;
    let _ = writeln!(
        out,
        "profile={}: {} error(s), {} warning(s), {} info, {} hint(s), {} suppressed",
        report.profile, s.errors, s.warnings, s.infos, s.hints, s.suppressed
    );
    out
}

fn write_human_diagnostic(
    out: &mut String,
    diag: &Diagnostic,
    lines: &[&str],
    is_suppressed: bool,
) {
    let badge = if is_suppressed {
        "suppressed"
    } else {
        diag.severity.as_str()
    };
    let _ = writeln!(out, "{badge}[{}]({}): {}", diag.id, diag.name, diag.message);

    if let Some(span) = &diag.span {
        let _ = writeln!(out, "  --> {}:{}:{}", span.file, span.line, span.column);
        if span.line > 0
            && let Some(src_line) = lines.get(span.line - 1)
        {
            let _ = writeln!(out, "   |");
            let _ = writeln!(out, "{:>3}| {src_line}", span.line);
            let pad = span.column.saturating_sub(1);
            let _ = writeln!(out, "   | {}^", " ".repeat(pad));
        }
    }
    if let Some(sup) = &diag.suppressed {
        let until_str = sup
            .until
            .map(|d| format!(" (until {d})"))
            .unwrap_or_default();
        let _ = writeln!(out, "   = suppressed: {}{until_str}", sup.reason);
    }
    let _ = writeln!(out, "   = fix: {}", diag.fix_hint);
    if !diag.ism_refs.is_empty() {
        let _ = writeln!(out, "   = refs: {}", diag.ism_refs.join(", "));
    }
    out.push('\n');
}

/// Renders the canonical JSON report (`{profile, summary, diagnostics, suppressed?}`).
#[must_use]
pub fn format_json(report: &LintReport, show_suppressed: bool) -> String {
    let mut obj = json!({
        "profile": report.profile,
        "summary": report.summary,
        "diagnostics": report.diagnostics,
    });
    if show_suppressed && let Some(map) = obj.as_object_mut() {
        map.insert(
            "suppressed".to_owned(),
            serde_json::to_value(&report.suppressed).unwrap_or(Value::Null),
        );
    }
    serde_json::to_string_pretty(&obj).unwrap_or_default()
}

/// Renders a SARIF 2.1.0 JSON document with full `rules` metadata, physical
/// `locations`, and stable SHA-256 `partialFingerprints` (#191).
#[must_use]
pub fn format_sarif(report: &LintReport) -> String {
    let mut rule_ids: BTreeSet<&str> = BTreeSet::new();
    for d in &report.diagnostics {
        rule_ids.insert(&d.id);
    }

    let rules: Vec<Value> = rule_ids
        .iter()
        .filter_map(|id| lookup_lint(id))
        .map(|spec| {
            let mut tags = vec![spec.category.as_str().to_owned()];
            tags.extend(spec.ism_refs.iter().map(|r| (*r).to_owned()));
            json!({
                "id": spec.id,
                "name": spec.name,
                "shortDescription": { "text": spec.description },
                "fullDescription": { "text": spec.rationale },
                "help": { "text": spec.fix_hint },
                "defaultConfiguration": {
                    "level": spec.default_severity.sarif_level()
                },
                "properties": {
                    "tags": tags
                }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .diagnostics
        .iter()
        .map(|d| {
            let (uri, start_line, start_col) = match &d.span {
                Some(sp) => (sp.file.as_str(), sp.line.max(1), sp.column.max(1)),
                None => ("<policy>", 1, 1),
            };
            let fingerprint = partial_fingerprint(d, uri, start_line);
            json!({
                "ruleId": d.id,
                "level": d.severity.sarif_level(),
                "message": { "text": d.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": {
                            "startLine": start_line,
                            "startColumn": start_col
                        }
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint
                },
                "properties": {
                    "category": d.category.as_str(),
                    "fixHint": d.fix_hint,
                    "ismRefs": d.ism_refs
                }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "palisade-lint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/jusso-dev/palisade",
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_default()
}

/// Computes a deterministic SHA-256 fingerprint for SARIF code-scanning dedupe.
fn partial_fingerprint(diag: &Diagnostic, uri: &str, line: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(diag.id.as_bytes());
    hasher.update(b"|");
    hasher.update(uri.as_bytes());
    hasher.update(b"|");
    hasher.update(line.to_string().as_bytes());
    hasher.update(b"|");
    if let Some(rid) = diag.rule_id {
        hasher.update(rid.to_string().as_bytes());
    }
    hasher.update(b"|");
    hasher.update(diag.message.as_bytes());
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Renders a JUnit XML report suitable for CI test-result ingestion (#191).
#[must_use]
pub fn format_junit(report: &LintReport) -> String {
    let total = report.diagnostics.len().max(1);
    let failures = report
        .diagnostics
        .iter()
        .filter(|d| matches!(d.severity, LintSeverity::Error | LintSeverity::Warning))
        .count();

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites>\n  <testsuite name=\"palisade-lint:{}\" tests=\"{total}\" failures=\"{failures}\">",
        xml_escape(&report.profile)
    );

    if report.diagnostics.is_empty() {
        out.push_str("    <testcase classname=\"palisade-lint\" name=\"policy-clean\"/>\n");
    } else {
        for diag in &report.diagnostics {
            let class = xml_escape(&diag.id);
            let name = xml_escape(&diag.name);
            let msg = xml_escape(&diag.message);
            let sev = diag.severity.as_str();
            if matches!(diag.severity, LintSeverity::Error | LintSeverity::Warning) {
                let _ = writeln!(
                    out,
                    "    <testcase classname=\"{class}\" name=\"{name}\">\n      <failure type=\"{sev}\" message=\"{msg}\">{}</failure>\n    </testcase>",
                    xml_escape(&diag.fix_hint)
                );
            } else {
                let _ = writeln!(
                    out,
                    "    <testcase classname=\"{class}\" name=\"{name}\">\n      <system-out>{msg}</system-out>\n    </testcase>"
                );
            }
        }
    }

    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
