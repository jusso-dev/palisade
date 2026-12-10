//! Offline policy linting and rule guardrail checks for `pal policy lint` (#75).
//!
//! Combines `palisade_policy::dsl` validation, `palisade_policy::analysis::analyse`
//! static analysis, and the shared rule-level guardrail engine
//! (`palisade_policy::analysis::guardrails`, `G001`–`G011`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use palisade_policy::analysis::guardrails::{
    RuleGuardFinding, RuleGuardSettings, RuleGuardSeverity, lint_document,
};
use palisade_policy::analysis::{self, Facts};
use palisade_policy::dsl::{self, Limits};
use palisade_policy::model::{FindingSeverity, Timestamp};
use palisade_policy::validate::Severity as ValidationSeverity;
use palisade_proto::pki::{Clock as _, SystemClock};
use serde::Serialize;

use crate::output::{self, Format, escape};

/// Arguments for `pal policy lint`.
#[derive(Debug, Args)]
pub struct LintArgs {
    /// Policy YAML or JSON file to lint.
    pub file: PathBuf,
    /// Emit machine-readable JSON output (the same as `--format json`).
    #[arg(long, conflicts_with = "format")]
    pub json: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = LintFormat::Text)]
    pub format: LintFormat,
    /// Fail on errors only (exit 10), or on warnings and guardrail holds too (exit 11).
    #[arg(long, value_enum, default_value_t = FailOn::Error)]
    pub fail_on: FailOn,
    /// Treat warnings and guardrail holds as failures (the same as `--fail-on warning`).
    #[arg(long)]
    pub strict: bool,
    /// Additional user-writable directories to check for `G001` and static analysis.
    #[arg(long = "writable-path", value_name = "DIR")]
    pub writable_paths: Vec<String>,
    /// Restricted publishers disallowed in bare publisher rules (`G005b`).
    #[arg(long = "restricted-publisher", value_name = "NAME")]
    pub restricted_publishers: Vec<String>,
    /// Trusted network share roots exempt from `G002` untrusted-share blocks.
    #[arg(long = "trusted-share", value_name = "UNC")]
    pub trusted_shares: Vec<String>,
}

/// `pal policy lint --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LintFormat {
    /// One line per finding.
    Text,
    /// The report as JSON.
    Json,
    /// SARIF 2.1.0, for code-scanning tools.
    Sarif,
}

/// `pal policy lint --fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Fail on errors and guardrail blocks only.
    Error,
    /// Also fail on warnings and guardrail holds.
    Warning,
}

#[derive(Serialize)]
struct LintFinding {
    source: &'static str,
    code: String,
    severity: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_set_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pointer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    column: Option<usize>,
    message: String,
}

#[derive(Serialize)]
struct LintReport {
    clean: bool,
    blocking: bool,
    /// Errors or guardrail blocks, as opposed to warnings failing under
    /// `--fail-on warning`.
    #[serde(skip)]
    has_errors: bool,
    findings: Vec<LintFinding>,
}

fn now_timestamp() -> Timestamp {
    let secs = SystemClock.now().unix_micros().div_euclid(1_000_000);
    Timestamp::checked(secs).unwrap_or(Timestamp(0))
}

fn lint_source(source: &str, args: &LintArgs) -> LintReport {
    let mut findings = Vec::new();
    let doc = match dsl::from_str(source) {
        Ok(d) => d,
        Err(e) => {
            findings.push(LintFinding {
                source: "parse",
                code: e.kind().code().to_owned(),
                severity: "error",
                rule_set_id: None,
                rule_id: None,
                pointer: e.pointer().map(str::to_owned),
                line: e.location().map(|l| l.line),
                column: e.location().map(|l| l.column),
                message: e.message().to_owned(),
            });
            return LintReport {
                clean: false,
                blocking: true,
                has_errors: true,
                findings,
            };
        }
    };

    let validated = match doc.validate() {
        Ok(v) => {
            for w in v.warnings() {
                let severity = match w.error.severity {
                    ValidationSeverity::Error => "error",
                    ValidationSeverity::Warning => "warning",
                    ValidationSeverity::Info => "info",
                };
                findings.push(LintFinding {
                    source: "validate",
                    code: w.error.code.as_str().to_owned(),
                    severity,
                    rule_set_id: None,
                    rule_id: None,
                    pointer: Some(w.error.path.clone()),
                    line: Some(w.location.line),
                    column: Some(w.location.column),
                    message: w.error.message.clone(),
                });
            }
            v
        }
        Err(errors) => {
            for e in &errors {
                let severity = match e.error.severity {
                    ValidationSeverity::Error => "error",
                    ValidationSeverity::Warning => "warning",
                    ValidationSeverity::Info => "info",
                };
                findings.push(LintFinding {
                    source: "validate",
                    code: e.error.code.as_str().to_owned(),
                    severity,
                    rule_set_id: None,
                    rule_id: None,
                    pointer: Some(e.error.path.clone()),
                    line: Some(e.location.line),
                    column: Some(e.location.column),
                    message: e.error.message.clone(),
                });
            }
            return LintReport {
                clean: false,
                blocking: true,
                has_errors: true,
                findings,
            };
        }
    };

    let facts = Facts {
        writable_dirs: args.writable_paths.clone(),
        restricted_publishers: args.restricted_publishers.clone(),
        ..Facts::default()
    };
    let document = validated.policy().document();
    for f in analysis::analyse(document, &facts, now_timestamp()) {
        let severity = match f.severity {
            FindingSeverity::Error => "error",
            FindingSeverity::Warning => "warning",
            FindingSeverity::Info => "info",
        };
        let first_rule = f.rule_refs.first();
        findings.push(LintFinding {
            source: "analysis",
            code: f.code.as_str().to_owned(),
            severity,
            rule_set_id: first_rule.map(|r| r.rule_set_id.to_string()),
            rule_id: first_rule.map(|r| r.rule_id.to_string()),
            pointer: None,
            line: None,
            column: None,
            message: f.message,
        });
    }

    let mut guard_settings = RuleGuardSettings {
        writable_dirs: args.writable_paths.clone(),
        trusted_shares: args.trusted_shares.clone(),
        ..RuleGuardSettings::default()
    };
    for p in &args.restricted_publishers {
        guard_settings.restricted_publishers.insert(p.clone());
    }
    for g in lint_document(document, &guard_settings) {
        findings.push(from_guardrail(g));
    }

    let has_blocking = findings
        .iter()
        .any(|f| matches!(f.severity, "error" | "block"));
    let has_warning_or_hold = findings
        .iter()
        .any(|f| matches!(f.severity, "warning" | "hold"));
    let fail_on_warning = args.strict || args.fail_on == FailOn::Warning;
    let blocking = has_blocking || (fail_on_warning && has_warning_or_hold);
    let clean = findings.is_empty();
    LintReport {
        clean,
        blocking,
        has_errors: has_blocking,
        findings,
    }
}

fn from_guardrail(g: RuleGuardFinding) -> LintFinding {
    let severity = match g.severity {
        RuleGuardSeverity::Block => "block",
        RuleGuardSeverity::Hold => "hold",
        RuleGuardSeverity::Warn => "warning",
    };
    LintFinding {
        source: "guardrail",
        code: g.code.to_owned(),
        severity,
        rule_set_id: g.rule_set_id.map(|id| id.to_string()),
        rule_id: Some(g.rule_id.to_string()),
        pointer: None,
        line: None,
        column: None,
        message: g.message,
    }
}

/// Runs `pal policy lint` on a local policy file.
pub fn run(args: LintArgs) -> ExitCode {
    let filename = escape(&args.file.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(&args.file, Limits::DEFAULT.max_bytes as u64)
    {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let report = match std::str::from_utf8(&bytes) {
        Ok(source) => lint_source(source, &args),
        Err(e) => LintReport {
            clean: false,
            blocking: true,
            has_errors: true,
            findings: vec![LintFinding {
                source: "parse",
                code: "invalid_utf8".to_owned(),
                severity: "error",
                rule_set_id: None,
                rule_id: None,
                pointer: None,
                line: None,
                column: None,
                message: e.to_string(),
            }],
        },
    };
    let format = if args.json {
        LintFormat::Json
    } else {
        args.format
    };
    if format == LintFormat::Json {
        let value = serde_json::to_value(&report).unwrap_or_default();
        print!("{}", output::render(&value, Format::Json, false));
    } else if format == LintFormat::Sarif {
        let value = sarif(&report, &args.file.to_string_lossy());
        print!("{}", output::render(&value, Format::Json, false));
    } else {
        for f in &report.findings {
            let location = f
                .line
                .zip(f.column)
                .map(|(l, c)| format!(":{l}:{c}"))
                .or_else(|| f.rule_id.as_ref().map(|r| format!(" rule {r}")))
                .unwrap_or_default();
            println!(
                "{filename}{location} {}[{}:{}]: {}",
                f.severity,
                f.source,
                escape(&f.code),
                escape(&f.message),
            );
        }
        if report.clean {
            println!("{filename}: clean (0 lint or guardrail findings)");
        } else if !report.blocking {
            println!(
                "{filename}: {} non-blocking finding(s)",
                report.findings.len()
            );
        }
    }
    crate::exit::code(exit_code(&report))
}

/// 0 when nothing blocks, 10 for errors, 11 for warnings that fail only
/// under `--fail-on warning`.
fn exit_code(report: &LintReport) -> u8 {
    if !report.blocking {
        0
    } else if report.has_errors {
        crate::exit::LINT_ERRORS
    } else {
        crate::exit::LINT_WARNINGS
    }
}

/// The SARIF level of a finding severity.
fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "error" | "block" => "error",
        "warning" | "hold" => "warning",
        _ => "note",
    }
}

/// The report as a SARIF 2.1.0 log with one run.
fn sarif(report: &LintReport, file: &str) -> serde_json::Value {
    use serde_json::json;
    let uri = file.replace('\\', "/");
    let mut rules: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            let mut location = json!({
                "physicalLocation": { "artifactLocation": { "uri": uri } }
            });
            if let Some(line) = f.line.filter(|l| *l > 0) {
                let mut region = json!({ "startLine": line });
                if let Some(column) = f.column.filter(|c| *c > 0) {
                    region["startColumn"] = json!(column);
                }
                location["physicalLocation"]["region"] = region;
            }
            let mut logical = Vec::new();
            if let Some(rule) = &f.rule_id {
                logical.push(json!({ "fullyQualifiedName": rule, "kind": "member" }));
            }
            if !logical.is_empty() {
                location["logicalLocations"] = json!(logical);
            }
            let mut result = json!({
                "ruleId": f.code,
                "ruleIndex": rules.binary_search(&f.code.as_str()).unwrap_or(0),
                "level": sarif_level(f.severity),
                "message": { "text": f.message },
                "locations": [location],
                "properties": { "source": f.source, "severity": f.severity },
            });
            if let Some(pointer) = &f.pointer {
                result["properties"]["pointer"] = json!(pointer);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "pal policy lint",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/jusso-dev/palisade",
                "rules": rules.iter().map(|r| json!({ "id": r })).collect::<Vec<_>>(),
            }},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> LintArgs {
        LintArgs {
            file: PathBuf::from("policy.yaml"),
            json: false,
            format: LintFormat::Text,
            fail_on: FailOn::Error,
            strict: false,
            writable_paths: Vec::new(),
            restricted_publishers: vec!["RestrictedVendor".to_owned()],
            trusted_shares: Vec::new(),
        }
    }

    #[test]
    fn lint_catches_guardrails_g001_g002_g003_g005b_and_g011() {
        let yaml = r#"
schema_version: "1.0.0"
policy:
  id: "01950000-0000-7000-8000-000000000001"
  name: "Lint test"
  revision: 1
  mode: enforce
  rule_sets:
    - "01950000-0000-7000-8000-000000000010"
rule_sets:
  - id: "01950000-0000-7000-8000-000000000010"
    name: "Bad rules"
    kind: allowlist
    rules:
      - id: "01950000-0000-7000-8000-000000000101"
        name: "Temp path allow"
        action:
          type: allow
        object_types: ["executable", "driver"]
        match:
          criterion:
            field: "path.full"
            operator: "wildcard"
            values: ["C:\\Windows\\Temp\\*"]
      - id: "01950000-0000-7000-8000-000000000102"
        name: "Cmd parent allow"
        action:
          type: allow
        object_types: ["executable"]
        match:
          all:
            - criterion:
                field: "hash.sha256"
                operator: "equals"
                values: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            - criterion:
                field: "parent.file_name"
                operator: "equals"
                values: ["cmd.exe"]
      - id: "01950000-0000-7000-8000-000000000103"
        name: "Bare restricted publisher"
        action:
          type: allow
        object_types: ["executable"]
        match:
          criterion:
            field: "signer.publisher"
            operator: "equals"
            values: ["RestrictedVendor"]
"#;
        let report = lint_source(yaml, &args());
        assert!(report.blocking);
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"G001"), "{codes:?}");
        assert!(codes.contains(&"G002"), "{codes:?}");
        assert!(codes.contains(&"G003"), "{codes:?}");
        assert!(codes.contains(&"G005b"), "{codes:?}");
        assert!(codes.contains(&"G011"), "{codes:?}");
    }

    #[test]
    fn lint_passes_clean_sha256_policy() {
        let yaml = r#"
schema_version: "1.0.0"
policy:
  id: "01950000-0000-7000-8000-000000000001"
  name: "Clean test"
  revision: 1
  mode: enforce
  rule_sets:
    - "01950000-0000-7000-8000-000000000010"
rule_sets:
  - id: "01950000-0000-7000-8000-000000000010"
    name: "Strong rules"
    kind: allowlist
    rules:
      - id: "01950000-0000-7000-8000-000000000201"
        name: "Exact hash"
        action:
          type: allow
        object_types: ["executable"]
        match:
          criterion:
            field: "hash.sha256"
            operator: "equals"
            values: ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
"#;
        let report = lint_source(yaml, &args());
        assert!(
            report.clean,
            "unexpected findings: {:?}",
            report.findings.iter().map(|f| &f.code).collect::<Vec<_>>()
        );
        assert!(!report.blocking);
    }

    #[test]
    fn sarif_log_has_the_required_shape() {
        let report = LintReport {
            clean: false,
            blocking: true,
            has_errors: true,
            findings: vec![
                LintFinding {
                    source: "validate",
                    code: "B".to_owned(),
                    severity: "error",
                    rule_set_id: None,
                    rule_id: Some("r1".to_owned()),
                    pointer: Some("/rules/0".to_owned()),
                    line: Some(3),
                    column: Some(5),
                    message: "bad".to_owned(),
                },
                LintFinding {
                    source: "guardrail",
                    code: "A".to_owned(),
                    severity: "hold",
                    rule_set_id: None,
                    rule_id: None,
                    pointer: None,
                    line: None,
                    column: None,
                    message: "held".to_owned(),
                },
            ],
        };
        let log = sarif(&report, "dir\\policy.yaml");
        assert_eq!(log["version"], "2.1.0");
        let run = &log["runs"][0];
        assert_eq!(
            run["tool"]["driver"]["rules"],
            serde_json::json!([{"id": "A"}, {"id": "B"}])
        );
        let r0 = &run["results"][0];
        assert_eq!(r0["ruleId"], "B");
        assert_eq!(r0["ruleIndex"], 1);
        assert_eq!(r0["level"], "error");
        assert_eq!(r0["message"]["text"], "bad");
        let loc = &r0["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "dir/policy.yaml");
        assert_eq!(
            loc["region"],
            serde_json::json!({"startLine": 3, "startColumn": 5})
        );
        let r1 = &run["results"][1];
        assert_eq!(r1["level"], "warning");
        assert!(
            r1["locations"][0]["physicalLocation"]
                .get("region")
                .is_none()
        );
    }

    #[test]
    fn fail_on_warning_turns_warnings_into_exit_11() {
        let warning = || LintFinding {
            source: "analysis",
            code: "W".to_owned(),
            severity: "warning",
            rule_set_id: None,
            rule_id: None,
            pointer: None,
            line: None,
            column: None,
            message: "w".to_owned(),
        };
        let mut a = args();
        let report = |a: &LintArgs, findings: Vec<LintFinding>| {
            let errors = findings
                .iter()
                .any(|f| matches!(f.severity, "error" | "block"));
            let warnings = findings
                .iter()
                .any(|f| matches!(f.severity, "warning" | "hold"));
            let fail_on_warning = a.strict || a.fail_on == FailOn::Warning;
            LintReport {
                clean: findings.is_empty(),
                blocking: errors || (fail_on_warning && warnings),
                has_errors: errors,
                findings,
            }
        };
        assert_eq!(exit_code(&report(&a, vec![warning()])), 0);
        a.fail_on = FailOn::Warning;
        assert_eq!(exit_code(&report(&a, vec![warning()])), 11);
        let mut error = warning();
        error.severity = "block";
        assert_eq!(exit_code(&report(&a, vec![warning(), error])), 10);
    }
}
