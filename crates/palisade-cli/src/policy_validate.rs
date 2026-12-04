//! Offline policy authoring checks for `pal policy validate`.

use std::{path::Path, process::ExitCode};

use palisade_policy::dsl::{self, Limits, Located, Location};
use palisade_policy::validate::{Severity, ValidationError};
use serde::Serialize;

use crate::output::{self, Format, escape};

#[derive(Serialize)]
struct Finding {
    code: &'static str,
    severity: &'static str,
    pointer: Option<String>,
    line: Option<usize>,
    column: Option<usize>,
    message: String,
}

impl Finding {
    fn new(
        code: &'static str,
        severity: &'static str,
        pointer: Option<String>,
        location: Option<Location>,
        message: String,
    ) -> Self {
        Self {
            code,
            severity,
            pointer,
            line: location.map(|l| l.line),
            column: location.map(|l| l.column),
            message,
        }
    }
}

impl From<&Located<ValidationError>> for Finding {
    fn from(finding: &Located<ValidationError>) -> Self {
        let e = &finding.error;
        let severity = match e.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        Self::new(
            e.code.as_str(),
            severity,
            Some(e.path.clone()),
            Some(finding.location),
            e.message.clone(),
        )
    }
}

impl From<dsl::YamlError> for Finding {
    fn from(e: dsl::YamlError) -> Self {
        Self::new(
            e.kind().code(),
            "error",
            e.pointer().map(str::to_owned),
            e.location(),
            e.message().to_owned(),
        )
    }
}

fn inspect(source: &str) -> Vec<Finding> {
    match dsl::from_str(source) {
        Ok(document) => match document.validate() {
            Ok(policy) => policy.warnings().iter().map(Finding::from).collect(),
            Err(errors) => errors.iter().map(Finding::from).collect(),
        },
        Err(e) => vec![e.into()],
    }
}

pub fn run(path: &Path, json: bool) -> ExitCode {
    let filename = escape(&path.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(path, Limits::DEFAULT.max_bytes as u64) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let findings = match std::str::from_utf8(&bytes) {
        Ok(source) => inspect(source),
        Err(e) => vec![Finding::new(
            "invalid_utf8",
            "error",
            None,
            None,
            e.to_string(),
        )],
    };
    let valid = findings.iter().all(|f| f.severity != "error");
    if json {
        let report = serde_json::json!({"valid": valid, "findings": findings});
        print!("{}", output::render(&report, Format::Json, false));
    } else {
        for finding in &findings {
            let position = finding
                .line
                .zip(finding.column)
                .map(|(l, c)| format!(":{l}:{c}"))
                .unwrap_or_default();
            println!(
                "{filename}{position} {}[{}] {}: {}",
                finding.severity,
                finding.code,
                escape(finding.pointer.as_deref().unwrap_or("")),
                escape(&finding.message)
            );
        }
        if valid {
            println!("{filename} is valid");
        }
    }
    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(8)
    }
}
