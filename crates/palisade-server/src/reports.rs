//! Reports (#215): the report catalogue, the declarative report builder,
//! deterministic rendering, and the scheduled-delivery job model.
//!
//! The module is pure: it never opens a database or a socket. Callers hand
//! it a [`render::DatasetSource`] that runs the typed dataset queries for
//! one tenant, a clock reading, and the tenant's settings; it hands back
//! the rendered artefacts, the report hash and the audit record to write.
//!
//! - [`catalogue`]: the predefined reports, each backed by one named
//!   dataset with a fixed column set.
//! - [`definition`]: a report is `{ name, description, sections[] }` with
//!   parameters (time range, scope, maturity level). Definitions are
//!   validated strictly and exchanged as YAML ([`ReportDefinition::to_yaml`],
//!   [`ReportDefinition::from_yaml`]).
//! - [`render`]: builds a [`render::Report`] for exactly one tenant (rows
//!   from any other tenant are refused), then writes it as canonical JSON,
//!   CSV per section and a print-ready HTML document (cover page, table of
//!   contents, page numbers and the report hash in the footer) that a
//!   paginating engine turns into PDF. The same inputs always produce the
//!   same bytes.
//! - [`schedule`]: `daily | weekly | fortnightly | monthly | quarterly |
//!   yearly | cron` in an IANA time zone, with daylight-saving gaps and
//!   folds resolved so each local date runs at most once.
//! - [`delivery`]: channels, recipients (external addresses only in
//!   allowlisted domains), time-limited signed links and the retry state
//!   machine that notifies the schedule owner on final failure.
//! - [`audit`]: the `admin.report.generated` record.

pub mod audit;
pub mod catalogue;
pub mod definition;
pub mod delivery;
pub mod render;
pub mod schedule;

#[cfg(test)]
mod tests;

use std::fmt;

pub use definition::ReportDefinition;

/// Why a report could not be defined, built, scheduled or delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// The definition, schedule or delivery settings are not well formed.
    Invalid(String),
    /// A section names a dataset that is not in the catalogue.
    UnknownDataset(String),
    /// The dataset source returned rows belonging to another tenant.
    TenantMismatch,
    /// The dataset source failed or returned a malformed table.
    Data(String),
    /// The report is over a size limit.
    TooLarge(String),
    /// The YAML exchange form could not be read or written.
    Yaml(String),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid report: {m}"),
            Self::UnknownDataset(d) => write!(f, "unknown dataset `{d}`"),
            Self::TenantMismatch => f.write_str("dataset returned rows for another tenant"),
            Self::Data(m) => write!(f, "dataset error: {m}"),
            Self::TooLarge(m) => write!(f, "report too large: {m}"),
            Self::Yaml(m) => write!(f, "report YAML: {m}"),
        }
    }
}

impl std::error::Error for ReportError {}

fn invalid(message: impl Into<String>) -> ReportError {
    ReportError::Invalid(message.into())
}

/// Checks a short display text: not empty, at most `max` characters, and
/// no control characters.
fn check_text(what: &str, value: &str, max: usize) -> Result<(), ReportError> {
    if value.trim().is_empty() {
        return Err(invalid(format!("{what} is empty")));
    }
    check_optional_text(what, value, max)
}

/// As [`check_text`], but an empty value is allowed. Newlines and tabs are
/// allowed (narrative text has paragraphs).
fn check_optional_text(what: &str, value: &str, max: usize) -> Result<(), ReportError> {
    if value.chars().count() > max {
        return Err(invalid(format!("{what} is longer than {max} characters")));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(format!("{what} contains control characters")));
    }
    Ok(())
}
