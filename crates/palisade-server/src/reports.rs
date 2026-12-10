//! Reports (#215, #212): the report catalogue, declarative report builder,
//! deterministic rendering, scheduled delivery, and analytical report
//! families (policy coverage, path-rule ACL safety, baseline drift and
//! rule-hit analysis).
//!
//! Every engine here is pure: it never opens a database or a socket, and
//! deterministic outputs are produced for identical inputs.
//!
//! # Report builder and scheduled delivery (#215)
//!
//! - [`catalogue`]: predefined reports backed by named typed datasets.
//! - [`definition`]: validated `{ name, description, sections[] }` report
//!   definitions exchanged as YAML ([`ReportDefinition::to_yaml`],
//!   [`ReportDefinition::from_yaml`]).
//! - [`render`]: single-tenant canonical JSON, CSV per section and
//!   print-ready HTML rendering.
//! - [`schedule`]: `daily | weekly | fortnightly | monthly | quarterly |
//!   yearly | cron` in an IANA time zone.
//! - [`delivery`]: channels, allowlisted external recipients, signed links
//!   and retry state machine.
//! - [`audit`]: the `admin.report.generated` record.
//!
//! # Analytical report families (#212)
//!
//! - [`coverage`]: policy rule counts, execution shares, governed file
//!   types, blocklist presence, "allow everything" detections, audit-mode
//!   duration and coverage gaps.
//! - [`acl`]: effective-access evaluator over folder security descriptors,
//!   writable-path lists, path-rule safety verdicts and ISM-1392/1746 inputs.
//! - [`drift`]: fleet drift vs golden image, trends, risky additions and
//!   unreconciled file-integrity changes on top of [`crate::baseline::drift`].
//! - [`hits`]: hourly rule-hit summaries, zero-hit rules and audit-only rules.
//!
//! Each analytical report serialises to JSON with [`to_json`]. Nothing
//! here edits a policy or blocks a publish by itself; [`acl::writable_dirs`]
//! hands writable directories to the policy linter.

pub mod acl;
pub mod audit;
pub mod catalogue;
pub mod coverage;
pub mod definition;
pub mod delivery;
pub mod drift;
pub mod hits;
pub mod render;
pub mod schedule;

#[cfg(test)]
mod tests;

use std::fmt;

use palisade_policy::model::{Criterion, Match, PolicyDocument, RuleSet};
use serde::Serialize;

pub use definition::ReportDefinition;

pub(crate) use crate::analytics::csv_field;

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

/// The rule sets the policy references, which are the only ones
/// evaluation reads; other entries of `doc.rule_sets` are ignored.
pub(crate) fn referenced_rule_sets(doc: &PolicyDocument) -> impl Iterator<Item = &RuleSet> {
    doc.rule_sets
        .iter()
        .filter(|rs| doc.policy.rule_sets.contains(&rs.id))
}

/// One criterion of a match tree, with how it bears on the whole tree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Leaf<'a> {
    /// The criterion.
    pub criterion: &'a Criterion,
    /// The tree tests the criterion's positive form: after every `not`
    /// and the operator's own negation, a match of the positive operator
    /// counts towards the tree matching.
    pub positive: bool,
    /// The tree can only match when this test, in its effective
    /// polarity, holds.
    pub required: bool,
    /// The tree matches whenever this test, in its effective polarity,
    /// holds.
    pub sufficient: bool,
}

/// Every criterion of `tree` with its effective polarity and whether it
/// is required for, or sufficient for, the tree to match. Under a `not`,
/// `all` acts as `any` and the reverse; a one-child combinator passes
/// both properties through.
pub(crate) fn leaves(tree: &Match) -> Vec<Leaf<'_>> {
    let mut out = Vec::new();
    // (node, under an odd number of `not`s, required, sufficient)
    let mut stack = vec![(tree, false, true, true)];
    while let Some((node, negated, required, sufficient)) = stack.pop() {
        match node {
            Match::All(c) | Match::Any(c) => {
                let conjunctive = matches!(node, Match::All(_)) != negated;
                let single = c.len() == 1;
                stack.extend(c.iter().rev().map(|m| {
                    (
                        m,
                        negated,
                        required && (conjunctive || single),
                        sufficient && (!conjunctive || single),
                    )
                }));
            }
            Match::Not(c) => stack.push((c, !negated, required, sufficient)),
            Match::Ref(_) => {}
            Match::Criterion(c) => out.push(Leaf {
                criterion: c,
                positive: !negated == c.operator.is_positive(),
                required,
                sufficient,
            }),
        }
    }
    out
}

/// Microseconds in one hour.
pub(crate) const HOUR_MICROS: i64 = 3_600 * 1_000_000;

/// Microseconds in one day.
pub(crate) const DAY_MICROS: i64 = 24 * HOUR_MICROS;

/// A report as pretty-printed JSON. Every report type serialises
/// deterministically, so equal reports give equal text.
///
/// # Errors
///
/// A serialisation error, which the report types never produce.
pub fn to_json<T: Serialize>(report: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// `part` of `whole` in basis points (1/100 of a percent), rounded down;
/// 0 for an empty whole.
#[must_use]
pub(crate) fn basis_points(part: u64, whole: u64) -> u32 {
    if whole == 0 {
        return 0;
    }
    let bp = u128::from(part).saturating_mul(10_000) / u128::from(whole);
    u32::try_from(bp).unwrap_or(u32::MAX)
}

/// One CSV row of quoted fields, with a trailing newline.
pub(crate) fn csv_row<I, S>(fields: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut row = fields
        .into_iter()
        .map(|f| csv_field(f.as_ref()))
        .collect::<Vec<_>>()
        .join(",");
    row.push('\n');
    row
}

/// The `snake_case` name serde gives a unit enum variant.
pub(crate) fn serde_name<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
mod helper_tests {
    use super::*;

    #[test]
    fn basis_points_round_down_and_handle_zero() {
        assert_eq!(basis_points(0, 0), 0);
        assert_eq!(basis_points(1, 3), 3_333);
        assert_eq!(basis_points(3, 3), 10_000);
        assert_eq!(basis_points(u64::MAX, 1), u32::MAX);
    }

    #[test]
    fn csv_rows_are_quoted_and_safe() {
        assert_eq!(csv_row(["a", "=b", "c\"d"]), "\"a\",\"'=b\",\"c\"\"d\"\n");
    }
}
