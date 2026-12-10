//! Analytical report families (#212): policy coverage, path-rule ACL
//! safety, baseline drift and rule-hit analysis.
//!
//! Every engine here is a pure function of what the server already holds,
//! with the time supplied by the caller, so the same inputs always give
//! the same report, byte for byte. Collections are ordered (`BTreeMap`,
//! sorted vectors) and shares are integer basis points, never floats.
//!
//! - [`coverage`]: per policy (and optionally per group), the hosts
//!   assigned, rule counts by identification method, the share of
//!   executions each method allowed, top allowed publishers and products,
//!   governed file types, path-rule locations, blocklist presence,
//!   "allow everything" detections, audit-mode duration, and the gaps:
//!   uncovered applications, hosts on an old revision and ungoverned
//!   file types.
//! - [`acl`]: a reference effective-access evaluator over folder security
//!   descriptors (deny ACEs, inheritance, integrity labels, owner rights,
//!   conditional ACEs best effort), a per-host writable-path list, a
//!   `safe | user_writable | acl_changeable | unknown` verdict per path
//!   rule with the offending principal and ACE, the known-writable system
//!   subfolder exception check, ISM-1392/1746 evaluator inputs, the
//!   linter's writable directories, and the scan schedule.
//! - [`drift`]: the built-in "Drift of all hosts vs golden image" report,
//!   daily trends over runs, added unsigned binaries ranked by risk, and
//!   unreconciled file-integrity changes, on top of
//!   [`crate::baseline::drift`].
//! - [`hits`]: hourly rule-hit summaries with one-year retention, hits
//!   per rule over a window, zero-hit rules, last-hit time, hits by host
//!   group and rules that only ever matched in audit mode.
//!
//! # Exports
//!
//! Each report serialises to JSON with [`to_json`]. CSV exports are
//! [`coverage::CoverageReport::csv`], [`acl::SafetyReport::csv`],
//! [`acl::writable_paths_csv`], [`hits::HitReportView::csv`], and, for
//! drift, [`drift::risky_additions_csv`] and [`drift::trend_csv`] (the
//! run itself exports with [`crate::baseline::drift::csv`]). CSV fields
//! are always quoted and spreadsheet formula prefixes are neutralised
//! ([`crate::analytics`]'s CSV rules).
//!
//! # Only reports
//!
//! Nothing here edits a policy or blocks a publish by itself. The ACL
//! report hands the policy linter its writable directories
//! ([`acl::writable_dirs`]); the linter decides.

pub mod acl;
pub mod coverage;
pub mod drift;
pub mod hits;

use palisade_policy::model::{Criterion, Match, PolicyDocument, RuleSet};
use serde::Serialize;

pub(crate) use crate::analytics::csv_field;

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
mod tests {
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
