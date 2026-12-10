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
//! Each report serialises to JSON with [`to_json`] and has a `csv`
//! method. CSV fields are always quoted and spreadsheet formula prefixes
//! are neutralised ([`crate::analytics`]'s CSV rules).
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

use serde::Serialize;

pub(crate) use crate::analytics::csv_field;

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
