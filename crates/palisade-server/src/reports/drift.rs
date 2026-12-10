//! Baseline drift reporting (#212, ISM-1870, ISM-1871).
//!
//! The comparison itself is [`crate::baseline::drift`] (#77): content or
//! location matching, filters, `drift`, `weighted_drift` and `risk_drift`,
//! and execution-status mismatches. This module adds the report views the
//! issue asks for on top of it:
//!
//! - [`golden_image`]: the built-in "Drift of all hosts vs golden image"
//!   definition, and [`daily`], the "Daily drift" one;
//! - [`risky_additions`]: added or changed unsigned programs, ranked by
//!   risk, with user-writable additions weighed highest;
//! - [`trend`]: drift metrics per day across runs;
//! - [`fim_findings`]: unreconciled file-integrity changes (#183) as drift
//!   findings, so they show in the same report and count towards its
//!   thresholds;
//! - [`threshold_alerts`]: drift alerts as alert-pipeline events (#201);
//! - CSV exports for each.
//!
//! A host with no baseline of its own can be compared with its own earlier
//! snapshot ("self") through [`crate::baseline::drift::ReferenceSpec`].

use std::collections::BTreeMap;

use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::{DAY_MICROS, csv_row, serde_name};
use crate::apps::FileKind;
use crate::baseline::drift::{
    Change, Definition, Filters, Finding, Metric, Metrics, Options, ReferenceSpec, Run, Schedule,
    Severity, Target, Thresholds, rate, sort_devices, sort_findings,
};
use crate::baseline::{Entry, normalise_path};

/// The kinds of file that run.
fn executable_kinds() -> std::collections::BTreeSet<FileKind> {
    [
        FileKind::Exe,
        FileKind::Dll,
        FileKind::Driver,
        FileKind::Script,
        FileKind::Installer,
        FileKind::Package,
    ]
    .into()
}

/// The built-in "Drift of all hosts vs golden image" report: every host
/// against `golden`, executables only, by content and location, with
/// removals, run daily.
#[must_use]
pub fn golden_image(
    golden: Uuid7,
    thresholds: Thresholds,
    id: Uuid7,
    at: Timestamp,
    by: &str,
) -> Definition {
    Definition {
        id,
        name: "Drift of all hosts vs golden image".to_owned(),
        target: Target::All,
        reference: ReferenceSpec::Baseline { id: golden },
        options: Options {
            filters: Filters {
                kinds: executable_kinds(),
                include_removals: true,
                ..Filters::default()
            },
            ..Options::default()
        },
        schedule: Some(Schedule { every_hours: 24 }),
        thresholds,
        created_at: at,
        created_by: by.to_owned(),
    }
}

/// The built-in "Daily drift" report: `target` against the reference,
/// additions and changes only, run daily, for the trend view.
#[must_use]
pub fn daily(
    target: Target,
    reference: ReferenceSpec,
    id: Uuid7,
    at: Timestamp,
    by: &str,
) -> Definition {
    Definition {
        id,
        name: "Daily drift".to_owned(),
        target,
        reference,
        options: Options {
            filters: Filters {
                changes: [Change::Added, Change::Changed].into(),
                ..Filters::default()
            },
            ..Options::default()
        },
        schedule: Some(Schedule { every_hours: 24 }),
        thresholds: Thresholds::default(),
        created_at: at,
        created_by: by.to_owned(),
    }
}

/// One risky addition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskyAddition {
    /// The host.
    pub host: HostId,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Added or changed.
    pub change: Change,
    /// The severity.
    pub severity: Severity,
    /// The risk weight.
    pub risk: u32,
    /// The file.
    pub entry: Entry,
    /// Whether it ran.
    pub executed: bool,
    /// Why.
    pub reasons: Vec<String>,
}

/// Every added or changed unsigned program in `run`, highest risk first.
/// A user-writable location adds its own risk weight, so those rank
/// above the same file elsewhere.
#[must_use]
pub fn risky_additions(run: &Run) -> Vec<RiskyAddition> {
    let mut out = Vec::new();
    for d in &run.devices {
        for f in &d.findings {
            let Some(e) = &f.current else { continue };
            let appeared = matches!(f.change, Change::Added | Change::Changed);
            if appeared && e.kind != FileKind::Other && e.signer.is_none() {
                out.push(RiskyAddition {
                    host: d.device,
                    name: d.name.clone(),
                    change: f.change,
                    severity: f.severity,
                    risk: f.risk,
                    entry: e.clone(),
                    executed: f.executed,
                    reasons: f.reasons.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.risk
            .cmp(&a.risk)
            .then(b.severity.cmp(&a.severity))
            .then(a.host.cmp(&b.host))
            .then(a.entry.path.cmp(&b.entry.path))
            .then(a.entry.sha256.cmp(&b.entry.sha256))
    });
    out
}

/// One day of drift.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendPoint {
    /// The day, as days since 1970-01-01 (UTC).
    pub day: i64,
    /// The last run of the day.
    pub run: Option<Uuid7>,
    /// Hosts compared.
    pub hosts: u64,
    /// Added files.
    pub added: u64,
    /// Changed files.
    pub changed: u64,
    /// Missing files.
    pub missing: u64,
    /// The metrics.
    pub metrics: Metrics,
}

/// Drift per day across `runs` of one report: the last run of each day,
/// oldest first.
#[must_use]
pub fn trend(runs: &[Run]) -> Vec<TrendPoint> {
    let mut by_day: BTreeMap<i64, &Run> = BTreeMap::new();
    for r in runs {
        let day = r.at.unix_micros().div_euclid(DAY_MICROS);
        by_day
            .entry(day)
            .and_modify(|cur| {
                if (r.at, r.id) > (cur.at, cur.id) {
                    *cur = r;
                }
            })
            .or_insert(r);
    }
    by_day
        .into_iter()
        .map(|(day, r)| TrendPoint {
            day,
            run: Some(r.id),
            hosts: r.devices.len() as u64,
            added: r.devices.iter().map(|d| d.added).sum(),
            changed: r.devices.iter().map(|d| d.changed).sum(),
            missing: r.devices.iter().map(|d| d.missing).sum(),
            metrics: r.totals,
        })
        .collect()
}

/// A file-integrity change (#183) no one has reconciled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimChange {
    /// The host.
    pub host: HostId,
    /// When.
    pub at: Timestamp,
    /// The file.
    pub path: String,
    /// Created, modified or deleted.
    pub change: Change,
    /// The new content, when not deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// The old content, when known. A deletion with neither hash cannot
    /// be shown as a finding; [`fim_findings`] and [`merge_fim`] return it
    /// as unsupported instead of dropping it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<Sha256Hex>,
    /// The kind of file.
    pub kind: FileKind,
    /// Whether a non-administrator can write the location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
    /// Reconciled (accepted into a baseline or explained).
    pub reconciled: bool,
}

/// A host's unreconciled file-integrity changes as drift findings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FimFindings {
    /// The findings the report options keep, most severe first.
    pub findings: Vec<Finding>,
    /// Changes with no hash at all (a deletion whose previous content
    /// was never recorded), which no finding can describe.
    pub unsupported: Vec<FimChange>,
}

/// The unreconciled changes of `changes` for `host` as drift findings,
/// rated like any other finding ([`crate::baseline::drift`]'s severity
/// and risk) and filtered by `options.filters`.
#[must_use]
pub fn fim_findings(changes: &[FimChange], host: HostId, options: &Options) -> FimFindings {
    let mut out = FimFindings::default();
    for c in changes.iter().filter(|c| c.host == host && !c.reconciled) {
        let Some(sha) = c.sha256.or(c.previous_sha256) else {
            out.unsupported.push(c.clone());
            continue;
        };
        let entry = Entry {
            sha256: sha,
            authenticode_sha256: None,
            path: Some(normalise_path(&c.path)),
            kind: c.kind,
            script_kind: None,
            signer: None,
            product: None,
            version_product: None,
            version: None,
            size: None,
            fixed_volume: None,
            user_writable: c.user_writable,
            masquerade: 0,
        };
        let previous = c.previous_sha256.map(|p| Entry {
            sha256: p,
            ..entry.clone()
        });
        let (severity, risk, weight, mut reasons) = rate(c.change, &entry, false, options);
        reasons.insert(0, "unreconciled file-integrity change".to_owned());
        let (current, reference) = match c.change {
            Change::Missing => (None, Some(entry)),
            Change::Added => (Some(entry), None),
            Change::Changed | Change::Moved => (Some(entry), previous),
        };
        let f = Finding {
            change: c.change,
            severity,
            risk,
            weight,
            reasons,
            current,
            reference,
            executed: false,
        };
        if options.filters.keeps(&f) {
            out.findings.push(f);
        }
    }
    sort_findings(&mut out.findings);
    out
}

/// Adds each host's unreconciled file-integrity changes to `run`, updating
/// counts, metrics and totals, keeping findings most severe first and
/// devices most drifted first. Thresholds are re-applied by the caller's
/// [`threshold_alerts`].
///
/// Returns the changes no finding can describe ([`FimFindings::unsupported`]);
/// their devices are marked `missing_unknown` and the run `partial`, so
/// the report does not claim a complete count.
pub fn merge_fim(run: &mut Run, changes: &[FimChange], options: &Options) -> Vec<FimChange> {
    let mut totals = Metrics::default();
    let mut unsupported = Vec::new();
    for d in &mut run.devices {
        let extra = fim_findings(changes, d.device, options);
        for f in &extra.findings {
            match f.change {
                Change::Added => d.added += 1,
                Change::Changed => d.changed += 1,
                Change::Missing => d.missing += 1,
                Change::Moved => d.moved += 1,
            }
            if f.change != Change::Moved {
                d.metrics.drift = d.metrics.drift.saturating_add(1);
                d.metrics.weighted_drift =
                    d.metrics.weighted_drift.saturating_add(u64::from(f.weight));
                d.metrics.risk_drift = d.metrics.risk_drift.saturating_add(u64::from(f.risk));
            }
        }
        if !extra.unsupported.is_empty() {
            d.missing_unknown = true;
            run.partial = true;
            unsupported.extend(extra.unsupported);
        }
        d.findings.extend(extra.findings);
        sort_findings(&mut d.findings);
        totals.drift = totals.drift.saturating_add(d.metrics.drift);
        totals.weighted_drift = totals
            .weighted_drift
            .saturating_add(d.metrics.weighted_drift);
        totals.risk_drift = totals.risk_drift.saturating_add(d.metrics.risk_drift);
    }
    sort_devices(&mut run.devices);
    run.totals = totals;
    unsupported
}

/// A drift threshold crossed, as an alert-pipeline event (#201).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftAlert {
    /// The report.
    pub report: Uuid7,
    /// The run.
    pub run: Uuid7,
    /// When.
    pub at: Timestamp,
    /// The host, or `None` for the target's total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostId>,
    /// The metric.
    pub metric: Metric,
    /// Its value.
    pub value: u64,
    /// The threshold.
    pub threshold: u64,
}

/// The alerts of `run` under `thresholds`, recomputed from its current
/// metrics (after [`merge_fim`], say): hosts by ID, then the total.
#[must_use]
pub fn threshold_alerts(run: &Run, thresholds: &Thresholds) -> Vec<DriftAlert> {
    let mut out = Vec::new();
    let alert = |host, metric, value, threshold| DriftAlert {
        report: run.report,
        run: run.id,
        at: run.at,
        host,
        metric,
        value,
        threshold,
    };
    let mut devices: Vec<_> = run.devices.iter().collect();
    devices.sort_by_key(|d| d.device);
    for d in devices {
        for (m, t) in &thresholds.device {
            let v = d.metrics.get(*m);
            if v > *t {
                out.push(alert(Some(d.device), *m, v, *t));
            }
        }
    }
    for (m, t) in &thresholds.total {
        let v = run.totals.get(*m);
        if v > *t {
            out.push(alert(None, *m, v, *t));
        }
    }
    out
}

/// Risky additions as CSV.
#[must_use]
pub fn risky_additions_csv(rows: &[RiskyAddition]) -> String {
    let mut out = csv_row([
        "host",
        "host_name",
        "change",
        "severity",
        "risk",
        "kind",
        "path",
        "sha256",
        "user_writable",
        "executed",
        "reasons",
    ]);
    for r in rows {
        out.push_str(&csv_row([
            r.host.0.to_string(),
            r.name.clone().unwrap_or_default(),
            serde_name(&r.change),
            serde_name(&r.severity),
            r.risk.to_string(),
            serde_name(&r.entry.kind),
            r.entry.path.clone().unwrap_or_default(),
            r.entry.sha256.to_string(),
            r.entry
                .user_writable
                .map(|w| w.to_string())
                .unwrap_or_default(),
            r.executed.to_string(),
            r.reasons.join("; "),
        ]));
    }
    out
}

/// A trend as CSV.
#[must_use]
pub fn trend_csv(points: &[TrendPoint]) -> String {
    let mut out = csv_row([
        "day",
        "run",
        "hosts",
        "added",
        "changed",
        "missing",
        "drift",
        "weighted_drift",
        "risk_drift",
    ]);
    for p in points {
        out.push_str(&csv_row([
            p.day.to_string(),
            p.run.map(|r| r.to_string()).unwrap_or_default(),
            p.hosts.to_string(),
            p.added.to_string(),
            p.changed.to_string(),
            p.missing.to_string(),
            p.metrics.drift.to_string(),
            p.metrics.weighted_drift.to_string(),
            p.metrics.risk_drift.to_string(),
        ]));
    }
    out
}

#[cfg(test)]
mod tests;
