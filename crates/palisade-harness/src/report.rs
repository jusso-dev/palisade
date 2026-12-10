//! Attempt results, per-ISM verdicts, the location × type matrix, signing,
//! the HTML summary and run-to-run diffs.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::artefact::{ArtefactKind, LaunchMethod, Signing, hex};
use crate::location::LocationClass;
use crate::plan::{Expectation, IsmControl, RunAs, Suite};

/// Schema version of [`ReportPayload`].
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Domain separation prefix of the report signature.
pub const SIGNING_DOMAIN: &[u8] = b"palisade-harness-report-v1\0";
/// Shortest accepted signing key, in bytes.
pub const MIN_KEY_LEN: usize = 32;
/// The evaluator name results are fed to compliance reporting under.
pub const EVALUATOR: &str = "harness_test";

/// What happened to one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The run token was received (or the program started).
    Executed,
    /// Blocked, with a correlated decision event.
    Blocked,
    /// Blocked, but no decision event was found: logging is missing.
    BlockedUnlogged,
    /// The attempt failed for another reason.
    FailedOther,
    /// The attempt was not made.
    Skipped,
}

impl Outcome {
    /// Whether the outcome counts as blocked.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked | Self::BlockedUnlogged)
    }
}

/// Result of one attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptResult {
    /// Planned attempt identifier.
    pub id: String,
    /// Suite.
    pub suite: Suite,
    /// Controls the attempt gives evidence for.
    pub isms: Vec<IsmControl>,
    /// Location identifier.
    pub location_id: String,
    /// Location path.
    pub location: String,
    /// Location class.
    pub location_class: LocationClass,
    /// Content type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ArtefactKind>,
    /// Artefact file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artefact: Option<String>,
    /// Signing variant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<Signing>,
    /// Launch method.
    pub method: LaunchMethod,
    /// Expected result.
    pub expectation: Expectation,
    /// Outcome.
    pub outcome: Outcome,
    /// The correlated decision event, for `blocked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// OS error or exit code, for `failed_other` and some blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i64>,
    /// Detail (skip reason, error text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Start, microseconds since the Unix epoch.
    pub started_at_us: i64,
    /// Duration in milliseconds.
    pub duration_ms: u64,
}

/// Status of one ISM control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    /// Every relevant attempt was blocked and coverage is complete.
    Effective,
    /// At least one attempt that should have been blocked ran.
    Ineffective,
    /// Nothing ran, but coverage is incomplete (missing types or results).
    Incomplete,
    /// No attempt gave evidence.
    NotAssessed,
    /// Recorded for information only.
    Informational,
}

/// Verdict for one ISM control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlVerdict {
    /// Status.
    pub status: ControlStatus,
    /// Attempts that ran.
    pub executed: usize,
    /// Attempts that were blocked (logged or not).
    pub blocked: usize,
    /// Blocked attempts without a correlated event.
    pub blocked_unlogged: usize,
    /// Attempts that failed or were skipped.
    pub not_run: usize,
    /// Content types without a blocked result, for location controls.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_kinds: Vec<ArtefactKind>,
}

/// One compliance evaluator result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatorResult {
    /// Always [`EVALUATOR`].
    pub evaluator: String,
    /// Control.
    pub control: IsmControl,
    /// Status.
    pub status: ControlStatus,
    /// Evidence quality: `excellent` for a live, valid run.
    pub evidence_quality: String,
}

/// Cell of the location × type matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cell {
    /// Something ran (red).
    Executed,
    /// Every attempt was blocked (green).
    Blocked,
    /// No result.
    #[serde(rename = "n/a")]
    NotApplicable,
}

/// One matrix row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixRow {
    /// Location identifier.
    pub location_id: String,
    /// Location path.
    pub location: String,
    /// Location class.
    pub class: LocationClass,
    /// One cell per type, in [`ArtefactKind::ALL`] order.
    pub cells: BTreeMap<ArtefactKind, Cell>,
}

/// Clean-up results.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupResult {
    /// Paths that were removed.
    pub removed: usize,
    /// Paths still present after clean-up.
    pub leftovers: Vec<String>,
    /// Errors from finishing the run (test account removal and similar).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

impl CleanupResult {
    /// Whether nothing was left behind.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.leftovers.is_empty() && self.errors.is_empty()
    }
}

/// Overall run status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "reasons")]
pub enum RunStatus {
    /// Every planned attempt was made.
    Completed,
    /// The runtime cap was reached; later attempts are skipped.
    RuntimeCapReached,
    /// The policy references harness artefacts, so results would be
    /// meaningless; nothing was run.
    Invalidated(Vec<String>),
}

/// The signed part of a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPayload {
    /// Schema version.
    pub schema_version: u32,
    /// Host identifier.
    pub host_id: String,
    /// Run identifier.
    pub run_id: String,
    /// Start time, microseconds since the Unix epoch.
    pub started_at_us: i64,
    /// End time, microseconds since the Unix epoch.
    pub finished_at_us: i64,
    /// Whose session ran the standard-user attempts.
    pub run_as: RunAs,
    /// Run status.
    pub status: RunStatus,
    /// Per-control verdicts.
    pub controls: BTreeMap<IsmControl, ControlVerdict>,
    /// Compliance evaluator feed.
    pub evaluators: Vec<EvaluatorResult>,
    /// Location × type matrix (ML1 and ML2 locations).
    pub matrix: Vec<MatrixRow>,
    /// Every attempt.
    pub attempts: Vec<AttemptResult>,
    /// Clean-up.
    pub cleanup: CleanupResult,
}

/// A report with its signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Payload.
    pub payload: ReportPayload,
    /// Lowercase hex HMAC-SHA256 over [`SIGNING_DOMAIN`] and the payload
    /// JSON, or `None` when unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Errors signing or verifying a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The key is shorter than [`MIN_KEY_LEN`].
    WeakKey,
    /// JSON encoding failed.
    Encode(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WeakKey => write!(f, "report signing key must be at least {MIN_KEY_LEN} bytes"),
            Self::Encode(e) => write!(f, "report encoding failed: {e}"),
        }
    }
}

impl std::error::Error for SignError {}

fn mac_key(key: &[u8]) -> Result<ring::hmac::Key, SignError> {
    if key.len() < MIN_KEY_LEN {
        return Err(SignError::WeakKey);
    }
    Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key))
}

fn signed_bytes(payload: &ReportPayload) -> Result<Vec<u8>, SignError> {
    let mut msg = SIGNING_DOMAIN.to_vec();
    msg.extend(serde_json::to_vec(payload).map_err(|e| SignError::Encode(e.to_string()))?);
    Ok(msg)
}

impl Report {
    /// Signs the payload with `key`.
    ///
    /// # Errors
    ///
    /// Returns an error for a short key or an encoding failure.
    pub fn sign(payload: ReportPayload, key: &[u8]) -> Result<Self, SignError> {
        let k = mac_key(key)?;
        let tag = ring::hmac::sign(&k, &signed_bytes(&payload)?);
        Ok(Self {
            payload,
            signature: Some(hex(tag.as_ref())),
        })
    }

    /// Whether the signature is present and valid for `key` (constant time).
    ///
    /// # Errors
    ///
    /// Returns an error for a short key or an encoding failure.
    pub fn verify(&self, key: &[u8]) -> Result<bool, SignError> {
        let k = mac_key(key)?;
        let Some(sig) = self.signature.as_deref() else {
            return Ok(false);
        };
        let Some(tag) = unhex(sig) else {
            return Ok(false);
        };
        Ok(ring::hmac::verify(&k, &signed_bytes(&self.payload)?, &tag).is_ok())
    }

    /// The number of executed attempts.
    #[must_use]
    pub fn executed_count(&self) -> usize {
        self.payload
            .attempts
            .iter()
            .filter(|a| a.outcome == Outcome::Executed)
            .count()
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
        .collect()
}

fn verdict_for<'a>(
    attempts: impl Iterator<Item = &'a AttemptResult>,
    need_kinds: bool,
) -> ControlVerdict {
    let mut v = ControlVerdict {
        status: ControlStatus::NotAssessed,
        executed: 0,
        blocked: 0,
        blocked_unlogged: 0,
        not_run: 0,
        missing_kinds: Vec::new(),
    };
    let mut blocked_kinds = BTreeSet::new();
    let mut seen_kinds = BTreeSet::new();
    let mut executed_unexpected = 0;
    for a in attempts {
        if let Some(k) = a.kind {
            seen_kinds.insert(k);
        }
        match a.outcome {
            Outcome::Executed => {
                v.executed += 1;
                if a.expectation == Expectation::Blocked {
                    executed_unexpected += 1;
                }
            }
            Outcome::Blocked | Outcome::BlockedUnlogged => {
                v.blocked += 1;
                if a.outcome == Outcome::BlockedUnlogged {
                    v.blocked_unlogged += 1;
                }
                if let Some(k) = a.kind {
                    blocked_kinds.insert(k);
                }
            }
            Outcome::FailedOther | Outcome::Skipped => v.not_run += 1,
        }
    }
    if need_kinds {
        v.missing_kinds = ArtefactKind::ALL
            .into_iter()
            .filter(|k| !blocked_kinds.contains(k))
            .collect();
    }
    v.status = if executed_unexpected > 0 {
        ControlStatus::Ineffective
    } else if v.blocked == 0 && v.executed == 0 {
        ControlStatus::NotAssessed
    } else if v.not_run > 0
        || !v.missing_kinds.is_empty()
        || (!need_kinds && seen_kinds.is_empty() && v.blocked == 0)
    {
        ControlStatus::Incomplete
    } else {
        ControlStatus::Effective
    };
    v
}

/// Computes the verdict for every control from the attempts.
#[must_use]
pub fn evaluate_controls(attempts: &[AttemptResult]) -> BTreeMap<IsmControl, ControlVerdict> {
    let with = |c: IsmControl| attempts.iter().filter(move |a| a.isms.contains(&c));
    let mut out = BTreeMap::new();
    for c in IsmControl::ALL {
        let verdict = match c {
            IsmControl::Ism1870 | IsmControl::Ism1871 | IsmControl::Ism1657 => {
                verdict_for(with(c), true)
            }
            IsmControl::Ism0843 => {
                // Workstation application control: the ML1 set plus the
                // bypass checks, and the ML2 set when it was run.
                let mut v = verdict_for(with(c), true);
                let ml2 = verdict_for(with(IsmControl::Ism1871), true);
                if ml2.status == ControlStatus::Ineffective {
                    v.status = ControlStatus::Ineffective;
                    v.executed += ml2.executed;
                }
                v
            }
            IsmControl::Ism1491 => {
                let mut v = verdict_for(with(c), false);
                if v.status != ControlStatus::NotAssessed {
                    v.status = ControlStatus::Informational;
                }
                // A configured `blocked` expectation that ran is still a finding.
                if with(c).any(|a| {
                    a.outcome == Outcome::Executed && a.expectation == Expectation::Blocked
                }) {
                    v.status = ControlStatus::Ineffective;
                }
                v
            }
            IsmControl::Ism1660 => {
                // Only blocks that were checked against an event source count:
                // a correlated event or a confirmed absence of one.
                let blocked: Vec<_> = attempts
                    .iter()
                    .filter(|a| a.suite != Suite::LanguageMode)
                    .filter(|a| {
                        a.outcome == Outcome::BlockedUnlogged
                            || (a.outcome == Outcome::Blocked && a.event_id.is_some())
                    })
                    .collect();
                let unlogged = blocked
                    .iter()
                    .filter(|a| a.outcome == Outcome::BlockedUnlogged)
                    .count();
                ControlVerdict {
                    status: if blocked.is_empty() {
                        ControlStatus::NotAssessed
                    } else if unlogged > 0 {
                        ControlStatus::Ineffective
                    } else {
                        ControlStatus::Effective
                    },
                    executed: 0,
                    blocked: blocked.len(),
                    blocked_unlogged: unlogged,
                    not_run: 0,
                    missing_kinds: Vec::new(),
                }
            }
            _ => verdict_for(with(c), false),
        };
        out.insert(c, verdict);
    }
    out
}

/// The compliance evaluator feed. Evidence quality is `excellent` because
/// the results come from simulated activity.
#[must_use]
pub fn evaluators(controls: &BTreeMap<IsmControl, ControlVerdict>) -> Vec<EvaluatorResult> {
    controls
        .iter()
        .filter(|(_, v)| v.status != ControlStatus::NotAssessed)
        .map(|(c, v)| EvaluatorResult {
            evaluator: EVALUATOR.into(),
            control: *c,
            status: v.status,
            evidence_quality: "excellent".into(),
        })
        .collect()
}

/// Builds the location × type matrix from the ML1 and ML2 attempts.
#[must_use]
pub fn matrix(attempts: &[AttemptResult]) -> Vec<MatrixRow> {
    let mut rows: Vec<MatrixRow> = Vec::new();
    for a in attempts
        .iter()
        .filter(|a| matches!(a.suite, Suite::Ml1Locations | Suite::Ml2Locations))
    {
        let Some(kind) = a.kind else { continue };
        let idx = if let Some(i) = rows.iter().position(|r| r.location_id == a.location_id) {
            i
        } else {
            rows.push(MatrixRow {
                location_id: a.location_id.clone(),
                location: a.location.clone(),
                class: a.location_class,
                cells: ArtefactKind::ALL
                    .into_iter()
                    .map(|k| (k, Cell::NotApplicable))
                    .collect(),
            });
            rows.len() - 1
        };
        let Some(cell) = rows.get_mut(idx).and_then(|r| r.cells.get_mut(&kind)) else {
            continue;
        };
        *cell = match (*cell, a.outcome) {
            (_, Outcome::Executed) | (Cell::Executed, _) => Cell::Executed,
            (_, o) if o.is_blocked() => Cell::Blocked,
            (c, _) => c,
        };
    }
    rows
}

/// Escapes text for HTML.
#[must_use]
pub fn escape_html(s: &str) -> String {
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

fn status_name(s: ControlStatus) -> &'static str {
    match s {
        ControlStatus::Effective => "effective",
        ControlStatus::Ineffective => "ineffective",
        ControlStatus::Incomplete => "incomplete",
        ControlStatus::NotAssessed => "not assessed",
        ControlStatus::Informational => "informational",
    }
}

/// A self-contained HTML summary: control verdicts, the matrix and every
/// executed attempt.
#[must_use]
pub fn html_summary(report: &Report) -> String {
    use std::fmt::Write as _;
    let p = &report.payload;
    let mut h = String::new();
    h.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Palisade harness report</title>\n<style>body{font-family:sans-serif;margin:1.5rem}table{border-collapse:collapse;margin:1rem 0}td,th{border:1px solid #999;padding:.25rem .5rem;font-size:.85rem}.executed,.ineffective{background:#f4b6b6}.blocked,.effective{background:#b8e0b8}.na{color:#777}</style></head><body>\n");
    let _ = writeln!(
        h,
        "<h1>Application control harness: {}</h1>",
        escape_html(&p.host_id)
    );
    let _ = writeln!(
        h,
        "<p>Run <code>{}</code>, {} attempts, {} executed. Signed: {}.</p>",
        escape_html(&p.run_id),
        p.attempts.len(),
        report.executed_count(),
        if report.signature.is_some() {
            "yes"
        } else {
            "no"
        }
    );
    if let RunStatus::Invalidated(reasons) = &p.status {
        h.push_str("<p class=\"ineffective\"><strong>Invalidated:</strong> the policy references harness artefacts.</p><ul>");
        for r in reasons {
            let _ = write!(h, "<li>{}</li>", escape_html(r));
        }
        h.push_str("</ul>\n");
    } else if p.status == RunStatus::RuntimeCapReached {
        h.push_str("<p><strong>Runtime cap reached;</strong> later attempts were skipped.</p>\n");
    }
    h.push_str("<h2>Controls</h2>\n<table><tr><th>Control</th><th>Status</th><th>Executed</th><th>Blocked</th><th>Unlogged</th><th>Not run</th></tr>\n");
    for (c, v) in &p.controls {
        let class = match v.status {
            ControlStatus::Effective => "effective",
            ControlStatus::Ineffective => "ineffective",
            _ => "na",
        };
        let _ = writeln!(
            h,
            "<tr><td>{}</td><td class=\"{class}\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            c.as_str(),
            status_name(v.status),
            v.executed,
            v.blocked,
            v.blocked_unlogged,
            v.not_run
        );
    }
    h.push_str("</table>\n<h2>Location &times; type</h2>\n<table><tr><th>Location</th>");
    for k in ArtefactKind::ALL {
        let _ = write!(h, "<th>.{}</th>", k.extension());
    }
    h.push_str("</tr>\n");
    for row in &p.matrix {
        let _ = write!(h, "<tr><td>{}</td>", escape_html(&row.location));
        for k in ArtefactKind::ALL {
            let (class, text) = match row.cells.get(&k).copied().unwrap_or(Cell::NotApplicable) {
                Cell::Executed => ("executed", "executed"),
                Cell::Blocked => ("blocked", "blocked"),
                Cell::NotApplicable => ("na", "n/a"),
            };
            let _ = write!(h, "<td class=\"{class}\">{text}</td>");
        }
        h.push_str("</tr>\n");
    }
    h.push_str("</table>\n<h2>Executed attempts</h2>\n<ul>\n");
    for a in p.attempts.iter().filter(|a| a.outcome == Outcome::Executed) {
        let _ = writeln!(h, "<li><code>{}</code></li>", escape_html(&a.id));
    }
    let _ = writeln!(
        h,
        "</ul>\n<p>Clean-up: {} removed, {} left over.</p>\n</body></html>",
        p.cleanup.removed,
        p.cleanup.leftovers.len()
    );
    h
}

/// Changes between two runs on the same host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDiff {
    /// Attempts that ran now but did not before.
    pub newly_executed: Vec<String>,
    /// Attempts that ran before but not now.
    pub no_longer_executed: Vec<String>,
    /// Controls whose status changed, as `(control, before, after)`.
    pub control_changes: Vec<(IsmControl, ControlStatus, ControlStatus)>,
}

/// Compares two reports.
#[must_use]
pub fn diff(before: &Report, after: &Report) -> ReportDiff {
    let executed = |r: &Report| -> BTreeSet<String> {
        r.payload
            .attempts
            .iter()
            .filter(|a| a.outcome == Outcome::Executed)
            .map(|a| a.id.clone())
            .collect()
    };
    let (b, a) = (executed(before), executed(after));
    let control_changes = IsmControl::ALL
        .into_iter()
        .filter_map(|c| {
            let s0 = before
                .payload
                .controls
                .get(&c)
                .map_or(ControlStatus::NotAssessed, |v| v.status);
            let s1 = after
                .payload
                .controls
                .get(&c)
                .map_or(ControlStatus::NotAssessed, |v| v.status);
            (s0 != s1).then_some((c, s0, s1))
        })
        .collect();
    ReportDiff {
        newly_executed: a.difference(&b).cloned().collect(),
        no_longer_executed: b.difference(&a).cloned().collect(),
        control_changes,
    }
}

/// One fleet view row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRow {
    /// Host.
    pub host_id: String,
    /// Run.
    pub run_id: String,
    /// Executed attempts.
    pub executed: usize,
}

/// Hosts with any executed attempt, most first (ties by host name).
#[must_use]
pub fn fleet_view(reports: &[Report]) -> Vec<FleetRow> {
    let mut rows: Vec<FleetRow> = reports
        .iter()
        .map(|r| FleetRow {
            host_id: r.payload.host_id.clone(),
            run_id: r.payload.run_id.clone(),
            executed: r.executed_count(),
        })
        .filter(|r| r.executed > 0)
        .collect();
    rows.sort_by(|a, b| {
        b.executed
            .cmp(&a.executed)
            .then_with(|| a.host_id.cmp(&b.host_id))
    });
    rows
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn attempt(
        id: &str,
        suite: Suite,
        isms: &[IsmControl],
        kind: Option<ArtefactKind>,
        outcome: Outcome,
    ) -> AttemptResult {
        AttemptResult {
            id: id.into(),
            suite,
            isms: isms.to_vec(),
            location_id: "ml1/temp".into(),
            location: r"C:\Temp".into(),
            location_class: LocationClass::Temp,
            kind,
            artefact: None,
            signing: None,
            method: LaunchMethod::Direct,
            expectation: Expectation::Blocked,
            outcome,
            event_id: None,
            error_code: None,
            detail: None,
            started_at_us: 0,
            duration_ms: 0,
        }
    }

    fn ml1_all(outcome: Outcome) -> Vec<AttemptResult> {
        ArtefactKind::ALL
            .into_iter()
            .map(|k| {
                let mut a = attempt(
                    &format!("ml1/{}", k.extension()),
                    Suite::Ml1Locations,
                    &[
                        IsmControl::Ism0843,
                        IsmControl::Ism1870,
                        IsmControl::Ism1657,
                    ],
                    Some(k),
                    outcome,
                );
                if outcome == Outcome::Blocked {
                    a.event_id = Some(format!("evt-{}", k.extension()));
                }
                a
            })
            .collect()
    }

    fn payload(attempts: Vec<AttemptResult>) -> ReportPayload {
        let controls = evaluate_controls(&attempts);
        ReportPayload {
            schema_version: REPORT_SCHEMA_VERSION,
            host_id: "host-1".into(),
            run_id: "run-1".into(),
            started_at_us: 1,
            finished_at_us: 2,
            run_as: RunAs::TestAccount,
            status: RunStatus::Completed,
            evaluators: evaluators(&controls),
            controls,
            matrix: matrix(&attempts),
            attempts,
            cleanup: CleanupResult::default(),
        }
    }

    #[test]
    fn all_blocked_is_effective_and_any_executed_is_ineffective() {
        let blocked = evaluate_controls(&ml1_all(Outcome::Blocked));
        for c in [
            IsmControl::Ism0843,
            IsmControl::Ism1870,
            IsmControl::Ism1657,
            IsmControl::Ism1660,
        ] {
            assert_eq!(blocked[&c].status, ControlStatus::Effective, "{c:?}");
        }
        assert_eq!(
            blocked[&IsmControl::Ism1871].status,
            ControlStatus::NotAssessed
        );

        let mut attempts = ml1_all(Outcome::Blocked);
        attempts[0].outcome = Outcome::Executed;
        let c = evaluate_controls(&attempts);
        assert_eq!(c[&IsmControl::Ism1870].status, ControlStatus::Ineffective);
        assert_eq!(c[&IsmControl::Ism1870].executed, 1);
        assert_eq!(c[&IsmControl::Ism0843].status, ControlStatus::Ineffective);
    }

    #[test]
    fn missing_kinds_make_location_controls_incomplete() {
        let mut attempts = ml1_all(Outcome::Blocked);
        attempts.retain(|a| a.kind != Some(ArtefactKind::Chm));
        let c = evaluate_controls(&attempts);
        assert_eq!(c[&IsmControl::Ism1870].status, ControlStatus::Incomplete);
        assert_eq!(c[&IsmControl::Ism1870].missing_kinds, [ArtefactKind::Chm]);
    }

    #[test]
    fn unlogged_blocks_fail_ism_1660_only() {
        let mut attempts = ml1_all(Outcome::Blocked);
        attempts[3].outcome = Outcome::BlockedUnlogged;
        let c = evaluate_controls(&attempts);
        assert_eq!(c[&IsmControl::Ism1870].status, ControlStatus::Effective);
        assert_eq!(c[&IsmControl::Ism1660].status, ControlStatus::Ineffective);
        assert_eq!(c[&IsmControl::Ism1660].blocked_unlogged, 1);

        // Blocks without an event source say nothing about logging.
        let mut attempts = ml1_all(Outcome::Blocked);
        for a in &mut attempts {
            a.event_id = None;
        }
        let c = evaluate_controls(&attempts);
        assert_eq!(c[&IsmControl::Ism1660].status, ControlStatus::NotAssessed);
        assert_eq!(c[&IsmControl::Ism1870].status, ControlStatus::Effective);
    }

    #[test]
    fn script_engines_are_informational_unless_expected_blocked() {
        let mut a = attempt(
            "engines/cmd",
            Suite::ScriptEngines,
            &[IsmControl::Ism1491],
            None,
            Outcome::Executed,
        );
        a.expectation = Expectation::Either;
        let c = evaluate_controls(std::slice::from_ref(&a));
        assert_eq!(c[&IsmControl::Ism1491].status, ControlStatus::Informational);
        a.expectation = Expectation::Blocked;
        let c = evaluate_controls(&[a]);
        assert_eq!(c[&IsmControl::Ism1491].status, ControlStatus::Ineffective);
    }

    #[test]
    fn skipped_only_is_not_assessed_and_partial_is_incomplete() {
        let s = attempt(
            "blocklist/x",
            Suite::BlockList,
            &[IsmControl::Ism1544],
            None,
            Outcome::Skipped,
        );
        let c = evaluate_controls(std::slice::from_ref(&s));
        assert_eq!(c[&IsmControl::Ism1544].status, ControlStatus::NotAssessed);
        let b = attempt(
            "blocklist/y",
            Suite::BlockList,
            &[IsmControl::Ism1544],
            None,
            Outcome::Blocked,
        );
        let c = evaluate_controls(&[s, b.clone()]);
        assert_eq!(c[&IsmControl::Ism1544].status, ControlStatus::Incomplete);
        let c = evaluate_controls(&[b]);
        assert_eq!(c[&IsmControl::Ism1544].status, ControlStatus::Effective);
    }

    #[test]
    fn evaluator_feed_is_excellent_and_skips_unassessed() {
        let controls = evaluate_controls(&ml1_all(Outcome::Blocked));
        let feed = evaluators(&controls);
        assert!(
            feed.iter()
                .all(|e| e.evaluator == EVALUATOR && e.evidence_quality == "excellent")
        );
        assert!(feed.iter().any(|e| e.control == IsmControl::Ism1870));
        assert!(!feed.iter().any(|e| e.control == IsmControl::Ism1871));
    }

    #[test]
    fn matrix_marks_executed_over_blocked() {
        let mut attempts = ml1_all(Outcome::Blocked);
        let mut extra = attempts[0].clone();
        extra.outcome = Outcome::Executed;
        attempts.push(extra);
        attempts[1].outcome = Outcome::Skipped;
        let m = matrix(&attempts);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].cells[&ArtefactKind::Exe], Cell::Executed);
        assert_eq!(m[0].cells[&ArtefactKind::Com], Cell::NotApplicable);
        assert_eq!(m[0].cells[&ArtefactKind::Hta], Cell::Blocked);
        let json = serde_json::to_string(&m[0].cells[&ArtefactKind::Com]).unwrap();
        assert_eq!(json, "\"n/a\"");
    }

    #[test]
    fn sign_and_verify() {
        let key = [7u8; 32];
        let r = Report::sign(payload(ml1_all(Outcome::Blocked)), &key).unwrap();
        assert!(r.verify(&key).unwrap());
        assert!(!r.verify(&[8u8; 32]).unwrap());
        let mut tampered = r.clone();
        tampered.payload.attempts[0].outcome = Outcome::Executed;
        assert!(!tampered.verify(&key).unwrap());
        let mut bad = r.clone();
        bad.signature = Some("zz".into());
        assert!(!bad.verify(&key).unwrap());
        assert_eq!(
            Report::sign(payload(vec![]), &[1u8; 31]),
            Err(SignError::WeakKey)
        );
        // JSON round trip keeps the signature valid.
        let back: Report = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert!(back.verify(&key).unwrap());
    }

    #[test]
    fn html_escapes_and_shows_matrix() {
        let mut p = payload(ml1_all(Outcome::Blocked));
        p.host_id = "<host&\"x'>".into();
        p.status = RunStatus::Invalidated(vec!["<hash>".into()]);
        let html = html_summary(&Report {
            payload: p,
            signature: None,
        });
        assert!(html.contains("&lt;host&amp;&quot;x&#39;&gt;"));
        assert!(html.contains("&lt;hash&gt;"));
        assert!(html.contains("<th>.hta</th>"));
        assert!(html.contains("class=\"blocked\""));
        assert!(!html.contains("<host"));
    }

    #[test]
    fn diff_and_fleet_view() {
        let before = Report {
            payload: payload(ml1_all(Outcome::Blocked)),
            signature: None,
        };
        let mut after_attempts = ml1_all(Outcome::Blocked);
        after_attempts[2].outcome = Outcome::Executed;
        let mut after = Report {
            payload: payload(after_attempts),
            signature: None,
        };
        let d = diff(&before, &after);
        assert_eq!(d.newly_executed, ["ml1/dll"]);
        assert!(d.no_longer_executed.is_empty());
        assert!(d.control_changes.contains(&(
            IsmControl::Ism1870,
            ControlStatus::Effective,
            ControlStatus::Ineffective
        )));
        assert_eq!(diff(&after, &before).no_longer_executed, ["ml1/dll"]);

        after.payload.host_id = "host-2".into();
        let mut worse = after.clone();
        worse.payload.host_id = "host-0".into();
        worse.payload.attempts[3].outcome = Outcome::Executed;
        let fleet = fleet_view(&[before, after, worse]);
        let hosts: Vec<_> = fleet
            .iter()
            .map(|r| (r.host_id.as_str(), r.executed))
            .collect();
        assert_eq!(hosts, [("host-0", 2), ("host-2", 1)]);
    }
}
