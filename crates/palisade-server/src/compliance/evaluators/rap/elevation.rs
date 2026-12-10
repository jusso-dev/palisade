//! The elevation log, approval linkage, JIT evidence and privilege
//! monitoring (ISM-1507, ISM-1508, ISM-1649).

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::{
    AppIdentity, ApprovalDecision, ApprovalRecord, ChangeAction, ChangeSource,
    DOES_NOT_MEET_INTENT, ElevationMethod, ElevationRecord, ElevationScope, LocalGroupChange,
    OperationKind, PrivilegedOperation, RapConfig, RapSnapshot, method_label, minutes_between,
    same_name,
};
use crate::compliance::{ControlResult, Outcome};

/// How an elevation links to approval evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalLink {
    /// An approved request is on record.
    Approved,
    /// A rule pre-approved the application; no per-use request is needed.
    PreApprovedRule,
    /// The request was denied, yet the elevation ran.
    Denied,
    /// The request was never decided, yet the elevation ran.
    Pending,
    /// The elevation needs a request and none is on record.
    Missing,
}

impl ApprovalLink {
    /// Whether this is approval evidence an assessor accepts.
    #[must_use]
    pub const fn is_evidenced(self) -> bool {
        matches!(self, Self::Approved | Self::PreApprovedRule)
    }
}

/// One row of the elevation log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationRow {
    /// The event ID.
    pub event_id: String,
    /// When it started.
    pub at: Timestamp,
    /// The host.
    pub host: String,
    /// The user.
    pub user: String,
    /// The application.
    pub app: AppIdentity,
    /// The method label.
    pub method: String,
    /// Per-process or session-wide.
    pub scope: ElevationScope,
    /// The approver, from the event or its request.
    pub approver: Option<String>,
    /// The ticket, from the event or its request.
    pub ticket: Option<String>,
    /// The request ID.
    pub request_id: Option<String>,
    /// The time box, in seconds.
    pub duration_seconds: Option<u64>,
    /// Whether child processes inherit the elevated token.
    pub child_processes_inherit: Option<bool>,
    /// The approval linkage.
    pub approval: ApprovalLink,
    /// Problems with this elevation.
    pub flags: Vec<String>,
}

/// Filters for the elevation log. `None` matches everything.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationFilter {
    /// Only this method.
    pub method: Option<ElevationMethod>,
    /// Only this user (case-insensitive).
    pub user: Option<String>,
    /// Only this host (case-insensitive).
    pub host: Option<String>,
    /// Only applications whose path contains this (case-insensitive).
    pub app: Option<String>,
}

impl ElevationFilter {
    fn matches(&self, e: &ElevationRecord) -> bool {
        self.method.is_none_or(|m| e.method == Some(m))
            && self.user.as_deref().is_none_or(|u| same_name(u, &e.user))
            && self.host.as_deref().is_none_or(|h| same_name(h, &e.host))
            && self.app.as_deref().is_none_or(|a| {
                e.app
                    .path
                    .to_ascii_lowercase()
                    .contains(&a.to_ascii_lowercase())
            })
    }
}

/// Whether an elevation needs a per-use approved request. Rule-driven and
/// on-demand elevations are approved by the rule that allows them; JIT,
/// challenge/response and anything of unknown method need a request.
const fn needs_request(method: Option<ElevationMethod>) -> bool {
    !matches!(
        method,
        Some(ElevationMethod::Auto | ElevationMethod::OnDemand | ElevationMethod::UacReplacement)
    )
}

fn link(e: &ElevationRecord, approvals: &BTreeMap<&str, &ApprovalRecord>) -> ApprovalLink {
    let request = e.request_id.as_deref().and_then(|id| approvals.get(id));
    match request.map(|r| r.decision) {
        Some(ApprovalDecision::Approved) => ApprovalLink::Approved,
        Some(ApprovalDecision::Denied) => ApprovalLink::Denied,
        Some(ApprovalDecision::Pending) => ApprovalLink::Pending,
        None if needs_request(e.method) || e.request_id.is_some() => ApprovalLink::Missing,
        None => ApprovalLink::PreApprovedRule,
    }
}

/// The elevation log: every elevation in the window matching `filter`, with
/// its approval linkage, ordered by time then event ID.
#[must_use]
pub fn elevation_log(snapshot: &RapSnapshot, filter: &ElevationFilter) -> Vec<ElevationRow> {
    let approvals: BTreeMap<&str, &ApprovalRecord> = snapshot
        .approvals
        .iter()
        .map(|a| (a.request_id.as_str(), a))
        .collect();
    let mut rows: Vec<ElevationRow> = snapshot
        .elevations
        .iter()
        .filter(|e| filter.matches(e))
        .map(|e| {
            let request = e.request_id.as_deref().and_then(|id| approvals.get(id));
            let approval = link(e, &approvals);
            let approver = e
                .approver
                .clone()
                .or_else(|| request.and_then(|r| r.approver.clone()));
            let ticket = e
                .ticket
                .clone()
                .or_else(|| request.and_then(|r| r.ticket.clone()));
            let mut flags = Vec::new();
            match approval {
                ApprovalLink::Missing => flags.push("no approval evidence".to_owned()),
                ApprovalLink::Denied => flags.push("request was denied".to_owned()),
                ApprovalLink::Pending => flags.push("request was never decided".to_owned()),
                ApprovalLink::Approved | ApprovalLink::PreApprovedRule => {}
            }
            if approval == ApprovalLink::Approved
                && approver.as_deref().is_some_and(|a| same_name(a, &e.user))
            {
                flags.push("self-approved".to_owned());
            }
            if e.method == Some(ElevationMethod::Jit) && e.duration_seconds.is_none() {
                flags.push("JIT grant without a time box".to_owned());
            }
            if e.scope == ElevationScope::SessionWide {
                flags.push(format!("session-wide elevation: {DOES_NOT_MEET_INTENT}"));
            }
            ElevationRow {
                event_id: e.event_id.clone(),
                at: e.at,
                host: e.host.clone(),
                user: e.user.clone(),
                app: e.app.clone(),
                method: method_label(e.method).to_owned(),
                scope: e.scope,
                approver,
                ticket,
                request_id: e.request_id.clone(),
                duration_seconds: e.duration_seconds,
                child_processes_inherit: e.child_processes_inherit,
                approval,
                flags,
            }
        })
        .collect();
    rows.sort_by(|a, b| (a.at, &a.event_id).cmp(&(b.at, &b.event_id)));
    rows
}

/// ISM-1507: requests for privileged access are validated when first
/// requested. Every elevation needs approval evidence.
#[must_use]
pub fn evaluate_elevation_approvals(snapshot: &RapSnapshot) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1507"], "Privileged access requests are validated");
    let log = elevation_log(snapshot, &ElevationFilter::default());
    if log.is_empty() {
        r.note("no elevations were recorded in the window");
        return r;
    }
    for row in &log {
        if !row.approval.is_evidenced() {
            r.fail(format!(
                "elevation {} by {} on {} ({}) has {}",
                row.event_id,
                row.user,
                row.host,
                row.app.path,
                match row.approval {
                    ApprovalLink::Denied => "a denied request",
                    ApprovalLink::Pending => "an undecided request",
                    _ => "no approval evidence",
                }
            ));
        } else if row.flags.iter().any(|f| f == "self-approved") {
            r.fail(format!(
                "elevation {} by {} on {} was approved by the requester",
                row.event_id, row.user, row.host
            ));
        }
    }
    let approved = log
        .iter()
        .filter(|r| r.approval == ApprovalLink::Approved)
        .count();
    let without_ticket = log
        .iter()
        .filter(|r| r.approval == ApprovalLink::Approved && r.ticket.is_none())
        .count();
    r.note(format!(
        "{} elevations: {approved} approved by request, {} pre-approved by rule",
        log.len(),
        log.iter()
            .filter(|r| r.approval == ApprovalLink::PreApprovedRule)
            .count()
    ));
    if without_ticket > 0 {
        r.note(format!(
            "{without_ticket} approved elevations have no ticket reference"
        ));
    }
    r
}

/// Where a session-wide elevation was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionWideOrigin {
    /// A Palisade elevation event with session-wide scope.
    PalisadeElevation,
    /// A Palisade group change, added then reverted.
    PalisadeGroupChange,
    /// Another mechanism's group change, added then reverted.
    OtherGroupChange,
}

/// A session-wide elevation: a design that does not meet the intent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionWideElevation {
    /// The host.
    pub host: String,
    /// The user or member elevated.
    pub member: String,
    /// The group, for group changes.
    pub group: Option<String>,
    /// When it started.
    pub started_at: Timestamp,
    /// When it was reverted or ended.
    pub ended_at: Option<Timestamp>,
    /// How long it lasted, in minutes.
    pub minutes: Option<u64>,
    /// Where it was observed.
    pub origin: SessionWideOrigin,
    /// Always [`DOES_NOT_MEET_INTENT`].
    pub label: String,
}

/// Every session-wide elevation: Palisade elevations with session-wide
/// scope, and any add to an administrative group that is reverted within
/// [`RapConfig::session_revert_window_minutes`].
#[must_use]
pub fn session_wide_elevations(
    snapshot: &RapSnapshot,
    config: &RapConfig,
) -> Vec<SessionWideElevation> {
    let mut out: Vec<SessionWideElevation> = snapshot
        .elevations
        .iter()
        .filter(|e| e.scope == ElevationScope::SessionWide)
        .map(|e| SessionWideElevation {
            host: e.host.clone(),
            member: e.user.clone(),
            group: None,
            started_at: e.at,
            ended_at: e.ended_at,
            minutes: e.ended_at.map(|end| minutes_between(e.at, end)),
            origin: SessionWideOrigin::PalisadeElevation,
            label: DOES_NOT_MEET_INTENT.to_owned(),
        })
        .collect();

    let mut changes: Vec<&LocalGroupChange> = snapshot
        .group_changes
        .iter()
        .filter(|c| c.admin_group)
        .collect();
    changes.sort();
    let window = u64::from(config.session_revert_window_minutes);
    for (i, add) in changes.iter().enumerate() {
        if add.action != ChangeAction::Added {
            continue;
        }
        let revert = changes[i + 1..].iter().find(|c| {
            same_name(&c.host, &add.host)
                && same_name(&c.group, &add.group)
                && same_name(&c.member, &add.member)
        });
        let Some(revert) = revert.filter(|c| c.action == ChangeAction::Removed) else {
            continue;
        };
        let minutes = minutes_between(add.at, revert.at);
        if minutes <= window {
            out.push(SessionWideElevation {
                host: add.host.clone(),
                member: add.member.clone(),
                group: Some(add.group.clone()),
                started_at: add.at,
                ended_at: Some(revert.at),
                minutes: Some(minutes),
                origin: match add.source {
                    ChangeSource::Palisade => SessionWideOrigin::PalisadeGroupChange,
                    ChangeSource::Other => SessionWideOrigin::OtherGroupChange,
                },
                label: DOES_NOT_MEET_INTENT.to_owned(),
            });
        }
    }
    out.sort();
    out
}

/// JIT administration statistics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitSummary {
    /// Elevations in the window.
    pub total: u64,
    /// Elevations of one process.
    pub per_process: u64,
    /// Session-wide elevations, from events and group changes.
    pub session_wide: u64,
    /// The per-process share of all elevations, in whole percent.
    pub per_process_percent: Option<u8>,
    /// Elevations with a time box.
    pub time_boxed: u64,
    /// Elevations with an approved request.
    pub approved: u64,
    /// Elevations that ended by expiring.
    pub auto_expired: u64,
    /// Elevations that were time-boxed, approved and auto-expired.
    pub jit_complete: u64,
    /// The median duration in seconds: actual when ended, else the time box.
    pub median_duration_seconds: Option<u64>,
    /// The maximum duration in seconds.
    pub max_duration_seconds: Option<u64>,
}

fn duration_seconds(e: &ElevationRecord) -> Option<u64> {
    e.ended_at
        .and_then(|end| u64::try_from((end.unix_micros() - e.at.unix_micros()) / 1_000_000).ok())
        .or(e.duration_seconds)
}

/// Builds the JIT summary.
#[must_use]
pub fn jit_summary(snapshot: &RapSnapshot, config: &RapConfig) -> JitSummary {
    let log = elevation_log(snapshot, &ElevationFilter::default());
    let approved: BTreeSet<&str> = log
        .iter()
        .filter(|r| r.approval == ApprovalLink::Approved)
        .map(|r| r.event_id.as_str())
        .collect();
    let group_session_wide = session_wide_elevations(snapshot, config)
        .iter()
        .filter(|s| s.origin != SessionWideOrigin::PalisadeElevation)
        .count();
    let mut s = JitSummary::default();
    let mut durations = Vec::new();
    for e in &snapshot.elevations {
        s.total += 1;
        match e.scope {
            ElevationScope::PerProcess => s.per_process += 1,
            ElevationScope::SessionWide => s.session_wide += 1,
        }
        let boxed = e.duration_seconds.is_some();
        let ok = approved.contains(e.event_id.as_str());
        s.time_boxed += u64::from(boxed);
        s.approved += u64::from(ok);
        s.auto_expired += u64::from(e.auto_expired);
        s.jit_complete += u64::from(boxed && ok && e.auto_expired);
        durations.extend(duration_seconds(e));
    }
    s.session_wide += group_session_wide as u64;
    let all = s.per_process + s.session_wide;
    s.per_process_percent = (s.per_process * 100 + all / 2)
        .checked_div(all)
        .and_then(|p| u8::try_from(p).ok());
    durations.sort_unstable();
    s.max_duration_seconds = durations.last().copied();
    s.median_duration_seconds = match durations.len() {
        0 => None,
        n if n % 2 == 1 => Some(durations[n / 2]),
        n => Some(u64::midpoint(durations[n / 2 - 1], durations[n / 2])),
    };
    s
}

/// ISM-1649: just-in-time administration is used. Session-wide
/// group-membership elevation fails it, as do JIT grants with no time box.
#[must_use]
pub fn evaluate_jit(snapshot: &RapSnapshot, config: &RapConfig) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1649"],
        "Just-in-time administration is used for administering systems",
    );
    for s in session_wide_elevations(snapshot, config) {
        let how = match (&s.group, s.minutes) {
            (Some(g), Some(m)) => format!("added to {g} for {m} minutes"),
            (Some(g), None) => format!("added to {g}"),
            (None, Some(m)) => format!("session elevated for {m} minutes"),
            (None, None) => "session elevated".to_owned(),
        };
        r.fail(format!(
            "{} on {} {how} at {}: session-wide elevation {DOES_NOT_MEET_INTENT}",
            s.member, s.host, s.started_at
        ));
    }
    for e in &snapshot.elevations {
        if e.method == Some(ElevationMethod::Jit) && e.duration_seconds.is_none() {
            r.fail(format!(
                "JIT elevation {} by {} on {} has no time box",
                e.event_id, e.user, e.host
            ));
        }
    }
    let summary = jit_summary(snapshot, config);
    let jit_used = snapshot
        .elevations
        .iter()
        .any(|e| e.method == Some(ElevationMethod::Jit));
    if !jit_used {
        r.degrade(
            Outcome::NoVisibility,
            "no JIT elevations were recorded in the window; run the guided JIT demo for evidence",
        );
    }
    r.note(format!(
        "{} elevations: {} per-process, {} session-wide ({}% per-process); {} time-boxed, {} approved, {} auto-expired",
        summary.total,
        summary.per_process,
        summary.session_wide,
        summary.per_process_percent.map_or_else(|| "-".to_owned(), |p| p.to_string()),
        summary.time_boxed,
        summary.approved,
        summary.auto_expired,
    ));
    if let (Some(median), Some(max)) = (
        summary.median_duration_seconds,
        summary.max_duration_seconds,
    ) {
        r.note(format!("duration: median {median} s, maximum {max} s"));
    }
    r
}

/// Privileged operations by the elevated runs of one application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegeOpsRow {
    /// The application path.
    pub app: String,
    /// Elevated runs observed.
    pub elevations: u64,
    /// Elevated runs that needed no privilege at all.
    pub elevations_without_privileged_operations: u64,
    /// Distinct operations, by kind.
    pub operations_by_kind: BTreeMap<OperationKind, u64>,
    /// The distinct operations, sorted.
    pub operations: Vec<PrivilegedOperation>,
}

/// For each elevated application, the privileged operations it performed
/// that would fail as a standard user, ordered by path. An application that
/// never needed privilege is a candidate to stop elevating (ISM-1508).
#[must_use]
pub fn privilege_monitoring(snapshot: &RapSnapshot) -> Vec<PrivilegeOpsRow> {
    let mut by_app: BTreeMap<&str, (u64, u64, BTreeSet<&PrivilegedOperation>)> = BTreeMap::new();
    for e in &snapshot.elevations {
        let entry = by_app.entry(e.app.path.as_str()).or_default();
        entry.0 += 1;
        entry.1 += u64::from(e.privileged_operations.is_empty());
        entry.2.extend(&e.privileged_operations);
    }
    by_app
        .into_iter()
        .map(|(app, (elevations, none, ops))| {
            let mut operations_by_kind = BTreeMap::new();
            for op in &ops {
                *operations_by_kind.entry(op.kind).or_insert(0) += 1;
            }
            PrivilegeOpsRow {
                app: app.to_owned(),
                elevations,
                elevations_without_privileged_operations: none,
                operations_by_kind,
                operations: ops.into_iter().cloned().collect(),
            }
        })
        .collect()
}
