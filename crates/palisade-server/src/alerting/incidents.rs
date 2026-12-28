//! Alerts, their lifecycle, and incidents (#201).
//!
//! An [`AlertBook`] holds one tenant's alerts and incidents:
//!
//! - a detection whose rule and dedup key match an open, acknowledged or
//!   suppressed alert last seen within the rule's quiet period adds an
//!   occurrence to it instead of creating a new alert;
//! - alerts move between `open`, `acknowledged`, `resolved`,
//!   `false_positive` and `suppressed`; open and acknowledged alerts
//!   resolve automatically once their quiet period passes with no new
//!   occurrence ([`AlertBook::auto_resolve`]);
//! - unacknowledged high and critical alerts are re-notified on an interval
//!   ([`AlertBook::due_reminders`]);
//! - alerts are grouped into incidents manually, or by rule
//!   (`incident_group_by: host | user`) with alerts for the same host or
//!   user within 24 hours. Incidents carry notes and a timeline and export
//!   as JSON for incident reporting (ISM-0123, ISM-0140).
//!
//! Timestamps on alerts come from the events, not the wall clock, so a
//! back-test over the same events produces the same alerts.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::actions::ActionRecord;
use super::engine::{Detection, MAX_EVIDENCE};
use super::model::{IncidentGrouping, RuleMode, Severity};
use crate::mgmt::tracked::TouchMap;

/// Most alerts kept per tenant; the oldest closed ones go first.
pub const MAX_ALERTS: usize = 50_000;
/// Most incidents kept per tenant; the oldest closed ones go first.
pub const MAX_INCIDENTS: usize = 10_000;
/// Most notes per incident.
pub const MAX_NOTES: usize = 1_000;
/// Most timeline entries per alert or incident.
pub const MAX_TIMELINE: usize = 2_000;
/// Automatic incident grouping span (24 hours).
pub const INCIDENT_GROUP_SECS: i64 = 24 * 60 * 60;
/// The evidence context query spans this long either side (10 minutes).
pub const CONTEXT_SECS: i64 = 10 * 60;

/// Where an alert stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    /// New and untriaged.
    Open,
    /// Someone is looking at it.
    Acknowledged,
    /// Closed.
    Resolved,
    /// Closed as not a real problem.
    FalsePositive,
    /// Muted; further occurrences are counted silently.
    Suppressed,
}

impl AlertStatus {
    /// Whether new occurrences add to this alert.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Open | Self::Acknowledged | Self::Suppressed)
    }

    /// Parses the stable name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "open" => Self::Open,
            "acknowledged" => Self::Acknowledged,
            "resolved" => Self::Resolved,
            "false_positive" => Self::FalsePositive,
            "suppressed" => Self::Suppressed,
            _ => return None,
        })
    }
}

/// One timeline entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimelineEntry {
    /// When, seconds since the epoch.
    pub at_secs: i64,
    /// Who (a user ID, or the automation identity).
    pub actor: String,
    /// What happened (`created`, `status`, `note`, `alert_added`, ...).
    pub kind: String,
    /// Details.
    pub detail: Value,
}

/// The evidence behind an alert.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// Linked event IDs (most recent [`MAX_EVIDENCE`]).
    pub event_ids: Vec<String>,
    /// A query for the ±10 minute context around the alert.
    pub context_query: String,
}

/// One alert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Alert ID.
    pub id: String,
    /// The rule.
    pub rule_id: String,
    /// The rule name.
    pub rule_name: String,
    /// Severity.
    pub severity: Severity,
    /// Status.
    pub status: AlertStatus,
    /// The assignee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Matches folded into this alert.
    pub occurrences: u64,
    /// The first event time.
    pub first_seen_secs: i64,
    /// The last event time.
    pub last_seen_secs: i64,
    /// The dedup key.
    pub dedup_key: String,
    /// The quiet period used for dedup and auto-resolve.
    pub quiet_secs: u64,
    /// Raised by a monitor-mode rule: actions were not run.
    pub would_act: bool,
    /// The rule mode when the alert was raised.
    pub mode: RuleMode,
    /// Evidence.
    pub evidence: Evidence,
    /// Affected hosts.
    pub hosts: BTreeSet<String>,
    /// Affected users.
    pub users: BTreeSet<String>,
    /// The action log.
    pub actions: Vec<ActionRecord>,
    /// The incident it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// The highest host threat score seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_score: Option<f64>,
    /// How it was closed (`manual`, `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// When it was last reminded about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reminder_secs: Option<i64>,
    /// History.
    pub timeline: Vec<TimelineEntry>,
}

impl Alert {
    fn goes_quiet(&self, now_secs: i64) -> bool {
        let quiet = i64::try_from(self.quiet_secs).unwrap_or(i64::MAX);
        matches!(self.status, AlertStatus::Open | AlertStatus::Acknowledged)
            && now_secs.saturating_sub(self.last_seen_secs) >= quiet
    }

    fn needs_reminder(&self, now_secs: i64, interval_secs: i64) -> bool {
        let since = self.last_reminder_secs.unwrap_or(self.first_seen_secs);
        self.status == AlertStatus::Open
            && self.severity >= Severity::High
            && now_secs.saturating_sub(since) >= interval_secs
    }

    pub(super) fn has_retry_due(&self, now_secs: i64) -> bool {
        self.actions.iter().any(|rec| rec.is_due(now_secs))
    }
}

/// Where an incident stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    /// Open.
    Open,
    /// Being investigated.
    Investigating,
    /// Contained.
    Contained,
    /// Closed.
    Closed,
}

/// A note on an incident.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Note {
    /// When, seconds since the epoch.
    pub at_secs: i64,
    /// The author.
    pub author: String,
    /// The text.
    pub text: String,
}

/// A group of related alerts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    /// Incident ID.
    pub id: String,
    /// Title.
    pub title: String,
    /// Status.
    pub status: IncidentStatus,
    /// The highest alert severity.
    pub severity: Severity,
    /// The assignee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Member alerts.
    pub alert_ids: Vec<String>,
    /// Affected hosts (assets).
    pub hosts: BTreeSet<String>,
    /// Affected users.
    pub users: BTreeSet<String>,
    /// The automatic grouping key, `host:<id>` or `user:<id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    /// Created, seconds since the epoch.
    pub created_secs: i64,
    /// Last changed, seconds since the epoch.
    pub updated_secs: i64,
    /// Notes.
    pub notes: Vec<Note>,
    /// History.
    pub timeline: Vec<TimelineEntry>,
}

/// How alert IDs are made.
#[derive(Clone, Copy, Debug)]
pub enum IdSource {
    /// `<prefix>-<n>`, for back-tests and tests.
    Sequential(&'static str),
    /// UUIDv7 from the event time.
    Uuid7,
}

/// Why a change was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BookError {
    /// No such alert or incident.
    NotFound,
    /// The request is not valid.
    Invalid(String),
}

/// What recording a detection did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOutcome {
    /// The alert it created or updated.
    pub alert_id: String,
    /// Whether a new alert was created.
    pub created: bool,
    /// Whether the alert is suppressed.
    pub suppressed: bool,
}

/// An alert and its place in the order they were raised in, which neither
/// its ID nor its times tell.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Ranked {
    rank: u64,
    alert: Alert,
}

impl std::ops::Deref for Ranked {
    type Target = Alert;
    fn deref(&self) -> &Alert {
        &self.alert
    }
}

impl std::ops::DerefMut for Ranked {
    fn deref_mut(&mut self) -> &mut Alert {
        &mut self.alert
    }
}

/// One tenant's alerts and incidents.
#[derive(Clone, Debug)]
pub struct AlertBook {
    ids: IdSource,
    seq: u64,
    pub(super) alerts: TouchMap<String, Ranked>,
    /// Alert IDs, oldest first. Derived from `alerts`, like `dedup`.
    order: Vec<String>,
    dedup: BTreeMap<(String, String), String>,
    pub(super) incidents: TouchMap<String, Incident>,
}

fn push_timeline(timeline: &mut Vec<TimelineEntry>, entry: TimelineEntry) {
    if timeline.len() >= MAX_TIMELINE {
        timeline.remove(0);
    }
    timeline.push(entry);
}

fn entry(at: i64, actor: &str, kind: &str, detail: Value) -> TimelineEntry {
    TimelineEntry {
        at_secs: at,
        actor: actor.to_owned(),
        kind: kind.to_owned(),
        detail,
    }
}

fn rfc3339(secs: i64) -> String {
    jiff::Timestamp::from_second(secs).map_or_else(|_| secs.to_string(), |t| t.to_string())
}

fn context_query(d: &Detection) -> String {
    let from = rfc3339(d.event_secs.saturating_sub(CONTEXT_SECS));
    let to = rfc3339(d.event_secs.saturating_add(CONTEXT_SECS));
    match &d.host_id {
        Some(h) => format!(
            "time >= \"{from}\" AND time <= \"{to}\" AND host.id = {}",
            Value::String(h.clone())
        ),
        None => format!("time >= \"{from}\" AND time <= \"{to}\""),
    }
}

impl AlertBook {
    /// An empty book.
    #[must_use]
    pub fn new(ids: IdSource) -> Self {
        Self {
            ids,
            seq: 0,
            alerts: TouchMap::default(),
            order: Vec::new(),
            dedup: BTreeMap::new(),
            incidents: TouchMap::default(),
        }
    }

    /// Rebuilds what is derived from the alerts after they were loaded.
    pub(super) fn loaded(&mut self) {
        let mut ranked: Vec<&Ranked> = self.alerts.values().collect();
        ranked.sort_by_key(|r| r.rank);
        self.seq = self.seq.max(ranked.last().map_or(0, |r| r.rank));
        self.order = ranked.iter().map(|r| r.id.clone()).collect();
        self.dedup = ranked
            .iter()
            .map(|r| ((r.rule_id.clone(), r.dedup_key.clone()), r.id.clone()))
            .collect();
    }

    /// Whether [`Self::auto_resolve`] or [`Self::due_reminders`] would change
    /// an alert, or a failed action is due another try.
    pub(super) fn is_due(&self, now_secs: i64, interval_secs: i64) -> bool {
        self.alerts.values().any(|a| {
            a.goes_quiet(now_secs)
                || a.needs_reminder(now_secs, interval_secs)
                || a.has_retry_due(now_secs)
        })
    }

    fn next_id(&mut self, kind: &str, at_secs: i64) -> String {
        self.seq += 1;
        match self.ids {
            IdSource::Sequential(p) => format!("{p}-{kind}-{}", self.seq),
            IdSource::Uuid7 => {
                let ms = u64::try_from(at_secs.max(0))
                    .unwrap_or(0)
                    .saturating_mul(1000);
                crate::mgmt::api::try_new_uuid7(ms).map_or_else(
                    |_| format!("{kind}-{at_secs}-{}", self.seq),
                    |u| u.to_string(),
                )
            }
        }
    }

    /// Alerts, oldest first.
    pub fn alerts(&self) -> impl DoubleEndedIterator<Item = &Alert> {
        self.order.iter().filter_map(|id| self.alert(id))
    }

    /// One alert.
    #[must_use]
    pub fn alert(&self, id: &str) -> Option<&Alert> {
        self.alerts.get(id).map(|r| &r.alert)
    }

    /// One alert, for changes.
    pub fn alert_mut(&mut self, id: &str) -> Option<&mut Alert> {
        self.alerts.get_mut(id).map(|r| &mut r.alert)
    }

    /// Incidents, by ID.
    pub fn incidents(&self) -> impl Iterator<Item = &Incident> {
        self.incidents.values()
    }

    /// One incident.
    #[must_use]
    pub fn incident(&self, id: &str) -> Option<&Incident> {
        self.incidents.get(id)
    }

    /// Records a detection: adds an occurrence to the matching active alert
    /// or creates a new one.
    pub fn record(&mut self, d: &Detection, quiet_secs: u64, now_secs: i64) -> RecordOutcome {
        let within_quiet =
            |later: i64, earlier: i64| later <= earlier || later.abs_diff(earlier) <= quiet_secs;
        let key = (d.rule_id.clone(), d.dedup_key.clone());
        if let Some(id) = self.dedup.get(&key).cloned()
            && let Some(alert) = self.alerts.get_mut(&id)
            && alert.status.is_active()
            && within_quiet(d.event_secs, alert.last_seen_secs)
            && within_quiet(alert.first_seen_secs, d.event_secs)
        {
            alert.occurrences += 1;
            alert.first_seen_secs = alert.first_seen_secs.min(d.event_secs);
            alert.last_seen_secs = alert.last_seen_secs.max(d.event_secs);
            for e in &d.evidence {
                if !alert.evidence.event_ids.contains(e) {
                    alert.evidence.event_ids.push(e.clone());
                }
            }
            let excess = alert.evidence.event_ids.len().saturating_sub(MAX_EVIDENCE);
            alert.evidence.event_ids.drain(..excess);
            alert.hosts.extend(d.host_id.iter().cloned());
            alert.users.extend(d.user.iter().cloned());
            if let Some(s) = d.threat_score {
                alert.threat_score = Some(alert.threat_score.map_or(s, |o| o.max(s)));
            }
            return RecordOutcome {
                alert_id: id,
                created: false,
                suppressed: alert.status == AlertStatus::Suppressed,
            };
        }
        let id = self.next_id("alert", d.event_secs);
        let would_act = d.mode == RuleMode::Monitor;
        let alert = Alert {
            id: id.clone(),
            rule_id: d.rule_id.clone(),
            rule_name: d.rule_name.clone(),
            severity: d.severity,
            status: AlertStatus::Open,
            assignee: None,
            occurrences: 1,
            first_seen_secs: d.event_secs,
            last_seen_secs: d.event_secs,
            dedup_key: d.dedup_key.clone(),
            quiet_secs,
            would_act,
            mode: d.mode,
            evidence: Evidence {
                event_ids: d.evidence.clone(),
                context_query: context_query(d),
            },
            hosts: d.host_id.iter().cloned().collect(),
            users: d.user.iter().cloned().collect(),
            actions: Vec::new(),
            incident_id: None,
            threat_score: d.threat_score,
            resolution: None,
            last_reminder_secs: None,
            timeline: vec![entry(
                now_secs,
                super::actions::SERVICE_IDENTITY,
                "created",
                json!({ "count": d.count, "group_key": d.group_key, "would_act": would_act }),
            )],
        };
        let rank = self.seq;
        self.alerts.insert(id.clone(), Ranked { rank, alert });
        self.order.push(id.clone());
        self.dedup.insert(key, id.clone());
        self.evict();
        RecordOutcome {
            alert_id: id,
            created: true,
            suppressed: false,
        }
    }

    fn evict(&mut self) {
        while self.alerts.len() > MAX_ALERTS {
            let victim = self
                .order
                .iter()
                .position(|id| self.alerts.get(id).is_none_or(|a| !a.status.is_active()))
                .unwrap_or(0);
            let id = self.order.remove(victim);
            if let Some(a) = self.alerts.remove(&id) {
                self.dedup.remove(&(a.alert.rule_id, a.alert.dedup_key));
            }
        }
    }

    /// Changes an alert's status, assignee, or both.
    ///
    /// # Errors
    ///
    /// [`BookError::NotFound`] for an unknown alert.
    pub fn update_alert(
        &mut self,
        id: &str,
        status: Option<AlertStatus>,
        assignee: Option<Option<String>>,
        note: Option<String>,
        actor: &str,
        now_secs: i64,
    ) -> Result<&Alert, BookError> {
        let alert = self.alerts.get_mut(id).ok_or(BookError::NotFound)?;
        if let Some(s) = status
            && s != alert.status
        {
            let from = alert.status;
            alert.status = s;
            alert.resolution = matches!(s, AlertStatus::Resolved | AlertStatus::FalsePositive)
                .then(|| "manual".to_owned());
            push_timeline(
                &mut alert.timeline,
                entry(now_secs, actor, "status", json!({ "from": from, "to": s })),
            );
        }
        if let Some(a) = assignee {
            push_timeline(
                &mut alert.timeline,
                entry(now_secs, actor, "assignee", json!({ "to": a })),
            );
            alert.assignee = a;
        }
        if let Some(n) = note {
            if n.len() > 8_192 {
                return Err(BookError::Invalid("notes are at most 8 KiB".to_owned()));
            }
            push_timeline(
                &mut alert.timeline,
                entry(now_secs, actor, "note", json!({ "text": n })),
            );
        }
        Ok(&alert.alert)
    }

    /// Resolves open and acknowledged alerts whose quiet period has passed
    /// with no new occurrence. Returns their IDs.
    pub fn auto_resolve(&mut self, now_secs: i64) -> Vec<String> {
        let done = self.ids_where(|a| a.goes_quiet(now_secs));
        for id in &done {
            if let Some(alert) = self.alerts.get_mut(id) {
                alert.status = AlertStatus::Resolved;
                alert.resolution = Some("auto".to_owned());
                push_timeline(
                    &mut alert.timeline,
                    entry(
                        now_secs,
                        super::actions::SERVICE_IDENTITY,
                        "status",
                        json!({ "to": "resolved", "reason": "quiet period elapsed" }),
                    ),
                );
            }
        }
        done
    }

    fn ids_where(&self, pred: impl Fn(&Alert) -> bool) -> Vec<String> {
        self.alerts
            .values()
            .filter(|a| pred(a))
            .map(|a| a.id.clone())
            .collect()
    }

    /// Open (unacknowledged) high and critical alerts not reminded about
    /// for `interval_secs`. Marks them reminded.
    pub fn due_reminders(&mut self, now_secs: i64, interval_secs: i64) -> Vec<String> {
        let due = self.ids_where(|a| a.needs_reminder(now_secs, interval_secs));
        for id in &due {
            if let Some(alert) = self.alerts.get_mut(id) {
                alert.last_reminder_secs = Some(now_secs);
            }
        }
        due
    }

    fn sync_incident(&mut self, incident_id: &str) {
        let Some(inc) = self.incidents.get(incident_id) else {
            return;
        };
        let members: Vec<&Alert> = inc.alert_ids.iter().filter_map(|a| self.alert(a)).collect();
        let severity = members
            .iter()
            .map(|a| a.severity)
            .max()
            .unwrap_or(Severity::Info);
        let hosts: BTreeSet<String> = members.iter().flat_map(|a| a.hosts.clone()).collect();
        let users: BTreeSet<String> = members.iter().flat_map(|a| a.users.clone()).collect();
        if let Some(inc) = self.incidents.get_mut(incident_id) {
            inc.severity = severity;
            inc.hosts = hosts;
            inc.users = users;
        }
    }

    /// Creates an incident from `alert_ids` (which may be empty).
    ///
    /// # Errors
    ///
    /// [`BookError::Invalid`] for an empty title or an unknown alert.
    pub fn create_incident(
        &mut self,
        title: &str,
        alert_ids: &[String],
        actor: &str,
        now_secs: i64,
    ) -> Result<String, BookError> {
        let title = title.trim();
        if title.is_empty() || title.len() > 300 {
            return Err(BookError::Invalid("title must be 1-300 bytes".to_owned()));
        }
        if let Some(missing) = alert_ids.iter().find(|a| !self.alerts.contains_key(*a)) {
            return Err(BookError::Invalid(format!("unknown alert `{missing}`")));
        }
        let id = self.next_id("incident", now_secs);
        self.incidents.insert(
            id.clone(),
            Incident {
                id: id.clone(),
                title: title.to_owned(),
                status: IncidentStatus::Open,
                severity: Severity::Info,
                assignee: None,
                alert_ids: Vec::new(),
                hosts: BTreeSet::new(),
                users: BTreeSet::new(),
                group_key: None,
                created_secs: now_secs,
                updated_secs: now_secs,
                notes: Vec::new(),
                timeline: vec![entry(now_secs, actor, "created", json!({ "title": title }))],
            },
        );
        self.add_alerts(&id, alert_ids, actor, now_secs)?;
        self.evict_incidents();
        Ok(id)
    }

    fn evict_incidents(&mut self) {
        while self.incidents.len() > MAX_INCIDENTS {
            let victim = self
                .incidents
                .values()
                .filter(|i| i.status == IncidentStatus::Closed)
                .min_by_key(|i| i.updated_secs)
                .or_else(|| self.incidents.values().min_by_key(|i| i.updated_secs))
                .map(|i| i.id.clone());
            let Some(victim) = victim else {
                break;
            };
            self.incidents.remove(&victim);
        }
    }

    /// Adds alerts to an incident, moving them from any other incident.
    ///
    /// # Errors
    ///
    /// [`BookError::NotFound`] for an unknown incident and
    /// [`BookError::Invalid`] for an unknown alert.
    pub fn add_alerts(
        &mut self,
        incident_id: &str,
        alert_ids: &[String],
        actor: &str,
        now_secs: i64,
    ) -> Result<(), BookError> {
        if !self.incidents.contains_key(incident_id) {
            return Err(BookError::NotFound);
        }
        if let Some(missing) = alert_ids.iter().find(|a| !self.alerts.contains_key(*a)) {
            return Err(BookError::Invalid(format!("unknown alert `{missing}`")));
        }
        for alert_id in alert_ids {
            let previous = self
                .alerts
                .get_mut(alert_id)
                .and_then(|a| a.incident_id.replace(incident_id.to_owned()));
            if let Some(prev) = previous.filter(|p| p != incident_id) {
                if let Some(old) = self.incidents.get_mut(&prev) {
                    old.alert_ids.retain(|a| a != alert_id);
                }
                self.sync_incident(&prev);
            }
            if let Some(inc) = self.incidents.get_mut(incident_id)
                && !inc.alert_ids.contains(alert_id)
            {
                inc.alert_ids.push(alert_id.clone());
                inc.updated_secs = now_secs;
                push_timeline(
                    &mut inc.timeline,
                    entry(
                        now_secs,
                        actor,
                        "alert_added",
                        json!({ "alert_id": alert_id }),
                    ),
                );
            }
        }
        self.sync_incident(incident_id);
        Ok(())
    }

    /// Groups an alert into an incident by its rule's `incident_group_by`.
    /// Returns the incident ID.
    pub fn auto_group(
        &mut self,
        alert_id: &str,
        grouping: IncidentGrouping,
        now_secs: i64,
    ) -> Option<String> {
        let alert = self.alerts.get(alert_id)?;
        if alert.incident_id.is_some() {
            return alert.incident_id.clone();
        }
        let (kind, subject) = match grouping {
            IncidentGrouping::Host => ("host", alert.hosts.iter().next()?.clone()),
            IncidentGrouping::User => ("user", alert.users.iter().next()?.clone()),
        };
        let group_key = format!("{kind}:{subject}");
        let seen = alert.last_seen_secs;
        let existing = self
            .incidents
            .values()
            .filter(|i| {
                i.status != IncidentStatus::Closed
                    && i.group_key.as_deref() == Some(group_key.as_str())
                    && seen.abs_diff(i.created_secs) <= INCIDENT_GROUP_SECS.unsigned_abs()
            })
            .max_by_key(|i| i.created_secs)
            .map(|i| i.id.clone());
        let actor = super::actions::SERVICE_IDENTITY;
        let id = match existing {
            Some(id) => id,
            None => {
                let id = self
                    .create_incident(&format!("Activity on {kind} {subject}"), &[], actor, seen)
                    .ok()?;
                if let Some(inc) = self.incidents.get_mut(&id) {
                    inc.group_key = Some(group_key);
                }
                id
            }
        };
        self.add_alerts(&id, &[alert_id.to_owned()], actor, now_secs)
            .ok()?;
        Some(id)
    }

    /// Changes an incident's title, status or assignee, and adds a note.
    ///
    /// # Errors
    ///
    /// [`BookError::NotFound`] or [`BookError::Invalid`].
    pub fn update_incident(
        &mut self,
        id: &str,
        status: Option<IncidentStatus>,
        assignee: Option<Option<String>>,
        note: Option<String>,
        actor: &str,
        now_secs: i64,
    ) -> Result<&Incident, BookError> {
        let inc = self.incidents.get_mut(id).ok_or(BookError::NotFound)?;
        if let Some(s) = status
            && s != inc.status
        {
            push_timeline(
                &mut inc.timeline,
                entry(
                    now_secs,
                    actor,
                    "status",
                    json!({ "from": inc.status, "to": s }),
                ),
            );
            inc.status = s;
        }
        if let Some(a) = assignee {
            push_timeline(
                &mut inc.timeline,
                entry(now_secs, actor, "assignee", json!({ "to": a })),
            );
            inc.assignee = a;
        }
        if let Some(text) = note {
            let text = text.trim().to_owned();
            if text.is_empty() || text.len() > 8_192 {
                return Err(BookError::Invalid("notes are 1 byte to 8 KiB".to_owned()));
            }
            if inc.notes.len() >= MAX_NOTES {
                return Err(BookError::Invalid(format!("at most {MAX_NOTES} notes")));
            }
            inc.notes.push(Note {
                at_secs: now_secs,
                author: actor.to_owned(),
                text,
            });
            push_timeline(
                &mut inc.timeline,
                entry(now_secs, actor, "note", Value::Null),
            );
        }
        inc.updated_secs = now_secs;
        Ok(inc)
    }

    /// The incident with its alerts and a merged, time-ordered timeline, for
    /// incident reporting (ISM-0123, ISM-0140).
    ///
    /// # Errors
    ///
    /// [`BookError::NotFound`] for an unknown incident.
    pub fn export_incident(&self, id: &str, now_secs: i64) -> Result<Value, BookError> {
        let inc = self.incidents.get(id).ok_or(BookError::NotFound)?;
        let alerts: Vec<&Alert> = inc.alert_ids.iter().filter_map(|a| self.alert(a)).collect();
        let mut timeline: Vec<Value> = inc
            .timeline
            .iter()
            .map(|t| json!({ "source": "incident", "at": rfc3339(t.at_secs), "at_secs": t.at_secs, "actor": t.actor, "kind": t.kind, "detail": t.detail }))
            .collect();
        for a in &alerts {
            for t in &a.timeline {
                timeline.push(json!({ "source": format!("alert:{}", a.id), "at": rfc3339(t.at_secs), "at_secs": t.at_secs, "actor": t.actor, "kind": t.kind, "detail": t.detail }));
            }
            for act in &a.actions {
                timeline.push(json!({ "source": format!("alert:{}", a.id), "at": rfc3339(act.updated_secs), "at_secs": act.updated_secs, "actor": super::actions::SERVICE_IDENTITY, "kind": format!("action.{}", act.spec.kind()), "detail": { "status": act.status, "attempts": act.attempts, "detail": act.detail } }));
            }
        }
        timeline.sort_by_key(|v| v.get("at_secs").and_then(Value::as_i64).unwrap_or(0));
        let first = alerts.iter().map(|a| a.first_seen_secs).min();
        let last = alerts.iter().map(|a| a.last_seen_secs).max();
        Ok(json!({
            "format": "palisade.incident.v1",
            "exported_at": rfc3339(now_secs),
            "ism_controls": ["ISM-0123", "ISM-0140"],
            "incident": inc,
            "summary": {
                "alerts": alerts.len(),
                "occurrences": alerts.iter().map(|a| a.occurrences).sum::<u64>(),
                "first_seen": first.map(rfc3339),
                "last_seen": last.map(rfc3339),
                "hosts": inc.hosts,
                "users": inc.users,
                "severity": inc.severity,
            },
            "alerts": alerts,
            "timeline": timeline,
        }))
    }
}
