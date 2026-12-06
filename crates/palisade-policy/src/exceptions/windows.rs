//! Maintenance, update, and learning windows (#122).
//!
//! Defines the time-boxed, auto-expiring multi-window model:
//! - [`WindowKind`]: `Monitor`, `Learning`, `Update`, `Install`, `Elevation`, `TamperOff`;
//! - [`RruleSchedule`]: DST-safe recurring schedule expansion over a 30-day horizon
//!   using `jiff`'s bundled IANA time-zone database (no host I/O);
//! - [`StartCondition`]: conditional armed start triggered by a matching process,
//!   path pattern, or SHA-256 hash;
//! - [`EffectiveWindows`]: multi-window concurrency combining different kinds with
//!   **most-restrictive-blocklist + union-of-relaxations** semantics and merging
//!   same-kind windows to the latest `not_after`;
//! - [`check_dwell_time`] / [`check_recurring_hygiene`]: dwell-time alerts; and
//! - [`reconcile_change`]: [`AuthorisedChange`] classification for change control.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use jiff::civil::{Date, Time};
use jiff::tz::{TimeZone, TimeZoneDatabase};
use serde::{Deserialize, Serialize};

use crate::evaluate::Subject;
use crate::exceptions::blocklist::{Relaxation, RelaxationKind};
use crate::exceptions::register::{ExceptionKind, RegisteredRelaxation, RiskLevel};
use crate::model::Timestamp;
use crate::scope::Weekday;

/// Minimum window duration: 1 minute (#122).
pub const MIN_WINDOW_DURATION_MINUTES: u32 = 1;

/// Default window duration: 60 minutes (#122).
pub const DEFAULT_WINDOW_DURATION_MINUTES: u32 = 60;

/// Maximum window duration across general window types: 30 days (43,200 minutes) (#122).
pub const MAX_WINDOW_DURATION_MINUTES: u32 = 43_200;

/// Maximum `tamper_off` window duration: 4 hours (240 minutes) (#122).
pub const MAX_TAMPER_OFF_DURATION_MINUTES: u32 = 240;

/// Default arming horizon for conditional windows: 7 days in seconds (#122).
pub const DEFAULT_ARM_HORIZON_SECS: i64 = 7 * 86_400;

/// Maximum arming horizon for conditional windows: 30 days in seconds (#122).
pub const MAX_ARM_HORIZON_SECS: i64 = 30 * 86_400;

/// Default RRULE server-side pre-expansion horizon: 30 days (#122).
pub const DEFAULT_RRULE_HORIZON_DAYS: u16 = 30;

/// Default continuous non-secured dwell-time alert threshold: 24 hours (#122).
pub const DEFAULT_DWELL_THRESHOLD_SECS: u64 = 24 * 3600;

/// Maximum occurrences emitted by a single RRULE expansion call (safety cap).
const MAX_RRULE_OCCURRENCES: usize = 2048;

/// Kind of time-boxed maintenance window (#122).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    /// Default-deny becomes `would_block`; blocklists still enforce (#125).
    Monitor,
    /// Monitor plus observed executions feed E05 learning into `learning_target`.
    Learning,
    /// Enforcement stays on; files written during the window are tagged trusted.
    Update,
    /// Update plus untrusted installers may run and chain-tag written files.
    Install,
    /// Elevation window (enforcement delegated to E12; high risk).
    Elevation,
    /// Tamper-protection-off window (delegated to E18; max 4 hours).
    TamperOff,
}

impl WindowKind {
    /// Every window kind.
    pub const ALL: &'static [Self] = &[
        Self::Monitor,
        Self::Learning,
        Self::Update,
        Self::Install,
        Self::Elevation,
        Self::TamperOff,
    ];

    /// Canonical snake-case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Learning => "learning",
            Self::Update => "update",
            Self::Install => "install",
            Self::Elevation => "elevation",
            Self::TamperOff => "tamper_off",
        }
    }

    /// Hard maximum duration in minutes for this window kind.
    #[must_use]
    pub const fn max_duration_minutes(self) -> u32 {
        match self {
            Self::TamperOff => MAX_TAMPER_OFF_DURATION_MINUTES,
            Self::Monitor | Self::Learning | Self::Update | Self::Install | Self::Elevation => {
                MAX_WINDOW_DURATION_MINUTES
            }
        }
    }

    /// Whether this window relaxes default-deny into audit/monitor (excluded
    /// from Effective E17 coverage while active).
    #[must_use]
    pub const fn relaxes_enforcement(self) -> bool {
        matches!(self, Self::Monitor | Self::Learning)
    }

    /// Whether this window authorises file writes / patching for change reconciliation.
    #[must_use]
    pub const fn authorises_changes(self) -> bool {
        matches!(self, Self::Update | Self::Install)
    }

    /// Default risk rating for exception-register entries.
    #[must_use]
    pub const fn risk_level(self) -> RiskLevel {
        match self {
            Self::Update => RiskLevel::Medium,
            Self::Monitor | Self::Learning | Self::Install => RiskLevel::High,
            Self::Elevation | Self::TamperOff => RiskLevel::Critical,
        }
    }
}

impl fmt::Display for WindowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of a maintenance window (#122).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowStatus {
    /// Waiting for its scheduled `not_before` time.
    Scheduled,
    /// Armed and waiting for its [`StartCondition`] trigger.
    Armed,
    /// Currently active on the endpoint.
    Active,
    /// Ended early by an administrator or permitted user.
    Ended,
    /// Automatically expired at `not_after` or `arm_expires_at`.
    Expired,
    /// Cancelled before activation.
    Cancelled,
}

/// Destination for executions captured during a `Learning` or `Update` window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearningTarget {
    /// Append learned rules to an existing application ID.
    ExistingApp(String),
    /// Create a new scoped application with the given name and scope.
    NewApp {
        /// Display name of the new application.
        name: String,
        /// Target scope identifier.
        scope: String,
    },
    /// Automatic per-endpoint baseline learning.
    AutoPerEndpoint,
    /// Automatic per-group baseline learning.
    AutoPerGroup,
    /// Learn drivers and OS system files only.
    SystemOnly,
}

/// Tenant ticket/notes governance setting (`windows.require`) (#122).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketRequirement {
    /// Neither ticket nor notes required.
    #[default]
    None,
    /// Non-empty `ticket_ref` required.
    Ticket,
    /// Non-empty `notes` required.
    Notes,
    /// Both `ticket_ref` and `notes` required.
    Both,
}

/// One trigger predicate in a conditional window's OR-list (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionTrigger {
    /// Matches a started process image path (case-insensitive NTFS fold, optional `*` wildcard).
    ProcessPath(String),
    /// Matches an executed or written file path pattern (case-insensitive NTFS fold, `*` wildcard).
    PathPattern(String),
    /// Matches an exact 64-hex SHA-256 file hash.
    FileHashSha256(String),
}

impl ConditionTrigger {
    /// Tests whether observed process/file activity satisfies this trigger.
    #[must_use]
    pub fn matches(
        &self,
        process_path: Option<&str>,
        file_path: Option<&str>,
        sha256: Option<&str>,
    ) -> bool {
        match self {
            Self::ProcessPath(pat) => process_path.is_some_and(|p| wildcard_fold_match(pat, p)),
            Self::PathPattern(pat) => file_path.is_some_and(|p| wildcard_fold_match(pat, p)),
            Self::FileHashSha256(want) => sha256.is_some_and(|h| h.eq_ignore_ascii_case(want)),
        }
    }
}

/// Conditional start specification for an `Armed` window (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartCondition {
    /// Non-empty OR-list of triggers; any single match activates the window.
    pub triggers: Vec<ConditionTrigger>,
    /// Deadline after which an untriggered armed window expires (max 30 days from creation).
    pub arm_expires_at: Timestamp,
}

impl StartCondition {
    /// Returns `true` if any trigger in the OR-list matches the observed activity.
    #[must_use]
    pub fn matches_activity(
        &self,
        process_path: Option<&str>,
        file_path: Option<&str>,
        sha256: Option<&str>,
    ) -> bool {
        self.triggers
            .iter()
            .any(|t| t.matches(process_path, file_path, sha256))
    }
}

/// Recurrence frequency supported by [`RruleSchedule`] (#122).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RruleFreq {
    /// Repeats every `interval` calendar days.
    Daily,
    /// Repeats every `interval` weeks on `by_weekday`.
    Weekly,
    /// Repeats every `interval` months on `by_month_day` (`1..=31`).
    MonthlyByDay,
}

/// DST-safe recurring window schedule expanded via `jiff` (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RruleSchedule {
    /// Recurrence frequency (`daily`, `weekly`, `monthly_by_day`).
    pub freq: RruleFreq,
    /// Positive recurrence step (`1..=365`).
    pub interval: u16,
    /// Weekdays for `Weekly` rules (ignored for `Daily`/`MonthlyByDay`).
    #[serde(default)]
    pub by_weekday: Vec<Weekday>,
    /// Days of month (`1..=31`) for `MonthlyByDay` rules.
    #[serde(default)]
    pub by_month_day: Vec<u8>,
    /// Local start hour (`0..=23`).
    pub start_hour: u8,
    /// Local start minute (`0..=59`).
    pub start_minute: u8,
    /// IANA time-zone name (resolved against `jiff`'s bundled database) or `"UTC"`.
    pub timezone: String,
    /// First calendar date (`YYYY-MM-DD`) in `timezone` where recurrence begins.
    pub start_date: String,
    /// Optional inclusive end timestamp for recurrence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
}

/// One materialized occurrence of a recurring window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowOccurrence {
    /// Start instant (UTC seconds).
    pub not_before: Timestamp,
    /// End instant (UTC seconds; exact elapsed duration regardless of DST jumps).
    pub not_after: Timestamp,
}

/// How a [`MaintenanceWindow`] is scheduled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowSchedule {
    /// Starts immediately upon issuance.
    Immediate {
        /// Start instant.
        started_at: Timestamp,
    },
    /// One-shot window starting at a future timestamp.
    ScheduledAt {
        /// Scheduled start instant.
        start_at: Timestamp,
    },
    /// Recurring schedule expanded server-side for the next 30 days.
    Recurring(RruleSchedule),
}

/// Validation or scheduling error for maintenance windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// Window ID is empty.
    EmptyId,
    /// Target list is empty.
    EmptyTargets,
    /// Requested-by principal is empty.
    EmptyRequester,
    /// Duration is 0 or exceeds the maximum for the window kind.
    InvalidDuration {
        /// Requested duration in minutes.
        requested: u32,
        /// Maximum permitted duration for this kind.
        max: u32,
    },
    /// Required ticket reference is missing per tenant `windows.require` policy.
    TicketRequired,
    /// Required notes are missing per tenant `windows.require` policy.
    NotesRequired,
    /// Conditional window has an empty trigger list or invalid SHA-256 trigger.
    InvalidCondition,
    /// `arm_expires_at` exceeds the 30-day arming limit or is not in the future.
    InvalidArmHorizon,
    /// Recurrence interval, start time, start date, or day specification is invalid.
    InvalidRrule(String),
    /// Time zone is not present in the bundled IANA database.
    UnknownTimezone(String),
}

impl fmt::Display for WindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyId => f.write_str("window ID must not be empty"),
            Self::EmptyTargets => f.write_str("window must specify at least one target"),
            Self::EmptyRequester => f.write_str("window must record requested_by"),
            Self::InvalidDuration { requested, max } => {
                write!(
                    f,
                    "window duration {requested}m must be between 1 and {max}m"
                )
            }
            Self::TicketRequired => f.write_str("tenant policy requires a ticket_ref for windows"),
            Self::NotesRequired => f.write_str("tenant policy requires notes for windows"),
            Self::InvalidCondition => {
                f.write_str("conditional window must contain at least one valid trigger")
            }
            Self::InvalidArmHorizon => {
                f.write_str("conditional window arm_expires_at must be within 30 days")
            }
            Self::InvalidRrule(msg) => write!(f, "invalid RRULE schedule: {msg}"),
            Self::UnknownTimezone(tz) => write!(f, "unknown IANA timezone '{tz}'"),
        }
    }
}

impl std::error::Error for WindowError {}

impl RruleSchedule {
    /// Validates the RRULE fields and resolves its IANA time zone.
    ///
    /// # Errors
    ///
    /// Returns [`WindowError`] on malformed fields or unknown time zones.
    pub fn validate(&self) -> Result<(Date, Time, TimeZone), WindowError> {
        if self.interval == 0 || self.interval > 365 {
            return Err(WindowError::InvalidRrule(
                "interval must be between 1 and 365".to_owned(),
            ));
        }
        if self.start_hour >= 24 || self.start_minute >= 60 {
            return Err(WindowError::InvalidRrule(
                "start_hour/start_minute out of range".to_owned(),
            ));
        }
        let start_date: Date = self.start_date.parse().map_err(|_| {
            WindowError::InvalidRrule(format!("bad start_date '{}'", self.start_date))
        })?;
        let start_time = Time::new(
            i8::try_from(self.start_hour)
                .map_err(|_| WindowError::InvalidRrule("bad start_hour".to_owned()))?,
            i8::try_from(self.start_minute)
                .map_err(|_| WindowError::InvalidRrule("bad start_minute".to_owned()))?,
            0,
            0,
        )
        .map_err(|_| WindowError::InvalidRrule("bad start_time".to_owned()))?;
        let tz = if self.timezone.eq_ignore_ascii_case("utc") {
            TimeZone::UTC
        } else {
            TimeZoneDatabase::bundled()
                .get(&self.timezone)
                .map_err(|_| WindowError::UnknownTimezone(self.timezone.clone()))?
        };
        match self.freq {
            RruleFreq::Daily => {}
            RruleFreq::Weekly => {
                if self.by_weekday.is_empty() {
                    return Err(WindowError::InvalidRrule(
                        "weekly RRULE requires at least one weekday".to_owned(),
                    ));
                }
            }
            RruleFreq::MonthlyByDay => {
                if self.by_month_day.is_empty()
                    || self.by_month_day.iter().any(|&d| d == 0 || d > 31)
                {
                    return Err(WindowError::InvalidRrule(
                        "monthly_by_day RRULE requires days in 1..=31".to_owned(),
                    ));
                }
            }
        }
        Ok((start_date, start_time, tz))
    }

    /// Expands recurring occurrences over `[from, from + horizon_days)` using
    /// DST-safe `jiff` civil-to-instant resolution (`Disambiguation::Compatible`).
    ///
    /// Each occurrence lasts an exact elapsed `duration_minutes * 60` seconds
    /// regardless of whether a DST spring-forward or fall-back transition
    /// occurs during the window.
    ///
    /// # Errors
    ///
    /// Returns [`WindowError`] if the schedule or duration is invalid.
    pub fn expand_occurrences(
        &self,
        from: Timestamp,
        horizon_days: u16,
        duration_minutes: u32,
    ) -> Result<Vec<WindowOccurrence>, WindowError> {
        if !(MIN_WINDOW_DURATION_MINUTES..=MAX_WINDOW_DURATION_MINUTES).contains(&duration_minutes)
        {
            return Err(WindowError::InvalidDuration {
                requested: duration_minutes,
                max: MAX_WINDOW_DURATION_MINUTES,
            });
        }
        let (anchor_date, start_time, tz) = self.validate()?;
        let duration_secs = i64::from(duration_minutes).saturating_mul(60);
        let horizon_end_secs = from
            .0
            .saturating_add(i64::from(horizon_days).saturating_mul(86_400));
        let hard_end_secs = self
            .until
            .map_or(horizon_end_secs, |u| horizon_end_secs.min(u.0));
        if hard_end_secs <= from.0 {
            return Ok(Vec::new());
        }

        let from_jiff = jiff::Timestamp::from_second(from.0)
            .map_err(|_| WindowError::InvalidRrule("from timestamp out of range".to_owned()))?;
        let end_jiff = jiff::Timestamp::from_second(hard_end_secs)
            .map_err(|_| WindowError::InvalidRrule("horizon timestamp out of range".to_owned()))?;

        // Step one day before `from` to catch windows that started just before `from`
        // and are still open at `from`, up to one day after `end` for timezone offsets.
        let mut cur_date = tz
            .to_datetime(from_jiff)
            .date()
            .yesterday()
            .unwrap_or(anchor_date);
        if cur_date < anchor_date {
            cur_date = anchor_date;
        }
        let end_local_date = tz.to_datetime(end_jiff).date();
        let end_date = end_local_date.tomorrow().unwrap_or(end_local_date);

        let mut occurrences = Vec::new();
        let interval_i32 = i32::from(self.interval);

        while cur_date <= end_date && occurrences.len() < MAX_RRULE_OCCURRENCES {
            if self.date_matches(anchor_date, cur_date, interval_i32)
                && let Ok(ts_jiff) = tz
                    .to_ambiguous_timestamp(cur_date.to_datetime(start_time))
                    .compatible()
            {
                let start_secs = ts_jiff.as_second();
                let end_secs = start_secs.saturating_add(duration_secs);
                // Include if active at or starting within `[from, hard_end_secs)`.
                if end_secs > from.0 && start_secs < hard_end_secs {
                    occurrences.push(WindowOccurrence {
                        not_before: Timestamp(start_secs),
                        not_after: Timestamp(end_secs),
                    });
                }
            }
            match cur_date.tomorrow() {
                Ok(next) => cur_date = next,
                Err(_) => break,
            }
        }

        Ok(occurrences)
    }

    fn date_matches(&self, anchor: Date, candidate: Date, interval: i32) -> bool {
        if candidate < anchor {
            return false;
        }
        match self.freq {
            RruleFreq::Daily => {
                let Ok(span) = anchor.until(candidate) else {
                    return false;
                };
                span.get_days() % interval == 0
            }
            RruleFreq::Weekly => {
                let wd = Weekday::of(candidate);
                if !self.by_weekday.contains(&wd) {
                    return false;
                }
                let anchor_mon = start_of_iso_week(anchor);
                let cand_mon = start_of_iso_week(candidate);
                let Ok(span) = anchor_mon.until(cand_mon) else {
                    return false;
                };
                let weeks = span.get_days() / 7;
                weeks >= 0 && weeks % interval == 0
            }
            RruleFreq::MonthlyByDay => {
                let day = u8::try_from(candidate.day()).unwrap_or(0);
                if !self.by_month_day.contains(&day) {
                    return false;
                }
                let months = (i32::from(candidate.year()) - i32::from(anchor.year())) * 12
                    + (i32::from(candidate.month()) - i32::from(anchor.month()));
                months >= 0 && months % interval == 0
            }
        }
    }
}

fn start_of_iso_week(d: Date) -> Date {
    let offset = i64::from(d.weekday().to_monday_zero_offset());
    let mut cur = d;
    for _ in 0..offset {
        if let Ok(prev) = cur.yesterday() {
            cur = prev;
        }
    }
    cur
}

/// Full maintenance/update/learning window specification (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceWindow {
    /// Stable window identifier (UUIDv7 or slug).
    pub id: String,
    /// Enforcement/learning/tagging behaviour during this window.
    pub kind: WindowKind,
    /// Resolved target endpoints, device groups, or tenant snapshot.
    pub targets: Vec<String>,
    /// One-shot or recurring schedule.
    pub schedule: WindowSchedule,
    /// Active duration in minutes (`1..=43_200`, or `<= 240` for `TamperOff`).
    pub duration_minutes: u32,
    /// Optional conditional start trigger (starts in `Armed` until matched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<StartCondition>,
    /// Optional principal scope (SIDs or account names): only actions by these users are relaxed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_scope: Option<Vec<String>>,
    /// Learning destination (for `Learning` / `Update` windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_target: Option<LearningTarget>,
    /// Whether an end user may terminate this window early from the tray.
    #[serde(default)]
    pub user_can_end: bool,
    /// Associated change/incident ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Operator notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Principal who requested the window.
    pub requested_by: String,
    /// Approver, if required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Current lifecycle state.
    pub status: WindowStatus,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl MaintenanceWindow {
    /// Validates duration caps, ticket governance, conditional triggers, and
    /// RRULE syntax (#122).
    ///
    /// # Errors
    ///
    /// Returns [`WindowError`] on any violation.
    pub fn validate(&self, ticket_policy: TicketRequirement) -> Result<(), WindowError> {
        if self.id.trim().is_empty() {
            return Err(WindowError::EmptyId);
        }
        if self.targets.is_empty() || self.targets.iter().all(|t| t.trim().is_empty()) {
            return Err(WindowError::EmptyTargets);
        }
        if self.requested_by.trim().is_empty() {
            return Err(WindowError::EmptyRequester);
        }
        let max_dur = self.kind.max_duration_minutes();
        if self.duration_minutes < MIN_WINDOW_DURATION_MINUTES || self.duration_minutes > max_dur {
            return Err(WindowError::InvalidDuration {
                requested: self.duration_minutes,
                max: max_dur,
            });
        }
        let has_ticket = self
            .ticket_ref
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_notes = self.notes.as_deref().is_some_and(|s| !s.trim().is_empty());
        match ticket_policy {
            TicketRequirement::None => {}
            TicketRequirement::Ticket if !has_ticket => return Err(WindowError::TicketRequired),
            TicketRequirement::Notes if !has_notes => return Err(WindowError::NotesRequired),
            TicketRequirement::Both => {
                if !has_ticket {
                    return Err(WindowError::TicketRequired);
                }
                if !has_notes {
                    return Err(WindowError::NotesRequired);
                }
            }
            TicketRequirement::Ticket | TicketRequirement::Notes => {}
        }
        if let Some(cond) = &self.condition {
            if cond.triggers.is_empty() {
                return Err(WindowError::InvalidCondition);
            }
            for trigger in &cond.triggers {
                match trigger {
                    ConditionTrigger::ProcessPath(p) | ConditionTrigger::PathPattern(p)
                        if p.trim().is_empty() =>
                    {
                        return Err(WindowError::InvalidCondition);
                    }
                    ConditionTrigger::FileHashSha256(h)
                        if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) =>
                    {
                        return Err(WindowError::InvalidCondition);
                    }
                    _ => {}
                }
            }
            let arm_span = cond
                .arm_expires_at
                .0
                .checked_sub(self.created_at.0)
                .ok_or(WindowError::InvalidArmHorizon)?;
            if arm_span <= 0 || arm_span > MAX_ARM_HORIZON_SECS {
                return Err(WindowError::InvalidArmHorizon);
            }
        }
        if let WindowSchedule::Recurring(rrule) = &self.schedule {
            rrule.validate()?;
        }
        Ok(())
    }

    /// Expands this window into concrete endpoint-deliverable [`ActiveWindowInstance`]s
    /// over `[from, from + horizon_days)` (default 30 days for recurring schedules).
    ///
    /// # Errors
    ///
    /// Returns [`WindowError`] if schedule expansion fails.
    pub fn materialize(
        &self,
        from: Timestamp,
        horizon_days: u16,
    ) -> Result<Vec<ActiveWindowInstance>, WindowError> {
        let dur_secs = i64::from(self.duration_minutes).saturating_mul(60);
        let make = |not_before: Timestamp, not_after: Timestamp, suffix: Option<usize>| {
            let id = match suffix {
                Some(i) => format!("{}#{i}", self.id),
                None => self.id.clone(),
            };
            let initial_status = if self.condition.is_some() {
                WindowStatus::Armed
            } else {
                WindowStatus::Scheduled
            };
            ActiveWindowInstance {
                window_id: id,
                kind: self.kind,
                not_before,
                not_after,
                duration_minutes: self.duration_minutes,
                condition: self.condition.clone(),
                user_scope: self.user_scope.clone(),
                learning_target: self.learning_target.clone(),
                user_can_end: self.user_can_end,
                ticket_ref: self.ticket_ref.clone(),
                status: initial_status,
                triggered_at: None,
                ended_at: None,
            }
        };
        match &self.schedule {
            WindowSchedule::Immediate { started_at } => Ok(vec![make(
                *started_at,
                Timestamp(started_at.0.saturating_add(dur_secs)),
                None,
            )]),
            WindowSchedule::ScheduledAt { start_at } => Ok(vec![make(
                *start_at,
                Timestamp(start_at.0.saturating_add(dur_secs)),
                None,
            )]),
            WindowSchedule::Recurring(rrule) => {
                let occs = rrule.expand_occurrences(from, horizon_days, self.duration_minutes)?;
                Ok(occs
                    .into_iter()
                    .enumerate()
                    .map(|(i, o)| make(o.not_before, o.not_after, Some(i + 1)))
                    .collect())
            }
        }
    }
}

/// Concrete window instance delivered to an endpoint agent (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWindowInstance {
    /// Window (or occurrence) identifier.
    pub window_id: String,
    /// Kind of window.
    pub kind: WindowKind,
    /// Earliest instant this window may activate (UTC seconds).
    pub not_before: Timestamp,
    /// Hard auto-expiry instant (UTC seconds).
    pub not_after: Timestamp,
    /// Active duration in minutes (used when a conditional `Armed` window triggers).
    pub duration_minutes: u32,
    /// Optional conditional start specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<StartCondition>,
    /// Optional user principal scope (SIDs / account names); `None` applies to all users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_scope: Option<Vec<String>>,
    /// Learning target, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_target: Option<LearningTarget>,
    /// Whether an end user may end this window from the tray.
    #[serde(default)]
    pub user_can_end: bool,
    /// Associated change/incident ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Current runtime status.
    pub status: WindowStatus,
    /// Instant a conditional armed window transitioned to `Active`, if triggered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_at: Option<Timestamp>,
    /// Instant the window was ended early, if ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
}

impl ActiveWindowInstance {
    /// Returns whether this window is currently active at trusted time `now`
    /// for an optional user SID/name.
    #[must_use]
    pub fn is_active_at(&self, now: Timestamp, user_sid: Option<&str>) -> bool {
        if matches!(
            self.status,
            WindowStatus::Ended | WindowStatus::Expired | WindowStatus::Cancelled
        ) {
            return false;
        }
        if self.condition.is_some() && self.triggered_at.is_none() {
            // Conditional window is still armed, not yet triggered.
            return false;
        }
        if now.0 < self.not_before.0 || now.0 >= self.not_after.0 {
            return false;
        }
        self.matches_user_scope(user_sid)
    }

    /// Returns whether `user_sid` satisfies `user_scope` (always `true` when unscoped).
    #[must_use]
    pub fn matches_user_scope(&self, user_sid: Option<&str>) -> bool {
        let Some(scope) = &self.user_scope else {
            return true;
        };
        if scope.is_empty() {
            return true;
        }
        user_sid.is_some_and(|sid| {
            scope
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(sid))
        })
    }

    /// Attempts to trigger an `Armed` conditional window on matching activity.
    ///
    /// Transitions to [`WindowStatus::Active`] with `not_before = now` and
    /// `not_after = now + duration_minutes * 60` when within `arm_expires_at`.
    pub fn try_trigger(
        &mut self,
        now: Timestamp,
        process_path: Option<&str>,
        file_path: Option<&str>,
        sha256: Option<&str>,
    ) -> bool {
        if self.status != WindowStatus::Armed {
            return false;
        }
        let Some(cond) = &self.condition else {
            return false;
        };
        if now.0 >= cond.arm_expires_at.0 {
            self.status = WindowStatus::Expired;
            return false;
        }
        if now.0 < self.not_before.0 {
            return false;
        }
        if cond.matches_activity(process_path, file_path, sha256) {
            let dur_secs = i64::from(self.duration_minutes).saturating_mul(60);
            self.triggered_at = Some(now);
            self.not_before = now;
            self.not_after = Timestamp(now.0.saturating_add(dur_secs));
            self.status = WindowStatus::Active;
            true
        } else {
            false
        }
    }
}

impl Relaxation for ActiveWindowInstance {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::MaintenanceWindow
    }

    fn relaxation_id(&self) -> &str {
        &self.window_id
    }

    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool {
        let user = subject.context.user.sid.as_deref().or(subject
            .context
            .user
            .account_name
            .as_deref());
        self.is_active_at(now, user)
    }

    fn relaxation_detail(&self) -> Option<String> {
        Some(self.kind.as_str().to_owned())
    }
}

impl RegisteredRelaxation for ActiveWindowInstance {
    fn exception_kind(&self) -> ExceptionKind {
        ExceptionKind::MaintenanceWindow
    }

    fn risk_rating(&self) -> RiskLevel {
        self.kind.risk_level()
    }
}

/// Combined state of all concurrent active windows on one endpoint (#122).
///
/// Combines different [`WindowKind`]s with **most-restrictive-blocklist +
/// union-of-relaxations** semantics, and merges multiple windows of the same
/// kind to the latest `not_after`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveWindows {
    /// Merged latest expiry (`not_after`) per active [`WindowKind`].
    pub by_kind: BTreeMap<WindowKind, Timestamp>,
    /// All active window IDs contributing to this decision (for trace attribution).
    pub active_window_ids: Vec<String>,
    /// Whether mandatory blocklists remain strictly enforced (always `true`, #125).
    pub blocklists_enforced: bool,
}

impl EffectiveWindows {
    /// Evaluates concurrent windows at trusted time `now` for optional `user_sid`.
    #[must_use]
    pub fn evaluate(
        windows: &[ActiveWindowInstance],
        now: Timestamp,
        user_sid: Option<&str>,
    ) -> Self {
        let mut by_kind: BTreeMap<WindowKind, Timestamp> = BTreeMap::new();
        let mut active_ids = BTreeSet::new();
        for w in windows {
            if w.is_active_at(now, user_sid) {
                active_ids.insert(w.window_id.clone());
                by_kind
                    .entry(w.kind)
                    .and_modify(|end| {
                        if w.not_after.0 > end.0 {
                            *end = w.not_after;
                        }
                    })
                    .or_insert(w.not_after);
            }
        }
        Self {
            by_kind,
            active_window_ids: active_ids.into_iter().collect(),
            // Invariant #125: no maintenance window ever disables mandatory blocklists.
            blocklists_enforced: true,
        }
    }

    /// Returns `true` if no maintenance windows are currently active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_kind.is_empty()
    }

    /// Returns `true` if `kind` is among the active windows.
    #[must_use]
    pub fn has_kind(&self, kind: WindowKind) -> bool {
        self.by_kind.contains_key(&kind)
    }

    /// Returns `true` if any active window relaxes default-deny (`Monitor` or `Learning`).
    #[must_use]
    pub fn relaxes_default_deny(&self) -> bool {
        self.by_kind.keys().any(|k| k.relaxes_enforcement())
    }

    /// Returns `true` if any active window tags written files (`Update` or `Install`).
    #[must_use]
    pub fn tags_written_files(&self) -> bool {
        self.by_kind.keys().any(|k| k.authorises_changes())
    }

    /// Returns `true` if an `Install` window is active (allowing untrusted installers).
    #[must_use]
    pub fn allows_untrusted_installers(&self) -> bool {
        self.has_kind(WindowKind::Install)
    }
}

/// Configuration for window dwell-time and recurring-hygiene alerts (#122).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwellTimeConfig {
    /// Continuous seconds in any non-secured window before raising `window_dwell_exceeded`.
    pub max_continuous_secs: u64,
    /// Maximum percentage (`1..=100`) of a horizon a recurring window may keep a host relaxed.
    pub max_recurring_ratio_pct: u8,
}

impl Default for DwellTimeConfig {
    fn default() -> Self {
        Self {
            max_continuous_secs: DEFAULT_DWELL_THRESHOLD_SECS,
            max_recurring_ratio_pct: 25,
        }
    }
}

/// Alert raised when an endpoint stays in non-secured windows past threshold (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowDwellAlert {
    /// Alert code (`"window_dwell_exceeded"`).
    pub code: &'static str,
    /// Continuous seconds elapsed in non-secured windows.
    pub elapsed_secs: u64,
    /// Configured threshold that was exceeded.
    pub threshold_secs: u64,
    /// Active window IDs at alert time.
    pub active_window_ids: Vec<String>,
}

/// Hygiene finding when a recurring window leaves a host relaxed too often (#122, E17).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecurringHygieneFinding {
    /// Percentage of the horizon spent relaxed (rounded down, `0..=100`).
    pub relaxed_ratio_pct: u8,
    /// Configured maximum acceptable percentage.
    pub max_ratio_pct: u8,
    /// Total relaxed seconds across merged occurrences.
    pub total_relaxed_secs: u64,
}

/// Checks whether continuous non-secured window dwell time exceeds `cfg.max_continuous_secs`.
#[must_use]
pub fn check_dwell_time(
    active_since: Timestamp,
    now: Timestamp,
    active_window_ids: &[String],
    cfg: &DwellTimeConfig,
) -> Option<WindowDwellAlert> {
    if active_window_ids.is_empty() || now.0 <= active_since.0 {
        return None;
    }
    let elapsed_secs = u64::try_from(now.0.saturating_sub(active_since.0)).unwrap_or(u64::MAX);
    (elapsed_secs > cfg.max_continuous_secs).then(|| WindowDwellAlert {
        code: "window_dwell_exceeded",
        elapsed_secs,
        threshold_secs: cfg.max_continuous_secs,
        active_window_ids: active_window_ids.to_vec(),
    })
}

/// Computes merged relaxation coverage over `horizon_secs` and emits a hygiene
/// finding if it exceeds `cfg.max_recurring_ratio_pct`.
#[must_use]
pub fn check_recurring_hygiene(
    occurrences: &[WindowOccurrence],
    horizon_secs: u64,
    cfg: &DwellTimeConfig,
) -> Option<RecurringHygieneFinding> {
    if horizon_secs == 0 || occurrences.is_empty() {
        return None;
    }
    let mut intervals: Vec<(i64, i64)> = occurrences
        .iter()
        .filter(|o| o.not_after.0 > o.not_before.0)
        .map(|o| (o.not_before.0, o.not_after.0))
        .collect();
    intervals.sort_unstable();
    let mut merged_secs: u64 = 0;
    let mut cur: Option<(i64, i64)> = None;
    for (start, end) in intervals {
        match cur {
            None => cur = Some((start, end)),
            Some((cs, ce)) if start <= ce => cur = Some((cs, ce.max(end))),
            Some((cs, ce)) => {
                merged_secs = merged_secs.saturating_add(u64::try_from(ce - cs).unwrap_or(0));
                cur = Some((start, end));
            }
        }
    }
    if let Some((cs, ce)) = cur {
        merged_secs = merged_secs.saturating_add(u64::try_from(ce - cs).unwrap_or(0));
    }
    let ratio = merged_secs
        .saturating_mul(100)
        .checked_div(horizon_secs)
        .unwrap_or(0)
        .min(100);
    let ratio_u8 = u8::try_from(ratio).unwrap_or(100);
    (ratio_u8 > cfg.max_recurring_ratio_pct).then_some(RecurringHygieneFinding {
        relaxed_ratio_pct: ratio_u8,
        max_ratio_pct: cfg.max_recurring_ratio_pct,
        total_relaxed_secs: merged_secs,
    })
}

/// File-write or system-change event submitted to change reconciliation (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEvent {
    /// Timestamp when the change occurred (UTC seconds).
    pub occurred_at: Timestamp,
    /// File path modified or written.
    pub path: String,
    /// Optional user SID who performed the write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Optional ticket reference asserted by the caller/workflow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
}

/// Result of reconciling a change event against active `Update`/`Install` windows (#122).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorisedChange {
    /// `true` iff the change fell inside an active `Update`/`Install` window with a matching ticket.
    pub authorised_change: bool,
    /// ID of the matching authorising window, when `authorised_change == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    /// Ticket reference attached to the authorising window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Concise reconciliation reason (`"authorised_window"` or an unauthorised code).
    pub reason: &'static str,
}

/// Reconciles `event` against `windows` (#122 change reconciliation).
///
/// A change is marked `authorised_change = true` only if it occurred inside an
/// active `Update` or `Install` window (matching `user_scope` if set) carrying
/// a non-empty `ticket_ref` (and matching `event.ticket_ref` when provided).
#[must_use]
pub fn reconcile_change(event: &ChangeEvent, windows: &[ActiveWindowInstance]) -> AuthorisedChange {
    let mut saw_change_window_without_ticket = false;
    for w in windows {
        if !w.kind.authorises_changes() {
            continue;
        }
        if !w.is_active_at(event.occurred_at, event.user_sid.as_deref()) {
            continue;
        }
        let Some(win_ticket) = w.ticket_ref.as_deref().filter(|t| !t.trim().is_empty()) else {
            saw_change_window_without_ticket = true;
            continue;
        };
        if let Some(ev_ticket) = event.ticket_ref.as_deref().filter(|t| !t.trim().is_empty())
            && !ev_ticket.eq_ignore_ascii_case(win_ticket)
        {
            continue;
        }
        return AuthorisedChange {
            authorised_change: true,
            window_id: Some(w.window_id.clone()),
            ticket_ref: Some(win_ticket.to_owned()),
            reason: "authorised_window",
        };
    }
    AuthorisedChange {
        authorised_change: false,
        window_id: None,
        ticket_ref: None,
        reason: if saw_change_window_without_ticket {
            "window_missing_ticket"
        } else {
            "outside_change_window"
        },
    }
}

/// Simple case-folded NTFS wildcard match (`*` matches any sequence, `?` any char).
pub(crate) fn wildcard_fold_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = palisade_core::upcase::fold(pattern).chars().collect();
    let t: Vec<char> = palisade_core::upcase::fold(text).chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if p.get(pi) == Some(&'?') || p.get(pi) == t.get(ti) {
            pi += 1;
            ti += 1;
        } else if p.get(pi) == Some(&'*') {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}
