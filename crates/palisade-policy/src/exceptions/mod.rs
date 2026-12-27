//! Unified policy exceptions, exclusions, maintenance windows, and the
//! blocklist-always-wins invariant (#125, #124, #122).
//!
//! Every relaxation primitive in this module implements [`Relaxation`] (so it
//! can only run *after* stage-1 mandatory blocklist screening via
//! [`ScreenedDecision`]) and [`RegisteredRelaxation`] (so it maps into
//! [`ExceptionRegister`]).

pub mod blocklist;
pub mod register;
pub mod windows;

use core::fmt;
use std::collections::BTreeSet;

use jiff::tz::{TimeZone, TimeZoneDatabase};
use serde::{Deserialize, Serialize};

use crate::evaluate::Subject;
use crate::model::{RuleId, Timestamp};
use crate::scope::Weekday;

pub use blocklist::{
    BlocklistEntryRef, BlocklistExemption, BlocklistExemptionError, BlocklistScreened,
    ExemptionScope, IdentityNarrowing, MAX_EXEMPTION_SECS, Relaxation, RelaxationKind,
    RelaxationOutcome, ScreenedDecision, SuppressedRelaxation, TwoPersonApproval, Unscreened,
};
pub use register::{
    ExceptionKind, ExceptionRecord, ExceptionRegister, ExceptionStatus, ImportReport,
    ImportRowResult, MAX_REVIEW_HORIZON_SECS, RegisterError, RegisteredRelaxation,
    ReminderThreshold, RiskLevel,
};
pub use windows::{
    ActiveWindowInstance, AuthorisedChange, ChangeEvent, ConditionTrigger,
    DEFAULT_ARM_HORIZON_SECS, DEFAULT_DWELL_THRESHOLD_SECS, DEFAULT_RRULE_HORIZON_DAYS,
    DEFAULT_WINDOW_DURATION_MINUTES, DwellTimeConfig, EffectiveWindows, LearningTarget,
    MAX_ARM_HORIZON_SECS, MAX_TAMPER_OFF_DURATION_MINUTES, MAX_WINDOW_DURATION_MINUTES,
    MIN_WINDOW_DURATION_MINUTES, MaintenanceWindow, RecurringHygieneFinding, RruleFreq,
    RruleSchedule, StartCondition, TicketRequirement, WindowDwellAlert, WindowError, WindowKind,
    WindowOccurrence, WindowSchedule, WindowStatus, check_dwell_time, check_recurring_hygiene,
    reconcile_change,
};

/// Maximum duration of a [`PolicySuspension`]: 8 hours (#124).
pub const MAX_POLICY_SUSPENSION_SECS: u64 = 8 * 3600;

/// Maximum duration of a [`ModuleKillSwitch`]: 24 hours (#124).
pub const MAX_KILL_SWITCH_SECS: i64 = 24 * 3600;

/// Target scope for an exclusion or troubleshooting kill-switch (#124).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaxationScope {
    /// Device hostnames or endpoint IDs (`empty` = any endpoint when other lists are empty).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Device group IDs/SIDs.
    #[serde(default)]
    pub device_groups: Vec<String>,
    /// User SIDs.
    #[serde(default)]
    pub users: Vec<String>,
}

impl RelaxationScope {
    /// Returns `true` if `subject` falls inside this scope (or scope is unrestricted).
    #[must_use]
    pub fn matches(&self, subject: &Subject<'_>) -> bool {
        if self.endpoints.is_empty() && self.device_groups.is_empty() && self.users.is_empty() {
            return true;
        }
        let ep = !self.endpoints.is_empty()
            && subject
                .context
                .device
                .hostname
                .as_deref()
                .is_some_and(|h| self.endpoints.iter().any(|e| e.eq_ignore_ascii_case(h)));
        let grp = !self.device_groups.is_empty()
            && subject.context.device.groups.as_deref().is_some_and(|gs| {
                gs.iter().any(|g| {
                    self.device_groups
                        .iter()
                        .any(|want| want.eq_ignore_ascii_case(g))
                })
            });
        let usr = !self.users.is_empty()
            && subject
                .context
                .user
                .sid
                .as_deref()
                .is_some_and(|sid| self.users.iter().any(|u| u.eq_ignore_ascii_case(sid)));
        ep || grp || usr
    }
}

/// Validation errors for `#124` exclusion objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExclusionError {
    /// Identifier is empty.
    EmptyId,
    /// Process exclusion has an empty matcher or no exclusion types.
    InvalidProcessExclusion(&'static str),
    /// Name-only process exclusions are disallowed in strict mode (#124).
    NameOnlyForbiddenInStrictMode,
    /// Path exclusion has an empty pattern or no flags.
    InvalidPathExclusion(&'static str),
    /// User-writable path exclusion or `detach_volume` flag requires explicit
    /// critical risk acknowledgement and an `exception.critical` approver (#124).
    CriticalApprovalRequired,
    /// Weekly schedule slot or time zone is invalid.
    InvalidSchedule(String),
    /// Policy suspension principals, duration (>8h), or excluded modules are invalid.
    InvalidPolicySuspension(&'static str),
    /// Kill-switch targets a protected module that can never be disabled (#124).
    ForbiddenKillSwitchModule(String),
    /// Kill-switch duration exceeds 24 hours or ends before it starts (#124).
    InvalidKillSwitchDuration,
    /// Kill-switch requires an approver with `exception.critical` permission.
    KillSwitchApproverRequired,
}

impl fmt::Display for ExclusionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyId => f.write_str("exclusion ID must not be empty"),
            Self::InvalidProcessExclusion(msg) => write!(f, "invalid process exclusion: {msg}"),
            Self::NameOnlyForbiddenInStrictMode => {
                f.write_str("name-only process exclusions are disabled in strict mode (#124)")
            }
            Self::InvalidPathExclusion(msg) => write!(f, "invalid path exclusion: {msg}"),
            Self::CriticalApprovalRequired => f.write_str(
                "user-writable path exclusion or detach_volume requires critical risk acknowledgement and exception.critical approval (#124)",
            ),
            Self::InvalidSchedule(msg) => write!(f, "invalid timed-allow schedule: {msg}"),
            Self::InvalidPolicySuspension(msg) => write!(f, "invalid policy suspension: {msg}"),
            Self::ForbiddenKillSwitchModule(m) => {
                write!(f, "module '{m}' cannot be disabled by a kill-switch (#124)")
            }
            Self::InvalidKillSwitchDuration => {
                f.write_str("module kill-switch duration must be between 1s and 24h (#124)")
            }
            Self::KillSwitchApproverRequired => {
                f.write_str("module kill-switch requires an exception.critical approver (#124)")
            }
        }
    }
}

impl std::error::Error for ExclusionError {}

/// How a [`ProcessExclusion`] identifies its process (#124).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessMatcher {
    /// Recommended: full path plus trusted signer publisher.
    PathAndSigner {
        /// Full path or wildcard pattern.
        path: String,
        /// Signer publisher name.
        publisher: String,
    },
    /// Full image path pattern without signer anchor.
    PathOnly(String),
    /// Bare executable file name (high risk; forbidden in strict mode).
    NameOnly(String),
}

impl ProcessMatcher {
    /// Returns `true` if `subject` matches this process identity.
    #[must_use]
    pub fn matches(&self, subject: &Subject<'_>) -> bool {
        let path = subject
            .facts
            .path
            .as_ref()
            .map(|p| p.path.as_str())
            .or(subject.context.process.parent.path.as_deref());
        let name = subject
            .facts
            .path
            .as_ref()
            .and_then(|p| p.path.file_name())
            .or(subject.context.process.parent.file_name.as_deref());
        match self {
            Self::PathAndSigner {
                path: pat,
                publisher,
            } => {
                if let Some(target_path) = subject.facts.path.as_ref() {
                    windows::wildcard_fold_match(pat, target_path.path.as_str())
                        && subject.facts.signers.as_deref().is_some_and(|signers| {
                            signers.iter().any(|s| {
                                s.status.is_trusted()
                                    && s.publisher.as_deref().is_some_and(|pub_name| {
                                        pub_name.eq_ignore_ascii_case(publisher)
                                    })
                            })
                        })
                } else {
                    subject
                        .context
                        .process
                        .parent
                        .path
                        .as_deref()
                        .is_some_and(|p| windows::wildcard_fold_match(pat, p))
                        && subject
                            .context
                            .process
                            .parent
                            .publisher
                            .as_deref()
                            .is_some_and(|p| p.eq_ignore_ascii_case(publisher))
                }
            }
            Self::PathOnly(pat) => path.is_some_and(|p| windows::wildcard_fold_match(pat, p)),
            Self::NameOnly(want) => name.is_some_and(|n| {
                palisade_core::upcase::fold(n) == palisade_core::upcase::fold(want)
            }),
        }
    }
}

/// Capabilities exempted by a [`ProcessExclusion`] (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessExclusionType {
    /// Children of the excluded process bypass evaluation (except blocklists).
    ExecuteChildren,
    /// Writes are not tagged and not evaluated by change control.
    InstallTagging,
    /// Script control skipped for this process.
    ScriptControl,
    /// DLL control skipped for this process.
    DllControl,
    /// Containment skipped for this process.
    Containment,
    /// Non-block telemetry events suppressed (suppressing `blocked` events is forbidden).
    Telemetry,
}

/// Process exclusion (#124).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessExclusion {
    /// Unique exclusion identifier.
    pub id: String,
    /// Process matcher (`PathAndSigner` recommended; `NameOnly` rejected in strict mode).
    pub process: ProcessMatcher,
    /// Optional target file path qualifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Non-empty set of excluded capabilities.
    pub types: BTreeSet<ProcessExclusionType>,
    /// Target scope.
    #[serde(default)]
    pub scope: RelaxationScope,
    /// Optional expiry timestamp (`None` = governed by register).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl ProcessExclusion {
    /// Validates this process exclusion under `strict_mode`.
    ///
    /// Returns a list of non-fatal warnings (e.g. name-only matching when
    /// `strict_mode == false`).
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] if the exclusion is malformed or uses
    /// `NameOnly` in strict mode.
    pub fn validate(&self, strict_mode: bool) -> Result<Vec<&'static str>, ExclusionError> {
        if self.id.trim().is_empty() {
            return Err(ExclusionError::EmptyId);
        }
        if self.types.is_empty() {
            return Err(ExclusionError::InvalidProcessExclusion(
                "at least one exclusion type is required",
            ));
        }
        let mut warnings = Vec::new();
        match &self.process {
            ProcessMatcher::PathAndSigner { path, publisher } => {
                if path.trim().is_empty() || publisher.trim().is_empty() {
                    return Err(ExclusionError::InvalidProcessExclusion(
                        "path and publisher must be non-empty",
                    ));
                }
            }
            ProcessMatcher::PathOnly(path) => {
                if path.trim().is_empty() {
                    return Err(ExclusionError::InvalidProcessExclusion(
                        "path must be non-empty",
                    ));
                }
                warnings.push("path_only_process_exclusion_without_signer");
            }
            ProcessMatcher::NameOnly(name) => {
                if name.trim().is_empty() {
                    return Err(ExclusionError::InvalidProcessExclusion(
                        "process name must be non-empty",
                    ));
                }
                if strict_mode {
                    return Err(ExclusionError::NameOnlyForbiddenInStrictMode);
                }
                warnings.push("name_only_process_exclusion_high_risk");
            }
        }
        Ok(warnings)
    }

    /// Per `#124`, suppressing `blocked` events is never permitted even when
    /// `ProcessExclusionType::Telemetry` is set.
    #[must_use]
    pub const fn suppresses_blocked_events(&self) -> bool {
        false
    }
}

impl Relaxation for ProcessExclusion {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::ProcessExclusion
    }

    fn relaxation_id(&self) -> &str {
        &self.id
    }

    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool {
        if self.validate(false).is_err() {
            return false;
        }
        if self.expires_at.is_some_and(|exp| now.0 >= exp.0) {
            return false;
        }
        if !self.scope.matches(subject) || !self.process.matches(subject) {
            return false;
        }
        if let Some(fp) = &self.file_path {
            let Some(actual) = subject.facts.path.as_ref().map(|p| p.path.as_str()) else {
                return false;
            };
            if !windows::wildcard_fold_match(fp, actual) {
                return false;
            }
        }
        true
    }
}

impl RegisteredRelaxation for ProcessExclusion {
    fn exception_kind(&self) -> ExceptionKind {
        ExceptionKind::ProcessExclusion
    }

    fn risk_rating(&self) -> RiskLevel {
        match &self.process {
            ProcessMatcher::NameOnly(_) => RiskLevel::High,
            _ if self.types.contains(&ProcessExclusionType::ExecuteChildren)
                || self.types.contains(&ProcessExclusionType::ScriptControl)
                || self.types.contains(&ProcessExclusionType::DllControl) =>
            {
                RiskLevel::High
            }
            _ if self.types.contains(&ProcessExclusionType::InstallTagging)
                || self.types.contains(&ProcessExclusionType::Containment) =>
            {
                RiskLevel::Medium
            }
            _ => RiskLevel::Low,
        }
    }
}

/// Risk-rated flags for a [`PathExclusion`] (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathExclusionFlag {
    /// Skip execution evaluation (except mandatory blocklists) — **high** risk.
    SkipExecuteEvaluation,
    /// Skip script control — **high** risk.
    SkipScriptControl,
    /// Skip DLL control — **high** risk.
    SkipDllControl,
    /// Skip origin tagging — **medium** risk.
    SkipOriginTagging,
    /// Skip change control — **medium** risk.
    SkipChangeControl,
    /// Skip non-block telemetry — **low** risk.
    SkipTelemetry,
    /// Detach minifilter from volume — **critical** risk.
    DetachVolume,
}

impl PathExclusionFlag {
    /// Fixed risk rating for this flag (#124).
    #[must_use]
    pub const fn risk_rating(self) -> RiskLevel {
        match self {
            Self::SkipTelemetry => RiskLevel::Low,
            Self::SkipOriginTagging | Self::SkipChangeControl => RiskLevel::Medium,
            Self::SkipExecuteEvaluation | Self::SkipScriptControl | Self::SkipDllControl => {
                RiskLevel::High
            }
            Self::DetachVolume => RiskLevel::Critical,
        }
    }
}

/// Path exclusion with explicit risk flags and `user_writable` ACL gate (#124).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathExclusion {
    /// Unique exclusion identifier.
    pub id: String,
    /// Path pattern (supports `*` and `?` wildcards, NTFS case-folded).
    pub path: String,
    /// Non-empty set of risk-rated exclusion flags.
    pub flags: BTreeSet<PathExclusionFlag>,
    /// Whether the `#116` ACL scanner found this path user-writable by non-admins.
    #[serde(default)]
    pub user_writable: bool,
    /// Explicit acknowledgement of critical risk (required for `user_writable` or `detach_volume`).
    #[serde(default)]
    pub critical_risk_acknowledged: bool,
    /// Approver carrying `exception.critical` permission (required for `user_writable` or `detach_volume`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_approver: Option<String>,
    /// Target scope.
    #[serde(default)]
    pub scope: RelaxationScope,
    /// Optional expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl PathExclusion {
    /// Effective risk rating: [`RiskLevel::Critical`] if `user_writable` or
    /// `detach_volume`, otherwise the highest risk among configured `flags`.
    #[must_use]
    pub fn effective_risk(&self) -> RiskLevel {
        if self.user_writable {
            return RiskLevel::Critical;
        }
        self.flags
            .iter()
            .map(|f| f.risk_rating())
            .max()
            .unwrap_or(RiskLevel::Low)
    }

    fn has_critical_approval(&self) -> bool {
        self.critical_risk_acknowledged
            && self
                .critical_approver
                .as_deref()
                .is_some_and(|a| !a.trim().is_empty())
    }

    /// Validates this path exclusion, enforcing the `#124` `user_writable` ACL
    /// rejection gate unless critical risk is acknowledged and signed off by an
    /// `exception.critical` approver.
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] on any violation.
    pub fn validate(&self) -> Result<(), ExclusionError> {
        if self.id.trim().is_empty() {
            return Err(ExclusionError::EmptyId);
        }
        if self.path.trim().is_empty() {
            return Err(ExclusionError::InvalidPathExclusion(
                "path pattern must not be empty",
            ));
        }
        if self.flags.is_empty() {
            return Err(ExclusionError::InvalidPathExclusion(
                "at least one path exclusion flag is required",
            ));
        }
        let needs_critical =
            self.user_writable || self.flags.contains(&PathExclusionFlag::DetachVolume);
        if needs_critical && !self.has_critical_approval() {
            return Err(ExclusionError::CriticalApprovalRequired);
        }
        Ok(())
    }
}

impl Relaxation for PathExclusion {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::PathExclusion
    }

    fn relaxation_id(&self) -> &str {
        &self.id
    }

    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool {
        if self.validate().is_err() {
            return false;
        }
        if self.expires_at.is_some_and(|exp| now.0 >= exp.0) {
            return false;
        }
        if !self.scope.matches(subject) {
            return false;
        }
        let Some(path_fact) = subject.facts.path.as_ref() else {
            return false;
        };
        if path_fact.user_writable == Some(true) && !self.has_critical_approval() {
            return false;
        }
        windows::wildcard_fold_match(&self.path, path_fact.path.as_str())
    }
}

impl RegisteredRelaxation for PathExclusion {
    fn exception_kind(&self) -> ExceptionKind {
        ExceptionKind::PathExclusion
    }

    fn risk_rating(&self) -> RiskLevel {
        self.effective_risk()
    }
}

/// One weekday + minute-of-day range inside a [`TimedAllow`] weekly grid (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WeeklySlot {
    /// Day of the week.
    pub weekday: Weekday,
    /// Inclusive start minute since midnight (`0..1440`).
    pub start_minute: u16,
    /// Exclusive end minute since midnight (`1..=1440`, must be `> start_minute`).
    pub end_minute: u16,
}

impl WeeklySlot {
    /// Validates minute bounds (`start_minute < end_minute <= 1440`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.start_minute < self.end_minute && self.end_minute <= 1440
    }
}

/// Time-boxed allow item with a weekly schedule grid evaluated via `jiff` (#124).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedAllow {
    /// Unique timed-allow identifier.
    pub id: String,
    /// Underlying allow rule ID governed by this schedule.
    pub allow_rule_id: RuleId,
    /// Weekly access-time grid (weekday + `[start_minute, end_minute)`).
    pub active_schedule: Vec<WeeklySlot>,
    /// IANA time-zone name (resolved from `jiff`'s bundled database) or `"UTC"`.
    pub timezone: String,
    /// Optional start of overall validity (`now >= valid_from`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<Timestamp>,
    /// Optional end of overall validity (`now < valid_until`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Timestamp>,
    /// Target scope.
    #[serde(default)]
    pub scope: RelaxationScope,
}

impl TimedAllow {
    /// Validates schedule slots, validity bounds, and IANA time-zone name.
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] if any slot, bound, or time zone is invalid.
    pub fn validate(&self) -> Result<TimeZone, ExclusionError> {
        if self.id.trim().is_empty() {
            return Err(ExclusionError::EmptyId);
        }
        if self.active_schedule.is_empty() || !self.active_schedule.iter().all(|s| s.is_valid()) {
            return Err(ExclusionError::InvalidSchedule(
                "active_schedule must contain valid slots with start_minute < end_minute <= 1440"
                    .to_owned(),
            ));
        }
        if let (Some(from), Some(until)) = (self.valid_from, self.valid_until)
            && until.0 <= from.0
        {
            return Err(ExclusionError::InvalidSchedule(
                "valid_until must be after valid_from".to_owned(),
            ));
        }
        if self.timezone.eq_ignore_ascii_case("utc") {
            Ok(TimeZone::UTC)
        } else {
            TimeZoneDatabase::bundled()
                .get(&self.timezone)
                .map_err(|_| {
                    ExclusionError::InvalidSchedule(format!("unknown timezone '{}'", self.timezone))
                })
        }
    }

    /// Evaluates whether this timed allow is active at trusted instant `now`
    /// using `jiff`'s bundled IANA time-zone database (DST-safe, no host I/O).
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError::InvalidSchedule`] if the schedule or instant is invalid.
    pub fn is_active_at(&self, now: Timestamp) -> Result<bool, ExclusionError> {
        let tz = self.validate()?;
        if self.valid_from.is_some_and(|from| now.0 < from.0) {
            return Ok(false);
        }
        if self.valid_until.is_some_and(|until| now.0 >= until.0) {
            return Ok(false);
        }
        let jts = jiff::Timestamp::from_second(now.0)
            .map_err(|_| ExclusionError::InvalidSchedule("timestamp out of range".to_owned()))?;
        let local = tz.to_datetime(jts);
        let wd = Weekday::of(local.date());
        let minute = u16::try_from(local.hour())
            .unwrap_or(0)
            .saturating_mul(60)
            .saturating_add(u16::try_from(local.minute()).unwrap_or(0));
        Ok(self.active_schedule.iter().any(|slot| {
            slot.weekday == wd && minute >= slot.start_minute && minute < slot.end_minute
        }))
    }
}

impl Relaxation for TimedAllow {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::TimedAllow
    }

    fn relaxation_id(&self) -> &str {
        &self.id
    }

    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool {
        self.scope.matches(subject) && self.is_active_at(now).unwrap_or(false)
    }
}

impl RegisteredRelaxation for TimedAllow {
    fn exception_kind(&self) -> ExceptionKind {
        ExceptionKind::TimedAllow
    }

    fn risk_rating(&self) -> RiskLevel {
        RiskLevel::Medium
    }
}

/// Core protection modules that can NEVER be suspended by [`PolicySuspension`] (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedModule {
    /// Mandatory blocklists (#125).
    Blocklists,
    /// Agent tamper protection (#18).
    TamperProtection,
    /// Containment threat rules (#14).
    ContainmentThreatRules,
}

impl ProtectedModule {
    /// Every mandatory protected module that must always stay excluded from suspension.
    pub const REQUIRED: &'static [Self] = &[
        Self::Blocklists,
        Self::TamperProtection,
        Self::ContainmentThreatRules,
    ];
}

/// Designated-user policy suspension (#124).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySuspension {
    /// Unique policy-suspension identifier.
    pub id: String,
    /// Users or group SIDs permitted to invoke suspension.
    pub principals: Vec<String>,
    /// Maximum session duration in seconds (`1..=8h`).
    pub max_duration_secs: u64,
    /// Whether re-authentication is required at invocation.
    pub requires_reauth: bool,
    /// Modules strictly excluded from suspension (must always include [`ProtectedModule::REQUIRED`]).
    pub excluded_modules: BTreeSet<ProtectedModule>,
    /// Optional active session end time when currently invoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_until: Option<Timestamp>,
}

impl PolicySuspension {
    /// Constructs a new policy suspension pre-populated with all required
    /// protected modules excluded.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        principals: Vec<String>,
        max_duration_secs: u64,
        requires_reauth: bool,
    ) -> Self {
        Self {
            id: id.into(),
            principals,
            max_duration_secs,
            requires_reauth,
            excluded_modules: ProtectedModule::REQUIRED.iter().copied().collect(),
            active_until: None,
        }
    }

    /// Validates duration (`<= 8 h`), principals, and mandatory excluded modules (#124).
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] on any violation.
    pub fn validate(&self) -> Result<(), ExclusionError> {
        if self.id.trim().is_empty() {
            return Err(ExclusionError::EmptyId);
        }
        if self.principals.is_empty() || self.principals.iter().all(|p| p.trim().is_empty()) {
            return Err(ExclusionError::InvalidPolicySuspension(
                "at least one principal is required",
            ));
        }
        if self.max_duration_secs == 0 || self.max_duration_secs > MAX_POLICY_SUSPENSION_SECS {
            return Err(ExclusionError::InvalidPolicySuspension(
                "max_duration_secs must be between 1s and 8h (28800s)",
            ));
        }
        for req in ProtectedModule::REQUIRED {
            if !self.excluded_modules.contains(req) {
                return Err(ExclusionError::InvalidPolicySuspension(
                    "blocklists, tamper_protection, and containment_threat_rules must always be excluded",
                ));
            }
        }
        Ok(())
    }
}

impl Relaxation for PolicySuspension {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::PolicySuspension
    }

    fn relaxation_id(&self) -> &str {
        &self.id
    }

    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let Some(until) = self.active_until else {
            return false;
        };
        if now.0 >= until.0 {
            return false;
        }
        let user_match = subject
            .context
            .user
            .sid
            .as_deref()
            .is_some_and(|sid| self.principals.iter().any(|p| p.eq_ignore_ascii_case(sid)));
        let group_match = subject.context.user.groups.as_deref().is_some_and(|gs| {
            gs.iter()
                .any(|g| self.principals.iter().any(|p| p.eq_ignore_ascii_case(g)))
        });
        user_match || group_match
    }
}

impl RegisteredRelaxation for PolicySuspension {
    fn exception_kind(&self) -> ExceptionKind {
        ExceptionKind::PolicySuspension
    }

    fn risk_rating(&self) -> RiskLevel {
        RiskLevel::High
    }
}

/// Modules that a [`ModuleKillSwitch`] may disable during troubleshooting (#124).
///
/// Blocklists, tamper protection, and decision telemetry are intentionally
/// absent from this enum and rejected by [`KillSwitchModule::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchModule {
    /// Script control module.
    ScriptControl,
    /// DLL control module.
    DllControl,
    /// AMSI inspection integration.
    Amsi,
    /// Owner-based trust heuristic.
    OwnerTrust,
    /// Agentic AI policy module.
    AgenticPolicy,
    /// Application containment module.
    Containment,
    /// End-user tray notifications.
    Notifications,
}

impl KillSwitchModule {
    /// Parses a module name, explicitly rejecting protected core modules
    /// (`blocklists`, `tamper_protection`, `telemetry`, `decision_telemetry`).
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError::ForbiddenKillSwitchModule`] for protected or unknown modules.
    pub fn parse(name: &str) -> Result<Self, ExclusionError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "script_control" => Ok(Self::ScriptControl),
            "dll_control" => Ok(Self::DllControl),
            "amsi" => Ok(Self::Amsi),
            "owner_trust" => Ok(Self::OwnerTrust),
            "agentic_policy" => Ok(Self::AgenticPolicy),
            "containment" => Ok(Self::Containment),
            "notifications" => Ok(Self::Notifications),
            other => Err(ExclusionError::ForbiddenKillSwitchModule(other.to_owned())),
        }
    }

    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScriptControl => "script_control",
            Self::DllControl => "dll_control",
            Self::Amsi => "amsi",
            Self::OwnerTrust => "owner_trust",
            Self::AgenticPolicy => "agentic_policy",
            Self::Containment => "containment",
            Self::Notifications => "notifications",
        }
    }
}

/// Per-scope troubleshooting kill-switch capped at 24 hours (#124).
///
/// Strictly cannot disable blocklists, tamper protection, or decision telemetry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleKillSwitch {
    /// Unique kill-switch identifier.
    pub id: String,
    /// Allowed troubleshooting target module.
    pub module: KillSwitchModule,
    /// Scope where the module is temporarily disabled.
    #[serde(default)]
    pub scope: RelaxationScope,
    /// Activation start timestamp.
    pub started_at: Timestamp,
    /// Hard auto-expiry timestamp (`<= started_at + 24 hours`).
    pub expires_at: Timestamp,
    /// Approver carrying `exception.critical` permission.
    pub critical_approver: String,
}

impl ModuleKillSwitch {
    /// Validates the 24-hour cap and `exception.critical` approver requirement (#124).
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] on any violation.
    pub fn validate(&self) -> Result<(), ExclusionError> {
        if self.id.trim().is_empty() {
            return Err(ExclusionError::EmptyId);
        }
        if self.critical_approver.trim().is_empty() {
            return Err(ExclusionError::KillSwitchApproverRequired);
        }
        let span = self
            .expires_at
            .0
            .checked_sub(self.started_at.0)
            .ok_or(ExclusionError::InvalidKillSwitchDuration)?;
        if span <= 0 || span > MAX_KILL_SWITCH_SECS {
            return Err(ExclusionError::InvalidKillSwitchDuration);
        }
        Ok(())
    }

    /// Returns `true` if this kill-switch is valid and active at `now`.
    #[must_use]
    pub fn is_active_at(&self, now: Timestamp) -> bool {
        self.validate().is_ok() && now.0 >= self.started_at.0 && now.0 < self.expires_at.0
    }
}

impl Relaxation for ModuleKillSwitch {
    fn relaxation_kind(&self) -> RelaxationKind {
        RelaxationKind::ModuleKillSwitch
    }

    fn relaxation_id(&self) -> &str {
        &self.id
    }

    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool {
        self.is_active_at(now) && self.scope.matches(subject)
    }

    fn relaxation_detail(&self) -> Option<String> {
        Some(self.module.as_str().to_owned())
    }
}

impl RegisteredRelaxation for ModuleKillSwitch {
    fn exception_kind(&self) -> ExceptionKind {
        ExceptionKind::ModuleKillSwitch
    }

    fn risk_rating(&self) -> RiskLevel {
        RiskLevel::Critical
    }
}

#[cfg(test)]
mod tests;
