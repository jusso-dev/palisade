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
                let path_ok = path.is_some_and(|p| windows::wildcard_fold_match(pat, p));
                let signer_ok = subject.facts.signers.as_deref().is_some_and(|signers| {
                    signers.iter().any(|s| {
                        s.status.is_trusted()
                            && s.publisher
                                .as_deref()
                                .is_some_and(|pub_name| pub_name.eq_ignore_ascii_case(publisher))
                    })
                }) || subject
                    .context
                    .process
                    .parent
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(publisher));
                path_ok && signer_ok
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
        if needs_critical {
            let has_approver = self
                .critical_approver
                .as_deref()
                .is_some_and(|a| !a.trim().is_empty());
            if !self.critical_risk_acknowledged || !has_approver {
                return Err(ExclusionError::CriticalApprovalRequired);
            }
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
        subject
            .facts
            .path
            .as_ref()
            .is_some_and(|p| windows::wildcard_fold_match(&self.path, p.path.as_str()))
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
        if self.active_until.is_some_and(|until| now.0 >= until.0) {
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
mod tests {
    use super::*;
    use crate::model::{RuleId, RuleSetId};

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse(iso).unwrap()
    }

    fn sample_record(
        id: &str,
        created: Timestamp,
        review: Timestamp,
        expires: Timestamp,
    ) -> ExceptionRecord {
        ExceptionRecord {
            id: id.to_owned(),
            kind: ExceptionKind::PathExclusion,
            object_ref: format!("obj-{id}"),
            scope_summary: "group:eng (12 endpoints)".to_owned(),
            affects_servers: false,
            justification: "Build toolchain compatibility".to_owned(),
            compensating_controls: vec!["EDR active".to_owned()],
            risk_before: RiskLevel::High,
            risk_after: RiskLevel::Medium,
            caveats: Some("Workstations only".to_owned()),
            owner: "alice@example.org".to_owned(),
            approved_by: vec!["sec-lead@example.org".to_owned()],
            approved_at: Some(created),
            created_at: created,
            expires_at: expires,
            next_review_at: review,
            ticket_ref: Some("CHG-1001".to_owned()),
            status: ExceptionStatus::Active,
            last_used_at: Some(created),
            lightweight: false,
        }
    }

    #[test]
    fn path_exclusion_user_writable_acl_gate_and_risk_ratings() {
        assert_eq!(
            PathExclusionFlag::SkipTelemetry.risk_rating(),
            RiskLevel::Low
        );
        assert_eq!(
            PathExclusionFlag::SkipOriginTagging.risk_rating(),
            RiskLevel::Medium
        );
        assert_eq!(
            PathExclusionFlag::SkipExecuteEvaluation.risk_rating(),
            RiskLevel::High
        );
        assert_eq!(
            PathExclusionFlag::DetachVolume.risk_rating(),
            RiskLevel::Critical
        );

        let mut excl = PathExclusion {
            id: "path-1".to_owned(),
            path: r"%USERPROFILE%\Tools\*".to_owned(),
            flags: [PathExclusionFlag::SkipExecuteEvaluation]
                .into_iter()
                .collect(),
            user_writable: true,
            critical_risk_acknowledged: false,
            critical_approver: None,
            scope: RelaxationScope::default(),
            expires_at: None,
        };
        assert_eq!(excl.effective_risk(), RiskLevel::Critical);
        assert_eq!(
            excl.validate(),
            Err(ExclusionError::CriticalApprovalRequired)
        );

        // Acknowledged without approver still rejected.
        excl.critical_risk_acknowledged = true;
        assert_eq!(
            excl.validate(),
            Err(ExclusionError::CriticalApprovalRequired)
        );

        // With exception.critical approver it succeeds.
        excl.critical_approver = Some("ciso@example.org".to_owned());
        assert!(excl.validate().is_ok());
    }

    #[test]
    fn process_exclusion_strict_mode_and_no_blocked_telemetry_suppression() {
        let excl = ProcessExclusion {
            id: "proc-1".to_owned(),
            process: ProcessMatcher::NameOnly("builder.exe".to_owned()),
            file_path: None,
            types: [
                ProcessExclusionType::ExecuteChildren,
                ProcessExclusionType::Telemetry,
            ]
            .into_iter()
            .collect(),
            scope: RelaxationScope::default(),
            expires_at: None,
        };
        assert_eq!(
            excl.validate(true),
            Err(ExclusionError::NameOnlyForbiddenInStrictMode)
        );
        let warnings = excl.validate(false).unwrap();
        assert!(warnings.contains(&"name_only_process_exclusion_high_risk"));
        assert!(!excl.suppresses_blocked_events());
    }

    #[test]
    fn timed_allow_weekly_grid_dst_safe_via_jiff() {
        let allow = TimedAllow {
            id: "ta-1".to_owned(),
            allow_rule_id: "01936b2e-0001-7b3d-9f21-0a1b2c3d4e61"
                .parse::<RuleId>()
                .unwrap(),
            active_schedule: vec![WeeklySlot {
                weekday: Weekday::Mon,
                start_minute: 9 * 60,
                end_minute: 17 * 60,
            }],
            timezone: "America/New_York".to_owned(),
            valid_from: Some(ts("2026-01-01T00:00:00Z")),
            valid_until: Some(ts("2026-12-31T23:59:59Z")),
            scope: RelaxationScope::default(),
        };
        // Monday 2026-03-09 (day after US spring-forward DST, EDT = UTC-4):
        // 09:00 EDT = 13:00 UTC -> active; 08:59 EDT = 12:59 UTC -> inactive.
        assert!(!allow.is_active_at(ts("2026-03-09T12:59:00Z")).unwrap());
        assert!(allow.is_active_at(ts("2026-03-09T13:00:00Z")).unwrap());
        assert!(allow.is_active_at(ts("2026-03-09T20:59:00Z")).unwrap());
        assert!(!allow.is_active_at(ts("2026-03-09T21:00:00Z")).unwrap());
        // Outside valid_until.
        assert!(!allow.is_active_at(ts("2027-01-04T15:00:00Z")).unwrap());
    }

    #[test]
    fn module_kill_switch_caps_at_24h_and_forbids_core_modules() {
        for forbidden in [
            "blocklists",
            "tamper_protection",
            "telemetry",
            "decision_telemetry",
        ] {
            assert!(matches!(
                KillSwitchModule::parse(forbidden),
                Err(ExclusionError::ForbiddenKillSwitchModule(_))
            ));
        }
        assert_eq!(
            KillSwitchModule::parse("script_control").unwrap(),
            KillSwitchModule::ScriptControl
        );

        let t0 = ts("2026-06-01T00:00:00Z");
        let too_long = ModuleKillSwitch {
            id: "ks-1".to_owned(),
            module: KillSwitchModule::Amsi,
            scope: RelaxationScope::default(),
            started_at: t0,
            expires_at: Timestamp(t0.0 + MAX_KILL_SWITCH_SECS + 1),
            critical_approver: "sec-admin@example.org".to_owned(),
        };
        assert_eq!(
            too_long.validate(),
            Err(ExclusionError::InvalidKillSwitchDuration)
        );

        let valid = ModuleKillSwitch {
            expires_at: Timestamp(t0.0 + MAX_KILL_SWITCH_SECS),
            ..too_long
        };
        assert!(valid.validate().is_ok());
        assert!(valid.is_active_at(Timestamp(t0.0 + 3600)));
        assert!(!valid.is_active_at(Timestamp(t0.0 + MAX_KILL_SWITCH_SECS)));
    }

    #[test]
    fn policy_suspension_enforces_8h_cap_and_protected_modules() {
        let mut s = PolicySuspension::new(
            "susp-1",
            vec!["S-1-5-21-1-2-3-500".to_owned()],
            MAX_POLICY_SUSPENSION_SECS,
            true,
        );
        assert!(s.validate().is_ok());

        s.max_duration_secs = MAX_POLICY_SUSPENSION_SECS + 1;
        assert!(matches!(
            s.validate(),
            Err(ExclusionError::InvalidPolicySuspension(_))
        ));

        s.max_duration_secs = 3600;
        s.excluded_modules.remove(&ProtectedModule::Blocklists);
        assert!(matches!(
            s.validate(),
            Err(ExclusionError::InvalidPolicySuspension(_))
        ));
    }

    #[test]
    fn exception_register_365d_validation_auto_expiry_and_csv_json_roundtrip() {
        let t0 = ts("2026-01-01T00:00:00Z");
        // 400 days ahead -> rejected (#124 acceptance criterion).
        let bad = sample_record(
            "exc-400",
            t0,
            t0.plus_days(400).unwrap(),
            t0.plus_days(300).unwrap(),
        );
        assert_eq!(bad.validate(), Err(RegisterError::ReviewDateExceeds365Days));

        let mut reg = ExceptionRegister::new();
        let mut r1 = sample_record(
            "exc-1",
            t0,
            t0.plus_days(180).unwrap(),
            t0.plus_days(365).unwrap(),
        );
        r1.affects_servers = true;
        r1.justification = "Allow ERP, \"quoted\" tool".to_owned();
        let mut r2 = sample_record(
            "exc-2",
            t0,
            t0.plus_days(10).unwrap(),
            t0.plus_days(20).unwrap(),
        );
        r2.compensating_controls.clear();

        reg.insert(r1).unwrap();
        reg.insert(r2).unwrap();

        // Active at day 5, both active; at day 25, exc-2 auto-expired.
        assert_eq!(reg.active_at(t0.plus_days(5).unwrap()).len(), 2);
        let active_25 = reg.active_at(t0.plus_days(25).unwrap());
        assert_eq!(active_25.len(), 1);
        assert_eq!(active_25[0].id, "exc-1");

        // Review due within 15 days at day 0 -> exc-2.
        let due = reg.review_due(t0, 15);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, "exc-2");
        assert_eq!(
            reg.get("exc-2")
                .unwrap()
                .reminder_bucket(t0.plus_days(9).unwrap()),
            Some(ReminderThreshold::OneDay)
        );
        assert_eq!(reg.without_compensating_controls().len(), 1);
        assert_eq!(reg.affecting_servers().len(), 1);

        // JSON round-trip.
        let json = reg.export_json().unwrap();
        let mut reg_json = ExceptionRegister::new();
        let jrep = reg_json.import_json(&json).unwrap();
        assert_eq!((jrep.accepted, jrep.rejected), (2, 0));
        assert_eq!(reg_json, reg);

        // CSV round-trip including commas & quotes.
        let csv = reg.export_csv();
        let mut reg_csv = ExceptionRegister::new();
        let crep = reg_csv.import_csv(&csv);
        assert_eq!((crep.accepted, crep.rejected), (2, 0));
        assert_eq!(reg_csv, reg);
    }

    #[test]
    fn blocklist_exemption_strict_validation() {
        let t0 = ts("2026-01-01T00:00:00Z");
        let base = BlocklistExemption {
            id: "blx-1".to_owned(),
            entry_ref: BlocklistEntryRef {
                rule_set_id: "01936b2e-8c4a-7002-9f21-000000000001"
                    .parse::<RuleSetId>()
                    .unwrap(),
                rule_id: "01936b2e-8c4a-7003-9f21-000000000001"
                    .parse::<RuleId>()
                    .unwrap(),
            },
            scope: ExemptionScope::Targeted {
                endpoints: vec!["WKSTN-01".to_owned()],
                device_groups: Vec::new(),
                users: Vec::new(),
            },
            identity_narrowing: Some(IdentityNarrowing {
                sha256: Some("a".repeat(64)),
                file_version: None,
                path_prefix: None,
            }),
            register_id: "reg-blx-1".to_owned(),
            justification: "Legacy diagnostics dependency".to_owned(),
            approval: TwoPersonApproval {
                first_approver: "alice".to_owned(),
                second_approver: "bob".to_owned(),
                approved_at: t0,
            },
            created_at: t0,
            expires_at: t0.plus_days(90).unwrap(),
        };
        assert!(base.validate().is_ok());

        // Tenant-wide rejected.
        let mut tw = base.clone();
        tw.scope = ExemptionScope::TenantWide;
        assert_eq!(
            tw.validate(),
            Err(BlocklistExemptionError::TenantWideScopeForbidden)
        );

        // Same approver twice rejected.
        let mut same = base.clone();
        same.approval.second_approver = "ALICE".to_owned();
        assert_eq!(
            same.validate(),
            Err(BlocklistExemptionError::InvalidTwoPersonApproval)
        );

        // > 365 days rejected.
        let mut long = base;
        long.expires_at = t0.plus_days(366).unwrap();
        assert_eq!(
            long.validate(),
            Err(BlocklistExemptionError::ExpiryExceeds365Days)
        );
    }

    #[test]
    fn windows_rrule_dst_expansion_concurrency_dwell_and_change_reconciliation() {
        // US spring-forward DST in America/New_York happens on Sunday 2026-03-08 at 02:00 -> 03:00.
        let rrule = RruleSchedule {
            freq: RruleFreq::Weekly,
            interval: 1,
            by_weekday: vec![Weekday::Sun],
            by_month_day: Vec::new(),
            start_hour: 2,
            start_minute: 30,
            timezone: "America/New_York".to_owned(),
            start_date: "2026-03-01".to_owned(),
            until: None,
        };
        let occs = rrule
            .expand_occurrences(ts("2026-03-01T00:00:00Z"), 30, 60)
            .unwrap();
        // 5 Sundays in March 2026: 1, 8, 15, 22, 29.
        assert_eq!(occs.len(), 5);
        for o in &occs {
            assert_eq!(o.not_after.0 - o.not_before.0, 3600);
        }
        // On 2026-03-01 (EST, UTC-5): 02:30 EST = 07:30 UTC.
        assert_eq!(occs[0].not_before, ts("2026-03-01T07:30:00Z"));
        // On 2026-03-08 (DST gap 02:00..03:00): Compatible maps 02:30 -> 03:30 EDT = 07:30 UTC.
        assert_eq!(occs[1].not_before, ts("2026-03-08T07:30:00Z"));
        // On 2026-03-15 (EDT, UTC-4): 02:30 EDT = 06:30 UTC.
        assert_eq!(occs[2].not_before, ts("2026-03-15T06:30:00Z"));

        // Concurrency merge + user_scope + conditional armed start.
        let t0 = ts("2026-05-01T10:00:00Z");
        let w_mon_a = ActiveWindowInstance {
            window_id: "w-mon-a".to_owned(),
            kind: WindowKind::Monitor,
            not_before: t0,
            not_after: Timestamp(t0.0 + 3600),
            duration_minutes: 60,
            condition: None,
            user_scope: None,
            learning_target: None,
            user_can_end: true,
            ticket_ref: Some("CHG-1".to_owned()),
            status: WindowStatus::Active,
            triggered_at: None,
            ended_at: None,
        };
        let w_mon_b = ActiveWindowInstance {
            window_id: "w-mon-b".to_owned(),
            not_after: Timestamp(t0.0 + 7200),
            ..w_mon_a.clone()
        };
        let mut w_upd = ActiveWindowInstance {
            window_id: "w-upd".to_owned(),
            kind: WindowKind::Update,
            not_before: t0,
            not_after: Timestamp(t0.0 + 3600),
            duration_minutes: 60,
            condition: Some(StartCondition {
                triggers: vec![ConditionTrigger::ProcessPath(
                    r"C:\Setup\vendor_setup.exe".to_owned(),
                )],
                arm_expires_at: Timestamp(t0.0 + 86_400),
            }),
            user_scope: Some(vec!["S-1-5-21-1-2-3-500".to_owned()]),
            learning_target: None,
            user_can_end: false,
            ticket_ref: Some("CHG-200".to_owned()),
            status: WindowStatus::Armed,
            triggered_at: None,
            ended_at: None,
        };

        // Before trigger, w_upd is not active.
        let eff_before = EffectiveWindows::evaluate(
            &[w_mon_a.clone(), w_mon_b.clone(), w_upd.clone()],
            Timestamp(t0.0 + 60),
            Some("S-1-5-21-1-2-3-500"),
        );
        assert!(eff_before.blocklists_enforced);
        assert_eq!(
            eff_before.by_kind.get(&WindowKind::Monitor),
            Some(&Timestamp(t0.0 + 7200))
        );
        assert!(!eff_before.has_kind(WindowKind::Update));

        // Trigger w_upd.
        assert!(w_upd.try_trigger(
            Timestamp(t0.0 + 120),
            Some(r"c:\setup\VENDOR_SETUP.EXE"),
            None,
            None,
        ));
        let windows = [w_mon_a, w_mon_b, w_upd];
        let eff_after =
            EffectiveWindows::evaluate(&windows, Timestamp(t0.0 + 180), Some("S-1-5-21-1-2-3-500"));
        assert!(eff_after.has_kind(WindowKind::Monitor));
        assert!(eff_after.has_kind(WindowKind::Update));
        assert!(eff_after.tags_written_files());

        // Different user is outside w_upd's user_scope.
        let eff_other_user = EffectiveWindows::evaluate(
            &windows,
            Timestamp(t0.0 + 180),
            Some("S-1-5-21-1-2-3-1001"),
        );
        assert!(!eff_other_user.has_kind(WindowKind::Update));

        // Change reconciliation: inside update window with matching ticket -> authorised.
        let ev_ok = ChangeEvent {
            occurred_at: Timestamp(t0.0 + 180),
            path: r"C:\Program Files\Vendor\app.dll".to_owned(),
            user_sid: Some("S-1-5-21-1-2-3-500".to_owned()),
            ticket_ref: Some("CHG-200".to_owned()),
        };
        let rec_ok = reconcile_change(&ev_ok, &windows);
        assert!(rec_ok.authorised_change);
        assert_eq!(rec_ok.window_id.as_deref(), Some("w-upd"));

        // Outside update window -> unauthorised.
        let ev_late = ChangeEvent {
            occurred_at: Timestamp(t0.0 + 10_000),
            ..ev_ok
        };
        let rec_late = reconcile_change(&ev_late, &windows);
        assert!(!rec_late.authorised_change);
        assert_eq!(rec_late.reason, "outside_change_window");

        // Dwell-time alert after 25 hours.
        let alert = check_dwell_time(
            t0,
            Timestamp(t0.0 + 25 * 3600),
            &["w-mon-b".to_owned()],
            &DwellTimeConfig::default(),
        )
        .unwrap();
        assert_eq!(alert.code, "window_dwell_exceeded");
        assert_eq!(alert.elapsed_secs, 25 * 3600);
    }
}
