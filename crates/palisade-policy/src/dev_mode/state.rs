//! Session-scoped, clock-jump resilient developer mode state machine (#163).
//!
//! State lifecycle:
//! `Off -> Requested -> Active -> Expiring -> Off`, plus `Suspended` when
//! device risk rises to `High` or `Critical`.

#![forbid(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Serialize};

use super::model::{
    DeveloperProfile, DeviceContext, EntryMethod, ForbiddenDeviceTag, MAX_CLOCK_JUMP_DRIFT_SECS,
    MAX_TENANT_DURATION_SECS, MIN_SESSION_DURATION_SECS, UserContext,
};

/// Maximum number of times a single developer-mode session may be renewed.
pub const MAX_SESSION_RENEWALS: u32 = 3;

/// Maximum cumulative duration (in seconds) a single developer-mode session
/// may stay active across initial activation and all renewals (24 hours).
pub const MAX_CUMULATIVE_SESSION_DURATION_SECS: u64 = MAX_TENANT_DURATION_SECS;

/// Paired wall-clock and monotonic time sample supplied by the caller.
///
/// Using both bounds prevents wall-clock rollback or forward jumps from
/// extending a developer-mode session beyond its authorised lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSample {
    /// Wall-clock UTC timestamp in whole seconds since Unix epoch.
    pub utc_secs: i64,
    /// Monotonic clock reading in whole seconds since an arbitrary process epoch.
    pub mono_secs: u64,
}

/// Device risk level supplied by posture/risk evaluation (#157).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRiskLevel {
    /// Baseline healthy posture.
    #[default]
    Low,
    /// Elevated risk; developer mode remains permitted.
    Medium,
    /// High device risk; active developer mode is suspended.
    High,
    /// Critical device risk; active developer mode is suspended.
    Critical,
}

impl DeviceRiskLevel {
    /// Returns `true` for [`Self::High`] and [`Self::Critical`].
    #[must_use]
    pub const fn is_high_or_above(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// Lifecycle state of a session-scoped developer mode activation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevModeState {
    /// Developer mode is inactive (`dev_mode_only` rule sets do not apply).
    #[default]
    Off,
    /// Activation has been requested and is awaiting approval.
    Requested,
    /// Developer mode is active for `(user_sid, logon_session_id)`.
    Active,
    /// Developer mode is active and within its pre-expiry warning window.
    Expiring,
    /// Temporarily suspended due to high/critical device risk.
    Suspended,
}

/// Reason a developer-mode session returned to [`DevModeState::Off`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevModeEndReason {
    /// Developer clicked "End now" or ran `pal devmode end`.
    UserEnded,
    /// Administrator terminated the session.
    AdminEnded,
    /// Session reached its wall-clock or monotonic deadline.
    Expired,
    /// Clock rollback or regression forced fail-closed expiry.
    ClockJumpExpired,
    /// User logged off while `persist_across_logoff` was `false`.
    Logoff,
    /// Pending approval request was denied.
    RequestDenied,
}

/// Audited lifecycle event types emitted by developer mode transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevModeEventKind {
    /// `devmode.requested`
    Requested,
    /// `devmode.activated`
    Activated,
    /// `devmode.renewed`
    Renewed,
    /// `devmode.ended`
    Ended,
    /// `devmode.expired`
    Expired,
    /// `devmode.suspended`
    Suspended,
}

impl DevModeEventKind {
    /// Canonical dotted event name matching the telemetry taxonomy.
    #[must_use]
    pub const fn as_event_name(self) -> &'static str {
        match self {
            Self::Requested => "devmode.requested",
            Self::Activated => "devmode.activated",
            Self::Renewed => "devmode.renewed",
            Self::Ended => "devmode.ended",
            Self::Expired => "devmode.expired",
            Self::Suspended => "devmode.suspended",
        }
    }
}

/// Structured audit record emitted on every developer-mode state transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModeTransitionEvent {
    /// Event kind (`devmode.{requested,activated,renewed,ended,expired,suspended}`).
    pub kind: DevModeEventKind,
    /// Session identifier.
    pub session_id: String,
    /// Developer profile identifier.
    pub profile_id: String,
    /// User SID scoped to this session.
    pub user_sid: String,
    /// OS logon session identifier scoped to this session.
    pub logon_session_id: String,
    /// Business justification provided by the developer.
    pub justification: String,
    /// Approver or administrator actor, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Authorised session duration in seconds.
    pub duration_secs: u64,
    /// Identifiers of the `dev_mode_only` rule sets activated for this session.
    #[serde(default)]
    pub activated_rule_sets: Vec<String>,
    /// UTC timestamp (seconds) when the transition occurred.
    pub occurred_at_utc: i64,
    /// Count of dev-allowance matches observed during the session (populated on end/expiry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_count: Option<u64>,
    /// Terminal reason (populated on end/expiry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<DevModeEndReason>,
}

/// Parameters supplied when requesting developer-mode activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationRequest {
    /// Unique identifier for the session.
    pub session_id: String,
    /// Non-empty business justification.
    pub justification: String,
    /// Whether fresh MFA verification succeeded.
    #[serde(default)]
    pub mfa_verified: bool,
    /// Optional ITSM/change ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Requested duration in seconds (`None` uses the profile default of 8 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_duration_secs: Option<u64>,
}

/// Parameters supplied when renewing an active or expiring developer-mode session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalRequest {
    /// Fresh non-empty justification distinct from the previous justification.
    pub justification: String,
    /// Whether fresh MFA verification succeeded.
    #[serde(default)]
    pub mfa_verified: bool,
    /// Optional updated ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Requested extension duration in seconds (`None` uses profile default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_duration_secs: Option<u64>,
}

/// Validation and transition errors returned by the developer-mode state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevModeError {
    /// Device carries a hard-blocked tag (`server`, `privileged_access_workstation`, or `kiosk`).
    ForbiddenDeviceTag(ForbiddenDeviceTag),
    /// Device and/or user does not match the developer profile's scope.
    ProfileNotEligible {
        /// Whether the device scope matched.
        device_matched: bool,
        /// Whether the user scope matched.
        user_matched: bool,
    },
    /// Requested action is not permitted from the current state.
    InvalidTransition {
        /// Current state.
        from: DevModeState,
        /// Attempted action label.
        action: &'static str,
    },
    /// Justification was blank or whitespace-only.
    EmptyJustification,
    /// Renewal reused the exact previous justification instead of supplying a fresh one.
    JustificationNotFresh,
    /// Profile requires MFA verification for activation or renewal.
    MfaRequired,
    /// Profile requires a non-empty ticket reference.
    TicketRequired,
    /// Requested duration fell outside `[min_secs, max_secs]`.
    DurationOutOfRange {
        /// Requested duration in seconds.
        requested_secs: u64,
        /// Minimum allowed duration in seconds.
        min_secs: u64,
        /// Maximum allowed duration in seconds.
        max_secs: u64,
    },
    /// Scheduled developer-mode activation attempted outside the configured working-hours window.
    OutsideScheduledWindow,
    /// Device risk level is too high to activate, renew, or resume developer mode.
    DeviceRiskTooHigh(DeviceRiskLevel),
    /// Session has already expired (or suffered clock regression) and cannot be renewed.
    SessionExpired,
    /// Session reached the maximum permitted number of renewals.
    RenewalLimitExceeded {
        /// Renewals already performed on this session.
        renewal_count: u32,
        /// Maximum renewals permitted per session.
        max_renewals: u32,
    },
    /// Renewal would exceed the maximum cumulative lifetime for a single session.
    CumulativeDurationExceeded {
        /// Total session span in seconds if the renewal were granted.
        total_secs: u64,
        /// Maximum permitted cumulative session lifetime in seconds.
        max_secs: u64,
    },
    /// Renewal of an approval-gated profile requires explicit approver sign-off.
    ReapprovalRequired,
}

impl fmt::Display for DevModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenDeviceTag(tag) => {
                write!(
                    f,
                    "developer mode is permanently prohibited on devices tagged '{tag}'"
                )
            }
            Self::ProfileNotEligible {
                device_matched,
                user_matched,
            } => write!(
                f,
                "principal is not eligible for developer profile (device_matched={device_matched}, user_matched={user_matched})"
            ),
            Self::InvalidTransition { from, action } => {
                write!(
                    f,
                    "cannot perform '{action}' while developer mode is in state {from:?}"
                )
            }
            Self::EmptyJustification => f.write_str("a non-empty justification is required"),
            Self::JustificationNotFresh => {
                f.write_str("renewal requires a fresh justification distinct from the previous one")
            }
            Self::MfaRequired => f.write_str("MFA verification is required by this profile"),
            Self::TicketRequired => f.write_str("a ticket reference is required by this profile"),
            Self::DurationOutOfRange {
                requested_secs,
                min_secs,
                max_secs,
            } => write!(
                f,
                "requested duration {requested_secs}s is outside allowed range [{min_secs}s, {max_secs}s]"
            ),
            Self::OutsideScheduledWindow => {
                f.write_str("current time is outside the profile's scheduled working-hours window")
            }
            Self::DeviceRiskTooHigh(level) => {
                write!(
                    f,
                    "device risk level {level:?} prevents developer mode activation"
                )
            }
            Self::SessionExpired => {
                f.write_str("developer mode session has already expired and cannot be renewed")
            }
            Self::RenewalLimitExceeded {
                renewal_count,
                max_renewals,
            } => write!(
                f,
                "session has already been renewed {renewal_count} time(s) (maximum {max_renewals})"
            ),
            Self::CumulativeDurationExceeded {
                total_secs,
                max_secs,
            } => write!(
                f,
                "cumulative session duration {total_secs}s exceeds maximum {max_secs}s"
            ),
            Self::ReapprovalRequired => {
                f.write_str("renewal of an approval-gated profile requires approver sign-off")
            }
        }
    }
}

impl std::error::Error for DevModeError {}

/// Session-scoped developer mode state machine bound to `(user_sid, logon_session_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModeSession {
    /// Active or last session identifier.
    pub session_id: String,
    /// Profile identifier governing this session.
    pub profile_id: String,
    /// Scoped user SID.
    pub user_sid: String,
    /// Scoped logon session identifier.
    pub logon_session_id: String,
    /// Current lifecycle state.
    pub state: DevModeState,
    /// Entry method snapshot from the profile.
    pub entry_method: EntryMethod,
    /// Current justification.
    pub justification: String,
    /// Approver or administrator actor, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// `dev_mode_only` rule set IDs activated during this session.
    #[serde(default)]
    pub activated_rule_sets: Vec<String>,
    /// Authorised duration in seconds.
    pub duration_secs: u64,
    /// Pre-expiry warning window in seconds.
    pub expiring_lead_secs: u64,
    /// Whether this session persists across user logoff (default `false`).
    pub persist_across_logoff: bool,
    /// Whether high device risk suspends this session.
    pub suspend_on_high_risk: bool,
    /// UTC timestamp when this session first became active (preserved across renewals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_started_at_utc: Option<i64>,
    /// Monotonic timestamp when this session first became active (preserved across renewals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_started_at_mono: Option<u64>,
    /// UTC timestamp when the current active period started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_utc: Option<i64>,
    /// Monotonic timestamp when the current active period started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_mono: Option<u64>,
    /// Wall-clock UTC expiry deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_utc: Option<i64>,
    /// Monotonic expiry deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_mono: Option<u64>,
    /// Most recent observed clock sample for jump/regression detection.
    pub last_clock: ClockSample,
    /// Number of times this session has been renewed.
    pub renewal_count: u32,
    /// Number of dev-allowance execution matches during this session.
    pub match_count: u64,
}

impl DevModeSession {
    /// Creates a fresh [`DevModeState::Off`] session state machine bound to
    /// `(user_sid, logon_session_id)` for `profile`.
    #[must_use]
    pub fn new_off(
        profile: &DeveloperProfile,
        user_sid: String,
        logon_session_id: String,
        now: ClockSample,
    ) -> Self {
        Self {
            session_id: String::new(),
            profile_id: profile.id.clone(),
            user_sid,
            logon_session_id,
            state: DevModeState::Off,
            entry_method: profile.dev_mode.entry.clone(),
            justification: String::new(),
            approver: None,
            ticket_ref: None,
            activated_rule_sets: Vec::new(),
            duration_secs: profile.dev_mode.default_duration_secs,
            expiring_lead_secs: profile.dev_mode.expiring_lead_secs,
            persist_across_logoff: profile.dev_mode.persist_across_logoff,
            suspend_on_high_risk: profile.dev_mode.suspend_on_high_risk,
            initial_started_at_utc: None,
            initial_started_at_mono: None,
            started_at_utc: None,
            started_at_mono: None,
            expires_at_utc: None,
            expires_at_mono: None,
            last_clock: now,
            renewal_count: 0,
            match_count: 0,
        }
    }

    /// Returns `true` while `dev_mode_only` rule sets are active for this session.
    #[must_use]
    pub const fn is_allowing(&self) -> bool {
        matches!(self.state, DevModeState::Active | DevModeState::Expiring)
    }

    /// Records one execution matched by a developer allowance while active.
    pub fn record_dev_match(&mut self) {
        if self.is_allowing() {
            self.match_count = self.match_count.saturating_add(1);
        }
    }

    /// Computes remaining active seconds bounded by both wall-clock and monotonic deadlines.
    #[must_use]
    pub fn remaining_secs(&self, now: ClockSample) -> u64 {
        let (Some(exp_utc), Some(exp_mono)) = (self.expires_at_utc, self.expires_at_mono) else {
            return 0;
        };
        if now.mono_secs < self.last_clock.mono_secs {
            return 0;
        }
        let wall_rem = u64::try_from(exp_utc.saturating_sub(now.utc_secs).max(0)).unwrap_or(0);
        let mono_rem = exp_mono.saturating_sub(now.mono_secs);
        wall_rem.min(mono_rem)
    }

    /// Requests developer mode activation from [`DevModeState::Off`].
    ///
    /// - For [`EntryMethod::SelfService`], [`EntryMethod::Scheduled`], and
    ///   [`EntryMethod::Always`], transitions `Off -> Requested -> Active` and
    ///   returns both `devmode.requested` and `devmode.activated`.
    /// - For [`EntryMethod::Approval`], transitions `Off -> Requested` and
    ///   returns `devmode.requested`; call [`Self::approve`] to activate.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError`] if the device tag is forbidden, profile scope
    /// does not match, device risk is high/critical, or request fields fail validation.
    pub fn request(
        &mut self,
        profile: &DeveloperProfile,
        device: &DeviceContext,
        user: &UserContext,
        risk: DeviceRiskLevel,
        req: ActivationRequest,
        now: ClockSample,
    ) -> Result<Vec<DevModeTransitionEvent>, DevModeError> {
        if self.state != DevModeState::Off {
            return Err(DevModeError::InvalidTransition {
                from: self.state,
                action: "request",
            });
        }
        let eligibility = profile.evaluate_eligibility(device, user)?;
        if !eligibility.matched {
            return Err(DevModeError::ProfileNotEligible {
                device_matched: eligibility.device_matched,
                user_matched: eligibility.user_matched,
            });
        }
        if profile.dev_mode.suspend_on_high_risk && risk.is_high_or_above() {
            return Err(DevModeError::DeviceRiskTooHigh(risk));
        }

        let justification = req.justification.trim().to_owned();
        let ticket_ref = normalize_opt(req.ticket_ref);
        let duration_secs = resolve_duration(
            req.requested_duration_secs
                .unwrap_or(profile.dev_mode.default_duration_secs),
            profile.dev_mode.max_duration_secs,
        )?;

        let auto_activate = match &profile.dev_mode.entry {
            EntryMethod::SelfService {
                require_mfa,
                require_ticket,
            } => {
                if justification.is_empty() {
                    return Err(DevModeError::EmptyJustification);
                }
                if *require_mfa && !req.mfa_verified {
                    return Err(DevModeError::MfaRequired);
                }
                if *require_ticket && ticket_ref.is_none() {
                    return Err(DevModeError::TicketRequired);
                }
                true
            }
            EntryMethod::Approval { require_ticket, .. } => {
                if justification.is_empty() {
                    return Err(DevModeError::EmptyJustification);
                }
                if *require_ticket && ticket_ref.is_none() {
                    return Err(DevModeError::TicketRequired);
                }
                false
            }
            EntryMethod::Scheduled { window } => {
                if !window.contains(now.utc_secs) {
                    return Err(DevModeError::OutsideScheduledWindow);
                }
                true
            }
            EntryMethod::Always { .. } => true,
        };

        self.session_id = req.session_id;
        self.profile_id = profile.id.clone();
        self.entry_method = profile.dev_mode.entry.clone();
        self.justification = justification;
        self.approver = None;
        self.ticket_ref = ticket_ref;
        self.activated_rule_sets = profile.dev_mode_only_rule_set_ids();
        self.duration_secs = duration_secs;
        self.expiring_lead_secs = profile.dev_mode.expiring_lead_secs;
        self.persist_across_logoff = profile.dev_mode.persist_across_logoff;
        self.suspend_on_high_risk = profile.dev_mode.suspend_on_high_risk;
        self.renewal_count = 0;
        self.match_count = 0;
        self.initial_started_at_utc = None;
        self.initial_started_at_mono = None;
        self.last_clock = now;
        self.state = DevModeState::Requested;

        let mut events = vec![self.make_event(DevModeEventKind::Requested, now.utc_secs, None)];

        if auto_activate {
            self.activate_window(duration_secs, now);
            events.push(self.make_event(DevModeEventKind::Activated, now.utc_secs, None));
        }

        Ok(events)
    }

    /// Approves a pending [`DevModeState::Requested`] session and transitions it
    /// to [`DevModeState::Active`].
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError::InvalidTransition`] if not in [`DevModeState::Requested`],
    /// or [`DevModeError::DurationOutOfRange`] if `approved_duration_secs` exceeds limits.
    pub fn approve(
        &mut self,
        approver: String,
        approved_duration_secs: Option<u64>,
        max_duration_secs: u64,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        if self.state != DevModeState::Requested {
            return Err(DevModeError::InvalidTransition {
                from: self.state,
                action: "approve",
            });
        }
        let duration_secs = resolve_duration(
            approved_duration_secs.unwrap_or(self.duration_secs),
            max_duration_secs,
        )?;
        self.approver = Some(approver);
        self.duration_secs = duration_secs;
        self.activate_window(duration_secs, now);
        Ok(self.make_event(DevModeEventKind::Activated, now.utc_secs, None))
    }

    /// Denies a pending [`DevModeState::Requested`] session and returns to [`DevModeState::Off`].
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError::InvalidTransition`] if not in [`DevModeState::Requested`].
    pub fn deny_request(
        &mut self,
        actor: String,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        if self.state != DevModeState::Requested {
            return Err(DevModeError::InvalidTransition {
                from: self.state,
                action: "deny_request",
            });
        }
        self.approver = Some(actor);
        self.clear_to_off(now);
        Ok(self.make_event(
            DevModeEventKind::Ended,
            now.utc_secs,
            Some(DevModeEndReason::RequestDenied),
        ))
    }

    /// Renews an [`DevModeState::Active`] or [`DevModeState::Expiring`] session
    /// with a fresh justification.
    ///
    /// Sessions governed by [`EntryMethod::Approval`] cannot self-renew via this
    /// method and require [`Self::renew_with_approver`].
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError`] if not active/expiring, already expired, renewal
    /// or cumulative lifetime caps are exceeded, approval sign-off is required,
    /// risk is too high, justification is blank or unchanged, MFA/ticket is
    /// missing, or duration is invalid.
    pub fn renew(
        &mut self,
        profile: &DeveloperProfile,
        risk: DeviceRiskLevel,
        req: RenewalRequest,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        self.renew_inner(profile, risk, None, req, now)
    }

    /// Renews an [`DevModeState::Active`] or [`DevModeState::Expiring`] session
    /// with explicit approver sign-off (required for [`EntryMethod::Approval`]).
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError`] under the same conditions as [`Self::renew`],
    /// including [`DevModeError::ReapprovalRequired`] if `approver` is blank.
    pub fn renew_with_approver(
        &mut self,
        profile: &DeveloperProfile,
        risk: DeviceRiskLevel,
        approver: String,
        req: RenewalRequest,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        self.renew_inner(profile, risk, Some(approver), req, now)
    }

    fn renew_inner(
        &mut self,
        profile: &DeveloperProfile,
        risk: DeviceRiskLevel,
        approver: Option<String>,
        req: RenewalRequest,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        if !self.is_allowing() {
            return Err(DevModeError::InvalidTransition {
                from: self.state,
                action: "renew",
            });
        }
        let mono_regressed = now.mono_secs < self.last_clock.mono_secs;
        let backward_wall_jump =
            self.last_clock.utc_secs.saturating_sub(now.utc_secs) > MAX_CLOCK_JUMP_DRIFT_SECS;
        if mono_regressed || backward_wall_jump || self.remaining_secs(now) == 0 {
            self.clear_to_off(now);
            return Err(DevModeError::SessionExpired);
        }
        if self.renewal_count >= MAX_SESSION_RENEWALS {
            return Err(DevModeError::RenewalLimitExceeded {
                renewal_count: self.renewal_count,
                max_renewals: MAX_SESSION_RENEWALS,
            });
        }
        if self.suspend_on_high_risk && risk.is_high_or_above() {
            return Err(DevModeError::DeviceRiskTooHigh(risk));
        }
        let fresh_justification = req.justification.trim().to_owned();
        if fresh_justification.is_empty() {
            return Err(DevModeError::EmptyJustification);
        }
        if fresh_justification.eq_ignore_ascii_case(&self.justification) {
            return Err(DevModeError::JustificationNotFresh);
        }
        let ticket_ref = normalize_opt(req.ticket_ref).or_else(|| self.ticket_ref.clone());
        let approver_clean = normalize_opt(approver);
        let requires_approval = matches!(profile.dev_mode.entry, EntryMethod::Approval { .. })
            || matches!(self.entry_method, EntryMethod::Approval { .. });
        if requires_approval && approver_clean.is_none() {
            return Err(DevModeError::ReapprovalRequired);
        }
        match &profile.dev_mode.entry {
            EntryMethod::SelfService {
                require_mfa,
                require_ticket,
            } => {
                if *require_mfa && !req.mfa_verified {
                    return Err(DevModeError::MfaRequired);
                }
                if *require_ticket && ticket_ref.is_none() {
                    return Err(DevModeError::TicketRequired);
                }
            }
            EntryMethod::Approval { require_ticket, .. } if *require_ticket => {
                if ticket_ref.is_none() {
                    return Err(DevModeError::TicketRequired);
                }
            }
            EntryMethod::Scheduled { window } => {
                if !window.contains(now.utc_secs) {
                    return Err(DevModeError::OutsideScheduledWindow);
                }
            }
            EntryMethod::Approval { .. } | EntryMethod::Always { .. } => {}
        }

        let duration_secs = resolve_duration(
            req.requested_duration_secs
                .unwrap_or(profile.dev_mode.default_duration_secs),
            profile.dev_mode.max_duration_secs,
        )?;
        let init_utc = self
            .initial_started_at_utc
            .or(self.started_at_utc)
            .unwrap_or(now.utc_secs);
        let init_mono = self
            .initial_started_at_mono
            .or(self.started_at_mono)
            .unwrap_or(now.mono_secs);
        let dur_i64 = i64::try_from(duration_secs).unwrap_or(i64::MAX);
        let new_exp_utc = now.utc_secs.saturating_add(dur_i64);
        let new_exp_mono = now.mono_secs.saturating_add(duration_secs);
        let wall_total = u64::try_from(new_exp_utc.saturating_sub(init_utc).max(0)).unwrap_or(0);
        let mono_total = new_exp_mono.saturating_sub(init_mono);
        let total_secs = wall_total.max(mono_total);
        if total_secs > MAX_CUMULATIVE_SESSION_DURATION_SECS {
            return Err(DevModeError::CumulativeDurationExceeded {
                total_secs,
                max_secs: MAX_CUMULATIVE_SESSION_DURATION_SECS,
            });
        }

        self.justification = fresh_justification;
        self.ticket_ref = ticket_ref;
        if let Some(a) = approver_clean {
            self.approver = Some(a);
        }
        self.duration_secs = duration_secs;
        self.renewal_count = self.renewal_count.saturating_add(1);
        self.activate_window(duration_secs, now);
        Ok(self.make_event(DevModeEventKind::Renewed, now.utc_secs, None))
    }

    /// Suspends an active or expiring session when device risk is high or critical.
    ///
    /// Returns `Ok(Some(event))` when suspended, or `Ok(None)` when no change is needed.
    pub fn suspend_for_risk(
        &mut self,
        risk: DeviceRiskLevel,
        now: ClockSample,
    ) -> Option<DevModeTransitionEvent> {
        if !self.suspend_on_high_risk || !risk.is_high_or_above() || !self.is_allowing() {
            return None;
        }
        self.state = DevModeState::Suspended;
        self.last_clock = now;
        Some(self.make_event(DevModeEventKind::Suspended, now.utc_secs, None))
    }

    /// Resumes a [`DevModeState::Suspended`] session once device risk has returned
    /// below `High` and time still remains before expiry.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError::InvalidTransition`] if not suspended, or
    /// [`DevModeError::DeviceRiskTooHigh`] if risk is still high/critical.
    pub fn resume_from_suspension(
        &mut self,
        risk: DeviceRiskLevel,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        if self.state != DevModeState::Suspended {
            return Err(DevModeError::InvalidTransition {
                from: self.state,
                action: "resume",
            });
        }
        if risk.is_high_or_above() {
            return Err(DevModeError::DeviceRiskTooHigh(risk));
        }
        let remaining = self.remaining_secs(now);
        if remaining == 0 {
            self.clear_to_off(now);
            return Ok(self.make_event(
                DevModeEventKind::Expired,
                now.utc_secs,
                Some(DevModeEndReason::Expired),
            ));
        }
        self.state = if remaining <= self.expiring_lead_secs {
            DevModeState::Expiring
        } else {
            DevModeState::Active
        };
        self.last_clock = now;
        Ok(self.make_event(DevModeEventKind::Activated, now.utc_secs, None))
    }

    /// Explicitly ends an active, expiring, suspended, or requested session.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError::InvalidTransition`] if the session is already [`DevModeState::Off`].
    pub fn end(
        &mut self,
        reason: DevModeEndReason,
        actor: Option<String>,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeError> {
        if self.state == DevModeState::Off {
            return Err(DevModeError::InvalidTransition {
                from: self.state,
                action: "end",
            });
        }
        if let Some(a) = actor {
            self.approver = Some(a);
        }
        self.clear_to_off(now);
        Ok(self.make_event(DevModeEventKind::Ended, now.utc_secs, Some(reason)))
    }

    /// Handles user logoff. Ends the session immediately unless `persist_across_logoff` is `true`.
    pub fn on_logoff(&mut self, now: ClockSample) -> Option<DevModeTransitionEvent> {
        if self.persist_across_logoff || self.state == DevModeState::Off {
            return None;
        }
        self.clear_to_off(now);
        Some(self.make_event(
            DevModeEventKind::Ended,
            now.utc_secs,
            Some(DevModeEndReason::Logoff),
        ))
    }

    /// Advances the session timer, detecting both normal expiry and clock jumps.
    ///
    /// - Monotonic clock regression (`now.mono_secs < last_clock.mono_secs`) or a
    ///   backward wall-clock jump exceeding [`MAX_CLOCK_JUMP_DRIFT_SECS`] immediately
    ///   expires the session fail-closed with [`DevModeEndReason::ClockJumpExpired`].
    /// - Forward wall-clock or monotonic expiry transitions to [`DevModeState::Off`]
    ///   and emits `devmode.expired` with the session's `match_count`.
    /// - Crossing into `expiring_lead_secs` transitions `Active -> Expiring`.
    pub fn tick(&mut self, now: ClockSample) -> Option<DevModeTransitionEvent> {
        if matches!(self.state, DevModeState::Off | DevModeState::Requested) {
            self.last_clock = now;
            return None;
        }

        let mono_regressed = now.mono_secs < self.last_clock.mono_secs;
        let backward_wall_jump =
            self.last_clock.utc_secs.saturating_sub(now.utc_secs) > MAX_CLOCK_JUMP_DRIFT_SECS;
        if mono_regressed || backward_wall_jump {
            self.clear_to_off(now);
            return Some(self.make_event(
                DevModeEventKind::Expired,
                now.utc_secs,
                Some(DevModeEndReason::ClockJumpExpired),
            ));
        }

        let remaining = self.remaining_secs(now);
        if remaining == 0 {
            self.clear_to_off(now);
            return Some(self.make_event(
                DevModeEventKind::Expired,
                now.utc_secs,
                Some(DevModeEndReason::Expired),
            ));
        }

        if self.state == DevModeState::Active && remaining <= self.expiring_lead_secs {
            self.state = DevModeState::Expiring;
        }
        self.last_clock = now;
        None
    }

    fn activate_window(&mut self, duration_secs: u64, now: ClockSample) {
        let dur_i64 = i64::try_from(duration_secs).unwrap_or(i64::MAX);
        if self.initial_started_at_utc.is_none() {
            self.initial_started_at_utc = Some(now.utc_secs);
        }
        if self.initial_started_at_mono.is_none() {
            self.initial_started_at_mono = Some(now.mono_secs);
        }
        self.started_at_utc = Some(now.utc_secs);
        self.started_at_mono = Some(now.mono_secs);
        self.expires_at_utc = Some(now.utc_secs.saturating_add(dur_i64));
        self.expires_at_mono = Some(now.mono_secs.saturating_add(duration_secs));
        self.last_clock = now;
        self.state = if duration_secs <= self.expiring_lead_secs {
            DevModeState::Expiring
        } else {
            DevModeState::Active
        };
    }

    fn clear_to_off(&mut self, now: ClockSample) {
        self.state = DevModeState::Off;
        self.initial_started_at_utc = None;
        self.initial_started_at_mono = None;
        self.expires_at_utc = None;
        self.expires_at_mono = None;
        self.last_clock = now;
    }

    fn make_event(
        &self,
        kind: DevModeEventKind,
        occurred_at_utc: i64,
        end_reason: Option<DevModeEndReason>,
    ) -> DevModeTransitionEvent {
        let match_count = matches!(kind, DevModeEventKind::Ended | DevModeEventKind::Expired)
            .then_some(self.match_count);
        DevModeTransitionEvent {
            kind,
            session_id: self.session_id.clone(),
            profile_id: self.profile_id.clone(),
            user_sid: self.user_sid.clone(),
            logon_session_id: self.logon_session_id.clone(),
            justification: self.justification.clone(),
            approver: self.approver.clone(),
            ticket_ref: self.ticket_ref.clone(),
            duration_secs: self.duration_secs,
            activated_rule_sets: self.activated_rule_sets.clone(),
            occurred_at_utc,
            match_count,
            end_reason,
        }
    }
}

fn resolve_duration(requested_secs: u64, profile_max_secs: u64) -> Result<u64, DevModeError> {
    let effective_max = profile_max_secs.min(MAX_TENANT_DURATION_SECS);
    if requested_secs < MIN_SESSION_DURATION_SECS || requested_secs > effective_max {
        return Err(DevModeError::DurationOutOfRange {
            requested_secs,
            min_secs: MIN_SESSION_DURATION_SECS,
            max_secs: effective_max,
        });
    }
    Ok(requested_secs)
}

fn normalize_opt(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}
