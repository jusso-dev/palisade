//! Session-scoped developer mode overlay, offline self-service upload queue,
//! unsampled allow-event telemetry, and tray badge snapshots (#163).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use palisade_policy::dev_mode::{
    ActivationMode, ActivationRequest, ClockSample, DevModeEndReason, DevModeError,
    DevModeEventKind, DevModeSession, DevModeState, DevModeTransitionEvent, DeveloperProfile,
    DeviceContext, DeviceRiskLevel, EntryMethod, RenewalRequest, SupplementalRuleSetRef,
    UserContext,
};
use palisade_policy::model::Timestamp;
use serde::{Deserialize, Serialize};

/// Default upper bound on queued offline self-service activation records.
pub const DEFAULT_MAX_UPLOAD_QUEUE: usize = 512;

/// Tray action label shown alongside the active developer mode badge.
pub const TRAY_END_NOW_ACTION: &str = "End now";

/// Composite scope key isolating developer mode to a single `(user_sid, logon_session_id)` pair.
///
/// Normalised case-insensitively so OS SID/LUID formatting differences never split
/// or leak an overlay across sessions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionKey {
    /// Canonical user SID (normalised uppercase).
    pub user_sid: String,
    /// Logon session identifier / LUID (normalised lowercase).
    pub logon_session_id: String,
}

impl SessionKey {
    /// Creates a normalised session scope key.
    #[must_use]
    pub fn new(user_sid: impl AsRef<str>, logon_session_id: impl AsRef<str>) -> Self {
        Self {
            user_sid: user_sid.as_ref().trim().to_ascii_uppercase(),
            logon_session_id: logon_session_id.as_ref().trim().to_ascii_lowercase(),
        }
    }
}

/// Unsampled execution event emitted whenever a developer allowance permits a binary (ISM-1660).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModeAllowEvent {
    /// Active developer-mode session identifier.
    pub session_id: String,
    /// Governing developer profile identifier.
    pub profile_id: String,
    /// User SID that triggered the allowance.
    pub user_sid: String,
    /// Logon session identifier that triggered the allowance.
    pub logon_session_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Normalised executable path allowed by the dev overlay.
    pub binary_path: String,
    /// Lowercase SHA-256 hex digest of the executable.
    pub sha256: String,
    /// Supplemental rule set identifier that matched.
    pub rule_set_id: String,
    /// Specific rule identifier within the supplemental rule set.
    pub rule_id: String,
    /// Always `false` — dev-allowance allow events are never sampled.
    pub sampled: bool,
    /// `true` when the profile's onboarding audit window was active during this match.
    pub audit_only: bool,
    /// UTC timestamp (seconds) when the execution was evaluated.
    pub occurred_at_utc: i64,
}

/// Telemetry events emitted by [`DevModeOverlayManager`] for upstream export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_family", rename_all = "snake_case")]
pub enum DevModeAgentEvent {
    /// Lifecycle transition event (`devmode.{requested,activated,renewed,ended,expired,suspended}`).
    Lifecycle(DevModeTransitionEvent),
    /// Unsampled allow event matched by a developer allowance.
    AllowMatched(DevModeAllowEvent),
}

impl DevModeAgentEvent {
    /// Returns the dotted event name for telemetry routing.
    #[must_use]
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::Lifecycle(ev) => ev.kind.as_event_name(),
            Self::AllowMatched(_) => "devmode.allow_matched",
        }
    }
}

/// Locally validated offline self-service activation queued for upload on reconnect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineActivationRecord {
    /// Session identifier.
    pub session_id: String,
    /// Developer profile identifier.
    pub profile_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Scoped user SID.
    pub user_sid: String,
    /// Scoped logon session identifier.
    pub logon_session_id: String,
    /// Justification validated locally by the agent.
    pub justification: String,
    /// Whether local MFA verification succeeded.
    pub mfa_verified: bool,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Authorised duration in seconds.
    pub duration_secs: u64,
    /// Activated `dev_mode_only` rule set IDs.
    pub activated_rule_sets: Vec<String>,
    /// UTC activation timestamp.
    pub activated_at_utc: i64,
    /// UTC expiry timestamp.
    pub expires_at_utc: i64,
}

/// Persistent tray badge state for a session with active developer mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayBadgeSnapshot {
    /// Badge text formatted as `"Developer mode – expires HH:MM"`.
    pub label: String,
    /// Action button text (`"End now"`).
    pub action_label: String,
    /// Active session identifier.
    pub session_id: String,
    /// Current state (`Active` or `Expiring`).
    pub state: DevModeState,
    /// Wall-clock UTC expiry timestamp.
    pub expires_at_utc: i64,
    /// Bounded remaining seconds.
    pub remaining_secs: u64,
}

/// Result of evaluating a candidate binary execution against the session overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayEvaluation {
    /// Whether the session's developer-mode overlay permitted the execution.
    pub allowed_by_dev_overlay: bool,
    /// Whether the match occurred inside the profile's onboarding audit window.
    pub audit_only: bool,
    /// Always `true`: application control remains in enforce mode.
    pub application_control_enforced: bool,
    /// Always `true`: tamper protection remains enabled.
    pub tamper_protection_enabled: bool,
    /// Unsampled allow event emitted when `allowed_by_dev_overlay` is `true`.
    pub allow_event: Option<DevModeAllowEvent>,
}

/// Errors returned by [`DevModeOverlayManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevModeOverlayError {
    /// Referenced developer profile is not present in the local bundle.
    ProfileNotFound(String),
    /// No active or pending session exists for the supplied `(user_sid, logon_session_id)`.
    SessionNotFound,
    /// Offline self-service activation is not enabled or profile does not use `SelfService`.
    OfflineSelfServiceNotAllowed,
    /// Policy-layer state machine or eligibility error.
    Policy(DevModeError),
}

impl fmt::Display for DevModeOverlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileNotFound(id) => write!(f, "developer profile '{id}' not found"),
            Self::SessionNotFound => {
                f.write_str("no developer mode session exists for this user logon session")
            }
            Self::OfflineSelfServiceNotAllowed => f.write_str(
                "offline self-service activation requires a SelfService profile with allow_offline_self_service enabled",
            ),
            Self::Policy(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for DevModeOverlayError {}

impl From<DevModeError> for DevModeOverlayError {
    fn from(value: DevModeError) -> Self {
        Self::Policy(value)
    }
}

/// Agent-side manager owning per-session developer-mode overlays for one endpoint.
#[derive(Clone, Debug)]
pub struct DevModeOverlayManager {
    device: DeviceContext,
    device_risk: DeviceRiskLevel,
    profiles: BTreeMap<String, DeveloperProfile>,
    sessions: BTreeMap<SessionKey, DevModeSession>,
    upload_queue: VecDeque<OfflineActivationRecord>,
    max_upload_queue: usize,
    events: Vec<DevModeAgentEvent>,
}

impl DevModeOverlayManager {
    /// Creates an overlay manager for `device` with the pre-signed bundle `profiles`.
    #[must_use]
    pub fn new(device: DeviceContext, profiles: Vec<DeveloperProfile>) -> Self {
        let profiles = profiles.into_iter().map(|p| (p.id.clone(), p)).collect();
        Self {
            device,
            device_risk: DeviceRiskLevel::Low,
            profiles,
            sessions: BTreeMap::new(),
            upload_queue: VecDeque::new(),
            max_upload_queue: DEFAULT_MAX_UPLOAD_QUEUE,
            events: Vec::new(),
        }
    }

    /// Sets the maximum number of queued offline activation records retained before
    /// dropping oldest entries.
    #[must_use]
    pub fn with_max_upload_queue(mut self, max: usize) -> Self {
        self.max_upload_queue = max.max(1);
        self
    }

    /// Returns `true` unconditionally: developer mode never disables application control.
    #[must_use]
    pub const fn application_control_enforced(&self) -> bool {
        true
    }

    /// Returns `true` unconditionally: developer mode never disables tamper protection.
    #[must_use]
    pub const fn tamper_protection_enabled(&self) -> bool {
        true
    }

    /// Returns the current device risk level tracked by the agent.
    #[must_use]
    pub const fn device_risk(&self) -> DeviceRiskLevel {
        self.device_risk
    }

    /// Looks up the current session state for `(user_sid, logon_session_id)`.
    #[must_use]
    pub fn session(&self, key: &SessionKey) -> Option<&DevModeSession> {
        self.sessions.get(key)
    }

    /// Requests (and for self-service/scheduled/always, activates) developer mode
    /// for a single `(user_sid, logon_session_id)` session.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeOverlayError`] if the profile is missing, the device carries
    /// a forbidden tag, eligibility fails, risk is high/critical, or fields are invalid.
    pub fn request_activation(
        &mut self,
        profile_id: &str,
        key: SessionKey,
        user: &UserContext,
        req: ActivationRequest,
        now: ClockSample,
    ) -> Result<Vec<DevModeTransitionEvent>, DevModeOverlayError> {
        let profile = self
            .profiles
            .get(profile_id)
            .ok_or_else(|| DevModeOverlayError::ProfileNotFound(profile_id.to_owned()))?
            .clone();

        let mut session = self.sessions.get(&key).cloned().unwrap_or_else(|| {
            DevModeSession::new_off(
                &profile,
                key.user_sid.clone(),
                key.logon_session_id.clone(),
                now,
            )
        });

        let emitted = session.request(&profile, &self.device, user, self.device_risk, req, now)?;
        for ev in &emitted {
            self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
        }
        self.sessions.insert(key, session);
        Ok(emitted)
    }

    /// Locally validates and activates an offline self-service developer mode session,
    /// enqueuing an [`OfflineActivationRecord`] for server upload on reconnect.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeOverlayError::OfflineSelfServiceNotAllowed`] if the profile
    /// is not `SelfService` or disables offline self-service, or propagates policy errors.
    pub fn activate_offline_self_service(
        &mut self,
        profile_id: &str,
        key: SessionKey,
        user: &UserContext,
        req: ActivationRequest,
        now: ClockSample,
    ) -> Result<OfflineActivationRecord, DevModeOverlayError> {
        let profile = self
            .profiles
            .get(profile_id)
            .ok_or_else(|| DevModeOverlayError::ProfileNotFound(profile_id.to_owned()))?;
        if !profile.dev_mode.allow_offline_self_service
            || !matches!(profile.dev_mode.entry, EntryMethod::SelfService { .. })
        {
            return Err(DevModeOverlayError::OfflineSelfServiceNotAllowed);
        }

        let mfa_verified = req.mfa_verified;
        let _ = self.request_activation(profile_id, key.clone(), user, req, now)?;

        let session = self
            .sessions
            .get(&key)
            .ok_or(DevModeOverlayError::SessionNotFound)?;

        let record = OfflineActivationRecord {
            session_id: session.session_id.clone(),
            profile_id: session.profile_id.clone(),
            device_id: self.device.device_id.clone(),
            user_sid: session.user_sid.clone(),
            logon_session_id: session.logon_session_id.clone(),
            justification: session.justification.clone(),
            mfa_verified,
            ticket_ref: session.ticket_ref.clone(),
            duration_secs: session.duration_secs,
            activated_rule_sets: session.activated_rule_sets.clone(),
            activated_at_utc: session.started_at_utc.unwrap_or(now.utc_secs),
            expires_at_utc: session.expires_at_utc.unwrap_or(now.utc_secs),
        };

        if self.upload_queue.len() >= self.max_upload_queue {
            let _ = self.upload_queue.pop_front();
        }
        self.upload_queue.push_back(record.clone());
        Ok(record)
    }

    /// Approves a pending [`DevModeState::Requested`] session for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeOverlayError`] if no session exists or transition fails.
    pub fn approve_session(
        &mut self,
        key: &SessionKey,
        approver: String,
        approved_duration_secs: Option<u64>,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeOverlayError> {
        let session = self
            .sessions
            .get_mut(key)
            .ok_or(DevModeOverlayError::SessionNotFound)?;
        let max_duration = self
            .profiles
            .get(&session.profile_id)
            .map_or(palisade_policy::dev_mode::MAX_TENANT_DURATION_SECS, |p| {
                p.dev_mode.max_duration_secs
            });
        let ev = session.approve(approver, approved_duration_secs, max_duration, now)?;
        self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
        Ok(ev)
    }

    /// Renews an active or expiring session with a fresh justification.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeOverlayError`] if the session/profile is missing or renewal fails.
    pub fn renew_session(
        &mut self,
        key: &SessionKey,
        req: RenewalRequest,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeOverlayError> {
        let session = self
            .sessions
            .get_mut(key)
            .ok_or(DevModeOverlayError::SessionNotFound)?;
        let profile = self
            .profiles
            .get(&session.profile_id)
            .ok_or_else(|| DevModeOverlayError::ProfileNotFound(session.profile_id.clone()))?;
        let ev = session.renew(profile, self.device_risk, req, now)?;
        self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
        Ok(ev)
    }

    /// Ends the session immediately (e.g. tray `"End now"` button or admin action).
    ///
    /// # Errors
    ///
    /// Returns [`DevModeOverlayError`] if no session exists or it is already `Off`.
    pub fn end_session(
        &mut self,
        key: &SessionKey,
        reason: DevModeEndReason,
        actor: Option<String>,
        now: ClockSample,
    ) -> Result<DevModeTransitionEvent, DevModeOverlayError> {
        let session = self
            .sessions
            .get_mut(key)
            .ok_or(DevModeOverlayError::SessionNotFound)?;
        let ev = session.end(reason, actor, now)?;
        self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
        Ok(ev)
    }

    /// Handles OS user logoff for `key`, ending the overlay unless `persist_across_logoff` is set.
    pub fn on_session_logoff(
        &mut self,
        key: &SessionKey,
        now: ClockSample,
    ) -> Option<DevModeTransitionEvent> {
        let session = self.sessions.get_mut(key)?;
        let ev = session.on_logoff(now)?;
        self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
        Some(ev)
    }

    /// Updates device risk level, suspending all active sessions if risk reaches `High` or `Critical`.
    pub fn on_device_risk_change(
        &mut self,
        risk: DeviceRiskLevel,
        now: ClockSample,
    ) -> Vec<DevModeTransitionEvent> {
        self.device_risk = risk;
        let mut emitted = Vec::new();
        if risk.is_high_or_above() {
            for session in self.sessions.values_mut() {
                if let Some(ev) = session.suspend_for_risk(risk, now) {
                    self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
                    emitted.push(ev);
                }
            }
        }
        emitted
    }

    /// Advances timers across every tracked session, expiring overdue or clock-jumped sessions.
    pub fn tick(&mut self, now: ClockSample) -> Vec<DevModeTransitionEvent> {
        let mut emitted = Vec::new();
        for session in self.sessions.values_mut() {
            if let Some(ev) = session.tick(now) {
                self.events.push(DevModeAgentEvent::Lifecycle(ev.clone()));
                emitted.push(ev);
            }
        }
        emitted
    }

    /// Returns the supplemental rule sets active for `(key, user)`.
    ///
    /// A second non-developer user on the same device receives an empty slice even
    /// while a developer's session has developer mode active.
    #[must_use]
    pub fn active_rule_sets_for_session(
        &self,
        key: &SessionKey,
        user: &UserContext,
    ) -> Vec<SupplementalRuleSetRef> {
        let mut out = Vec::new();
        if let Some(session) = self.sessions.get(key)
            && let Some(profile) = self.profiles.get(&session.profile_id)
            && profile
                .evaluate_eligibility(&self.device, user)
                .is_ok_and(|m| m.matched)
        {
            for rs in profile.active_rule_sets(session.is_allowing()) {
                out.push(rs.clone());
            }
            return out;
        }

        // No active/tracked dev-mode session for `key`: include only AlwaysOn
        // supplemental sets from profiles that the (device, user) qualifies for.
        for profile in self.profiles.values() {
            if profile
                .evaluate_eligibility(&self.device, user)
                .is_ok_and(|m| m.matched)
            {
                for rs in profile.active_rule_sets(false) {
                    if rs.activation == ActivationMode::AlwaysOn {
                        out.push(rs.clone());
                    }
                }
            }
        }
        out
    }

    /// Evaluates whether a `dev_mode_only` supplemental rule (`rule_set_id`, `rule_id`)
    /// applies to `key` right now, emitting an **unsampled** allow event and
    /// incrementing the session's match count when permitted.
    pub fn evaluate_dev_allowance(
        &mut self,
        key: &SessionKey,
        binary_path: &str,
        sha256: &str,
        rule_set_id: &str,
        rule_id: &str,
        now: ClockSample,
    ) -> OverlayEvaluation {
        let Some(session) = self.sessions.get_mut(key) else {
            return OverlayEvaluation {
                allowed_by_dev_overlay: false,
                audit_only: false,
                application_control_enforced: true,
                tamper_protection_enabled: true,
                allow_event: None,
            };
        };

        // Always enforce expiry before honouring a dev allowance.
        if let Some(exp_ev) = session.tick(now) {
            self.events.push(DevModeAgentEvent::Lifecycle(exp_ev));
        }

        if !session.is_allowing()
            || !session
                .activated_rule_sets
                .iter()
                .any(|id| id == rule_set_id)
        {
            return OverlayEvaluation {
                allowed_by_dev_overlay: false,
                audit_only: false,
                application_control_enforced: true,
                tamper_protection_enabled: true,
                allow_event: None,
            };
        }

        session.record_dev_match();
        let audit_only = self
            .profiles
            .get(&session.profile_id)
            .is_some_and(|p| p.audit_window.is_active(Timestamp(now.utc_secs)));

        let allow_event = DevModeAllowEvent {
            session_id: session.session_id.clone(),
            profile_id: session.profile_id.clone(),
            user_sid: session.user_sid.clone(),
            logon_session_id: session.logon_session_id.clone(),
            device_id: self.device.device_id.clone(),
            binary_path: binary_path.to_owned(),
            sha256: sha256.to_ascii_lowercase(),
            rule_set_id: rule_set_id.to_owned(),
            rule_id: rule_id.to_owned(),
            sampled: false,
            audit_only,
            occurred_at_utc: now.utc_secs,
        };
        self.events
            .push(DevModeAgentEvent::AllowMatched(allow_event.clone()));

        OverlayEvaluation {
            allowed_by_dev_overlay: true,
            audit_only,
            application_control_enforced: true,
            tamper_protection_enabled: true,
            allow_event: Some(allow_event),
        }
    }

    /// Computes the tray badge snapshot for `key` if developer mode is currently active
    /// or expiring.
    ///
    /// Renders `"Developer mode – expires HH:MM"` (using `utc_offset_minutes` for local
    /// clock display) alongside the `"End now"` action.
    #[must_use]
    pub fn tray_badge(
        &self,
        key: &SessionKey,
        utc_offset_minutes: i16,
        now: ClockSample,
    ) -> Option<TrayBadgeSnapshot> {
        let session = self.sessions.get(key)?;
        if !session.is_allowing() {
            return None;
        }
        let remaining_secs = session.remaining_secs(now);
        if remaining_secs == 0 {
            return None;
        }
        let expires_at_utc = session.expires_at_utc?;
        let hh_mm = format_expiry_hh_mm(expires_at_utc, utc_offset_minutes);
        Some(TrayBadgeSnapshot {
            label: format!("Developer mode \u{2013} expires {hh_mm}"),
            action_label: TRAY_END_NOW_ACTION.to_owned(),
            session_id: session.session_id.clone(),
            state: session.state,
            expires_at_utc,
            remaining_secs,
        })
    }

    /// Number of locally validated offline activations awaiting upload.
    #[must_use]
    pub fn pending_upload_count(&self) -> usize {
        self.upload_queue.len()
    }

    /// Drains all queued offline activation records in FIFO order for server upload.
    pub fn drain_upload_queue(&mut self) -> Vec<OfflineActivationRecord> {
        self.upload_queue.drain(..).collect()
    }

    /// Drains all buffered lifecycle and unsampled allow events for the telemetry pipeline.
    pub fn drain_events(&mut self) -> Vec<DevModeAgentEvent> {
        std::mem::take(&mut self.events)
    }

    /// Returns a count of lifecycle events matching `kind` currently buffered (helper for diagnostics).
    #[must_use]
    pub fn buffered_lifecycle_count(&self, kind: DevModeEventKind) -> usize {
        self.events
            .iter()
            .filter(|ev| matches!(ev, DevModeAgentEvent::Lifecycle(t) if t.kind == kind))
            .count()
    }
}

/// Formats `utc_secs` shifted by `utc_offset_minutes` as 24-hour `HH:MM`.
#[must_use]
pub fn format_expiry_hh_mm(utc_secs: i64, utc_offset_minutes: i16) -> String {
    let local_secs = utc_secs.saturating_add(i64::from(utc_offset_minutes) * 60);
    let sec_of_day = local_secs.rem_euclid(86_400);
    let hours = sec_of_day / 3600;
    let minutes = (sec_of_day % 3600) / 60;
    format!("{hours:02}:{minutes:02}")
}
