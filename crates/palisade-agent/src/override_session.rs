//! Agent-side offline override OTP verification, progressive lockout,
//! active override session lifecycle, and full-detail activity capture (#120).
//!
//! # ADR 0018 Rule 3 Precedence Over `#120`
//!
//! Issue `#120` originally described override sessions surviving reboots.
//! **ADR 0018 rule 3 supersedes `#120` on session persistence:**
//!
//! 1. **Redeem before use:** the burned HOTP counter (`last_used_counter`) and
//!    an `open_session` marker are persisted via [`OverrideStateStore`]
//!    *before* the override session takes effect. A crash immediately after
//!    redemption leaves the code single-use and burned forever.
//! 2. **Monotonic-only timing — never survives restart/reboot/uncounted sleep:**
//!    an active session is timed strictly on [`MonotonicTime`] for at most its
//!    bound `duration_minutes`. It **ends immediately** upon service stop,
//!    crash/restart, reboot, or resume from a sleep the monotonic clock did not
//!    count. On startup, if [`OverrideSessionManager::new`] finds a persisted
//!    `open_session` marker from a prior run, it closes and clears it and emits
//!    [`OverrideEvent::Ended`] with [`OverrideEndReason::ServiceRestartOrReboot`]
//!    without ever resuming access. Work requiring a reboot uses a fresh code.
//! 3. **Blocklists always win (#125):** an active override session NEVER relaxes
//!    stage-1 mandatory blocklist denies.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::Duration;

use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_policy::decision::{Decision, ReasonCode};
use palisade_policy::mode::SessionKind;
use palisade_proto::events::Timestamp;
use palisade_proto::pki::otp::{
    EndpointOverrideKey, OtpError, OverrideMode, VerifyConfig, verify_override_code,
};
use serde::{Deserialize, Serialize};

/// Default maximum failed OTP attempts within the failure window (#120).
pub const DEFAULT_MAX_OTP_ATTEMPTS: u32 = 3;

/// Default sliding failure window: 15 minutes (#120).
pub const DEFAULT_OTP_FAILURE_WINDOW_SECS: u64 = 15 * 60;

/// Default base lockout duration: 60 minutes (#120).
pub const DEFAULT_OTP_LOCKOUT_SECS: u64 = 60 * 60;

/// Maximum progressive lockout duration: 24 hours.
pub const MAX_OTP_LOCKOUT_SECS: u64 = 24 * 60 * 60;

/// Maximum buffered full-detail activity records retained in memory per session.
pub const MAX_BUFFERED_ACTIVITY: usize = 10_000;

/// Progressive lockout policy for offline OTP entry (#120).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpLockoutPolicy {
    /// Failed attempts inside `failure_window_secs` before lockout (default `3`).
    pub max_attempts: u32,
    /// Sliding window over which failures count (default `900` = 15 minutes).
    pub failure_window_secs: u64,
    /// Base lockout duration in seconds (default `3600` = 60 minutes).
    pub base_lockout_secs: u64,
    /// Maximum progressive lockout duration in seconds (default 24 hours).
    pub max_lockout_secs: u64,
}

impl Default for OtpLockoutPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_OTP_ATTEMPTS,
            failure_window_secs: DEFAULT_OTP_FAILURE_WINDOW_SECS,
            base_lockout_secs: DEFAULT_OTP_LOCKOUT_SECS,
            max_lockout_secs: MAX_OTP_LOCKOUT_SECS,
        }
    }
}

impl OtpLockoutPolicy {
    /// Computes exponential backoff duration for the `strike`-th consecutive lockout (1-indexed).
    #[must_use]
    pub fn duration_for_strike(self, strike: u32) -> Duration {
        let shift = strike.saturating_sub(1).min(16);
        let mult = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let secs = self
            .base_lockout_secs
            .saturating_mul(mult)
            .min(self.max_lockout_secs);
        Duration::from_secs(secs)
    }
}

/// Durable marker proving a session was opened prior to a restart/crash (ADR 0018 rule 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSessionMarker {
    /// Session identifier.
    pub session_id: String,
    /// Deterministic code identifier (`otp-<counter>-<mode>-<duration>m`).
    pub code_id: String,
    /// Override mode.
    pub mode: OverrideMode,
    /// Bound session duration in minutes.
    pub duration_minutes: u32,
    /// User who entered the code.
    pub user: String,
}

/// Durable state persisted across restarts (counter, open-session marker, lockout) (#120, ADR 0018).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedOverrideState {
    /// Highest redeemed HOTP counter; all counters `<= last_used_counter` are burned.
    pub last_used_counter: u64,
    /// Present while a session is open. Finding `Some(_)` on startup means the
    /// agent stopped/crashed/rebooted and MUST close the session immediately (ADR 0018 rule 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_session: Option<OpenSessionMarker>,
    /// Consecutive lockout strikes (survives reboot per #120).
    #[serde(default)]
    pub lockout_strikes: u32,
    /// Persisted lockout expiry in UTC seconds (survives reboot per #120).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until_utc_secs: Option<i64>,
}

/// Persistence boundary for durable counter, open-session marker, and lockout state.
///
/// Production agents back this with the tamper-protected state store; tests
/// supply [`InMemoryOverrideStateStore`] or fault-injecting stores.
pub trait OverrideStateStore {
    /// Loads the latest persisted state.
    ///
    /// # Errors
    ///
    /// Returns a storage error message if the state cannot be read.
    fn load(&self) -> Result<PersistedOverrideState, String>;

    /// Durably persists `state` (must complete before an override session takes effect).
    ///
    /// # Errors
    ///
    /// Returns a storage error message if the write fails.
    fn save(&mut self, state: &PersistedOverrideState) -> Result<(), String>;
}

/// In-memory [`OverrideStateStore`] for tests and ephemeral simulations.
#[derive(Clone, Debug, Default)]
pub struct InMemoryOverrideStateStore {
    state: PersistedOverrideState,
    fail_next_save: bool,
}

impl InMemoryOverrideStateStore {
    /// Creates a store initialized with `state`.
    #[must_use]
    pub const fn with_state(state: PersistedOverrideState) -> Self {
        Self {
            state,
            fail_next_save: false,
        }
    }

    /// Causes the next [`OverrideStateStore::save`] call to fail (tests redeem-before-use).
    pub const fn fail_next_save(&mut self) {
        self.fail_next_save = true;
    }

    /// Returns a copy of the stored state.
    #[must_use]
    pub fn snapshot(&self) -> PersistedOverrideState {
        self.state.clone()
    }
}

impl OverrideStateStore for InMemoryOverrideStateStore {
    fn load(&self) -> Result<PersistedOverrideState, String> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &PersistedOverrideState) -> Result<(), String> {
        if self.fail_next_save {
            self.fail_next_save = false;
            return Err("simulated durable persistence failure".to_owned());
        }
        self.state = state.clone();
        Ok(())
    }
}

/// Why an override session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideEndReason {
    /// Monotonic duration elapsed.
    Expired,
    /// Ended early by the local user (`user_can_end == true`).
    EndedByUser,
    /// Revoked remotely by an administrator on check-in or push.
    RevokedRemote,
    /// Ended because the agent stopped, crashed, or the machine rebooted (ADR 0018 rule 3).
    ServiceRestartOrReboot,
    /// Ended because the machine resumed from an uncounted sleep (ADR 0018 rule 3).
    UncountedSleep,
}

/// Audit event emitted by [`OverrideSessionManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverrideEvent {
    /// A failed OTP attempt was recorded (`otp_failed`).
    OtpFailed {
        /// Number of failed attempts inside the sliding window.
        attempts_in_window: u32,
        /// Whether this failure triggered or extended a lockout.
        locked_out: bool,
        /// Remaining lockout duration in seconds (`0` if not locked out).
        lockout_remaining_secs: u64,
    },
    /// A valid OTP code started a new override session (`override_started`).
    Started {
        /// Session identifier.
        session_id: String,
        /// Non-secret code identifier.
        code_id: String,
        /// Override mode (`audit`, `learning`, `install`).
        mode: OverrideMode,
        /// Session duration in minutes.
        duration_minutes: u32,
        /// User who redeemed the code.
        user: String,
    },
    /// An override session ended (`override_ended`).
    Ended {
        /// Session identifier.
        session_id: String,
        /// Code identifier.
        code_id: String,
        /// Reason the session ended.
        reason: OverrideEndReason,
    },
}

/// Outcome of an execution/script/DLL/installer event observed during an override session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideActivityOutcome {
    /// Untrusted object ran under override audit/learning/install mode (would have been blocked).
    WouldBlock,
    /// Object was already explicitly allowed by policy.
    Allowed,
    /// Object was blocked by a mandatory blocklist (never overridden, #125).
    BlockedByBlocklist,
}

/// Full-detail activity record captured during an active override session (#120).
///
/// Captured for every execution, script, DLL load, and installer launch without
/// normal dedup/sampling so admins can review and bulk-trust afterwards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideActivity {
    /// Active override session ID.
    pub session_id: String,
    /// Timestamp when observed.
    pub occurred_at: Timestamp,
    /// Normalized file path.
    pub path: String,
    /// SHA-256 digest of the file, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Signer publisher name, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Origin metadata tag (e.g. URL, installer, removable), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Immediate parent process path, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// User principal running the process.
    pub user: String,
    /// Captured command line, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// Outcome under the override session.
    pub outcome: OverrideActivityOutcome,
}

/// Deduplicated per-file summary for bulk-trust review after an override session (#120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideReviewItem {
    /// File path.
    pub path: String,
    /// File SHA-256 digest, if observed.
    pub sha256: Option<String>,
    /// Signer publisher, if observed.
    pub signer: Option<String>,
    /// Number of executions observed during the session.
    pub execution_count: u64,
    /// Number of executions that would have been blocked without the override.
    pub would_block_count: u64,
    /// Number of executions blocked by mandatory blocklists during the session.
    pub blocklist_denied_count: u64,
}

/// Active in-memory override session timed strictly on [`MonotonicTime`] (ADR 0018 rule 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveOverrideSession {
    /// Unique session identifier.
    pub session_id: String,
    /// Non-secret code identifier derived from the redeemed counter.
    pub code_id: String,
    /// Burned HOTP counter.
    pub counter: u64,
    /// Bound override mode (`Audit`, `Learning`, or `Install`).
    pub mode: OverrideMode,
    /// Bound duration in minutes.
    pub duration_minutes: u32,
    /// Monotonic start reading.
    pub started_mono: MonotonicTime,
    /// Hard monotonic deadline (`started_mono + duration_minutes * 60s`).
    pub ends_mono: MonotonicTime,
    /// Wall-clock start time (informational/audit only — NEVER used to extend the session).
    pub started_utc: UtcTime,
    /// User who entered the override code.
    pub user: String,
    /// Endpoint hostname.
    pub host: String,
    /// Whether the local user may end this session early from the tray.
    pub user_can_end: bool,
}

impl ActiveOverrideSession {
    /// Returns `true` iff `now_mono` is strictly before [`Self::ends_mono`] and
    /// not before [`Self::started_mono`] (fail-closed on monotonic regression).
    #[must_use]
    pub const fn is_active(&self, now_mono: MonotonicTime) -> bool {
        now_mono.0 >= self.started_mono.0 && now_mono.0 < self.ends_mono.0
    }

    /// Remaining monotonic duration before auto-expiry.
    #[must_use]
    pub const fn remaining(&self, now_mono: MonotonicTime) -> Duration {
        if !self.is_active(now_mono) {
            return Duration::ZERO;
        }
        Duration::from_micros(self.ends_mono.0.saturating_sub(now_mono.0))
    }

    /// Policy engine [`SessionKind`] for this override session.
    ///
    /// Always maps to [`SessionKind::Audit`] so mandatory blocklists (#125) and
    /// `always_enforce` rules are never weakened.
    #[must_use]
    pub const fn policy_session_kind(&self) -> SessionKind {
        SessionKind::Audit
    }
}

/// Why redeeming an OTP code or ending a session failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverrideError {
    /// Too many recent failures; entry is temporarily locked out.
    LockedOut {
        /// Remaining lockout duration in seconds.
        remaining_secs: u64,
    },
    /// OTP verification failed (malformed code, wrong endpoint, replayed counter, or mismatch).
    Otp(OtpError),
    /// Durable state persistence failed before session activation (ADR 0018 redeem-before-use).
    PersistenceFailed(String),
    /// No active override session is running.
    NoActiveSession,
    /// Local user attempted to end a session when `user_can_end == false`.
    UserCannotEnd,
}

impl fmt::Display for OverrideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockedOut { remaining_secs } => {
                write!(f, "override code entry locked out for {remaining_secs}s")
            }
            Self::Otp(e) => write!(f, "{e}"),
            Self::PersistenceFailed(msg) => {
                write!(f, "failed to persist override state before use: {msg}")
            }
            Self::NoActiveSession => f.write_str("no active override session"),
            Self::UserCannotEnd => {
                f.write_str("policy forbids end users from ending override sessions")
            }
        }
    }
}

impl std::error::Error for OverrideError {}

/// Agent-side manager for offline override OTP redemption, lockout, active
/// sessions (ADR 0018 rule 3), and full-detail activity capture (#120).
pub struct OverrideSessionManager<S> {
    endpoint_key: EndpointOverrideKey,
    verify_cfg: VerifyConfig,
    lockout_policy: OtpLockoutPolicy,
    relax_explicit_denies: bool,
    user_can_end: bool,
    host: String,
    store: S,
    persisted: PersistedOverrideState,
    failures_mono: VecDeque<MonotonicTime>,
    locked_until_mono: Option<MonotonicTime>,
    active: Option<ActiveOverrideSession>,
    activity: Vec<OverrideActivity>,
    events: Vec<OverrideEvent>,
    next_session_seq: u64,
}

impl<S: OverrideStateStore> OverrideSessionManager<S> {
    /// Initializes the manager from durable storage `store`.
    ///
    /// **ADR 0018 rule 3:** if `store` holds an `open_session` marker from before
    /// a service stop, crash, or reboot, this constructor immediately closes it,
    /// clears the marker durably, and records [`OverrideEvent::Ended`] with
    /// [`OverrideEndReason::ServiceRestartOrReboot`]. The prior session is
    /// **never** resumed.
    ///
    /// If a progressive lockout was persisted across the reboot and `now_utc`
    /// is still before `locked_until_utc_secs`, the remaining lockout window is
    /// re-armed on `now_mono`.
    ///
    /// # Errors
    ///
    /// Returns [`OverrideError::PersistenceFailed`] if loading or clearing the
    /// startup marker fails.
    pub fn new(
        endpoint_key: EndpointOverrideKey,
        verify_cfg: VerifyConfig,
        lockout_policy: OtpLockoutPolicy,
        host: impl Into<String>,
        mut store: S,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Result<Self, OverrideError> {
        let mut persisted = store.load().map_err(OverrideError::PersistenceFailed)?;
        let mut events = Vec::new();

        // ADR 0018 rule 3: any open session found on startup MUST be closed immediately.
        if let Some(prev) = persisted.open_session.take() {
            store
                .save(&persisted)
                .map_err(OverrideError::PersistenceFailed)?;
            events.push(OverrideEvent::Ended {
                session_id: prev.session_id,
                code_id: prev.code_id,
                reason: OverrideEndReason::ServiceRestartOrReboot,
            });
        }

        // Re-arm any persisted lockout that survives reboot (#120).
        let locked_until_mono = persisted.locked_until_utc_secs.and_then(|until_secs| {
            let now_secs = now_utc.unix_secs();
            let rem_secs = until_secs.saturating_sub(now_secs);
            if rem_secs > 0 {
                let capped = u64::try_from(rem_secs)
                    .unwrap_or(lockout_policy.max_lockout_secs)
                    .min(lockout_policy.max_lockout_secs);
                Some(MonotonicTime(
                    now_mono.0.saturating_add(capped.saturating_mul(1_000_000)),
                ))
            } else {
                None
            }
        });

        Ok(Self {
            endpoint_key,
            verify_cfg,
            lockout_policy,
            relax_explicit_denies: false,
            user_can_end: true,
            host: host.into(),
            store,
            persisted,
            failures_mono: VecDeque::new(),
            locked_until_mono,
            active: None,
            activity: Vec::new(),
            events,
            next_session_seq: 1,
        })
    }

    /// Configures whether active override sessions may relax non-blocklist
    /// `policy_deny` rules (`override.relax_explicit_denies`, default `false`).
    /// Mandatory blocklists are NEVER relaxed regardless of this flag (#125).
    #[must_use]
    pub const fn with_relax_explicit_denies(mut self, allow: bool) -> Self {
        self.relax_explicit_denies = allow;
        self
    }

    /// Configures whether local users may end an active override session early.
    #[must_use]
    pub const fn with_user_can_end(mut self, allow: bool) -> Self {
        self.user_can_end = allow;
        self
    }

    /// Returns the highest redeemed HOTP counter.
    #[must_use]
    pub const fn last_used_counter(&self) -> u64 {
        self.persisted.last_used_counter
    }

    /// Returns remaining lockout seconds at `now_mono`, or `0` if not locked out.
    #[must_use]
    pub fn lockout_remaining_secs(&self, now_mono: MonotonicTime) -> u64 {
        let Some(until) = self.locked_until_mono else {
            return 0;
        };
        if now_mono.0 >= until.0 {
            0
        } else {
            until.0.saturating_sub(now_mono.0).div_ceil(1_000_000)
        }
    }

    /// Advances monotonic timers, expiring an active session once `now_mono >= ends_mono`.
    pub fn tick(&mut self, now_mono: MonotonicTime) {
        if let Some(until) = self.locked_until_mono
            && now_mono.0 >= until.0
        {
            self.locked_until_mono = None;
        }
        if let Some(session) = &self.active
            && !session.is_active(now_mono)
        {
            let expired = self.active.take();
            if let Some(s) = expired {
                self.clear_open_marker_and_emit(s, OverrideEndReason::Expired);
            }
        }
    }

    /// Returns the currently active override session at `now_mono`, if any.
    pub fn active_session(&mut self, now_mono: MonotonicTime) -> Option<&ActiveOverrideSession> {
        self.tick(now_mono);
        self.active.as_ref()
    }

    /// Returns the [`SessionKind`] to supply to `palisade-policy`'s `DeviceState`,
    /// or `None` if no override session is active at `now_mono`.
    pub fn policy_session_kind(&mut self, now_mono: MonotonicTime) -> Option<SessionKind> {
        self.active_session(now_mono)
            .map(ActiveOverrideSession::policy_session_kind)
    }

    /// Returns whether an active override session may relax `decision` (#120, #125).
    ///
    /// - Mandatory blocklist denies (`ReasonCode::MandatoryDeny`) are **NEVER** relaxed.
    /// - Non-blocklist explicit denies (`ReasonCode::ExplicitDeny`) are relaxed
    ///   only if `relax_explicit_denies` is explicitly enabled.
    pub fn can_relax_decision(&mut self, decision: &Decision, now_mono: MonotonicTime) -> bool {
        if self.active_session(now_mono).is_none() {
            return false;
        }
        match decision.reason_code() {
            ReasonCode::MandatoryDeny => false,
            ReasonCode::ExplicitDeny => self.relax_explicit_denies,
            _ => true,
        }
    }

    /// Verifies `candidate` OTP code offline and starts a monotonic-timed
    /// override session (#120, ADR 0018 rule 3).
    ///
    /// Persists the burned `last_used_counter` and `open_session` marker
    /// *before* activating the session (redeem-before-use).
    ///
    /// # Errors
    ///
    /// Returns [`OverrideError`] on lockout, invalid/replayed code, or
    /// persistence failure.
    pub fn redeem_code(
        &mut self,
        candidate: &str,
        user: impl Into<String>,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Result<&ActiveOverrideSession, OverrideError> {
        self.tick(now_mono);
        let rem = self.lockout_remaining_secs(now_mono);
        if rem > 0 {
            return Err(OverrideError::LockedOut {
                remaining_secs: rem,
            });
        }

        match verify_override_code(
            &self.endpoint_key,
            candidate,
            self.persisted.last_used_counter,
            &self.verify_cfg,
        ) {
            Ok(verified) => {
                let user = user.into();
                let session_id = format!("ovr-{}-{}", verified.counter, self.next_session_seq);
                self.next_session_seq = self.next_session_seq.saturating_add(1);

                // Prepare durable state update (redeem-before-use, ADR 0018 rule 3).
                let mut next_state = self.persisted.clone();
                next_state.last_used_counter = verified.counter;
                next_state.lockout_strikes = 0;
                next_state.locked_until_utc_secs = None;
                next_state.open_session = Some(OpenSessionMarker {
                    session_id: session_id.clone(),
                    code_id: verified.code_id.clone(),
                    mode: verified.mode,
                    duration_minutes: verified.duration_minutes,
                    user: user.clone(),
                });

                // Persist BEFORE activating the session in memory!
                self.store
                    .save(&next_state)
                    .map_err(OverrideError::PersistenceFailed)?;

                self.persisted = next_state;
                self.failures_mono.clear();
                self.locked_until_mono = None;

                let dur_micros = u64::from(verified.duration_minutes)
                    .saturating_mul(60)
                    .saturating_mul(1_000_000);
                let session = ActiveOverrideSession {
                    session_id: session_id.clone(),
                    code_id: verified.code_id.clone(),
                    counter: verified.counter,
                    mode: verified.mode,
                    duration_minutes: verified.duration_minutes,
                    started_mono: now_mono,
                    ends_mono: MonotonicTime(now_mono.0.saturating_add(dur_micros)),
                    started_utc: now_utc,
                    user: user.clone(),
                    host: self.host.clone(),
                    user_can_end: self.user_can_end,
                };
                self.events.push(OverrideEvent::Started {
                    session_id,
                    code_id: verified.code_id,
                    mode: verified.mode,
                    duration_minutes: verified.duration_minutes,
                    user,
                });
                self.active = Some(session);
                self.active.as_ref().ok_or(OverrideError::NoActiveSession)
            }
            Err(err) => {
                self.record_failure(now_mono, now_utc);
                Err(OverrideError::Otp(err))
            }
        }
    }

    fn record_failure(&mut self, now_mono: MonotonicTime, now_utc: UtcTime) {
        let window_micros = self
            .lockout_policy
            .failure_window_secs
            .saturating_mul(1_000_000);
        while let Some(&oldest) = self.failures_mono.front() {
            if now_mono.0.saturating_sub(oldest.0) >= window_micros {
                self.failures_mono.pop_front();
            } else {
                break;
            }
        }
        self.failures_mono.push_back(now_mono);
        let attempts = u32::try_from(self.failures_mono.len()).unwrap_or(u32::MAX);
        let max_attempts = self.lockout_policy.max_attempts.max(1);
        if attempts >= max_attempts {
            self.persisted.lockout_strikes = self.persisted.lockout_strikes.saturating_add(1);
            let dur = self
                .lockout_policy
                .duration_for_strike(self.persisted.lockout_strikes);
            let dur_secs = dur.as_secs();
            let dur_micros = dur_secs.saturating_mul(1_000_000);
            self.locked_until_mono = Some(MonotonicTime(now_mono.0.saturating_add(dur_micros)));
            self.persisted.locked_until_utc_secs = Some(
                now_utc
                    .unix_secs()
                    .saturating_add(i64::try_from(dur_secs).unwrap_or(i64::MAX)),
            );
            self.failures_mono.clear();
            let _ = self.store.save(&self.persisted);
            self.events.push(OverrideEvent::OtpFailed {
                attempts_in_window: attempts,
                locked_out: true,
                lockout_remaining_secs: dur_secs,
            });
        } else {
            self.events.push(OverrideEvent::OtpFailed {
                attempts_in_window: attempts,
                locked_out: false,
                lockout_remaining_secs: 0,
            });
        }
    }

    /// Ends the active session early at the local user's request (`user_can_end` required).
    ///
    /// # Errors
    ///
    /// Returns [`OverrideError::NoActiveSession`] or [`OverrideError::UserCannotEnd`].
    pub fn end_by_user(&mut self, now_mono: MonotonicTime) -> Result<(), OverrideError> {
        self.tick(now_mono);
        let Some(session) = &self.active else {
            return Err(OverrideError::NoActiveSession);
        };
        if !session.user_can_end {
            return Err(OverrideError::UserCannotEnd);
        }
        if let Some(s) = self.active.take() {
            self.clear_open_marker_and_emit(s, OverrideEndReason::EndedByUser);
        }
        Ok(())
    }

    /// Revokes the active override session remotely upon server check-in or push (#120).
    pub fn revoke_remote(&mut self, now_mono: MonotonicTime) -> bool {
        self.tick(now_mono);
        if let Some(s) = self.active.take() {
            self.clear_open_marker_and_emit(s, OverrideEndReason::RevokedRemote);
            true
        } else {
            false
        }
    }

    /// Immediately ends any active session when the machine resumes from an
    /// uncounted sleep (ADR 0018 rule 3).
    pub fn on_uncounted_sleep(&mut self) -> bool {
        if let Some(s) = self.active.take() {
            self.clear_open_marker_and_emit(s, OverrideEndReason::UncountedSleep);
            true
        } else {
            false
        }
    }

    /// Immediately ends any active session on graceful service stop (ADR 0018 rule 3).
    pub fn on_service_stop(&mut self) -> bool {
        if let Some(s) = self.active.take() {
            self.clear_open_marker_and_emit(s, OverrideEndReason::ServiceRestartOrReboot);
            true
        } else {
            false
        }
    }

    /// Burns unused server-expired counters on check-in (`last_used = max(last_used, floor)`).
    ///
    /// # Errors
    ///
    /// Returns [`OverrideError::PersistenceFailed`] if durable save fails.
    pub fn sync_burned_counter(&mut self, server_floor_counter: u64) -> Result<(), OverrideError> {
        if server_floor_counter > self.persisted.last_used_counter {
            self.persisted.last_used_counter = server_floor_counter;
            self.store
                .save(&self.persisted)
                .map_err(OverrideError::PersistenceFailed)?;
        }
        Ok(())
    }

    fn clear_open_marker_and_emit(
        &mut self,
        session: ActiveOverrideSession,
        reason: OverrideEndReason,
    ) {
        self.persisted.open_session = None;
        let _ = self.store.save(&self.persisted);
        self.events.push(OverrideEvent::Ended {
            session_id: session.session_id,
            code_id: session.code_id,
            reason,
        });
    }

    /// Captures a full-detail [`OverrideActivity`] record during an active
    /// override session (bypassing normal dedup/sampling per #120).
    ///
    /// Returns `true` if captured, or `false` if no session is active or the
    /// safety buffer cap was reached.
    pub fn record_activity(&mut self, activity: OverrideActivity, now_mono: MonotonicTime) -> bool {
        self.tick(now_mono);
        let Some(active) = &self.active else {
            return false;
        };
        if active.session_id != activity.session_id || self.activity.len() >= MAX_BUFFERED_ACTIVITY
        {
            return false;
        }
        self.activity.push(activity);
        true
    }

    /// Returns all buffered full-detail [`OverrideActivity`] records.
    #[must_use]
    pub fn buffered_activity(&self) -> &[OverrideActivity] {
        &self.activity
    }

    /// Produces a deduplicated per-file summary for bulk-trust review (#120).
    #[must_use]
    pub fn deduplicated_review_summary(&self) -> Vec<OverrideReviewItem> {
        let mut by_key: BTreeMap<(String, Option<String>), OverrideReviewItem> = BTreeMap::new();
        for ev in &self.activity {
            let key = (palisade_core::upcase::fold(&ev.path), ev.sha256.clone());
            let entry = by_key.entry(key).or_insert_with(|| OverrideReviewItem {
                path: ev.path.clone(),
                sha256: ev.sha256.clone(),
                signer: ev.signer.clone(),
                execution_count: 0,
                would_block_count: 0,
                blocklist_denied_count: 0,
            });
            entry.execution_count = entry.execution_count.saturating_add(1);
            match ev.outcome {
                OverrideActivityOutcome::WouldBlock => {
                    entry.would_block_count = entry.would_block_count.saturating_add(1);
                }
                OverrideActivityOutcome::BlockedByBlocklist => {
                    entry.blocklist_denied_count = entry.blocklist_denied_count.saturating_add(1);
                }
                OverrideActivityOutcome::Allowed => {}
            }
        }
        by_key.into_values().collect()
    }

    /// Drains buffered activity for upload upon reconnect/check-in.
    pub fn drain_activity(&mut self) -> Vec<OverrideActivity> {
        std::mem::take(&mut self.activity)
    }

    /// Drains emitted audit events (`otp_failed`, `override_started`, `override_ended`).
    pub fn drain_events(&mut self) -> Vec<OverrideEvent> {
        std::mem::take(&mut self.events)
    }

    /// Borrows the underlying store (primarily for inspection in tests).
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_policy::decision::TraceId;
    use palisade_policy::model::PolicyDocument;
    use palisade_proto::pki::otp::{
        CodeFormat, DurationSlots, OtpCode, TenantOverrideKey, derive_endpoint_key,
    };
    use serde_json::json;

    fn mono_s(s: u64) -> MonotonicTime {
        MonotonicTime(s * 1_000_000)
    }

    fn utc_s(s: i64) -> UtcTime {
        UtcTime(s * 1_000_000)
    }

    fn make_key(ep: &str) -> EndpointOverrideKey {
        let tenant = TenantOverrideKey::from_bytes([0x55; 32]);
        derive_endpoint_key(&tenant, ep).unwrap()
    }

    #[test]
    fn redeem_single_use_monotonic_expiry_and_adr0018_ends_on_restart_and_sleep() {
        let ep_key = make_key("ep-alpha");
        let slots = DurationSlots::default();
        let code1 = OtpCode::generate(
            &ep_key,
            slots,
            OverrideMode::Audit,
            60,
            1,
            CodeFormat::TenDigit,
        )
        .unwrap()
        .format_grouped();
        let code2 = OtpCode::generate(
            &ep_key,
            slots,
            OverrideMode::Install,
            15,
            2,
            CodeFormat::TenDigit,
        )
        .unwrap()
        .format_grouped();

        let store = InMemoryOverrideStateStore::default();
        let mut mgr = OverrideSessionManager::new(
            ep_key.clone(),
            VerifyConfig::default(),
            OtpLockoutPolicy::default(),
            "WKSTN-01",
            store,
            mono_s(100),
            utc_s(1_780_000_000),
        )
        .unwrap();

        // Redeem code 1 -> starts 60-minute Audit session and persists counter=1 + open_session.
        let s = mgr
            .redeem_code(&code1, "CORP\\tech", mono_s(100), utc_s(1_780_000_000))
            .unwrap();
        assert_eq!(s.mode, OverrideMode::Audit);
        assert_eq!(s.duration_minutes, 60);
        assert_eq!(s.policy_session_kind(), SessionKind::Audit);
        assert_eq!(mgr.last_used_counter(), 1);
        assert!(mgr.store().snapshot().open_session.is_some());

        // Replay of code 1 fails immediately (single-use).
        assert!(matches!(
            mgr.redeem_code(&code1, "CORP\\tech", mono_s(110), utc_s(1_780_000_010)),
            Err(OverrideError::Otp(OtpError::Mismatch))
        ));

        // Simulate crash / reboot: construct a new manager from the persisted snapshot.
        // ADR 0018 rule 3: session MUST NOT survive reboot; open_session is closed immediately!
        let persisted_after_crash = mgr.store().snapshot();
        let mut restarted = OverrideSessionManager::new(
            ep_key.clone(),
            VerifyConfig::default(),
            OtpLockoutPolicy::default(),
            "WKSTN-01",
            InMemoryOverrideStateStore::with_state(persisted_after_crash),
            mono_s(0),
            utc_s(1_780_000_100),
        )
        .unwrap();
        assert!(restarted.active_session(mono_s(5)).is_none());
        assert!(restarted.store().snapshot().open_session.is_none());
        assert_eq!(restarted.last_used_counter(), 1);
        let startup_events = restarted.drain_events();
        assert!(matches!(
            startup_events.as_slice(),
            [OverrideEvent::Ended {
                reason: OverrideEndReason::ServiceRestartOrReboot,
                ..
            }]
        ));

        // Redeem code 2, then simulate resume from uncounted sleep -> session ends immediately!
        restarted
            .redeem_code(&code2, "CORP\\tech", mono_s(10), utc_s(1_780_000_110))
            .unwrap();
        assert!(restarted.active_session(mono_s(20)).is_some());
        assert!(restarted.on_uncounted_sleep());
        assert!(restarted.active_session(mono_s(25)).is_none());
        let sleep_events = restarted.drain_events();
        assert!(sleep_events.iter().any(|e| matches!(
            e,
            OverrideEvent::Ended {
                reason: OverrideEndReason::UncountedSleep,
                ..
            }
        )));
    }

    #[test]
    fn redeem_before_use_refuses_activation_if_persistence_fails() {
        let ep_key = make_key("ep-beta");
        let code = OtpCode::generate(
            &ep_key,
            DurationSlots::default(),
            OverrideMode::Audit,
            15,
            1,
            CodeFormat::TenDigit,
        )
        .unwrap()
        .format_grouped();
        let mut store = InMemoryOverrideStateStore::default();
        store.fail_next_save();

        let mut mgr = OverrideSessionManager::new(
            ep_key,
            VerifyConfig::default(),
            OtpLockoutPolicy::default(),
            "WKSTN-02",
            store,
            mono_s(0),
            utc_s(1_780_000_000),
        )
        .unwrap();

        assert!(matches!(
            mgr.redeem_code(&code, "tech", mono_s(10), utc_s(1_780_000_010)),
            Err(OverrideError::PersistenceFailed(_))
        ));
        assert!(mgr.active_session(mono_s(10)).is_none());
    }

    #[test]
    fn progressive_lockout_doubles_on_strikes_and_survives_reboot() {
        let ep_key = make_key("ep-gamma");
        let policy = OtpLockoutPolicy {
            max_attempts: 3,
            failure_window_secs: 900,
            base_lockout_secs: 3600,
            max_lockout_secs: 86_400,
        };
        let mut mgr = OverrideSessionManager::new(
            ep_key.clone(),
            VerifyConfig::default(),
            policy,
            "WKSTN-03",
            InMemoryOverrideStateStore::default(),
            mono_s(0),
            utc_s(1_780_000_000),
        )
        .unwrap();

        // 3 bad attempts -> 60m lockout (strike 1).
        for i in 0u32..3 {
            assert!(matches!(
                mgr.redeem_code(
                    "000-000-0000",
                    "user",
                    mono_s(10 + u64::from(i)),
                    utc_s(1_780_000_010 + i64::from(i)),
                ),
                Err(OverrideError::Otp(OtpError::Mismatch))
            ));
        }
        assert_eq!(mgr.lockout_remaining_secs(mono_s(12)), 3600);
        assert!(matches!(
            mgr.redeem_code("000-000-0000", "user", mono_s(15), utc_s(1_780_000_015)),
            Err(OverrideError::LockedOut { .. })
        ));

        // Lockout survives reboot!
        let snap = mgr.store().snapshot();
        let mut after_reboot = OverrideSessionManager::new(
            ep_key,
            VerifyConfig::default(),
            policy,
            "WKSTN-03",
            InMemoryOverrideStateStore::with_state(snap),
            mono_s(0),
            utc_s(1_780_000_612), // 10 minutes after lockout began
        )
        .unwrap();
        assert!(after_reboot.lockout_remaining_secs(mono_s(0)) >= 2999);

        // After first lockout expires (3601s later), 3 more bad attempts -> 120m lockout (strike 2)!
        for i in 0u32..3 {
            let t_m = mono_s(3700 + u64::from(i));
            let t_u = utc_s(1_780_004_312 + i64::from(i));
            assert!(matches!(
                after_reboot.redeem_code("000-000-0000", "user", t_m, t_u),
                Err(OverrideError::Otp(OtpError::Mismatch))
            ));
        }
        assert_eq!(after_reboot.lockout_remaining_secs(mono_s(3702)), 7200);
    }

    #[test]
    fn activity_capture_and_blocklist_never_relaxed() {
        let ep_key = make_key("ep-delta");
        let code = OtpCode::generate(
            &ep_key,
            DurationSlots::default(),
            OverrideMode::Audit,
            60,
            1,
            CodeFormat::TenDigit,
        )
        .unwrap()
        .format_grouped();
        let mut mgr = OverrideSessionManager::new(
            ep_key,
            VerifyConfig::default(),
            OtpLockoutPolicy::default(),
            "WKSTN-04",
            InMemoryOverrideStateStore::default(),
            mono_s(0),
            utc_s(1_780_000_000),
        )
        .unwrap();

        let session_id = mgr
            .redeem_code(&code, "CORP\\alice", mono_s(10), utc_s(1_780_000_010))
            .unwrap()
            .session_id
            .clone();

        // Mandatory deny decision must NEVER be relaxed.
        let doc = PolicyDocument::from_json(
            &json!({
                "schema_version": "1.0.0",
                "policy": {
                    "id": "01936b2e-8c4a-7001-9f21-000000000001",
                    "name": "P",
                    "revision": 1,
                    "mode": "enforce",
                    "rule_sets": ["01936b2e-8c4a-7002-9f21-000000000001"]
                },
                "rule_sets": [{
                    "id": "01936b2e-8c4a-7002-9f21-000000000001",
                    "name": "Blocklist",
                    "kind": "blocklist",
                    "mandatory": true,
                    "rules": [{
                        "id": "01936b2e-8c4a-7003-9f21-000000000001",
                        "name": "Bad",
                        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                        "action": {"type": "deny"}
                    }]
                }]
            })
            .to_string(),
        )
        .unwrap();
        let mand = Decision::from_rule(
            &doc.policy,
            &doc.rule_sets[0],
            &doc.rule_sets[0].rules[0],
            TraceId([1; 16]),
        )
        .unwrap();
        assert!(!mgr.can_relax_decision(&mand, mono_s(20)));

        // Capture full-detail activity (duplicates preserved in raw buffer, aggregated in review summary).
        let ts = Timestamp::from_unix_micros(1_780_000_020 * 1_000_000).unwrap();
        for _ in 0..3 {
            assert!(mgr.record_activity(
                OverrideActivity {
                    session_id: session_id.clone(),
                    occurred_at: ts,
                    path: r"C:\Temp\tool.exe".to_owned(),
                    sha256: Some("b".repeat(64)),
                    signer: None,
                    origin: Some("download".to_owned()),
                    parent: Some(r"C:\Windows\explorer.exe".to_owned()),
                    user: "CORP\\alice".to_owned(),
                    command_line: Some(r"C:\Temp\tool.exe --run".to_owned()),
                    outcome: OverrideActivityOutcome::WouldBlock,
                },
                mono_s(20),
            ));
        }
        assert_eq!(mgr.buffered_activity().len(), 3);
        let summary = mgr.deduplicated_review_summary();
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].execution_count, 3);
        assert_eq!(summary[0].would_block_count, 3);
        assert_eq!(mgr.drain_activity().len(), 3);
        assert!(mgr.buffered_activity().is_empty());
    }
}
