//! Suspended process launch, reparenting, hardening hook, and active elevation
//! session registry with graceful and forced expiry teardown (#149).
//!
//! # Lifecycle of a Brokered Process
//!
//! 1. [`ProcessLauncher::create_suspended`] creates the target process using
//!    the minted user-context primary token (`CreateProcessAsUserW` +
//!    `CREATE_SUSPENDED` + `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
//! 2. The broker immediately closes and zeroizes the minted token handle.
//! 3. [`ProcessLauncher::inspect_suspended_token`] reads back the actual token
//!    snapshot from the suspended process and verifies it via
//!    [`super::verify::verify_suspended_token`]. Any mismatch triggers an
//!    immediate forced termination before `ResumeThread`.
//! 4. [`ProcessLauncher::apply_hardening`] applies per-process hardening
//!    (`#154`) while the process is still suspended.
//! 5. For Path A, [`ProcessLauncher::cancel_original`] cancels/terminates the
//!    held unprivileged original launch.
//! 6. [`ProcessLauncher::resume`] resumes the primary thread.
//! 7. [`ElevationSessionRegistry`] tracks the running elevated process by
//!    [`ProcessKey`] (`(pid, create_time)`) so PID reuse cannot cause confusion,
//!    and enforces bounded run durations through two-phase graceful-then-forced
//!    expiry teardown.
//!
//! # Linked-Token Caveats on Active Sessions
//!
//! Each [`ActiveElevationSession`] retains its [`LinkedTokenCaveat`] so
//! diagnostics and audit logs clearly reflect whether the process runs on a
//! post-logon minted token (distinct from the user's original logon token and
//! without a native UAC `TokenLinkedToken` pair) or a restricted de-elevated
//! token. See [`super::token_plan`] for the full compatibility notes.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use palisade_core::platform::{MonotonicTime, ProcessKey, UtcTime};
use palisade_policy::elevation::ChildPolicy;
use serde::{Deserialize, Serialize};

use super::request::{FallbackOutcome, FileIdentity};
use super::token_plan::{
    AntiInjectionProcessDacl, LinkedTokenCaveat, MintedToken, TokenHandleId, TokenMintPlan,
};
use super::verify::ActualTokenSnapshot;

/// Per-process hardening parameters applied to the suspended process before
/// resume (`#154` seam).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessHardeningSpec {
    /// Block shells and script hosts launched from this elevated process.
    pub shell_guard: bool,
    /// Application control policy evaluation still runs on elevated children
    /// (ISM-0846).
    pub child_policy_enforced: bool,
    /// Prevent loading untrusted/user-writable DLLs into the elevated process.
    pub block_untrusted_dll_load: bool,
    /// Anti-injection process DACL applied to the process object.
    pub anti_injection_dacl: AntiInjectionProcessDacl,
    /// Optional protected staging path when the binary was copied to defeat
    /// remote/network TOCTOU races.
    pub staged_image_path: Option<String>,
}

/// Complete launch plan produced by the broker from an [`ElevationRequest`] and
/// [`ElevationDecision`].
///
/// [`ElevationRequest`]: super::request::ElevationRequest
/// [`ElevationDecision`]: super::request::ElevationDecision
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchPlan {
    /// Unique identifier for this elevation instance.
    pub elevation_id: String,
    /// Matching policy rule ID.
    pub rule_id: String,
    /// Profile name used for the token.
    pub profile_id: String,
    /// Verified executable path (or protected staging path).
    pub target_path: String,
    /// Bound file identity verified immediately before launch.
    pub expected_file_identity: FileIdentity,
    /// Token minting and reparenting plan.
    pub token_plan: TokenMintPlan,
    /// Per-process hardening applied while suspended.
    pub hardening: ProcessHardeningSpec,
    /// Child-process inheritance / re-evaluation policy (`#154`, ISM-0846).
    pub child_policy: ChildPolicy,
    /// Optional run-duration limit in seconds.
    pub run_duration_limit_secs: Option<u64>,
    /// Graceful teardown window in seconds before forced termination on expiry.
    pub grace_period_secs: u64,
    /// Non-elevated fallback outcome on error.
    pub fallback_on_error: FallbackOutcome,
    /// For Path A: the original unprivileged process to cancel/terminate once
    /// the elevated replacement is verified.
    pub original_process_to_cancel: Option<ProcessKey>,
}

/// Handle metadata for a newly created process held in `CREATE_SUSPENDED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspendedProcess {
    /// Process identity `(pid, create_time)`.
    pub key: ProcessKey,
    /// Reparented parent PID (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
    pub parent_pid: u32,
    /// Launched executable image path.
    pub image_path: String,
    /// Handle ID of the minted token used to create this process.
    pub token_handle_id: TokenHandleId,
}

/// Category of process-launcher failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchErrorKind {
    /// `CreateProcessAsUserW` failed.
    CreateFailed,
    /// Querying the suspended process's actual token failed.
    InspectTokenFailed,
    /// Applying per-process hardening while suspended failed.
    HardeningFailed,
    /// `ResumeThread` failed.
    ResumeFailed,
    /// `TerminateProcess` or graceful close signal failed.
    TerminateFailed,
    /// Cancelling the original Path A process failed.
    CancelOriginalFailed,
    /// Waiting for exit code (`--wait`) failed.
    WaitFailed,
}

/// Error returned by [`ProcessLauncher`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchError {
    /// Error category.
    pub kind: LaunchErrorKind,
    /// Optional Win32 error code for audit events.
    pub win32_error: Option<u32>,
    /// Optional NTSTATUS code for audit events.
    pub ntstatus: Option<i32>,
    /// Diagnostic message.
    pub message: String,
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)?;
        if let Some(w) = self.win32_error {
            write!(f, " (win32=0x{w:08x})")?;
        }
        if let Some(nt) = self.ntstatus {
            write!(f, " (ntstatus=0x{nt:08x})")?;
        }
        Ok(())
    }
}

impl std::error::Error for LaunchError {}

/// Safe OS seam for suspended process creation, post-creation token inspection,
/// hardening, resume, termination, and exit-code waiting.
pub trait ProcessLauncher: Send + Sync {
    /// Creates the target process suspended (`CREATE_SUSPENDED`) with `token`
    /// and reparented per `plan.token_plan.reparent`.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::CreateFailed`].
    fn create_suspended(
        &self,
        plan: &LaunchPlan,
        token: &MintedToken,
        now_utc: UtcTime,
    ) -> Result<SuspendedProcess, LaunchError>;

    /// Reads back the actual token and process security attributes from the
    /// suspended process before resume.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::InspectTokenFailed`].
    fn inspect_suspended_token(
        &self,
        proc: &SuspendedProcess,
    ) -> Result<ActualTokenSnapshot, LaunchError>;

    /// Applies per-process hardening (`#154`) while the process is suspended.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::HardeningFailed`].
    fn apply_hardening(
        &self,
        proc: &SuspendedProcess,
        hardening: &ProcessHardeningSpec,
    ) -> Result<(), LaunchError>;

    /// Resumes the suspended process's primary thread after verification and
    /// hardening have succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::ResumeFailed`].
    fn resume(&self, proc: &SuspendedProcess) -> Result<(), LaunchError>;

    /// Requests graceful teardown (`force == false`, e.g., `WM_CLOSE` /
    /// `CTRL_CLOSE_EVENT`) or forces immediate termination (`force == true`,
    /// `TerminateProcess`).
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::TerminateFailed`].
    fn terminate(&self, key: ProcessKey, force: bool) -> Result<(), LaunchError>;

    /// Cancels or terminates the held unprivileged original process on Path A.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::CancelOriginalFailed`].
    fn cancel_original(&self, key: ProcessKey) -> Result<(), LaunchError>;

    /// Waits for `key` to exit and returns its exit code (for `pal elevate --wait`).
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] with [`LaunchErrorKind::WaitFailed`].
    fn wait_exit_code(&self, key: ProcessKey) -> Result<Option<i32>, LaunchError>;
}

// ---------------------------------------------------------------------------
// Active elevation session registry & expiry teardown
// ---------------------------------------------------------------------------

/// Why an active elevation session was terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionTerminationReason {
    /// The session's `run_duration_limit` elapsed.
    Expired,
    /// An administrator or policy change explicitly revoked the session.
    Revoked,
    /// The owning user signed out of the interactive session.
    UserLogoff,
    /// The elevation broker is shutting down.
    BrokerShutdown,
}

/// Lifecycle state of an active elevation session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// Running normally within its time bound.
    Active,
    /// Graceful teardown signal was sent; forced termination will run if the
    /// process has not exited by `deadline_mono`.
    GracefulTeardownPending {
        /// Monotonic timestamp when graceful teardown began.
        initiated_at_mono: MonotonicTime,
        /// Monotonic deadline after which forced termination is issued.
        deadline_mono: MonotonicTime,
    },
    /// Process was terminated by the broker.
    Terminated {
        /// Why it was terminated.
        reason: SessionTerminationReason,
        /// Whether forced termination (`TerminateProcess`) was used.
        forced: bool,
    },
    /// Process exited on its own before forced teardown.
    Exited {
        /// Exit code, if observed.
        exit_code: Option<i32>,
    },
}

/// An active elevated process tracked in the agent's elevation session registry.
///
/// Keyed by `(pid, create_time)` ([`ProcessKey`]) so PID reuse cannot cause
/// cross-process confusion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveElevationSession {
    /// Elevated process ID.
    pub pid: u32,
    /// Process creation timestamp (paired with `pid` as [`ProcessKey`]).
    pub create_time: UtcTime,
    /// Unique elevation instance ID.
    pub elevation_id: String,
    /// Matching policy rule ID.
    pub rule_id: String,
    /// Applied token profile ID/name.
    pub profile_id: String,
    /// Owning interactive user SID.
    pub user_sid: String,
    /// Interactive session ID.
    pub session_id: u32,
    /// Original reparented parent PID.
    pub parent_pid: u32,
    /// Launched executable path.
    pub image_path: String,
    /// Verified SHA-256 digest of the launched executable.
    pub image_sha256: String,
    /// Wall-clock start timestamp.
    pub started_at: UtcTime,
    /// Monotonic start timestamp (resists wall-clock rollback tampering).
    pub started_mono: MonotonicTime,
    /// Wall-clock expiry timestamp, if time-bounded.
    pub expires_at: Option<UtcTime>,
    /// Monotonic expiry timestamp, if time-bounded.
    pub expires_mono: Option<MonotonicTime>,
    /// Graceful teardown window in seconds before forced kill.
    pub grace_period_secs: u64,
    /// Current lifecycle state.
    pub state: SessionState,
    /// Documented linked-token caveat for this session's minted token.
    pub linked_token_caveat: LinkedTokenCaveat,
}

impl ActiveElevationSession {
    /// Returns the PID-reuse-safe [`ProcessKey`] for this session.
    #[must_use]
    pub const fn process_key(&self) -> ProcessKey {
        ProcessKey {
            pid: self.pid,
            created: self.create_time,
        }
    }

    /// Returns true if the session has reached or passed its expiry bound on
    /// either the monotonic clock (tamper-resistant) or the wall clock.
    #[must_use]
    pub fn is_expired(&self, now_utc: UtcTime, now_mono: MonotonicTime) -> bool {
        let mono_expired = self.expires_mono.is_some_and(|exp| now_mono.0 >= exp.0);
        let wall_expired = self.expires_at.is_some_and(|exp| now_utc.0 >= exp.0);
        mono_expired || wall_expired
    }
}

/// One teardown action executed by [`ElevationSessionRegistry::sweep_expired`]
/// or revocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeardownAction {
    /// Target process key.
    pub key: ProcessKey,
    /// Elevation ID.
    pub elevation_id: String,
    /// User SID owning the session.
    pub user_sid: String,
    /// `false` for graceful teardown signal; `true` for forced termination.
    pub forced: bool,
    /// Grace period in seconds (relevant when `forced == false`).
    pub grace_period_secs: u64,
    /// Reason for teardown.
    pub reason: SessionTerminationReason,
    /// Error message if the OS terminate call failed.
    pub error: Option<String>,
}

/// Error returned when inserting into [`ElevationSessionRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Active session capacity reached.
    CapacityExceeded {
        /// Maximum allowed concurrent active sessions.
        max_sessions: usize,
    },
    /// A session with the exact same [`ProcessKey`] is already registered.
    DuplicateProcessKey(ProcessKey),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded { max_sessions } => {
                write!(f, "elevation session registry full (max {max_sessions})")
            }
            Self::DuplicateProcessKey(key) => {
                write!(f, "duplicate active elevation session for process {key}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// Registry of active elevated processes keyed by [`ProcessKey`]
/// (`(pid, create_time)`), supporting graceful and forced expiry teardown.
#[derive(Clone, Debug)]
pub struct ElevationSessionRegistry {
    max_sessions: usize,
    active: BTreeMap<ProcessKey, ActiveElevationSession>,
    completed: Vec<ActiveElevationSession>,
}

impl ElevationSessionRegistry {
    /// Creates an empty registry with a ceiling of `max_sessions` concurrent
    /// active sessions.
    #[must_use]
    pub const fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions,
            active: BTreeMap::new(),
            completed: Vec::new(),
        }
    }

    /// Registers a newly resumed elevated process.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::CapacityExceeded`] or
    /// [`RegistryError::DuplicateProcessKey`].
    pub fn register(&mut self, session: ActiveElevationSession) -> Result<(), RegistryError> {
        let key = session.process_key();
        if self.active.contains_key(&key) {
            return Err(RegistryError::DuplicateProcessKey(key));
        }
        if self.active.len() >= self.max_sessions {
            return Err(RegistryError::CapacityExceeded {
                max_sessions: self.max_sessions,
            });
        }
        self.active.insert(key, session);
        Ok(())
    }

    /// Looks up an active session by `(pid, create_time)`.
    #[must_use]
    pub fn get(&self, key: ProcessKey) -> Option<&ActiveElevationSession> {
        self.active.get(&key)
    }

    /// Looks up an active session by its `elevation_id`.
    #[must_use]
    pub fn get_by_elevation_id(&self, elevation_id: &str) -> Option<&ActiveElevationSession> {
        self.active
            .values()
            .find(|s| s.elevation_id == elevation_id)
    }

    /// Number of currently active (including graceful-teardown-pending) sessions.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// All currently active sessions in [`ProcessKey`] order.
    pub fn active_sessions(&self) -> impl Iterator<Item = &ActiveElevationSession> {
        self.active.values()
    }

    /// Completed (exited or terminated) sessions retained for audit inspection.
    #[must_use]
    pub fn completed_sessions(&self) -> &[ActiveElevationSession] {
        &self.completed
    }

    /// Records that a tracked process exited naturally (including during a
    /// graceful teardown window), removing it from the active map.
    pub fn record_exit(
        &mut self,
        key: ProcessKey,
        exit_code: Option<i32>,
    ) -> Option<ActiveElevationSession> {
        let mut session = self.active.remove(&key)?;
        session.state = SessionState::Exited { exit_code };
        self.completed.push(session.clone());
        Some(session)
    }

    /// Sweeps all active sessions for expiry at `(now_utc, now_mono)`:
    ///
    /// - Active expired sessions with `grace_period_secs > 0` receive a
    ///   graceful teardown signal (`launcher.terminate(key, false)`) and move
    ///   to [`SessionState::GracefulTeardownPending`].
    /// - Active expired sessions with `grace_period_secs == 0`, or sessions
    ///   whose grace deadline has elapsed (`now_mono >= deadline_mono`), are
    ///   force-terminated (`launcher.terminate(key, true)`) and moved to the
    ///   completed list.
    pub fn sweep_expired(
        &mut self,
        now_utc: UtcTime,
        now_mono: MonotonicTime,
        launcher: &dyn ProcessLauncher,
    ) -> Vec<TeardownAction> {
        let keys: Vec<ProcessKey> = self.active.keys().copied().collect();
        let mut actions = Vec::new();
        let mut to_complete: Vec<(ProcessKey, SessionTerminationReason)> = Vec::new();

        for key in keys {
            let Some(session) = self.active.get_mut(&key) else {
                continue;
            };
            match session.state {
                SessionState::Active if session.is_expired(now_utc, now_mono) => {
                    if session.grace_period_secs > 0 {
                        let err = launcher.terminate(key, false).err().map(|e| e.to_string());
                        let grace_micros = session.grace_period_secs.saturating_mul(1_000_000);
                        let deadline_mono = MonotonicTime(now_mono.0.saturating_add(grace_micros));
                        session.state = SessionState::GracefulTeardownPending {
                            initiated_at_mono: now_mono,
                            deadline_mono,
                        };
                        actions.push(TeardownAction {
                            key,
                            elevation_id: session.elevation_id.clone(),
                            user_sid: session.user_sid.clone(),
                            forced: false,
                            grace_period_secs: session.grace_period_secs,
                            reason: SessionTerminationReason::Expired,
                            error: err,
                        });
                    } else {
                        let err = launcher.terminate(key, true).err().map(|e| e.to_string());
                        actions.push(TeardownAction {
                            key,
                            elevation_id: session.elevation_id.clone(),
                            user_sid: session.user_sid.clone(),
                            forced: true,
                            grace_period_secs: 0,
                            reason: SessionTerminationReason::Expired,
                            error: err,
                        });
                        to_complete.push((key, SessionTerminationReason::Expired));
                    }
                }
                SessionState::GracefulTeardownPending { deadline_mono, .. }
                    if now_mono.0 >= deadline_mono.0 =>
                {
                    let err = launcher.terminate(key, true).err().map(|e| e.to_string());
                    actions.push(TeardownAction {
                        key,
                        elevation_id: session.elevation_id.clone(),
                        user_sid: session.user_sid.clone(),
                        forced: true,
                        grace_period_secs: session.grace_period_secs,
                        reason: SessionTerminationReason::Expired,
                        error: err,
                    });
                    to_complete.push((key, SessionTerminationReason::Expired));
                }
                _ => {}
            }
        }

        for (key, reason) in to_complete {
            if let Some(mut session) = self.active.remove(&key) {
                session.state = SessionState::Terminated {
                    reason,
                    forced: true,
                };
                self.completed.push(session);
            }
        }

        actions
    }

    /// Explicitly revokes one active session, using graceful or forced teardown.
    pub fn revoke_session(
        &mut self,
        key: ProcessKey,
        force: bool,
        reason: SessionTerminationReason,
        now_mono: MonotonicTime,
        launcher: &dyn ProcessLauncher,
    ) -> Option<TeardownAction> {
        let session = self.active.get_mut(&key)?;
        let err = launcher.terminate(key, force).err().map(|e| e.to_string());
        let action = TeardownAction {
            key,
            elevation_id: session.elevation_id.clone(),
            user_sid: session.user_sid.clone(),
            forced: force,
            grace_period_secs: session.grace_period_secs,
            reason,
            error: err,
        };
        if force || session.grace_period_secs == 0 {
            if let Some(mut removed) = self.active.remove(&key) {
                removed.state = SessionState::Terminated {
                    reason,
                    forced: true,
                };
                self.completed.push(removed);
            }
        } else {
            let grace_micros = session.grace_period_secs.saturating_mul(1_000_000);
            session.state = SessionState::GracefulTeardownPending {
                initiated_at_mono: now_mono,
                deadline_mono: MonotonicTime(now_mono.0.saturating_add(grace_micros)),
            };
        }
        Some(action)
    }

    /// Revokes all active sessions belonging to `user_sid` (for example on
    /// logoff or security revocation).
    pub fn revoke_user(
        &mut self,
        user_sid: &str,
        force: bool,
        reason: SessionTerminationReason,
        now_mono: MonotonicTime,
        launcher: &dyn ProcessLauncher,
    ) -> Vec<TeardownAction> {
        let keys: Vec<ProcessKey> = self
            .active
            .values()
            .filter(|s| s.user_sid.trim().eq_ignore_ascii_case(user_sid.trim()))
            .map(ActiveElevationSession::process_key)
            .collect();
        keys.into_iter()
            .filter_map(|key| self.revoke_session(key, force, reason, now_mono, launcher))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Deterministic MockProcessLauncher for cross-platform testing
// ---------------------------------------------------------------------------

/// Recorded state of a simulated process in [`MockProcessLauncher`].
#[derive(Clone, Debug)]
pub struct MockProcessState {
    /// Process identity `(pid, create_time)`.
    pub key: ProcessKey,
    /// Reparented parent PID.
    pub parent_pid: u32,
    /// Exact command line passed to creation.
    pub exact_cmdline: String,
    /// Working directory passed to creation.
    pub cwd: String,
    /// Desktop passed to creation.
    pub desktop: String,
    /// Token snapshot attached to the process.
    pub token_snapshot: ActualTokenSnapshot,
    /// Whether `apply_hardening` succeeded.
    pub hardened: bool,
    /// Whether `resume` was called.
    pub resumed: bool,
    /// Number of graceful teardown signals received.
    pub graceful_terminate_calls: u32,
    /// Number of forced terminate calls received.
    pub force_terminate_calls: u32,
    /// Optional exit code returned by `wait_exit_code`.
    pub exit_code: Option<i32>,
}

/// Fault-injection toggles for [`MockProcessLauncher`].
#[derive(Clone, Debug, Default)]
pub struct MockLaunchFaults {
    /// Fail `create_suspended` with this error.
    pub fail_create: Option<LaunchError>,
    /// Fail `inspect_suspended_token` with this error.
    pub fail_inspect: Option<LaunchError>,
    /// Override the snapshot returned by `inspect_suspended_token`.
    pub override_inspected_snapshot: Option<ActualTokenSnapshot>,
    /// Fail `apply_hardening` with this error.
    pub fail_hardening: Option<LaunchError>,
    /// Fail `resume` with this error.
    pub fail_resume: Option<LaunchError>,
    /// Fail `terminate` with this error.
    pub fail_terminate: Option<LaunchError>,
    /// Exit code returned by `wait_exit_code`.
    pub default_exit_code: Option<i32>,
}

/// Deterministic in-memory [`ProcessLauncher`] for cross-platform broker tests.
#[derive(Debug)]
pub struct MockProcessLauncher {
    next_pid: AtomicU32,
    processes: Mutex<BTreeMap<ProcessKey, MockProcessState>>,
    cancelled_originals: Mutex<Vec<ProcessKey>>,
    faults: Mutex<MockLaunchFaults>,
}

impl Default for MockProcessLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl MockProcessLauncher {
    /// Creates a new deterministic mock launcher starting at PID 5000.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_pid: AtomicU32::new(5000),
            processes: Mutex::new(BTreeMap::new()),
            cancelled_originals: Mutex::new(Vec::new()),
            faults: Mutex::new(MockLaunchFaults {
                fail_create: None,
                fail_inspect: None,
                override_inspected_snapshot: None,
                fail_hardening: None,
                fail_resume: None,
                fail_terminate: None,
                default_exit_code: Some(0),
            }),
        }
    }

    /// Replaces the fault configuration.
    pub fn set_faults(&self, faults: MockLaunchFaults) {
        if let Ok(mut g) = self.faults.lock() {
            *g = faults;
        }
    }

    /// Forces the next allocated PID (useful for testing PID-reuse safety).
    pub fn set_next_pid(&self, pid: u32) {
        self.next_pid.store(pid, Ordering::Relaxed);
    }

    /// Returns a clone of all simulated process records.
    #[must_use]
    pub fn all_processes(&self) -> Vec<MockProcessState> {
        self.processes
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the simulated state of `key`, if created.
    #[must_use]
    pub fn process(&self, key: ProcessKey) -> Option<MockProcessState> {
        self.processes.lock().ok()?.get(&key).cloned()
    }

    /// Returns all Path A original processes cancelled by the broker.
    #[must_use]
    pub fn cancelled_originals(&self) -> Vec<ProcessKey> {
        self.cancelled_originals
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default()
    }
}

impl ProcessLauncher for MockProcessLauncher {
    fn create_suspended(
        &self,
        plan: &LaunchPlan,
        token: &MintedToken,
        now_utc: UtcTime,
    ) -> Result<SuspendedProcess, LaunchError> {
        let faults = self.faults.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(err) = faults.fail_create {
            return Err(err);
        }

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let key = ProcessKey {
            pid,
            created: now_utc,
        };
        let parent_pid = plan.token_plan.reparent.parent_process.pid;

        let state = MockProcessState {
            key,
            parent_pid,
            exact_cmdline: plan.token_plan.reparent.exact_cmdline.clone(),
            cwd: plan.token_plan.reparent.cwd.clone(),
            desktop: plan.token_plan.reparent.desktop.clone(),
            token_snapshot: token.snapshot.clone(),
            hardened: false,
            resumed: false,
            graceful_terminate_calls: 0,
            force_terminate_calls: 0,
            exit_code: faults.default_exit_code,
        };

        if let Ok(mut map) = self.processes.lock() {
            map.insert(key, state);
        }

        Ok(SuspendedProcess {
            key,
            parent_pid,
            image_path: plan.target_path.clone(),
            token_handle_id: token.handle_id,
        })
    }

    fn inspect_suspended_token(
        &self,
        proc: &SuspendedProcess,
    ) -> Result<ActualTokenSnapshot, LaunchError> {
        let faults = self.faults.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(err) = faults.fail_inspect {
            return Err(err);
        }
        if let Some(overridden) = faults.override_inspected_snapshot {
            return Ok(overridden);
        }
        let map = self.processes.lock().map_err(|_| LaunchError {
            kind: LaunchErrorKind::InspectTokenFailed,
            win32_error: None,
            ntstatus: None,
            message: "mock launcher lock poisoned".to_owned(),
        })?;
        map.get(&proc.key)
            .map(|p| p.token_snapshot.clone())
            .ok_or_else(|| LaunchError {
                kind: LaunchErrorKind::InspectTokenFailed,
                win32_error: Some(87), // ERROR_INVALID_PARAMETER
                ntstatus: None,
                message: format!("suspended process {} not found", proc.key),
            })
    }

    fn apply_hardening(
        &self,
        proc: &SuspendedProcess,
        _hardening: &ProcessHardeningSpec,
    ) -> Result<(), LaunchError> {
        let faults = self.faults.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(err) = faults.fail_hardening {
            return Err(err);
        }
        let mut map = self.processes.lock().map_err(|_| LaunchError {
            kind: LaunchErrorKind::HardeningFailed,
            win32_error: None,
            ntstatus: None,
            message: "mock launcher lock poisoned".to_owned(),
        })?;
        let Some(state) = map.get_mut(&proc.key) else {
            return Err(LaunchError {
                kind: LaunchErrorKind::HardeningFailed,
                win32_error: Some(87),
                ntstatus: None,
                message: format!("suspended process {} not found", proc.key),
            });
        };
        state.hardened = true;
        Ok(())
    }

    fn resume(&self, proc: &SuspendedProcess) -> Result<(), LaunchError> {
        let faults = self.faults.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(err) = faults.fail_resume {
            return Err(err);
        }
        let mut map = self.processes.lock().map_err(|_| LaunchError {
            kind: LaunchErrorKind::ResumeFailed,
            win32_error: None,
            ntstatus: None,
            message: "mock launcher lock poisoned".to_owned(),
        })?;
        let Some(state) = map.get_mut(&proc.key) else {
            return Err(LaunchError {
                kind: LaunchErrorKind::ResumeFailed,
                win32_error: Some(87),
                ntstatus: None,
                message: format!("suspended process {} not found", proc.key),
            });
        };
        state.resumed = true;
        Ok(())
    }

    fn terminate(&self, key: ProcessKey, force: bool) -> Result<(), LaunchError> {
        let faults = self.faults.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(err) = faults.fail_terminate {
            return Err(err);
        }
        let mut map = self.processes.lock().map_err(|_| LaunchError {
            kind: LaunchErrorKind::TerminateFailed,
            win32_error: None,
            ntstatus: None,
            message: "mock launcher lock poisoned".to_owned(),
        })?;
        if let Some(state) = map.get_mut(&key) {
            if force {
                state.force_terminate_calls = state.force_terminate_calls.saturating_add(1);
            } else {
                state.graceful_terminate_calls = state.graceful_terminate_calls.saturating_add(1);
            }
        }
        Ok(())
    }

    fn cancel_original(&self, key: ProcessKey) -> Result<(), LaunchError> {
        if let Ok(mut list) = self.cancelled_originals.lock() {
            list.push(key);
        }
        Ok(())
    }

    fn wait_exit_code(&self, key: ProcessKey) -> Result<Option<i32>, LaunchError> {
        let map = self.processes.lock().map_err(|_| LaunchError {
            kind: LaunchErrorKind::WaitFailed,
            win32_error: None,
            ntstatus: None,
            message: "mock launcher lock poisoned".to_owned(),
        })?;
        Ok(map.get(&key).and_then(|s| s.exit_code))
    }
}
