//! Privileged elevation broker and token minting architecture (#149).
//!
//! This module implements the safe (`#![forbid(unsafe_code)]`) elevation broker
//! pipeline inside `palisade-agent`. It orchestrates all three launch
//! interception paths, pre-launch TOCTOU target re-verification, user-context
//! token minting, suspended process creation with post-creation verification,
//! active session tracking, and fail-closed error handling.
//!
//! # Architecture Overview
//!
//! All launch interception paths converge on a single internal pipeline:
//!
//! ```text
//! Path A (Policy Pre-Launch)  ─┐
//! Path B (UAC Consent / #155) ─┼─► ElevationRequest ─► validate_request ─► TOCTOU pin & hash
//! Path C (IPC / CLI / #155)   ─┘         │
//!                                        ▼
//!                                 ElevationDecision
//!                                        │
//!                                        ▼
//!                           TokenMintPlan + LaunchPlan
//!                                        │
//!                                        ▼
//!                      TokenBuilder::mint (same user SID!)
//!                                        │
//!                                        ▼
//!                    ProcessLauncher::create_suspended
//!                       (immediately close/zeroize token)
//!                                        │
//!                                        ▼
//!                verify_suspended_token (ANY mismatch => kill!)
//!                                        │
//!                                        ▼
//!                apply_hardening (#154) ─► resume ─► Registry
//! ```
//!
//! # Core Security Invariants
//!
//! 1. **Same-user token modification (never SYSTEM relaunch):** Every elevated
//!    process runs under the requesting user's own SID, logon SID, and session
//!    ID (`TokenSessionId`), preserving `HKCU`, rebuilt environment blocks, and
//!    mapped-drive / SMB network credentials. Minting for `S-1-5-18` (SYSTEM)
//!    or Session 0 is unconditionally rejected at request validation, plan
//!    construction, token minting, and post-creation verification.
//! 2. **No profile overrides from callers:** Neither IPC nor UAC callers may
//!    name a token profile; profiles come exclusively from policy evaluation.
//! 3. **TOCTOU immunity:** Before launch, the target is pinned (deny-write
//!    sharing or protected staging copy), re-hashed (SHA-256), and matched
//!    against `(volume_serial, file_id, usn, last_write_utc)`. Any mismatch
//!    blocks execution unconditionally ([`FallbackOutcome::Block`]).
//! 4. **Post-creation suspended verification (fail closed):** Before
//!    `ResumeThread`, the broker inspects the newly created suspended process's
//!    actual token and compares it against the [`TokenMintPlan`]. Any mismatch
//!    terminates the suspended process before a single instruction runs and
//!    emits [`BrokerAuditEvent::TokenVerificationFailed`].
//! 5. **Fail closed, never elevated:** Every failure mode (watchdog timeout,
//!    unhealthy broker, IPC error, mint failure, create failure, verification
//!    mismatch, hardening error) resolves to a non-elevated outcome
//!    ([`FallbackOutcome::RunAsUser`] or [`FallbackOutcome::Block`]).
//! 6. **Essential Eight / ISM alignment:**
//!    - ISM-1508: per-process privilege elevation, never standing user admin.
//!    - ISM-1649: time-bounded just-in-time elevation with graceful/forced expiry.
//!    - ISM-0846: elevation does not exempt processes from application control;
//!      policy evaluation still applies to elevated children.
//!
//! # Platform & Multi-Session Notes
//!
//! - **RDS / multi-session:** Requests from session N never produce processes
//!   in session M (`session_id` is enforced across pipe impersonation, plan
//!   building, and post-creation token verification). Disconnected sessions are
//!   rejected when interactive confirmation is required.
//! - **Domain Controllers:** Have no local SAM account database; local group
//!   semantics and tamper protections differ and must follow directory policy.
//! - **Linked-token caveat:** Post-logon minted tokens are distinct from the
//!   user's original logon token and carry no native UAC `TokenLinkedToken`
//!   pair; see [`token_plan::LinkedTokenCaveat`].

#![forbid(unsafe_code)]

pub mod launcher;
pub mod request;
pub mod token_plan;
pub mod verify;

#[cfg(test)]
mod tests;

use palisade_core::platform::{Clock, MonotonicTime, ProcessKey, UtcTime};
use serde::{Deserialize, Serialize};

pub use launcher::{
    ActiveElevationSession, ElevationSessionRegistry, LaunchError, LaunchErrorKind, LaunchPlan,
    MockLaunchFaults, MockProcessLauncher, MockProcessState, ProcessHardeningSpec, ProcessLauncher,
    RegistryError, SessionState, SessionTerminationReason, SuspendedProcess, TeardownAction,
};
pub use request::{
    DEFAULT_DESKTOP, DEFAULT_NONCE_TTL_SECS, DEFAULT_RATE_LIMIT_PER_MINUTE,
    ELEVATION_PIPE_DACL_SDDL, ELEVATION_PIPE_NAME, ElevationAction, ElevationDecision,
    ElevationRequest, ExplicitRequestOrigin, FallbackOutcome, FileIdentity, FileRef,
    InterceptionPath, IpcElevationContext, LOCAL_SYSTEM_SID, MAX_CMDLINE_BYTES, MAX_CWD_BYTES,
    MAX_DESKTOP_BYTES, MAX_IPC_PAYLOAD_BYTES, MAX_NONCE_LEN, MAX_PATH_BYTES, MAX_TRACKED_NONCES,
    MIN_NONCE_LEN, MockTargetFileInspector, NonceTracker, PolicyPreLaunchContext, PreLaunchSource,
    ProcRef, RATE_LIMIT_WINDOW_MICROS, ReparseKind, RequestValidationError, SessionRateLimiter,
    SessionUser, TargetFileInspector, TargetFileSnapshot, TargetInspectError, UacConsentContext,
    UacManifestLevel, is_valid_non_system_sid, is_valid_sha256_hex, recheck_target_toctou,
    validate_nonce_syntax, validate_request,
};
pub use token_plan::{
    AUTHENTICATED_USERS_SID, AntiInjectionProcessDacl, DefaultDaclPolicy, EVERYONE_SID,
    LinkedTokenCaveat, MandatoryPolicy, MintedToken, MockTokenBuilder, MockTokenFault,
    PROCESS_CREATE_PROCESS_ACCESS, ReparentPlan, SensitiveTokenMaterial, TokenBuildError,
    TokenBuildErrorCode, TokenBuilder, TokenGroupAttr, TokenGroupEntry, TokenHandleId,
    TokenMintMode, TokenMintPlan, TokenMintStrategy, TokenPlanError,
};
pub use verify::{ActualTokenSnapshot, TokenMismatch, VerificationReport, verify_suspended_token};

/// Default broker watchdog timeout per elevation request, in seconds (#149).
pub const DEFAULT_WATCHDOG_TIMEOUT_SECS: u64 = 15;

/// Default graceful teardown window on session expiry, in seconds.
pub const DEFAULT_GRACE_PERIOD_SECS: u64 = 30;

/// Default maximum number of concurrently active brokered elevation sessions.
pub const DEFAULT_MAX_ACTIVE_SESSIONS: usize = 256;

/// Runtime configuration for [`ElevationBroker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerConfig {
    /// Per-session request rate limit (default 10 requests/minute).
    pub rate_limit_per_minute: u32,
    /// Anti-replay nonce TTL in seconds (default 300 s).
    pub nonce_ttl_secs: u64,
    /// Maximum tracked nonces before failing closed.
    pub max_tracked_nonces: usize,
    /// Watchdog budget in seconds before an unresponsive/slow request fails
    /// closed (default 15 s).
    pub watchdog_timeout_secs: u64,
    /// Maximum concurrent active elevation sessions.
    pub max_active_sessions: usize,
    /// Default token minting strategy for [`TokenMintMode::Elevate`].
    pub default_mint_strategy: TokenMintStrategy,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
            nonce_ttl_secs: DEFAULT_NONCE_TTL_SECS,
            max_tracked_nonces: MAX_TRACKED_NONCES,
            watchdog_timeout_secs: DEFAULT_WATCHDOG_TIMEOUT_SECS,
            max_active_sessions: DEFAULT_MAX_ACTIVE_SESSIONS,
            default_mint_strategy: TokenMintStrategy::NtCreateToken,
        }
    }
}

/// Structured security audit events emitted by [`ElevationBroker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "event")]
pub enum BrokerAuditEvent {
    /// Request failed validation (IPC bounds, nonce replay, session mismatch,
    /// profile override, rate limit, or path safety).
    RequestRejected {
        /// Request correlation ID.
        request_id: String,
        /// Interception path tag.
        path_kind: String,
        /// Claimed user SID.
        user_sid: String,
        /// Claimed session ID.
        session_id: u32,
        /// Structured validation failure.
        error: RequestValidationError,
        /// Non-elevated fallback applied.
        fallback: FallbackOutcome,
    },
    /// Pre-launch TOCTOU target check detected replacement, unpinned access,
    /// or unsafe path resolution. Always blocks execution.
    ToctouViolation {
        /// Request correlation ID.
        request_id: String,
        /// Matching rule ID.
        rule_id: String,
        /// Target path.
        target_path: String,
        /// User SID.
        user_sid: String,
        /// Session ID.
        session_id: u32,
        /// Reason for TOCTOU failure.
        reason: String,
        /// Always [`FallbackOutcome::Block`].
        fallback: FallbackOutcome,
    },
    /// Primary token minting failed.
    TokenMintFailed {
        /// Elevation ID.
        elevation_id: String,
        /// Matching rule ID.
        rule_id: String,
        /// Profile ID.
        profile_id: String,
        /// User SID.
        user_sid: String,
        /// Session ID.
        session_id: u32,
        /// Structured error category.
        error_code: TokenBuildErrorCode,
        /// Optional Win32 error code.
        win32_error: Option<u32>,
        /// Optional NTSTATUS code.
        ntstatus: Option<i32>,
        /// Diagnostic message.
        message: String,
        /// Non-elevated fallback applied.
        fallback: FallbackOutcome,
    },
    /// Suspended process creation, token inspection, or resume failed.
    ProcessLaunchFailed {
        /// Elevation ID.
        elevation_id: String,
        /// Matching rule ID.
        rule_id: String,
        /// Profile ID.
        profile_id: String,
        /// User SID.
        user_sid: String,
        /// Session ID.
        session_id: u32,
        /// Failure category.
        kind: LaunchErrorKind,
        /// Optional Win32 error code.
        win32_error: Option<u32>,
        /// Optional NTSTATUS code.
        ntstatus: Option<i32>,
        /// Diagnostic message.
        message: String,
        /// Non-elevated fallback applied.
        fallback: FallbackOutcome,
    },
    /// Post-creation suspended-process token verification detected one or more
    /// mismatches; the suspended process was terminated BEFORE resume.
    TokenVerificationFailed {
        /// Elevation ID.
        elevation_id: String,
        /// Matching rule ID.
        rule_id: String,
        /// Profile ID.
        profile_id: String,
        /// Suspended process PID.
        pid: u32,
        /// Suspended process creation timestamp (UTC microseconds).
        create_time_utc_micros: i64,
        /// Expected user SID.
        user_sid: String,
        /// Expected session ID.
        session_id: u32,
        /// Complete list of mismatches observed.
        mismatches: Vec<TokenMismatch>,
        /// Whether the suspended process was terminated before resume.
        terminated_before_resume: bool,
        /// Error if termination itself failed (critical alert).
        termination_error: Option<String>,
        /// Non-elevated fallback applied.
        fallback: FallbackOutcome,
    },
    /// Per-process hardening failed while suspended; process was terminated
    /// before resume.
    HardeningFailed {
        /// Elevation ID.
        elevation_id: String,
        /// Matching rule ID.
        rule_id: String,
        /// Profile ID.
        profile_id: String,
        /// Suspended process PID.
        pid: u32,
        /// Suspended process creation timestamp (UTC microseconds).
        create_time_utc_micros: i64,
        /// Whether the suspended process was terminated before resume.
        terminated_before_resume: bool,
        /// Diagnostic message.
        message: String,
        /// Non-elevated fallback applied.
        fallback: FallbackOutcome,
    },
    /// Brokered process passed verification, hardening, and resumed cleanly.
    ProcessElevated {
        /// Elevation ID.
        elevation_id: String,
        /// Matching rule ID.
        rule_id: String,
        /// Profile ID.
        profile_id: String,
        /// Elevated process PID.
        pid: u32,
        /// Elevated process creation timestamp (UTC microseconds).
        create_time_utc_micros: i64,
        /// Reparented parent PID.
        parent_pid: u32,
        /// User SID.
        user_sid: String,
        /// Session ID.
        session_id: u32,
        /// Launched image path.
        image_path: String,
        /// Verified SHA-256 digest.
        image_sha256: String,
        /// Elevate vs De-Elevate.
        mode: TokenMintMode,
        /// Expiry timestamp (UTC microseconds), if bounded.
        expires_at_utc_micros: Option<i64>,
    },
    /// Broker watchdog timed out or broker was unhealthy/stopped mid-request.
    WatchdogOrBrokerUnavailable {
        /// Request correlation ID.
        request_id: String,
        /// Elapsed monotonic microseconds since request submission.
        elapsed_micros: u64,
        /// Configured watchdog timeout in seconds.
        timeout_secs: u64,
        /// Whether the broker was marked unhealthy/stopped.
        broker_unhealthy: bool,
        /// Non-elevated fallback applied.
        fallback: FallbackOutcome,
    },
    /// Path A original unprivileged process was cancelled/terminated.
    OriginalProcessCancelled {
        /// Request correlation ID.
        request_id: String,
        /// Original process PID.
        original_pid: u32,
        /// Original process creation timestamp (UTC microseconds).
        original_create_time_utc_micros: i64,
        /// Whether cancellation succeeded.
        success: bool,
        /// Optional error text.
        error: Option<String>,
    },
    /// Graceful expiry teardown signal sent to an expired active session.
    SessionExpiryGracefulStarted {
        /// Elevation ID.
        elevation_id: String,
        /// Target PID.
        pid: u32,
        /// Target creation timestamp (UTC microseconds).
        create_time_utc_micros: i64,
        /// Owning user SID.
        user_sid: String,
        /// Grace window in seconds before forced kill.
        grace_period_secs: u64,
        /// Optional error text if graceful signal failed.
        error: Option<String>,
    },
    /// Expired or revoked session was force-terminated.
    SessionTerminated {
        /// Elevation ID.
        elevation_id: String,
        /// Target PID.
        pid: u32,
        /// Target creation timestamp (UTC microseconds).
        create_time_utc_micros: i64,
        /// Owning user SID.
        user_sid: String,
        /// Whether forced termination was issued.
        forced: bool,
        /// Termination reason.
        reason: SessionTerminationReason,
        /// Optional error text if termination failed.
        error: Option<String>,
    },
}

/// Result returned by [`ElevationBroker::process_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrokerOutcome {
    /// Process was minted, verified, hardened, resumed, and registered.
    Launched {
        /// Unique elevation ID.
        elevation_id: String,
        /// Process identity `(pid, create_time)`.
        process: ProcessKey,
        /// Reparented parent PID.
        parent_pid: u32,
        /// Applied profile ID.
        profile_id: String,
        /// Elevate vs De-Elevate.
        mode: TokenMintMode,
        /// Exit code if caller waited (`pal elevate --wait`).
        exit_code: Option<i32>,
        /// Expiry timestamp, if bounded.
        expires_at: Option<UtcTime>,
    },
    /// Request did not produce an elevated process; resolved to a non-elevated
    /// fallback outcome.
    Fallback {
        /// Non-elevated outcome (`RunAsUser` or `Block`).
        outcome: FallbackOutcome,
        /// Diagnostic summary for caller/UI.
        reason: String,
    },
}

/// Stateful elevation broker coordinating request validation, TOCTOU pinning,
/// token minting, suspended creation, post-creation verification, hardening,
/// resume, and active session lifecycle management.
pub struct ElevationBroker<C, F, T, L> {
    config: BrokerConfig,
    clock: C,
    inspector: F,
    token_builder: T,
    launcher: L,
    nonces: NonceTracker,
    rate_limiter: SessionRateLimiter,
    sessions: ElevationSessionRegistry,
    audit_events: Vec<BrokerAuditEvent>,
    next_elevation_seq: u64,
    healthy: bool,
}

impl<C, F, T, L> ElevationBroker<C, F, T, L>
where
    C: Clock,
    F: TargetFileInspector,
    T: TokenBuilder,
    L: ProcessLauncher,
{
    /// Constructs a new elevation broker using the provided OS/mock seams.
    #[must_use]
    pub fn new(
        config: BrokerConfig,
        clock: C,
        inspector: F,
        token_builder: T,
        launcher: L,
    ) -> Self {
        Self {
            nonces: NonceTracker::new(config.nonce_ttl_secs, config.max_tracked_nonces),
            rate_limiter: SessionRateLimiter::new(config.rate_limit_per_minute),
            sessions: ElevationSessionRegistry::new(config.max_active_sessions),
            config,
            clock,
            inspector,
            token_builder,
            launcher,
            audit_events: Vec::new(),
            next_elevation_seq: 1,
            healthy: true,
        }
    }

    /// Marks the broker as unhealthy / stopped so any incoming request fails
    /// closed immediately with a non-elevated outcome and error event.
    pub fn mark_unhealthy(&mut self) {
        self.healthy = false;
    }

    /// Marks the broker healthy again.
    pub fn mark_healthy(&mut self) {
        self.healthy = true;
    }

    /// Whether the broker is currently healthy.
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        self.healthy
    }

    /// Read-only access to the active elevation session registry.
    #[must_use]
    pub const fn sessions(&self) -> &ElevationSessionRegistry {
        &self.sessions
    }

    /// Mutable access to the active elevation session registry.
    pub fn sessions_mut(&mut self) -> &mut ElevationSessionRegistry {
        &mut self.sessions
    }

    /// Read-only access to the structured audit events emitted so far.
    #[must_use]
    pub fn audit_events(&self) -> &[BrokerAuditEvent] {
        &self.audit_events
    }

    /// Drains accumulated audit events for forwarding to the event pipeline.
    pub fn drain_audit_events(&mut self) -> Vec<BrokerAuditEvent> {
        std::mem::take(&mut self.audit_events)
    }

    /// Access to the underlying clock seam.
    #[must_use]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    /// Access to the underlying token builder seam.
    #[must_use]
    pub const fn token_builder(&self) -> &T {
        &self.token_builder
    }

    /// Access to the underlying process launcher seam.
    #[must_use]
    pub const fn launcher(&self) -> &L {
        &self.launcher
    }

    /// Processes one unified [`ElevationRequest`] paired with its policy
    /// [`ElevationDecision`] through the complete fail-closed broker pipeline.
    pub fn process_request(
        &mut self,
        request: &ElevationRequest,
        decision: &ElevationDecision,
    ) -> BrokerOutcome {
        let now_mono = self.clock.monotonic();
        let watchdog_budget_micros = self.config.watchdog_timeout_secs.saturating_mul(1_000_000);
        let elapsed_micros = now_mono.0.saturating_sub(request.submitted_at_mono.0);

        // 0. Watchdog & broker liveness check (fail closed).
        if !self.healthy || elapsed_micros > watchdog_budget_micros {
            let fallback = decision.fallback_on_error;
            self.audit_events
                .push(BrokerAuditEvent::WatchdogOrBrokerUnavailable {
                    request_id: request.request_id.clone(),
                    elapsed_micros,
                    timeout_secs: self.config.watchdog_timeout_secs,
                    broker_unhealthy: !self.healthy,
                    fallback,
                });
            let reason = if !self.healthy {
                "elevation broker unavailable; failing closed".to_owned()
            } else {
                format!(
                    "elevation broker watchdog exceeded {}s budget; failing closed",
                    self.config.watchdog_timeout_secs
                )
            };
            return BrokerOutcome::Fallback {
                outcome: fallback,
                reason,
            };
        }

        // 1. Short-circuit non-broker policy outcomes.
        match decision.action {
            ElevationAction::Deny => {
                return BrokerOutcome::Fallback {
                    outcome: FallbackOutcome::Block,
                    reason: format!("policy rule `{}` denied execution", decision.rule_id),
                };
            }
            ElevationAction::RunAsUser => {
                return BrokerOutcome::Fallback {
                    outcome: FallbackOutcome::RunAsUser,
                    reason: format!(
                        "policy rule `{}` directed standard user execution",
                        decision.rule_id
                    ),
                };
            }
            ElevationAction::Elevate | ElevationAction::DeElevate => {}
        }

        // 2. Strict request, caller, nonce, session, rate-limit, and path validation.
        if let Err(err) = validate_request(
            request,
            decision,
            &mut self.nonces,
            &mut self.rate_limiter,
            now_mono,
        ) {
            let fallback = decision.fallback_on_error;
            self.audit_events.push(BrokerAuditEvent::RequestRejected {
                request_id: request.request_id.clone(),
                path_kind: request.path.kind_name().to_owned(),
                user_sid: request.requester.user_sid.clone(),
                session_id: request.requester.session_id,
                error: err.clone(),
                fallback,
            });
            return BrokerOutcome::Fallback {
                outcome: fallback,
                reason: err.to_string(),
            };
        }

        // 3. Pre-launch TOCTOU pin & hash re-verification (ALWAYS blocks on failure).
        let target_snapshot = match self.inspector.inspect_and_pin(&request.target.path) {
            Ok(snap) => snap,
            Err(err) => {
                let msg = err.to_string();
                self.audit_events.push(BrokerAuditEvent::ToctouViolation {
                    request_id: request.request_id.clone(),
                    rule_id: decision.rule_id.clone(),
                    target_path: request.target.path.clone(),
                    user_sid: request.requester.user_sid.clone(),
                    session_id: request.requester.session_id,
                    reason: msg.clone(),
                    fallback: FallbackOutcome::Block,
                });
                return BrokerOutcome::Fallback {
                    outcome: FallbackOutcome::Block,
                    reason: msg,
                };
            }
        };
        if let Err(err) = recheck_target_toctou(decision, request, &target_snapshot) {
            let msg = err.to_string();
            self.audit_events.push(BrokerAuditEvent::ToctouViolation {
                request_id: request.request_id.clone(),
                rule_id: decision.rule_id.clone(),
                target_path: request.target.path.clone(),
                user_sid: request.requester.user_sid.clone(),
                session_id: request.requester.session_id,
                reason: msg.clone(),
                fallback: FallbackOutcome::Block,
            });
            return BrokerOutcome::Fallback {
                outcome: FallbackOutcome::Block,
                reason: msg,
            };
        }

        // 4. Construct TokenMintPlan and LaunchPlan.
        let elevation_id = self.allocate_elevation_id();
        let token_plan = match decision.action {
            ElevationAction::Elevate => {
                let Some(ref profile) = decision.token_profile else {
                    let fallback = decision.fallback_on_error;
                    self.audit_events.push(BrokerAuditEvent::TokenMintFailed {
                        elevation_id,
                        rule_id: decision.rule_id.clone(),
                        profile_id: "<missing>".to_owned(),
                        user_sid: request.requester.user_sid.clone(),
                        session_id: request.requester.session_id,
                        error_code: TokenBuildErrorCode::InvalidPlan,
                        win32_error: None,
                        ntstatus: None,
                        message: TokenPlanError::MissingTokenProfile.to_string(),
                        fallback,
                    });
                    return BrokerOutcome::Fallback {
                        outcome: fallback,
                        reason: TokenPlanError::MissingTokenProfile.to_string(),
                    };
                };
                match TokenMintPlan::from_profile(
                    elevation_id.clone(),
                    request,
                    decision,
                    profile,
                    self.config.default_mint_strategy,
                ) {
                    Ok(plan) => plan,
                    Err(err) => {
                        let fallback = decision.fallback_on_error;
                        self.audit_events.push(BrokerAuditEvent::TokenMintFailed {
                            elevation_id,
                            rule_id: decision.rule_id.clone(),
                            profile_id: profile.name.clone(),
                            user_sid: request.requester.user_sid.clone(),
                            session_id: request.requester.session_id,
                            error_code: TokenBuildErrorCode::InvalidPlan,
                            win32_error: None,
                            ntstatus: None,
                            message: err.to_string(),
                            fallback,
                        });
                        return BrokerOutcome::Fallback {
                            outcome: fallback,
                            reason: err.to_string(),
                        };
                    }
                }
            }
            ElevationAction::DeElevate => {
                match TokenMintPlan::de_elevate(elevation_id.clone(), request, decision) {
                    Ok(plan) => plan,
                    Err(err) => {
                        let fallback = decision.fallback_on_error;
                        self.audit_events.push(BrokerAuditEvent::TokenMintFailed {
                            elevation_id,
                            rule_id: decision.rule_id.clone(),
                            profile_id: "de_elevated_standard".to_owned(),
                            user_sid: request.requester.user_sid.clone(),
                            session_id: request.requester.session_id,
                            error_code: TokenBuildErrorCode::InvalidPlan,
                            win32_error: None,
                            ntstatus: None,
                            message: err.to_string(),
                            fallback,
                        });
                        return BrokerOutcome::Fallback {
                            outcome: fallback,
                            reason: err.to_string(),
                        };
                    }
                }
            }
            ElevationAction::RunAsUser | ElevationAction::Deny => unreachable!(),
        };

        let original_process_to_cancel = match &request.path {
            InterceptionPath::PathA(ctx) => Some(ctx.original_process),
            InterceptionPath::PathB(_) | InterceptionPath::PathC(_) => None,
        };
        let launch_target = target_snapshot
            .staged_copy_path
            .clone()
            .unwrap_or_else(|| target_snapshot.canonical_path.clone());
        let hardening = ProcessHardeningSpec {
            shell_guard: decision.shell_guard,
            child_policy_enforced: true, // ISM-0846
            block_untrusted_dll_load: true,
            anti_injection_dacl: token_plan.process_dacl,
            staged_image_path: target_snapshot.staged_copy_path.clone(),
        };
        let launch_plan = LaunchPlan {
            elevation_id: elevation_id.clone(),
            rule_id: decision.rule_id.clone(),
            profile_id: token_plan.profile_name.clone(),
            target_path: launch_target,
            expected_file_identity: target_snapshot.identity.clone(),
            token_plan,
            hardening,
            child_policy: decision.child_policy.clone(),
            run_duration_limit_secs: decision.run_duration_limit_secs,
            grace_period_secs: decision.grace_period_secs,
            fallback_on_error: decision.fallback_on_error,
            original_process_to_cancel,
        };

        // 5. Mint primary token in the requesting user's context.
        let minted = match self.token_builder.mint(&launch_plan.token_plan) {
            Ok(tok) => tok,
            Err(err) => {
                let fallback = decision.fallback_on_error;
                self.audit_events.push(BrokerAuditEvent::TokenMintFailed {
                    elevation_id,
                    rule_id: decision.rule_id.clone(),
                    profile_id: launch_plan.profile_id.clone(),
                    user_sid: request.requester.user_sid.clone(),
                    session_id: request.requester.session_id,
                    error_code: err.code,
                    win32_error: err.win32_error,
                    ntstatus: err.ntstatus,
                    message: err.message.clone(),
                    fallback,
                });
                return BrokerOutcome::Fallback {
                    outcome: fallback,
                    reason: err.to_string(),
                };
            }
        };

        // 6. Create process suspended and IMMEDIATELY close & drop (zeroize) the token handle.
        let now_utc = self.clock.now_utc();
        let create_result = self
            .launcher
            .create_suspended(&launch_plan, &minted, now_utc);
        let token_handle_id = minted.handle_id;
        drop(minted);
        let _ = self.token_builder.close_token(token_handle_id);

        let suspended = match create_result {
            Ok(proc) => proc,
            Err(err) => {
                let fallback = decision.fallback_on_error;
                self.audit_events
                    .push(BrokerAuditEvent::ProcessLaunchFailed {
                        elevation_id,
                        rule_id: decision.rule_id.clone(),
                        profile_id: launch_plan.profile_id.clone(),
                        user_sid: request.requester.user_sid.clone(),
                        session_id: request.requester.session_id,
                        kind: err.kind,
                        win32_error: err.win32_error,
                        ntstatus: err.ntstatus,
                        message: err.message.clone(),
                        fallback,
                    });
                return BrokerOutcome::Fallback {
                    outcome: fallback,
                    reason: err.to_string(),
                };
            }
        };

        // 7. Post-creation suspended-process token inspection & verification.
        let actual_snapshot = match self.launcher.inspect_suspended_token(&suspended) {
            Ok(snap) => snap,
            Err(err) => {
                let _ = self.launcher.terminate(suspended.key, true);
                let fallback = decision.fallback_on_error;
                self.audit_events
                    .push(BrokerAuditEvent::ProcessLaunchFailed {
                        elevation_id,
                        rule_id: decision.rule_id.clone(),
                        profile_id: launch_plan.profile_id.clone(),
                        user_sid: request.requester.user_sid.clone(),
                        session_id: request.requester.session_id,
                        kind: err.kind,
                        win32_error: err.win32_error,
                        ntstatus: err.ntstatus,
                        message: err.message.clone(),
                        fallback,
                    });
                return BrokerOutcome::Fallback {
                    outcome: fallback,
                    reason: err.to_string(),
                };
            }
        };

        let report = verify_suspended_token(
            &launch_plan.token_plan,
            &actual_snapshot,
            suspended.key.pid,
            suspended.key.created,
        );
        if !report.passed {
            let term_res = self.launcher.terminate(suspended.key, true);
            let fallback = decision.fallback_on_error;
            let mismatch_count = report.mismatches.len();
            self.audit_events
                .push(BrokerAuditEvent::TokenVerificationFailed {
                    elevation_id,
                    rule_id: decision.rule_id.clone(),
                    profile_id: launch_plan.profile_id.clone(),
                    pid: suspended.key.pid,
                    create_time_utc_micros: suspended.key.created.0,
                    user_sid: request.requester.user_sid.clone(),
                    session_id: request.requester.session_id,
                    mismatches: report.mismatches,
                    terminated_before_resume: term_res.is_ok(),
                    termination_error: term_res.err().map(|e| e.to_string()),
                    fallback,
                });
            return BrokerOutcome::Fallback {
                outcome: fallback,
                reason: format!(
                    "post-creation suspended token verification failed ({mismatch_count} mismatches); process terminated before resume"
                ),
            };
        }

        // 8. Apply per-process hardening while still suspended (#154).
        if let Err(err) = self
            .launcher
            .apply_hardening(&suspended, &launch_plan.hardening)
        {
            let term_res = self.launcher.terminate(suspended.key, true);
            let fallback = decision.fallback_on_error;
            self.audit_events.push(BrokerAuditEvent::HardeningFailed {
                elevation_id,
                rule_id: decision.rule_id.clone(),
                profile_id: launch_plan.profile_id.clone(),
                pid: suspended.key.pid,
                create_time_utc_micros: suspended.key.created.0,
                terminated_before_resume: term_res.is_ok(),
                message: err.to_string(),
                fallback,
            });
            return BrokerOutcome::Fallback {
                outcome: fallback,
                reason: format!(
                    "suspended process hardening failed: {err}; process terminated before resume"
                ),
            };
        }

        // 9. Cancel original unprivileged process on Path A.
        if let Some(orig_key) = launch_plan.original_process_to_cancel {
            let cancel_res = self.launcher.cancel_original(orig_key);
            self.audit_events
                .push(BrokerAuditEvent::OriginalProcessCancelled {
                    request_id: request.request_id.clone(),
                    original_pid: orig_key.pid,
                    original_create_time_utc_micros: orig_key.created.0,
                    success: cancel_res.is_ok(),
                    error: cancel_res.err().map(|e| e.to_string()),
                });
        }

        // 10. Resume the verified, hardened process.
        if let Err(err) = self.launcher.resume(&suspended) {
            let _ = self.launcher.terminate(suspended.key, true);
            let fallback = decision.fallback_on_error;
            self.audit_events
                .push(BrokerAuditEvent::ProcessLaunchFailed {
                    elevation_id,
                    rule_id: decision.rule_id.clone(),
                    profile_id: launch_plan.profile_id.clone(),
                    user_sid: request.requester.user_sid.clone(),
                    session_id: request.requester.session_id,
                    kind: err.kind,
                    win32_error: err.win32_error,
                    ntstatus: err.ntstatus,
                    message: err.message.clone(),
                    fallback,
                });
            return BrokerOutcome::Fallback {
                outcome: fallback,
                reason: err.to_string(),
            };
        }

        // 11. Register active elevation session for expiry teardown & child lookup.
        let started_utc = self.clock.now_utc();
        let started_mono = self.clock.monotonic();
        let (expires_at, expires_mono) = match launch_plan.run_duration_limit_secs {
            Some(secs) => {
                let micros_u64 = secs.saturating_mul(1_000_000);
                let micros_i64 = i64::try_from(micros_u64).unwrap_or(i64::MAX);
                (
                    Some(started_utc.saturating_add_micros(micros_i64)),
                    Some(MonotonicTime(started_mono.0.saturating_add(micros_u64))),
                )
            }
            None => (None, None),
        };

        let session = ActiveElevationSession {
            pid: suspended.key.pid,
            create_time: suspended.key.created,
            elevation_id: elevation_id.clone(),
            rule_id: launch_plan.rule_id.clone(),
            profile_id: launch_plan.profile_id.clone(),
            user_sid: launch_plan.token_plan.user_sid.clone(),
            session_id: launch_plan.token_plan.session_id,
            parent_pid: suspended.parent_pid,
            image_path: launch_plan.target_path.clone(),
            image_sha256: launch_plan.expected_file_identity.sha256.clone(),
            started_at: started_utc,
            started_mono,
            expires_at,
            expires_mono,
            grace_period_secs: launch_plan.grace_period_secs,
            state: SessionState::Active,
            linked_token_caveat: launch_plan.token_plan.linked_token_caveat.clone(),
        };

        // If registration fails due to capacity, terminate the process so no
        // untracked elevated process escapes expiry/audit governance.
        if let Err(err) = self.sessions.register(session) {
            let _ = self.launcher.terminate(suspended.key, true);
            let fallback = decision.fallback_on_error;
            self.audit_events
                .push(BrokerAuditEvent::ProcessLaunchFailed {
                    elevation_id,
                    rule_id: decision.rule_id.clone(),
                    profile_id: launch_plan.profile_id.clone(),
                    user_sid: request.requester.user_sid.clone(),
                    session_id: request.requester.session_id,
                    kind: LaunchErrorKind::CreateFailed,
                    win32_error: None,
                    ntstatus: None,
                    message: err.to_string(),
                    fallback,
                });
            return BrokerOutcome::Fallback {
                outcome: fallback,
                reason: err.to_string(),
            };
        }

        // 12. Emit ProcessElevated audit event.
        self.audit_events.push(BrokerAuditEvent::ProcessElevated {
            elevation_id: elevation_id.clone(),
            rule_id: launch_plan.rule_id.clone(),
            profile_id: launch_plan.profile_id.clone(),
            pid: suspended.key.pid,
            create_time_utc_micros: suspended.key.created.0,
            parent_pid: suspended.parent_pid,
            user_sid: launch_plan.token_plan.user_sid.clone(),
            session_id: launch_plan.token_plan.session_id,
            image_path: launch_plan.target_path.clone(),
            image_sha256: launch_plan.expected_file_identity.sha256.clone(),
            mode: launch_plan.token_plan.mode,
            expires_at_utc_micros: expires_at.map(|t| t.0),
        });

        // 13. Preserve exit code for CLI/console `--wait` callers.
        let exit_code = if launch_plan.token_plan.reparent.wait_for_exit {
            self.launcher.wait_exit_code(suspended.key).ok().flatten()
        } else {
            None
        };

        BrokerOutcome::Launched {
            elevation_id,
            process: suspended.key,
            parent_pid: suspended.parent_pid,
            profile_id: launch_plan.profile_id,
            mode: launch_plan.token_plan.mode,
            exit_code,
            expires_at,
        }
    }

    /// Runs graceful and forced expiry teardown across all active elevation
    /// sessions and appends structured audit events for each action.
    pub fn sweep_expired(&mut self) -> Vec<TeardownAction> {
        let now_utc = self.clock.now_utc();
        let now_mono = self.clock.monotonic();
        let actions = self
            .sessions
            .sweep_expired(now_utc, now_mono, &self.launcher);
        self.record_teardown_events(&actions);
        actions
    }

    /// Explicitly revokes all active elevation sessions belonging to `user_sid`.
    pub fn revoke_user_sessions(
        &mut self,
        user_sid: &str,
        force: bool,
        reason: SessionTerminationReason,
    ) -> Vec<TeardownAction> {
        let now_mono = self.clock.monotonic();
        let actions = self
            .sessions
            .revoke_user(user_sid, force, reason, now_mono, &self.launcher);
        self.record_teardown_events(&actions);
        actions
    }

    fn record_teardown_events(&mut self, actions: &[TeardownAction]) {
        for action in actions {
            if action.forced {
                self.audit_events.push(BrokerAuditEvent::SessionTerminated {
                    elevation_id: action.elevation_id.clone(),
                    pid: action.key.pid,
                    create_time_utc_micros: action.key.created.0,
                    user_sid: action.user_sid.clone(),
                    forced: true,
                    reason: action.reason,
                    error: action.error.clone(),
                });
            } else {
                self.audit_events
                    .push(BrokerAuditEvent::SessionExpiryGracefulStarted {
                        elevation_id: action.elevation_id.clone(),
                        pid: action.key.pid,
                        create_time_utc_micros: action.key.created.0,
                        user_sid: action.user_sid.clone(),
                        grace_period_secs: action.grace_period_secs,
                        error: action.error.clone(),
                    });
            }
        }
    }

    fn allocate_elevation_id(&mut self) -> String {
        let seq = self.next_elevation_seq;
        self.next_elevation_seq = self.next_elevation_seq.saturating_add(1);
        format!("elev-{seq:08}")
    }
}
