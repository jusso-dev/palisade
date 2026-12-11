//! Elevation request ingestion, caller validation, nonce tracking, rate
//! limiting, and pre-launch TOCTOU target verification (#149).
//!
//! All three launch interception paths converge on a single [`ElevationRequest`]
//! structure:
//!
//! - [`InterceptionPath::PathA`]: Policy-driven pre-launch interception
//!   (kernel process-creation callback or ETW notification).
//! - [`InterceptionPath::PathB`]: UAC consent interception seam (`#155`) via
//!   the AppInfo service.
//! - [`InterceptionPath::PathC`]: Explicit on-demand or CLI IPC request over
//!   [`ELEVATION_PIPE_NAME`] (`\\.\pipe\palisade-elevation`).
//!
//! # Race Handling on Path A (Policy Pre-Launch)
//!
//! When policy matches an executable for elevation at launch time:
//!
//! 1. **Kernel callback (synchronous pre-create / suspended create):** The
//!    driver holds or denies the original unprivileged process creation before
//!    its primary thread runs any user-mode instructions. The broker pins and
//!    re-hashes the target binary, mints the user-context elevated token,
//!    creates the elevated process suspended, verifies its token, applies
//!    hardening, cancels the held original process, and resumes the elevated
//!    process.
//! 2. **ETW fallback (asynchronous user-mode notification):** An ETW process-
//!    start event arrives after the kernel has started the unprivileged
//!    process, creating an inherent race window in which the original binary
//!    could execute unprivileged or the file on disk could be swapped. The
//!    broker mitigates this by suspending or terminating the original process,
//!    re-opening the target with deny-write sharing (or copying to a protected
//!    staging directory), verifying the bound [`FileIdentity`] and SHA-256
//!    digest before relaunching, and failing closed to [`FallbackOutcome::Block`]
//!    on any file-identity drift.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Mutex;

use palisade_core::platform::{MonotonicTime, ProcessKey, SessionKind, UtcTime};
use palisade_policy::elevation::{ChildPolicy, TokenProfile};
use serde::{Deserialize, Serialize};

/// The well-known named pipe for explicit on-demand and CLI elevation requests.
pub const ELEVATION_PIPE_NAME: &str = r"\\.\pipe\palisade-elevation";

/// Expected SDDL security descriptor for [`ELEVATION_PIPE_NAME`]:
/// `SYSTEM` (`SY`) has full control to serve the pipe; Interactive Users (`IU`)
/// may connect with read/write access. No anonymous or network access.
pub const ELEVATION_PIPE_DACL_SDDL: &str = "D:(A;;GA;;;SY)(A;;GRGW;;;IU)";

/// Default per-session request rate limit (requests per 60-second sliding window).
pub const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 10;

/// Sliding window length for per-session rate limiting, in microseconds (60 s).
pub const RATE_LIMIT_WINDOW_MICROS: u64 = 60 * 1_000_000;

/// Default single-use nonce time-to-live, in seconds.
pub const DEFAULT_NONCE_TTL_SECS: u64 = 300;

/// Minimum length of an IPC or consent nonce, in ASCII bytes.
pub const MIN_NONCE_LEN: usize = 16;

/// Maximum length of an IPC or consent nonce, in ASCII bytes.
pub const MAX_NONCE_LEN: usize = 128;

/// Maximum number of active nonces retained in [`NonceTracker`].
pub const MAX_TRACKED_NONCES: usize = 4096;

/// Maximum allowed serialized IPC request payload size, in bytes.
pub const MAX_IPC_PAYLOAD_BYTES: usize = 65_536;

/// Maximum allowed target image path length, in UTF-8 bytes.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum allowed command-line length, in UTF-8 bytes.
pub const MAX_CMDLINE_BYTES: usize = 32_768;

/// Maximum allowed working directory length, in UTF-8 bytes.
pub const MAX_CWD_BYTES: usize = 4096;

/// Maximum allowed desktop name length, in UTF-8 bytes.
pub const MAX_DESKTOP_BYTES: usize = 256;

/// Well-known SID of `NT AUTHORITY\SYSTEM`, which is never accepted as an
/// interactive elevation requester or minted user SID.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// Default interactive desktop name for elevated processes.
pub const DEFAULT_DESKTOP: &str = r"winsta0\default";

/// How a Path A pre-launch interception was triggered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreLaunchSource {
    /// Synchronous kernel process-creation notification (driver callback).
    KernelDriver,
    /// Asynchronous user-mode ETW process-start notification.
    EtwProcessStart,
}

/// Context carried by a Path A (policy-driven pre-launch) request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPreLaunchContext {
    /// The original unprivileged process that matched an elevation rule.
    pub original_process: ProcessKey,
    /// Whether the original process is currently held suspended awaiting
    /// cancellation and relaunch.
    pub original_held_suspended: bool,
    /// Whether interception came from the kernel driver or ETW.
    pub source: PreLaunchSource,
    /// Monotonic notification sequence number from the telemetry/driver source.
    pub notification_sequence: u64,
}

/// Requested manifest execution level observed on Path B (UAC consent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UacManifestLevel {
    /// Application manifest declares `requireAdministrator`.
    RequireAdministrator,
    /// Application manifest declares `highestAvailable`.
    HighestAvailable,
}

/// Context carried by a Path B (UAC consent interception via AppInfo, `#155`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacConsentContext {
    /// Correlation identifier supplied by the AppInfo consent seam.
    pub appinfo_request_id: String,
    /// Single-use cryptographic nonce binding this consent callback to one
    /// elevation evaluation.
    pub consent_nonce: String,
    /// Requested manifest elevation level.
    pub manifest_level: UacManifestLevel,
    /// Optional window handle of the calling foreground window.
    pub caller_hwnd: Option<u64>,
    /// Desktop on which the consent request originated.
    pub consent_desktop: String,
}

/// Which client surface submitted an explicit Path C IPC request (`#155`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplicitRequestOrigin {
    /// Explorer context-menu shell verb ("Run elevated with Palisade").
    ShellVerb,
    /// Palisade tray helper in the user's interactive session.
    Tray,
    /// The `pal elevate` command-line client.
    Cli,
}

/// Context carried by a Path C (explicit on-demand / CLI IPC) request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcElevationContext {
    /// Client surface that sent the request.
    pub origin: ExplicitRequestOrigin,
    /// Single-use anti-replay nonce supplied by the client or challenge seam.
    pub nonce: String,
    /// Client PID returned by `GetNamedPipeClientProcessId`.
    pub pipe_client_pid: u32,
    /// User SID observed via `ImpersonateNamedPipeClient`.
    pub impersonated_user_sid: String,
    /// Terminal Services session ID observed via `ImpersonateNamedPipeClient`.
    pub impersonated_session_id: u32,
    /// Whether the caller requested waiting for the elevated process exit code
    /// (`pal elevate --wait`).
    pub wait_for_exit: bool,
    /// Whether to keep an elevated console window open on exit for
    /// troubleshooting.
    pub keep_console_open: bool,
    /// Optional user-supplied justification text.
    pub justification: Option<String>,
    /// Wire size in bytes of the raw IPC message (enforced against
    /// [`MAX_IPC_PAYLOAD_BYTES`]).
    pub raw_payload_bytes: usize,
    /// If a malformed or hostile client attempted to name a token profile
    /// directly in the request, populate it here so validation rejects it
    /// unconditionally. Profiles come strictly from policy evaluation.
    pub requested_profile_override: Option<String>,
}

/// The launch interception path through which an [`ElevationRequest`] arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterceptionPath {
    /// Path A: policy-driven pre-launch suspended/relaunch interception.
    PathA(PolicyPreLaunchContext),
    /// Path B: UAC consent interception seam through AppInfo (`#155`).
    PathB(UacConsentContext),
    /// Path C: explicit shell-verb, tray, or `pal elevate` IPC request (`#155`).
    PathC(IpcElevationContext),
}

impl InterceptionPath {
    /// Stable short tag for structured audit events and metrics.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::PathA(_) => "path_a_policy_prelaunch",
            Self::PathB(_) => "path_b_uac_consent",
            Self::PathC(_) => "path_c_explicit_ipc",
        }
    }
}

/// The requesting interactive user and session context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionUser {
    /// Canonical SID text of the requesting user (never `S-1-5-18`).
    pub user_sid: String,
    /// The caller's interactive logon SID (`S-1-5-5-X-Y`), preserved in the
    /// minted token so window-station and desktop ACL checks succeed.
    pub logon_sid: Option<String>,
    /// The caller's logon session LUID, where available.
    pub logon_id: Option<u64>,
    /// Terminal Services session ID. Must be non-zero for interactive users.
    pub session_id: u32,
    /// Console vs Remote Desktop vs Services.
    pub session_kind: SessionKind,
    /// Whether the session is currently connected (for RDS disconnect checks).
    pub session_connected: bool,
    /// Baseline group SIDs from the caller's own token (excluding added admin
    /// groups).
    pub user_groups: Vec<String>,
    /// Whether the caller's current token already carries active
    /// `BUILTIN\Administrators` (relevant for de-elevation).
    pub is_currently_admin: bool,
}

/// Reference to the original launching parent process (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcRef {
    /// PID + creation time, preventing PID-reuse confusion.
    pub key: ProcessKey,
    /// Full image path of the parent process (for example Explorer or a shell).
    pub image_path: String,
    /// Whether the caller is attached to a console (controls handle inheritance).
    pub is_console: bool,
    /// Whether the broker holds (or can obtain) a parent handle with
    /// `PROCESS_CREATE_PROCESS` access rights for reparenting.
    pub has_create_process_handle: bool,
}

/// What kind of NTFS reparse point was encountered along a target path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReparseKind {
    /// Directory junction (`IO_REPARSE_TAG_MOUNT_POINT`).
    Junction,
    /// Symbolic link (`IO_REPARSE_TAG_SYMLINK`).
    Symlink,
    /// Volume mount point.
    MountPoint,
    /// Another reparse tag.
    Other,
}

/// Cryptographic and file-system identity binding an elevation decision to one
/// exact binary on disk (`(volume serial, file ID, USN or last-write, SHA-256)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    /// Volume serial number containing the file.
    pub volume_serial: u64,
    /// File ID unique on its volume (64-bit NTFS or 128-bit ReFS).
    pub file_id: u128,
    /// Last USN journal record for the file, when the volume maintains a USN journal.
    pub usn: Option<i64>,
    /// Last-write timestamp in UTC, used alongside or in place of USN.
    pub last_write_utc: Option<UtcTime>,
    /// Lowercase 64-character hex SHA-256 digest of the executable image.
    pub sha256: String,
}

/// Target executable metadata captured at policy evaluation time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    /// Requested executable path.
    pub path: String,
    /// Canonical NT/Win32 resolved path.
    pub canonical_path: String,
    /// Bound file identity at decision time.
    pub identity: FileIdentity,
    /// Whether the requesting user has write permission on the file or an
    /// enclosing directory component.
    pub user_writable: bool,
    /// Whether path resolution traversed a reparse point, junction, or symlink
    /// controlled by the requester.
    pub has_user_controlled_reparse: bool,
    /// Reparse point kind, if [`Self::has_user_controlled_reparse`] is true.
    pub reparse_kind: Option<ReparseKind>,
    /// Whether the target has a verified Authenticode signature.
    pub authenticode_signed: bool,
    /// Verified publisher name, if signed.
    pub publisher: Option<String>,
    /// Product name from the version resource, if present.
    pub product: Option<String>,
}

/// Unified internal elevation request produced by Path A, Path B, and Path C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevationRequest {
    /// Stable request identifier for tracing and audit correlation.
    pub request_id: String,
    /// Which interception path produced this request.
    pub path: InterceptionPath,
    /// Target executable metadata captured at interception time.
    pub target: FileRef,
    /// Exact command line to pass to `CreateProcessAsUserW` (never re-quoted).
    pub cmdline: String,
    /// Working directory to preserve from the original launch.
    pub cwd: String,
    /// Target window station / desktop (typically `winsta0\default`).
    pub desktop: String,
    /// `STARTUPINFO::wShowWindow` value preserved from the caller.
    pub show_window: u16,
    /// Requesting interactive user and session.
    pub requester: SessionUser,
    /// Original calling parent process for reparenting.
    pub parent: ProcRef,
    /// Monotonic timestamp when the request entered the broker (for watchdog
    /// timeout enforcement).
    pub submitted_at_mono: MonotonicTime,
}

/// Non-elevated outcome when any broker failure occurs.
///
/// Failures NEVER fall back to an elevated process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackOutcome {
    /// Allow the process to run unprivileged with the user's standard token.
    RunAsUser,
    /// Block execution completely (fail closed).
    Block,
}

/// Action selected by policy evaluation for an [`ElevationRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationAction {
    /// Mint an elevated token according to the rule's [`TokenProfile`].
    Elevate,
    /// Mint a de-elevated (filtered/restricted) token for an admin caller.
    DeElevate,
    /// Do not elevate; run as the user's standard token.
    RunAsUser,
    /// Deny execution completely.
    Deny,
}

/// Policy evaluation decision consumed by the broker to produce a launch plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevationDecision {
    /// Identifier of the matching policy rule.
    pub rule_id: String,
    /// Chosen action.
    pub action: ElevationAction,
    /// Token profile selected strictly by policy evaluation (required for
    /// [`ElevationAction::Elevate`]).
    pub token_profile: Option<TokenProfile>,
    /// Whether the rule opts into the profile's optional groups.
    pub include_optional_groups: bool,
    /// Non-elevated fallback on broker errors (mint failure, create failure,
    /// policy timeout, IPC error). TOCTOU tampering always blocks regardless.
    pub fallback_on_error: FallbackOutcome,
    /// Whether the rule explicitly permits launching from a user-writable path
    /// (still requires [`Self::matched_by_hash_or_signature`]).
    pub allow_user_writable_target: bool,
    /// Whether the rule matched the target by cryptographic hash or verified
    /// Authenticode signature.
    pub matched_by_hash_or_signature: bool,
    /// Whether the rule explicitly permits a requester-controlled reparse point.
    pub allow_user_reparse: bool,
    /// Optional run-duration limit in seconds for active session expiry.
    pub run_duration_limit_secs: Option<u64>,
    /// Graceful shutdown window in seconds before forced process termination
    /// upon session expiry.
    pub grace_period_secs: u64,
    /// Whether shell-guard hardening (`#154`) is enabled on the elevated process.
    pub shell_guard: bool,
    /// Child-process inheritance / re-evaluation policy (`#154`, ISM-0846).
    pub child_policy: ChildPolicy,
    /// Whether the requester's session must be actively connected (rejects
    /// disconnected RDP sessions when interactive confirmation is needed).
    pub require_connected_session: bool,
    /// Exact [`FileIdentity`] bound at policy evaluation time for pre-launch
    /// TOCTOU re-verification.
    pub expected_file_identity: FileIdentity,
}

/// Why an [`ElevationRequest`] or pre-launch TOCTOU check was rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "code", content = "detail")]
pub enum RequestValidationError {
    /// Serialized IPC payload exceeded [`MAX_IPC_PAYLOAD_BYTES`].
    PayloadTooLarge {
        /// Observed size in bytes.
        bytes: usize,
        /// Maximum permitted size in bytes.
        max_bytes: usize,
    },
    /// A string field was empty, overlong, or contained NUL/bidi control chars.
    InvalidField {
        /// Name of the offending field.
        field: String,
        /// Explanation.
        reason: String,
    },
    /// A request attempted to select a token profile directly (forbidden;
    /// profiles come only from policy evaluation).
    ProfileOverrideForbidden(String),
    /// Nonce was empty, too short, too long, or contained disallowed characters.
    InvalidNonce(String),
    /// Nonce was already consumed (replay detected).
    ReplayedNonce,
    /// Nonce tracker capacity was exhausted without evictable entries.
    NonceStoreFull,
    /// Requester or caller attempted cross-session elevation (RDS isolation).
    SessionMismatch {
        /// Session observed on the caller pipe/token.
        caller_session_id: u32,
        /// Session requested for launch.
        target_session_id: u32,
    },
    /// Session 0 is reserved for services and cannot receive interactive elevation.
    SessionZeroForbidden,
    /// Requester's session is disconnected and the decision requires an active
    /// connected session.
    DisconnectedSession {
        /// Session ID.
        session_id: u32,
    },
    /// `NT AUTHORITY\SYSTEM` (`S-1-5-18`) is never accepted as an elevation
    /// requester or user target.
    SystemRequesterForbidden,
    /// Pipe client PID or impersonated SID did not match the request's claimed
    /// caller identity.
    CallerIdentityMismatch(String),
    /// Caller exceeded the per-session request rate limit.
    RateLimitExceeded {
        /// Offending session ID.
        session_id: u32,
        /// Configured requests per minute.
        limit_per_minute: u32,
    },
    /// Target resides on a user-writable path without explicit rule permission
    /// and cryptographic hash/signature binding.
    UserWritableTargetRejected(String),
    /// Target path traverses a requester-controlled reparse point, junction, or
    /// symlink without explicit rule permission.
    UserReparsePointRejected {
        /// Target path.
        path: String,
        /// Reparse kind, if identified.
        kind: Option<ReparseKind>,
    },
    /// The SHA-256 digest was not 64 ASCII hex digits.
    InvalidSha256(String),
    /// Target file identity or hash changed between policy decision and launch
    /// (TOCTOU attack or concurrent replacement).
    ToctouMismatch(String),
    /// Target file could not be inspected or pinned before launch.
    TargetInspectionFailed(String),
}

impl fmt::Display for RequestValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { bytes, max_bytes } => {
                write!(f, "IPC payload too large ({bytes} bytes > {max_bytes})")
            }
            Self::InvalidField { field, reason } => write!(f, "invalid `{field}`: {reason}"),
            Self::ProfileOverrideForbidden(name) => write!(
                f,
                "request attempted to specify token profile `{name}`; profiles come only from policy"
            ),
            Self::InvalidNonce(reason) => write!(f, "invalid nonce: {reason}"),
            Self::ReplayedNonce => f.write_str("replayed nonce rejected"),
            Self::NonceStoreFull => f.write_str("nonce replay cache full; failing closed"),
            Self::SessionMismatch {
                caller_session_id,
                target_session_id,
            } => write!(
                f,
                "cross-session elevation denied (caller session {caller_session_id} != target session {target_session_id})"
            ),
            Self::SessionZeroForbidden => {
                f.write_str("interactive elevation into session 0 is forbidden")
            }
            Self::DisconnectedSession { session_id } => {
                write!(f, "session {session_id} is disconnected")
            }
            Self::SystemRequesterForbidden => {
                f.write_str("SYSTEM (S-1-5-18) is forbidden as an elevation requester")
            }
            Self::CallerIdentityMismatch(msg) => write!(f, "caller identity mismatch: {msg}"),
            Self::RateLimitExceeded {
                session_id,
                limit_per_minute,
            } => write!(
                f,
                "session {session_id} exceeded elevation rate limit ({limit_per_minute}/min)"
            ),
            Self::UserWritableTargetRejected(path) => {
                write!(f, "target on user-writable path rejected: {path}")
            }
            Self::UserReparsePointRejected { path, kind } => {
                write!(
                    f,
                    "target traversing user-controlled reparse point ({kind:?}) rejected: {path}"
                )
            }
            Self::InvalidSha256(digest) => write!(f, "invalid SHA-256 hex digest `{digest}`"),
            Self::ToctouMismatch(msg) => write!(f, "pre-launch TOCTOU check failed: {msg}"),
            Self::TargetInspectionFailed(msg) => {
                write!(f, "pre-launch target inspection failed: {msg}")
            }
        }
    }
}

impl std::error::Error for RequestValidationError {}

/// Single-use anti-replay nonce registry backed by [`MonotonicTime`].
#[derive(Clone, Debug)]
pub struct NonceTracker {
    ttl_micros: u64,
    max_entries: usize,
    entries: BTreeMap<String, MonotonicTime>,
}

impl NonceTracker {
    /// Creates a new tracker with the given TTL in seconds and maximum capacity.
    #[must_use]
    pub const fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            ttl_micros: ttl_secs.saturating_mul(1_000_000),
            max_entries,
            entries: BTreeMap::new(),
        }
    }

    /// Validates and atomically records `nonce` at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`RequestValidationError::InvalidNonce`] if malformed,
    /// [`RequestValidationError::ReplayedNonce`] if already seen within its TTL,
    /// or [`RequestValidationError::NonceStoreFull`] if at capacity after
    /// pruning expired entries.
    pub fn consume(
        &mut self,
        nonce: &str,
        now: MonotonicTime,
    ) -> Result<(), RequestValidationError> {
        validate_nonce_syntax(nonce)?;
        self.prune_expired(now);
        if self.entries.contains_key(nonce) {
            return Err(RequestValidationError::ReplayedNonce);
        }
        if self.entries.len() >= self.max_entries {
            return Err(RequestValidationError::NonceStoreFull);
        }
        let expires = MonotonicTime(now.0.saturating_add(self.ttl_micros));
        self.entries.insert(nonce.to_owned(), expires);
        Ok(())
    }

    /// Removes all nonces expired at or before `now`.
    pub fn prune_expired(&mut self, now: MonotonicTime) {
        self.entries.retain(|_, exp| exp.0 > now.0);
    }

    /// Number of currently tracked active nonces.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no nonces are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for NonceTracker {
    fn default() -> Self {
        Self::new(DEFAULT_NONCE_TTL_SECS, MAX_TRACKED_NONCES)
    }
}

/// Sliding-window per-session rate limiter driven strictly by [`MonotonicTime`].
#[derive(Clone, Debug)]
pub struct SessionRateLimiter {
    limit_per_minute: u32,
    windows: BTreeMap<u32, VecDeque<MonotonicTime>>,
}

impl SessionRateLimiter {
    /// Creates a rate limiter permitting `limit_per_minute` requests per
    /// session in any rolling 60-second window.
    #[must_use]
    pub const fn new(limit_per_minute: u32) -> Self {
        Self {
            limit_per_minute,
            windows: BTreeMap::new(),
        }
    }

    /// Records one request for `session_id` at `now`, or rejects if over limit.
    ///
    /// # Errors
    ///
    /// Returns [`RequestValidationError::RateLimitExceeded`] when the session
    /// already has `limit_per_minute` requests inside the trailing 60 seconds.
    pub fn check_and_record(
        &mut self,
        session_id: u32,
        now: MonotonicTime,
    ) -> Result<(), RequestValidationError> {
        let cutoff = now.0.saturating_sub(RATE_LIMIT_WINDOW_MICROS);
        let q = self.windows.entry(session_id).or_default();
        while q.front().is_some_and(|t| t.0 <= cutoff) {
            q.pop_front();
        }
        let count = u32::try_from(q.len()).unwrap_or(u32::MAX);
        if count >= self.limit_per_minute {
            return Err(RequestValidationError::RateLimitExceeded {
                session_id,
                limit_per_minute: self.limit_per_minute,
            });
        }
        q.push_back(now);
        Ok(())
    }

    /// Configured per-session request limit per minute.
    #[must_use]
    pub const fn limit_per_minute(&self) -> u32 {
        self.limit_per_minute
    }
}

impl Default for SessionRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_RATE_LIMIT_PER_MINUTE)
    }
}

/// Validates syntax of a single-use cryptographic nonce.
///
/// # Errors
///
/// Returns [`RequestValidationError::InvalidNonce`] when the length is outside
/// `MIN_NONCE_LEN..=MAX_NONCE_LEN` or contains characters outside ASCII
/// alphanumeric, `-`, `_`, or `.`.
pub fn validate_nonce_syntax(nonce: &str) -> Result<(), RequestValidationError> {
    if nonce.len() < MIN_NONCE_LEN {
        return Err(RequestValidationError::InvalidNonce(format!(
            "nonce shorter than minimum {MIN_NONCE_LEN} bytes"
        )));
    }
    if nonce.len() > MAX_NONCE_LEN {
        return Err(RequestValidationError::InvalidNonce(format!(
            "nonce longer than maximum {MAX_NONCE_LEN} bytes"
        )));
    }
    if !nonce
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RequestValidationError::InvalidNonce(
            "nonce contains disallowed characters".to_owned(),
        ));
    }
    Ok(())
}

/// Checks whether `sid` is syntactically plausible canonical SID text (`S-1-...`)
/// and is not the `SYSTEM` SID (`S-1-5-18`).
#[must_use]
pub fn is_valid_non_system_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    if trimmed.eq_ignore_ascii_case(LOCAL_SYSTEM_SID) {
        return false;
    }
    let mut parts = trimmed.split('-');
    let Some(prefix) = parts.next() else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("S") {
        return false;
    }
    let Some(rev) = parts.next() else {
        return false;
    };
    if rev != "1" {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    if rest.len() < 2 {
        return false;
    }
    rest.iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Checks whether `digest` is a valid 64-character hexadecimal SHA-256 string.
#[must_use]
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Rejects embedded NULs or Unicode bidirectional override characters that can
/// spoof file paths or command lines in prompts and audit logs.
fn check_safe_text(
    field: &str,
    value: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), RequestValidationError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(RequestValidationError::InvalidField {
            field: field.to_owned(),
            reason: "must not be empty".to_owned(),
        });
    }
    if value.len() > max_bytes {
        return Err(RequestValidationError::InvalidField {
            field: field.to_owned(),
            reason: format!("exceeds maximum length of {max_bytes} bytes"),
        });
    }
    if value.contains('\0') {
        return Err(RequestValidationError::InvalidField {
            field: field.to_owned(),
            reason: "contains embedded NUL byte".to_owned(),
        });
    }
    if value.chars().any(is_bidi_control) {
        return Err(RequestValidationError::InvalidField {
            field: field.to_owned(),
            reason: "contains bidirectional formatting control character".to_owned(),
        });
    }
    Ok(())
}

const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}' | '\u{200E}' | '\u{200F}'
    )
}

/// Validates an [`ElevationRequest`] against caller identity, session isolation,
/// nonce anti-replay, rate limits, field bounds, and target-path safety rules.
///
/// # Errors
///
/// Returns the first [`RequestValidationError`] violated.
pub fn validate_request(
    request: &ElevationRequest,
    decision: &ElevationDecision,
    nonces: &mut NonceTracker,
    rate_limiter: &mut SessionRateLimiter,
    now: MonotonicTime,
) -> Result<(), RequestValidationError> {
    // 1. Field bounds & safe text checks.
    check_safe_text("request_id", &request.request_id, 128, false)?;
    check_safe_text("target.path", &request.target.path, MAX_PATH_BYTES, false)?;
    check_safe_text(
        "target.canonical_path",
        &request.target.canonical_path,
        MAX_PATH_BYTES,
        false,
    )?;
    check_safe_text("cmdline", &request.cmdline, MAX_CMDLINE_BYTES, true)?;
    check_safe_text("cwd", &request.cwd, MAX_CWD_BYTES, false)?;
    check_safe_text("desktop", &request.desktop, MAX_DESKTOP_BYTES, false)?;
    check_safe_text(
        "parent.image_path",
        &request.parent.image_path,
        MAX_PATH_BYTES,
        false,
    )?;

    if !is_valid_sha256_hex(&request.target.identity.sha256) {
        return Err(RequestValidationError::InvalidSha256(
            request.target.identity.sha256.clone(),
        ));
    }
    if !is_valid_sha256_hex(&decision.expected_file_identity.sha256) {
        return Err(RequestValidationError::InvalidSha256(
            decision.expected_file_identity.sha256.clone(),
        ));
    }

    // 2. Requester identity & session isolation checks.
    if request
        .requester
        .user_sid
        .trim()
        .eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
    {
        return Err(RequestValidationError::SystemRequesterForbidden);
    }
    if !is_valid_non_system_sid(&request.requester.user_sid) {
        return Err(RequestValidationError::InvalidField {
            field: "requester.user_sid".to_owned(),
            reason: format!("malformed user SID `{}`", request.requester.user_sid),
        });
    }
    if request.requester.session_id == 0 || request.requester.session_kind == SessionKind::Services
    {
        return Err(RequestValidationError::SessionZeroForbidden);
    }
    if decision.require_connected_session && !request.requester.session_connected {
        return Err(RequestValidationError::DisconnectedSession {
            session_id: request.requester.session_id,
        });
    }
    if request.parent.key.pid == 0 {
        return Err(RequestValidationError::InvalidField {
            field: "parent.key.pid".to_owned(),
            reason: "parent PID must be non-zero".to_owned(),
        });
    }

    // 3. Path-specific caller authentication, bounds, and nonce validation.
    match &request.path {
        InterceptionPath::PathA(ctx) => {
            if ctx.original_process.pid == 0 {
                return Err(RequestValidationError::InvalidField {
                    field: "path_a.original_process.pid".to_owned(),
                    reason: "original PID must be non-zero".to_owned(),
                });
            }
        }
        InterceptionPath::PathB(ctx) => {
            check_safe_text(
                "path_b.appinfo_request_id",
                &ctx.appinfo_request_id,
                128,
                false,
            )?;
            check_safe_text(
                "path_b.consent_desktop",
                &ctx.consent_desktop,
                MAX_DESKTOP_BYTES,
                false,
            )?;
            nonces.consume(&ctx.consent_nonce, now)?;
        }
        InterceptionPath::PathC(ctx) => {
            if ctx.raw_payload_bytes > MAX_IPC_PAYLOAD_BYTES {
                return Err(RequestValidationError::PayloadTooLarge {
                    bytes: ctx.raw_payload_bytes,
                    max_bytes: MAX_IPC_PAYLOAD_BYTES,
                });
            }
            if let Some(ref profile_override) = ctx.requested_profile_override {
                return Err(RequestValidationError::ProfileOverrideForbidden(
                    profile_override.clone(),
                ));
            }
            if ctx.impersonated_session_id == 0 {
                return Err(RequestValidationError::SessionZeroForbidden);
            }
            if ctx.impersonated_session_id != request.requester.session_id {
                return Err(RequestValidationError::SessionMismatch {
                    caller_session_id: ctx.impersonated_session_id,
                    target_session_id: request.requester.session_id,
                });
            }
            if !ctx
                .impersonated_user_sid
                .trim()
                .eq_ignore_ascii_case(request.requester.user_sid.trim())
            {
                return Err(RequestValidationError::CallerIdentityMismatch(format!(
                    "pipe impersonated SID `{}` does not match requester SID `{}`",
                    ctx.impersonated_user_sid, request.requester.user_sid
                )));
            }
            if ctx.pipe_client_pid == 0 || ctx.pipe_client_pid != request.parent.key.pid {
                return Err(RequestValidationError::CallerIdentityMismatch(format!(
                    "pipe client PID {} does not match parent PID {}",
                    ctx.pipe_client_pid, request.parent.key.pid
                )));
            }
            if let Some(ref justification) = ctx.justification {
                check_safe_text("path_c.justification", justification, 1024, true)?;
            }
            nonces.consume(&ctx.nonce, now)?;
        }
    }

    // 4. Per-session rate limiting (after cheap syntax checks, before heavy I/O).
    rate_limiter.check_and_record(request.requester.session_id, now)?;

    // 5. Path safety rules (user-writable locations and reparse points).
    check_target_path_safety(
        &request.target.path,
        request.target.user_writable,
        request.target.has_user_controlled_reparse,
        request.target.reparse_kind,
        decision,
    )?;

    Ok(())
}

/// Checks user-writable and reparse-point target rules against `decision`.
fn check_target_path_safety(
    path: &str,
    user_writable: bool,
    has_user_controlled_reparse: bool,
    reparse_kind: Option<ReparseKind>,
    decision: &ElevationDecision,
) -> Result<(), RequestValidationError> {
    if user_writable
        && !(decision.allow_user_writable_target && decision.matched_by_hash_or_signature)
    {
        return Err(RequestValidationError::UserWritableTargetRejected(
            path.to_owned(),
        ));
    }
    if has_user_controlled_reparse && !decision.allow_user_reparse {
        return Err(RequestValidationError::UserReparsePointRejected {
            path: path.to_owned(),
            kind: reparse_kind,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pre-launch TOCTOU target inspection
// ---------------------------------------------------------------------------

/// Live snapshot obtained immediately before launch by opening the target with
/// deny-write sharing or staging it into a protected directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetFileSnapshot {
    /// Resolved canonical path of the opened/pinned handle.
    pub canonical_path: String,
    /// Re-measured file identity and SHA-256 digest from the pinned handle.
    pub identity: FileIdentity,
    /// Whether the file handle was opened with deny-write sharing
    /// (`FILE_SHARE_READ` without `FILE_SHARE_WRITE` / `FILE_SHARE_DELETE`).
    pub opened_deny_write: bool,
    /// Optional protected staging copy path (`#154`) when handle pinning was
    /// unavailable (for example SMB shares).
    pub staged_copy_path: Option<String>,
    /// Live check of whether the requester can write to the resolved path.
    pub user_writable: bool,
    /// Live check of whether path resolution traversed a user-controlled
    /// reparse point, junction, or symlink.
    pub has_user_controlled_reparse: bool,
    /// Reparse kind, if any.
    pub reparse_kind: Option<ReparseKind>,
}

/// Why pre-launch target inspection failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetInspectError {
    /// Optional Win32 error code from file open/read.
    pub win32_error: Option<u32>,
    /// Human-readable error message.
    pub message: String,
}

impl fmt::Display for TargetInspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.win32_error {
            Some(code) => write!(f, "{} (win32=0x{code:08x})", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for TargetInspectError {}

/// Seam for pre-launch deny-write opening, staging, and SHA-256 re-hashing of
/// the target executable.
pub trait TargetFileInspector: Send + Sync {
    /// Opens `path` with deny-write sharing (or stages a protected copy),
    /// computes its live SHA-256 digest and file identity, and checks for
    /// user-writable paths and requester-controlled reparse points.
    ///
    /// # Errors
    ///
    /// Returns [`TargetInspectError`] if the file cannot be opened, pinned, or
    /// hashed.
    fn inspect_and_pin(&self, path: &str) -> Result<TargetFileSnapshot, TargetInspectError>;
}

/// Verifies that `snapshot` taken at launch time matches the [`FileIdentity`]
/// bound at policy evaluation time, is pinned against concurrent modification,
/// and still satisfies user-writable and reparse-point constraints.
///
/// Any failure MUST block execution (never elevate a replaced file).
///
/// # Errors
///
/// Returns [`RequestValidationError::ToctouMismatch`],
/// [`RequestValidationError::UserWritableTargetRejected`], or
/// [`RequestValidationError::UserReparsePointRejected`].
pub fn recheck_target_toctou(
    decision: &ElevationDecision,
    request: &ElevationRequest,
    snapshot: &TargetFileSnapshot,
) -> Result<(), RequestValidationError> {
    if !snapshot.opened_deny_write && snapshot.staged_copy_path.is_none() {
        return Err(RequestValidationError::ToctouMismatch(
            "target file is neither pinned with deny-write sharing nor staged in a protected copy"
                .to_owned(),
        ));
    }

    check_target_path_safety(
        &request.target.path,
        snapshot.user_writable,
        snapshot.has_user_controlled_reparse,
        snapshot.reparse_kind,
        decision,
    )?;

    if !is_valid_sha256_hex(&snapshot.identity.sha256) {
        return Err(RequestValidationError::InvalidSha256(
            snapshot.identity.sha256.clone(),
        ));
    }

    let expected = &decision.expected_file_identity;
    if !snapshot
        .identity
        .sha256
        .eq_ignore_ascii_case(&expected.sha256)
    {
        return Err(RequestValidationError::ToctouMismatch(format!(
            "SHA-256 changed between decision ({}) and launch ({})",
            expected.sha256, snapshot.identity.sha256
        )));
    }
    if snapshot.identity.volume_serial != expected.volume_serial {
        return Err(RequestValidationError::ToctouMismatch(format!(
            "volume serial changed between decision ({:#x}) and launch ({:#x})",
            expected.volume_serial, snapshot.identity.volume_serial
        )));
    }
    if snapshot.identity.file_id != expected.file_id {
        return Err(RequestValidationError::ToctouMismatch(format!(
            "file ID changed between decision ({:#x}) and launch ({:#x})",
            expected.file_id, snapshot.identity.file_id
        )));
    }
    if let Some(expected_usn) = expected.usn
        && snapshot.identity.usn != Some(expected_usn)
    {
        return Err(RequestValidationError::ToctouMismatch(format!(
            "USN changed between decision ({expected_usn}) and launch ({:?})",
            snapshot.identity.usn
        )));
    }
    if let Some(expected_mtime) = expected.last_write_utc
        && snapshot.identity.last_write_utc != Some(expected_mtime)
    {
        return Err(RequestValidationError::ToctouMismatch(format!(
            "last-write timestamp changed between decision ({expected_mtime:?}) and launch ({:?})",
            snapshot.identity.last_write_utc
        )));
    }

    Ok(())
}

/// Deterministic in-memory [`TargetFileInspector`] for cross-platform testing
/// and TOCTOU race simulation.
#[derive(Debug, Default)]
pub struct MockTargetFileInspector {
    /// Keyed by lowercased path; each lookup pops from the front if more than
    /// one snapshot is queued (simulating mid-flight file swaps), or clones the
    /// final remaining entry.
    responses: Mutex<BTreeMap<String, VecDeque<Result<TargetFileSnapshot, TargetInspectError>>>>,
}

impl MockTargetFileInspector {
    /// Creates an empty mock inspector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a static snapshot returned whenever `path` is inspected.
    pub fn insert_snapshot(&self, path: &str, snapshot: TargetFileSnapshot) {
        if let Ok(mut map) = self.responses.lock() {
            let mut q = VecDeque::new();
            q.push_back(Ok(snapshot));
            map.insert(path.to_ascii_lowercase(), q);
        }
    }

    /// Queues a sequence of snapshots/errors for `path` (useful for simulating
    /// oplock-triggered file swaps or transient open errors).
    pub fn queue_response(
        &self,
        path: &str,
        response: Result<TargetFileSnapshot, TargetInspectError>,
    ) {
        if let Ok(mut map) = self.responses.lock() {
            map.entry(path.to_ascii_lowercase())
                .or_default()
                .push_back(response);
        }
    }
}

impl TargetFileInspector for MockTargetFileInspector {
    fn inspect_and_pin(&self, path: &str) -> Result<TargetFileSnapshot, TargetInspectError> {
        let mut map = self.responses.lock().map_err(|_| TargetInspectError {
            win32_error: None,
            message: "mock inspector lock poisoned".to_owned(),
        })?;
        let key = path.to_ascii_lowercase();
        let Some(queue) = map.get_mut(&key) else {
            return Err(TargetInspectError {
                win32_error: Some(2), // ERROR_FILE_NOT_FOUND
                message: format!("target file not found: {path}"),
            });
        };
        if queue.len() > 1 {
            queue.pop_front().unwrap_or_else(|| {
                Err(TargetInspectError {
                    win32_error: Some(2),
                    message: format!("target file not found: {path}"),
                })
            })
        } else {
            queue.front().cloned().unwrap_or_else(|| {
                Err(TargetInspectError {
                    win32_error: Some(2),
                    message: format!("target file not found: {path}"),
                })
            })
        }
    }
}
