//! Versioned local IPC protocol (`\\.\pipe\palisade.agent.v1`, #56, #67, #220).
//!
//! One request and one response per pipe connection. Each protobuf payload is
//! prefixed by its length as a little-endian `u32` and bounded by [`MAX_FRAME`].
//! Every request carries [`PROTOCOL_VERSION`] so version negotiation happens
//! explicitly on connect, and every frame must match its canonical protobuf
//! encoding byte for byte (rejecting unknown fields, duplicate tags, trailing
//! bytes and non-canonical varints before dispatch).
//!
//! Access control uses a 3-tier model ([`AccessTier`]):
//!
//! - [`AccessTier::Interactive`]: unprivileged interactive users (`status` only).
//! - [`AccessTier::Admin`]: elevated administrators using the signed installed
//!   CLI (read-only diagnostics and mutating admin commands; mutating commands
//!   additionally require policy-issued local admin code or `#222` break-glass
//!   authorisation enforced by the service and are always audited).
//! - [`AccessTier::System`]: `LocalSystem` callers (`set_tamper_level`, plus
//!   all lower-tier verbs).

#[cfg(feature = "local-ipc")]
use prost::Message;

/// Local SCM service named pipe endpoint (v1, #56).
pub const PIPE: &str = r"\\.\pipe\palisade.agent.v1";

/// Wire protocol version negotiated on every frame.
pub const PROTOCOL_VERSION: u32 = 1;

/// Absolute bound on either frame payload, excluding its 4-byte length prefix.
pub const MAX_FRAME: usize = 64 * 1024;

/// Maximum length of a serialized break-glass unlock token or admin auth code in an IPC request.
pub const MAX_TOKEN_BYTES: usize = 4096;

/// Maximum length of an operator/policy reason string in an IPC request.
pub const MAX_REASON_BYTES: usize = 256;

/// Maximum length of a search query in `inventory find`.
pub const MAX_QUERY_BYTES: usize = 512;

/// Maximum length of a path in `identity`.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum length of redacted configuration text returned by `config_show`.
pub const MAX_CONFIG_TEXT_BYTES: usize = 48 * 1024;

/// Maximum length of structured JSON payload returned by admin CLI queries.
pub const MAX_PAYLOAD_JSON_BYTES: usize = 48 * 1024;

/// Maximum length of a structured status detail string in a reply.
pub const MAX_DETAIL_BYTES: usize = 256;

/// Maximum events returned by `events tail`.
pub const MAX_EVENTS_TAIL_LIMIT: u32 = 1000;

/// Maximum debug log-level override duration (24 hours, #67).
pub const MAX_LOGLEVEL_DURATION_SECS: u32 = 86_400;

/// Maximum ETL trace capture duration (10 minutes, #67).
pub const MAX_ETL_DURATION_SECS: u32 = 600;

/// Windows SDDL for [`PIPE`]: `LocalSystem` gets full control, built-in
/// Administrators and Interactive Users get connect/read/write/read-attributes/read-control
/// (`0x0012_0083`). `FILE_APPEND_DATA` (which aliases `FILE_CREATE_PIPE_INSTANCE`)
/// is never granted to non-SYSTEM callers.
pub const PIPE_SDDL_V1: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x00120083;;;BA)(A;;0x00120083;;;IU)";

/// Caller privilege tier verified by the service from the OS pipe token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccessTier {
    /// Interactive standard user (unprivileged).
    Interactive,
    /// Elevated local administrator.
    Admin,
    /// `LocalSystem` (`S-1-5-18`).
    System,
}

/// Verified identity of a connected local IPC client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerIdentity {
    /// Privilege tier observed from the client's OS token.
    pub tier: AccessTier,
    /// Whether the client image matches the signed installed Palisade binary.
    pub signed_caller: bool,
    /// Whether this live process was already observed before the listener rotated,
    /// preventing PID-reuse races across privileged requests.
    pub predates_listener: bool,
}

/// Result of checking a [`CallerIdentity`] against a [`Request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    /// Request may proceed to dispatch.
    Allowed,
    /// Caller is authorised, but must reconnect once so the service pins the
    /// live process across pipe instances.
    Reconnect,
    /// Caller lacks the required privilege tier or signature.
    Denied,
}

/// Break-glass unlock operation requested over local IPC (#222).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnlockOperation {
    /// Allow stopping the agent and watchdog services.
    Stop,
    /// Allow uninstalling the product.
    Uninstall,
}

/// Tamper protection level requested over local IPC (#220).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpcTamperLevel {
    /// Tamper protection off.
    Off,
    /// Minimal ACL + watchdog protection.
    Minimal,
    /// Moderate protection (mitigations + caller verification + driver when present).
    Moderate,
    /// Strong protection (strict signature & anti-debug).
    Strong,
}

impl IpcTamperLevel {
    /// Stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Minimal => "minimal",
            Self::Moderate => "moderate",
            Self::Strong => "strong",
        }
    }
}

/// Error decoding or encoding a local IPC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// Frame length is zero or exceeds [`MAX_FRAME`].
    InvalidLength(usize),
    /// Frame buffer does not match its declared 4-byte length prefix.
    Truncated,
    /// Protobuf payload could not be decoded or was not canonical.
    Malformed,
    /// Wire protocol version is not supported by this endpoint.
    UnsupportedVersion(u32),
    /// Verb is unset, unknown, or carries invalid/disallowed arguments.
    InvalidRequest,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength(len) => write!(f, "IPC frame length {len} outside 1..={MAX_FRAME}"),
            Self::Truncated => f.write_str("IPC frame truncated or has trailing bytes"),
            Self::Malformed => f.write_str("malformed or non-canonical IPC payload"),
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported IPC protocol version {v} (expected {PROTOCOL_VERSION})"
                )
            }
            Self::InvalidRequest => f.write_str("invalid IPC verb or arguments"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Supported versioned local IPC requests (#56, #67, #220).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Coarse agent state, with no free text (`Interactive` tier).
    Status,
    /// Named subsystem checks and restart counts (`Admin` tier + signed CLI).
    Subsystems,
    /// Redacted effective agent configuration (`Admin` tier + signed CLI;
    /// additionally gated by `tamper.config_read_level`).
    ConfigShow,
    /// Redeem a break-glass unlock token (`Admin` tier + signed CLI).
    Unlock {
        /// Whether to unlock `stop` or `uninstall`.
        operation: UnlockOperation,
        /// Signed break-glass token text.
        token: String,
    },
    /// Change the active tamper protection level (`System` tier + signed caller).
    SetTamperLevel {
        /// Requested target tamper protection level.
        level: IpcTamperLevel,
        /// Short audit reason / ticket reference (printable ASCII, bounded).
        reason: String,
    },
    /// Collect a redacted diagnostics summary/bundle (`Admin` tier + signed CLI).
    CollectDiagnostics,
    /// Agent version, schema version, OS and architecture (`Admin` tier + signed CLI).
    Version,
    /// Run on-demand agent self-tests (`Admin` tier + signed CLI).
    Selftest,
    /// Show active policy metadata, optionally including rules or version only.
    PolicyShow {
        /// Include redacted rule summaries.
        rules: bool,
        /// Return version metadata only.
        version_only: bool,
    },
    /// Show local policy activation/rollback history.
    PolicyHistory,
    /// Search the local file inventory by name, hash or path substring.
    InventoryFind {
        /// Bounded query string.
        query: String,
    },
    /// Show local file inventory statistics.
    InventoryStats,
    /// Inspect file identity through the agent's cache.
    Identity {
        /// Target file path.
        path: String,
    },
    /// Tail recent agent events, optionally filtered by event type.
    EventsTail {
        /// Optional event type filter (empty means all).
        event_type: String,
        /// Maximum number of events (`1..=MAX_EVENTS_TAIL_LIMIT`, 0 uses server default).
        limit: u32,
    },
    /// List tracked processes, optionally formatted as a process tree.
    Processes {
        /// Include parent-child tree hierarchy.
        tree: bool,
    },
    /// Show server communication status, endpoint, push state and clock skew.
    CommsStatus,
    /// Show self-update status and staged rollout state.
    UpdateStatus,
    /// Show per-rule match counters.
    RulesCounters,
    /// Trigger an immediate check-in (mutating; audited).
    CheckIn {
        /// Request rapid check-in cadence.
        rapid: bool,
        /// Policy-issued local admin code or `#222` unlock token (empty if omitted).
        auth_code: String,
    },
    /// Roll back to the previous last-known-good policy bundle (mutating; audited).
    PolicyRollback {
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
    /// Trigger an inventory rescan at scan level `0..=3` (mutating; audited).
    InventoryRescan {
        /// Scan depth level (`0..=3`).
        level: u32,
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
    /// Flush local hash and/or catalog caches (mutating; audited).
    CacheFlush {
        /// Flush hash cache.
        hash: bool,
        /// Flush catalog cache.
        catalog: bool,
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
    /// Temporarily adjust agent log verbosity with bounded auto-expiry (mutating; audited).
    LogLevel {
        /// Target level (`error`, `warn`, `info`, `debug`, `trace`).
        level: String,
        /// Optional subsystem scope (empty means global).
        subsystem: String,
        /// Override duration in seconds (`1..=86400`).
        duration_secs: u32,
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
    /// Collect a redacted support bundle with explicit options (mutating; audited).
    DiagCollect {
        /// Capture a short ETL trace of the agent provider.
        etl: bool,
        /// ETL capture duration in seconds (`0..=600`).
        duration_secs: u32,
        /// Include policy rule bodies.
        include_policy: bool,
        /// Pseudonymise user names and command lines.
        redact_pii: bool,
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
    /// Request an audited service restart (mutating; audited).
    ServiceRestart {
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
    /// Force a refresh of cached AD/local group memberships (mutating; audited).
    GroupsRefresh {
        /// Policy-issued local admin code or `#222` unlock token.
        auth_code: String,
    },
}

impl Request {
    /// Stable `snake_case` verb name for audit logs.
    #[must_use]
    pub const fn verb_name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Subsystems => "subsystems",
            Self::ConfigShow => "config_show",
            Self::Unlock { .. } => "unlock",
            Self::SetTamperLevel { .. } => "set_tamper_level",
            Self::CollectDiagnostics => "collect_diagnostics",
            Self::Version => "version",
            Self::Selftest => "selftest",
            Self::PolicyShow { .. } => "policy_show",
            Self::PolicyHistory => "policy_history",
            Self::InventoryFind { .. } => "inventory_find",
            Self::InventoryStats => "inventory_stats",
            Self::Identity { .. } => "identity",
            Self::EventsTail { .. } => "events_tail",
            Self::Processes { .. } => "processes",
            Self::CommsStatus => "comms_status",
            Self::UpdateStatus => "update_status",
            Self::RulesCounters => "rules_counters",
            Self::CheckIn { .. } => "checkin",
            Self::PolicyRollback { .. } => "policy_rollback",
            Self::InventoryRescan { .. } => "inventory_rescan",
            Self::CacheFlush { .. } => "cache_flush",
            Self::LogLevel { .. } => "loglevel",
            Self::DiagCollect { .. } => "diag_collect",
            Self::ServiceRestart { .. } => "service_restart",
            Self::GroupsRefresh { .. } => "groups_refresh",
        }
    }

    /// Minimum privilege tier required for this verb.
    #[must_use]
    pub const fn required_tier(&self) -> AccessTier {
        match self {
            Self::Status => AccessTier::Interactive,
            Self::SetTamperLevel { .. } => AccessTier::System,
            Self::Subsystems
            | Self::ConfigShow
            | Self::Unlock { .. }
            | Self::CollectDiagnostics
            | Self::Version
            | Self::Selftest
            | Self::PolicyShow { .. }
            | Self::PolicyHistory
            | Self::InventoryFind { .. }
            | Self::InventoryStats
            | Self::Identity { .. }
            | Self::EventsTail { .. }
            | Self::Processes { .. }
            | Self::CommsStatus
            | Self::UpdateStatus
            | Self::RulesCounters
            | Self::CheckIn { .. }
            | Self::PolicyRollback { .. }
            | Self::InventoryRescan { .. }
            | Self::CacheFlush { .. }
            | Self::LogLevel { .. }
            | Self::DiagCollect { .. }
            | Self::ServiceRestart { .. }
            | Self::GroupsRefresh { .. } => AccessTier::Admin,
        }
    }

    /// Whether this verb mutates agent state and requires admin/break-glass
    /// authorisation (#222) plus an audit event (#67).
    #[must_use]
    pub const fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::Unlock { .. }
                | Self::SetTamperLevel { .. }
                | Self::CheckIn { .. }
                | Self::PolicyRollback { .. }
                | Self::InventoryRescan { .. }
                | Self::CacheFlush { .. }
                | Self::LogLevel { .. }
                | Self::DiagCollect { .. }
                | Self::ServiceRestart { .. }
                | Self::GroupsRefresh { .. }
        )
    }

    /// Returns the supplied admin/break-glass authorisation code for mutating
    /// admin CLI verbs, if applicable.
    #[must_use]
    pub fn mutation_auth_code(&self) -> Option<&str> {
        match self {
            Self::CheckIn { auth_code, .. }
            | Self::PolicyRollback { auth_code }
            | Self::InventoryRescan { auth_code, .. }
            | Self::CacheFlush { auth_code, .. }
            | Self::LogLevel { auth_code, .. }
            | Self::DiagCollect { auth_code, .. }
            | Self::ServiceRestart { auth_code }
            | Self::GroupsRefresh { auth_code } => Some(auth_code.as_str()),
            _ => None,
        }
    }

    /// Whether this verb returns structured JSON in [`Reply::payload_json`].
    #[must_use]
    pub const fn uses_json_payload(&self) -> bool {
        matches!(
            self,
            Self::Version
                | Self::Selftest
                | Self::PolicyShow { .. }
                | Self::PolicyHistory
                | Self::InventoryFind { .. }
                | Self::InventoryStats
                | Self::Identity { .. }
                | Self::EventsTail { .. }
                | Self::Processes { .. }
                | Self::CommsStatus
                | Self::UpdateStatus
                | Self::RulesCounters
                | Self::CheckIn { .. }
                | Self::PolicyRollback { .. }
                | Self::InventoryRescan { .. }
                | Self::CacheFlush { .. }
                | Self::LogLevel { .. }
                | Self::DiagCollect { .. }
                | Self::ServiceRestart { .. }
                | Self::GroupsRefresh { .. }
        )
    }

    /// Whether this verb requires a verified Palisade-signed caller image and
    /// PID-reuse pinning across pipe instances.
    #[must_use]
    pub const fn requires_signed_caller(&self) -> bool {
        !matches!(self, Self::Status)
    }

    /// Evaluates the 3-tier access policy for `caller`.
    #[must_use]
    pub const fn authorize(&self, caller: CallerIdentity) -> AuthDecision {
        if !self.requires_signed_caller() {
            return AuthDecision::Allowed;
        }
        let tier_ok = matches!(
            (self.required_tier(), caller.tier),
            (AccessTier::Interactive, _)
                | (AccessTier::Admin, AccessTier::Admin | AccessTier::System)
                | (AccessTier::System, AccessTier::System)
        );
        if !(tier_ok && caller.signed_caller) {
            return AuthDecision::Denied;
        }
        if !caller.predates_listener {
            return AuthDecision::Reconnect;
        }
        AuthDecision::Allowed
    }
}

#[cfg(feature = "local-ipc")]
fn valid_token(token: &str) -> bool {
    (1..=MAX_TOKEN_BYTES).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(feature = "local-ipc")]
fn valid_optional_auth_code(code: &str) -> bool {
    code.is_empty() || valid_token(code)
}

#[cfg(feature = "local-ipc")]
fn valid_reason(reason: &str) -> bool {
    reason.len() <= MAX_REASON_BYTES && !reason.chars().any(char::is_control)
}

#[cfg(feature = "local-ipc")]
fn valid_detail(detail: &str) -> bool {
    detail.len() <= MAX_DETAIL_BYTES && detail.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

#[cfg(feature = "local-ipc")]
fn valid_query(q: &str, max: usize) -> bool {
    (1..=max).contains(&q.len()) && !q.chars().any(char::is_control)
}

#[cfg(feature = "local-ipc")]
fn valid_optional_ident(s: &str, max: usize) -> bool {
    s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

#[cfg(feature = "local-ipc")]
fn valid_log_level(level: &str) -> bool {
    matches!(level, "error" | "warn" | "info" | "debug" | "trace")
}

#[cfg(feature = "local-ipc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum WireVerb {
    Unspecified = 0,
    Status = 1,
    Subsystems = 2,
    ConfigShow = 3,
    Unlock = 4,
    SetTamperLevel = 5,
    CollectDiagnostics = 6,
    Version = 7,
    Selftest = 8,
    PolicyShow = 9,
    PolicyHistory = 10,
    InventoryFind = 11,
    InventoryStats = 12,
    Identity = 13,
    EventsTail = 14,
    Processes = 15,
    CommsStatus = 16,
    UpdateStatus = 17,
    RulesCounters = 18,
    CheckIn = 19,
    PolicyRollback = 20,
    InventoryRescan = 21,
    CacheFlush = 22,
    LogLevel = 23,
    DiagCollect = 24,
    ServiceRestart = 25,
    GroupsRefresh = 26,
}

#[cfg(feature = "local-ipc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum WireUnlockOp {
    Unspecified = 0,
    Stop = 1,
    Uninstall = 2,
}

#[cfg(feature = "local-ipc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum WireTamperLevel {
    Unspecified = 0,
    Off = 1,
    Minimal = 2,
    Moderate = 3,
    Strong = 4,
}

/// Versioned wire request message (protobuf).
#[cfg(feature = "local-ipc")]
#[derive(Clone, PartialEq, Message)]
struct WireRequest {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(enumeration = "WireVerb", tag = "2")]
    verb: i32,
    #[prost(enumeration = "WireUnlockOp", tag = "3")]
    unlock_op: i32,
    #[prost(string, tag = "4")]
    token: String,
    #[prost(enumeration = "WireTamperLevel", tag = "5")]
    tamper_level: i32,
    #[prost(string, tag = "6")]
    reason: String,
    /// Primary string argument (`query`, `path`, `event_type`, `level`).
    #[prost(string, tag = "7")]
    arg_text: String,
    /// Secondary string argument (`subsystem`).
    #[prost(string, tag = "8")]
    arg_scope: String,
    /// Numeric argument (`limit`, `level`, `duration_secs`).
    #[prost(uint32, tag = "9")]
    arg_num: u32,
    /// Bitmask of boolean flags (verb-specific).
    #[prost(uint32, tag = "10")]
    flags: u32,
}

#[cfg(feature = "local-ipc")]
const FLAG_A: u32 = 1 << 0;
#[cfg(feature = "local-ipc")]
const FLAG_B: u32 = 1 << 1;
#[cfg(feature = "local-ipc")]
const FLAG_C: u32 = 1 << 2;

#[cfg(feature = "local-ipc")]
impl Request {
    /// Encodes this request as a canonical versioned protobuf payload.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::InvalidRequest`] if string or numeric arguments
    /// violate bounds, or [`FrameError::InvalidLength`] if the encoded payload
    /// exceeds [`MAX_FRAME`].
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let base = |verb: WireVerb| WireRequest {
            version: PROTOCOL_VERSION,
            verb: verb as i32,
            ..WireRequest::default()
        };
        let wire = match self {
            Self::Status => base(WireVerb::Status),
            Self::Subsystems => base(WireVerb::Subsystems),
            Self::ConfigShow => base(WireVerb::ConfigShow),
            Self::CollectDiagnostics => base(WireVerb::CollectDiagnostics),
            Self::Version => base(WireVerb::Version),
            Self::Selftest => base(WireVerb::Selftest),
            Self::PolicyHistory => base(WireVerb::PolicyHistory),
            Self::InventoryStats => base(WireVerb::InventoryStats),
            Self::CommsStatus => base(WireVerb::CommsStatus),
            Self::UpdateStatus => base(WireVerb::UpdateStatus),
            Self::RulesCounters => base(WireVerb::RulesCounters),
            Self::Unlock { operation, token } => {
                if !valid_token(token) {
                    return Err(FrameError::InvalidRequest);
                }
                let unlock_op = match operation {
                    UnlockOperation::Stop => WireUnlockOp::Stop,
                    UnlockOperation::Uninstall => WireUnlockOp::Uninstall,
                };
                WireRequest {
                    unlock_op: unlock_op as i32,
                    token: token.clone(),
                    ..base(WireVerb::Unlock)
                }
            }
            Self::SetTamperLevel { level, reason } => {
                if !valid_reason(reason) {
                    return Err(FrameError::InvalidRequest);
                }
                let tamper_level = match level {
                    IpcTamperLevel::Off => WireTamperLevel::Off,
                    IpcTamperLevel::Minimal => WireTamperLevel::Minimal,
                    IpcTamperLevel::Moderate => WireTamperLevel::Moderate,
                    IpcTamperLevel::Strong => WireTamperLevel::Strong,
                };
                WireRequest {
                    tamper_level: tamper_level as i32,
                    reason: reason.clone(),
                    ..base(WireVerb::SetTamperLevel)
                }
            }
            Self::PolicyShow {
                rules,
                version_only,
            } => {
                let mut flags = 0u32;
                if *rules {
                    flags |= FLAG_A;
                }
                if *version_only {
                    flags |= FLAG_B;
                }
                WireRequest {
                    flags,
                    ..base(WireVerb::PolicyShow)
                }
            }
            Self::InventoryFind { query } => {
                if !valid_query(query, MAX_QUERY_BYTES) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    arg_text: query.clone(),
                    ..base(WireVerb::InventoryFind)
                }
            }
            Self::Identity { path } => {
                if !valid_query(path, MAX_PATH_BYTES) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    arg_text: path.clone(),
                    ..base(WireVerb::Identity)
                }
            }
            Self::EventsTail { event_type, limit } => {
                if !valid_optional_ident(event_type, 64) || *limit > MAX_EVENTS_TAIL_LIMIT {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    arg_text: event_type.clone(),
                    arg_num: *limit,
                    ..base(WireVerb::EventsTail)
                }
            }
            Self::Processes { tree } => WireRequest {
                flags: u32::from(*tree),
                ..base(WireVerb::Processes)
            },
            Self::CheckIn { rapid, auth_code } => {
                if !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    token: auth_code.clone(),
                    flags: u32::from(*rapid),
                    ..base(WireVerb::CheckIn)
                }
            }
            Self::PolicyRollback { auth_code } => {
                if !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    token: auth_code.clone(),
                    ..base(WireVerb::PolicyRollback)
                }
            }
            Self::InventoryRescan { level, auth_code } => {
                if *level > 3 || !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    token: auth_code.clone(),
                    arg_num: *level,
                    ..base(WireVerb::InventoryRescan)
                }
            }
            Self::CacheFlush {
                hash,
                catalog,
                auth_code,
            } => {
                if !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                let mut flags = 0u32;
                if *hash {
                    flags |= FLAG_A;
                }
                if *catalog {
                    flags |= FLAG_B;
                }
                WireRequest {
                    token: auth_code.clone(),
                    flags,
                    ..base(WireVerb::CacheFlush)
                }
            }
            Self::LogLevel {
                level,
                subsystem,
                duration_secs,
                auth_code,
            } => {
                if !valid_log_level(level)
                    || !valid_optional_ident(subsystem, 64)
                    || *duration_secs == 0
                    || *duration_secs > MAX_LOGLEVEL_DURATION_SECS
                    || !valid_optional_auth_code(auth_code)
                {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    token: auth_code.clone(),
                    arg_text: level.clone(),
                    arg_scope: subsystem.clone(),
                    arg_num: *duration_secs,
                    ..base(WireVerb::LogLevel)
                }
            }
            Self::DiagCollect {
                etl,
                duration_secs,
                include_policy,
                redact_pii,
                auth_code,
            } => {
                if *duration_secs > MAX_ETL_DURATION_SECS || !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                let mut flags = 0u32;
                if *etl {
                    flags |= FLAG_A;
                }
                if *include_policy {
                    flags |= FLAG_B;
                }
                if *redact_pii {
                    flags |= FLAG_C;
                }
                WireRequest {
                    token: auth_code.clone(),
                    arg_num: *duration_secs,
                    flags,
                    ..base(WireVerb::DiagCollect)
                }
            }
            Self::ServiceRestart { auth_code } => {
                if !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    token: auth_code.clone(),
                    ..base(WireVerb::ServiceRestart)
                }
            }
            Self::GroupsRefresh { auth_code } => {
                if !valid_optional_auth_code(auth_code) {
                    return Err(FrameError::InvalidRequest);
                }
                WireRequest {
                    token: auth_code.clone(),
                    ..base(WireVerb::GroupsRefresh)
                }
            }
        };
        let bytes = wire.encode_to_vec();
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(FrameError::InvalidLength(bytes.len()));
        }
        Ok(bytes)
    }

    /// Encodes this request with its 4-byte little-endian length prefix.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::encode`].
    pub fn encode_frame(&self) -> Result<Vec<u8>, FrameError> {
        let payload = self.encode()?;
        let len =
            u32::try_from(payload.len()).map_err(|_| FrameError::InvalidLength(payload.len()))?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decodes a canonical versioned protobuf request payload.
    ///
    /// # Errors
    ///
    /// Rejects oversized, non-canonical, unknown-field, unsupported-version, or
    /// malformed verb payloads.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(FrameError::InvalidLength(bytes.len()));
        }
        let wire = WireRequest::decode(bytes).map_err(|_| FrameError::Malformed)?;
        if wire.encode_to_vec() != bytes {
            return Err(FrameError::Malformed);
        }
        if wire.version != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(wire.version));
        }
        let verb = WireVerb::try_from(wire.verb).map_err(|_| FrameError::InvalidRequest)?;
        let no_extra = wire.unlock_op == 0
            && wire.token.is_empty()
            && wire.tamper_level == 0
            && wire.reason.is_empty()
            && wire.arg_text.is_empty()
            && wire.arg_scope.is_empty()
            && wire.arg_num == 0
            && wire.flags == 0;
        let only_auth = wire.unlock_op == 0
            && wire.tamper_level == 0
            && wire.reason.is_empty()
            && wire.arg_text.is_empty()
            && wire.arg_scope.is_empty()
            && wire.arg_num == 0
            && wire.flags == 0
            && valid_optional_auth_code(&wire.token);
        match verb {
            WireVerb::Unspecified => Err(FrameError::InvalidRequest),
            WireVerb::Status if no_extra => Ok(Self::Status),
            WireVerb::Subsystems if no_extra => Ok(Self::Subsystems),
            WireVerb::ConfigShow if no_extra => Ok(Self::ConfigShow),
            WireVerb::CollectDiagnostics if no_extra => Ok(Self::CollectDiagnostics),
            WireVerb::Version if no_extra => Ok(Self::Version),
            WireVerb::Selftest if no_extra => Ok(Self::Selftest),
            WireVerb::PolicyHistory if no_extra => Ok(Self::PolicyHistory),
            WireVerb::InventoryStats if no_extra => Ok(Self::InventoryStats),
            WireVerb::CommsStatus if no_extra => Ok(Self::CommsStatus),
            WireVerb::UpdateStatus if no_extra => Ok(Self::UpdateStatus),
            WireVerb::RulesCounters if no_extra => Ok(Self::RulesCounters),
            WireVerb::Unlock => {
                if wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || wire.flags != 0
                    || !valid_token(&wire.token)
                {
                    return Err(FrameError::InvalidRequest);
                }
                let operation = match WireUnlockOp::try_from(wire.unlock_op) {
                    Ok(WireUnlockOp::Stop) => UnlockOperation::Stop,
                    Ok(WireUnlockOp::Uninstall) => UnlockOperation::Uninstall,
                    _ => return Err(FrameError::InvalidRequest),
                };
                Ok(Self::Unlock {
                    operation,
                    token: wire.token,
                })
            }
            WireVerb::SetTamperLevel => {
                if wire.unlock_op != 0
                    || !wire.token.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || wire.flags != 0
                    || !valid_reason(&wire.reason)
                {
                    return Err(FrameError::InvalidRequest);
                }
                let level = match WireTamperLevel::try_from(wire.tamper_level) {
                    Ok(WireTamperLevel::Off) => IpcTamperLevel::Off,
                    Ok(WireTamperLevel::Minimal) => IpcTamperLevel::Minimal,
                    Ok(WireTamperLevel::Moderate) => IpcTamperLevel::Moderate,
                    Ok(WireTamperLevel::Strong) => IpcTamperLevel::Strong,
                    _ => return Err(FrameError::InvalidRequest),
                };
                Ok(Self::SetTamperLevel {
                    level,
                    reason: wire.reason,
                })
            }
            WireVerb::PolicyShow => {
                if wire.unlock_op != 0
                    || !wire.token.is_empty()
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || (wire.flags & !(FLAG_A | FLAG_B)) != 0
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::PolicyShow {
                    rules: (wire.flags & FLAG_A) != 0,
                    version_only: (wire.flags & FLAG_B) != 0,
                })
            }
            WireVerb::InventoryFind => {
                if wire.unlock_op != 0
                    || !wire.token.is_empty()
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || wire.flags != 0
                    || !valid_query(&wire.arg_text, MAX_QUERY_BYTES)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::InventoryFind {
                    query: wire.arg_text,
                })
            }
            WireVerb::Identity => {
                if wire.unlock_op != 0
                    || !wire.token.is_empty()
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || wire.flags != 0
                    || !valid_query(&wire.arg_text, MAX_PATH_BYTES)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::Identity {
                    path: wire.arg_text,
                })
            }
            WireVerb::EventsTail => {
                if wire.unlock_op != 0
                    || !wire.token.is_empty()
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.flags != 0
                    || !valid_optional_ident(&wire.arg_text, 64)
                    || wire.arg_num > MAX_EVENTS_TAIL_LIMIT
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::EventsTail {
                    event_type: wire.arg_text,
                    limit: wire.arg_num,
                })
            }
            WireVerb::Processes => {
                if wire.unlock_op != 0
                    || !wire.token.is_empty()
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || (wire.flags & !FLAG_A) != 0
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::Processes {
                    tree: (wire.flags & FLAG_A) != 0,
                })
            }
            WireVerb::CheckIn => {
                if wire.unlock_op != 0
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || (wire.flags & !FLAG_A) != 0
                    || !valid_optional_auth_code(&wire.token)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::CheckIn {
                    rapid: (wire.flags & FLAG_A) != 0,
                    auth_code: wire.token,
                })
            }
            WireVerb::PolicyRollback if only_auth => Ok(Self::PolicyRollback {
                auth_code: wire.token,
            }),
            WireVerb::InventoryRescan => {
                if wire.unlock_op != 0
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.flags != 0
                    || wire.arg_num > 3
                    || !valid_optional_auth_code(&wire.token)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::InventoryRescan {
                    level: wire.arg_num,
                    auth_code: wire.token,
                })
            }
            WireVerb::CacheFlush => {
                if wire.unlock_op != 0
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num != 0
                    || (wire.flags & !(FLAG_A | FLAG_B)) != 0
                    || !valid_optional_auth_code(&wire.token)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::CacheFlush {
                    hash: (wire.flags & FLAG_A) != 0,
                    catalog: (wire.flags & FLAG_B) != 0,
                    auth_code: wire.token,
                })
            }
            WireVerb::LogLevel => {
                if wire.unlock_op != 0
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || wire.flags != 0
                    || !valid_log_level(&wire.arg_text)
                    || !valid_optional_ident(&wire.arg_scope, 64)
                    || wire.arg_num == 0
                    || wire.arg_num > MAX_LOGLEVEL_DURATION_SECS
                    || !valid_optional_auth_code(&wire.token)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::LogLevel {
                    level: wire.arg_text,
                    subsystem: wire.arg_scope,
                    duration_secs: wire.arg_num,
                    auth_code: wire.token,
                })
            }
            WireVerb::DiagCollect => {
                if wire.unlock_op != 0
                    || wire.tamper_level != 0
                    || !wire.reason.is_empty()
                    || !wire.arg_text.is_empty()
                    || !wire.arg_scope.is_empty()
                    || wire.arg_num > MAX_ETL_DURATION_SECS
                    || (wire.flags & !(FLAG_A | FLAG_B | FLAG_C)) != 0
                    || !valid_optional_auth_code(&wire.token)
                {
                    return Err(FrameError::InvalidRequest);
                }
                Ok(Self::DiagCollect {
                    etl: (wire.flags & FLAG_A) != 0,
                    duration_secs: wire.arg_num,
                    include_policy: (wire.flags & FLAG_B) != 0,
                    redact_pii: (wire.flags & FLAG_C) != 0,
                    auth_code: wire.token,
                })
            }
            WireVerb::ServiceRestart if only_auth => Ok(Self::ServiceRestart {
                auth_code: wire.token,
            }),
            WireVerb::GroupsRefresh if only_auth => Ok(Self::GroupsRefresh {
                auth_code: wire.token,
            }),
            _ => Err(FrameError::InvalidRequest),
        }
    }

    /// Decodes a complete 4-byte length-prefixed request frame.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::Truncated`] if `frame` does not hold the 4-byte
    /// header plus the exact declared payload length, or any [`Self::decode`]
    /// error.
    pub fn decode_frame(frame: &[u8]) -> Result<Self, FrameError> {
        let Some((header, body)) = frame.split_at_checked(4) else {
            return Err(FrameError::Truncated);
        };
        let Ok(header): Result<[u8; 4], _> = header.try_into() else {
            return Err(FrameError::Truncated);
        };
        let len = usize::try_from(u32::from_le_bytes(header))
            .map_err(|_| FrameError::InvalidLength(usize::MAX))?;
        if len == 0 || len > MAX_FRAME {
            return Err(FrameError::InvalidLength(len));
        }
        if body.len() != len {
            return Err(FrameError::Truncated);
        }
        Self::decode(body)
    }
}

/// Local IPC response. An empty state and no payload fields accompany errors.
#[cfg(feature = "local-ipc")]
#[derive(Clone, PartialEq, Message)]
pub struct Reply {
    /// Outcome of dispatch.
    #[prost(enumeration = "Outcome", tag = "1")]
    pub outcome: i32,
    /// Coarse agent state, e.g. `"running"`.
    #[prost(string, tag = "2")]
    pub state: String,
    /// Privileged, bounded subsystem rows. Free-text reasons are omitted.
    #[prost(message, repeated, tag = "3")]
    pub subsystems: Vec<Row>,
    /// Negotiated wire protocol version (`PROTOCOL_VERSION`).
    #[prost(uint32, tag = "4")]
    pub version: u32,
    /// Redacted effective configuration text (`Request::ConfigShow` only).
    #[prost(string, tag = "5")]
    pub config_text: String,
    /// Bounded structured status detail (`Unlock`, `SetTamperLevel`,
    /// `CollectDiagnostics`).
    #[prost(string, tag = "6")]
    pub detail: String,
    /// Bounded structured JSON payload for `#67` admin CLI commands.
    #[prost(string, tag = "7")]
    pub payload_json: String,
}

/// Result codes. Zero is never a successful response.
#[cfg(feature = "local-ipc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Outcome {
    /// Unset or invalid.
    Unspecified = 0,
    /// Request succeeded.
    Ok = 1,
    /// Peer or request refused.
    Denied = 2,
    /// Reconnect once so the service can verify the same live process on a fresh pipe instance.
    Reconnect = 3,
    /// Supervisor report or service capability unavailable.
    Unavailable = 4,
    /// Client requested an unsupported protocol version.
    UnsupportedVersion = 5,
    /// Request frame was malformed or violated argument constraints.
    InvalidRequest = 6,
}

/// One subsystem's read-only diagnostic counters.
#[cfg(feature = "local-ipc")]
#[derive(Clone, PartialEq, Message)]
pub struct Row {
    /// Stable service-defined subsystem name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Coarse check status.
    #[prost(string, tag = "2")]
    pub status: String,
    /// Restart count in this service run.
    #[prost(uint32, tag = "3")]
    pub restarts: u32,
}

#[cfg(feature = "local-ipc")]
impl Reply {
    /// Constructs a minimal versioned reply with no data fields.
    #[must_use]
    pub fn empty(outcome: Outcome) -> Self {
        Self {
            outcome: outcome as i32,
            version: PROTOCOL_VERSION,
            ..Self::default()
        }
    }

    /// Constructs a successful structured JSON reply for `#67` admin verbs.
    #[must_use]
    pub fn json_ok(payload_json: String) -> Self {
        Self {
            outcome: Outcome::Ok as i32,
            version: PROTOCOL_VERSION,
            payload_json,
            ..Self::default()
        }
    }

    /// Decode only the bounded, canonical reply shape for `request`. Never
    /// expose free text, detail rows on a coarse request, or fields on an error.
    #[must_use]
    pub fn from_payload(bytes: &[u8], request: &Request) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return None;
        }
        let reply = Self::decode(bytes).ok()?;
        if reply.version != PROTOCOL_VERSION {
            return None;
        }
        let outcome = Outcome::try_from(reply.outcome).ok()?;
        let valid_state = matches!(
            reply.state.as_str(),
            "starting"
                | "running"
                | "degraded"
                | "stopping"
                | "stopped"
                | "updating"
                | "safe_mode"
                | "fail_safe"
        );
        let valid = match outcome {
            Outcome::Ok => match request {
                Request::Status => {
                    valid_state
                        && reply.subsystems.is_empty()
                        && reply.config_text.is_empty()
                        && reply.detail.is_empty()
                        && reply.payload_json.is_empty()
                }
                Request::Subsystems => {
                    valid_state
                        && reply.config_text.is_empty()
                        && reply.detail.is_empty()
                        && reply.payload_json.is_empty()
                        && reply.subsystems.len() <= crate::comms::health::MAX_HEALTH_ITEMS
                        && reply.subsystems.iter().all(|row| {
                            (1..=64).contains(&row.name.len())
                                && row.name.bytes().all(|c| {
                                    c.is_ascii_lowercase()
                                        || c.is_ascii_digit()
                                        || matches!(c, b'_' | b'-')
                                })
                                && matches!(row.status.as_str(), "ok" | "warn" | "fail")
                        })
                }
                Request::ConfigShow => {
                    reply.state.is_empty()
                        && reply.subsystems.is_empty()
                        && reply.detail.is_empty()
                        && reply.payload_json.is_empty()
                        && !reply.config_text.is_empty()
                        && reply.config_text.len() <= MAX_CONFIG_TEXT_BYTES
                }
                Request::Unlock { .. }
                | Request::SetTamperLevel { .. }
                | Request::CollectDiagnostics => {
                    reply.state.is_empty()
                        && reply.subsystems.is_empty()
                        && reply.config_text.is_empty()
                        && reply.payload_json.is_empty()
                        && !reply.detail.is_empty()
                        && valid_detail(&reply.detail)
                }
                req if req.uses_json_payload() => {
                    reply.state.is_empty()
                        && reply.subsystems.is_empty()
                        && reply.config_text.is_empty()
                        && reply.detail.is_empty()
                        && !reply.payload_json.is_empty()
                        && reply.payload_json.len() <= MAX_PAYLOAD_JSON_BYTES
                        && serde_json::from_str::<serde_json::Value>(&reply.payload_json).is_ok()
                }
                _ => false,
            },
            Outcome::Denied
            | Outcome::Unavailable
            | Outcome::Reconnect
            | Outcome::UnsupportedVersion
            | Outcome::InvalidRequest => {
                reply.state.is_empty()
                    && reply.subsystems.is_empty()
                    && reply.config_text.is_empty()
                    && reply.detail.is_empty()
                    && reply.payload_json.is_empty()
            }
            Outcome::Unspecified => false,
        };
        (valid && reply.encode_to_vec() == bytes).then_some(reply)
    }

    /// Encodes a bounded response payload.
    #[must_use]
    pub fn payload(&self) -> Option<Vec<u8>> {
        let bytes = self.encode_to_vec();
        (!bytes.is_empty() && bytes.len() <= MAX_FRAME).then_some(bytes)
    }

    /// Encodes a response with its 4-byte little-endian length prefix.
    #[must_use]
    pub fn encode_frame(&self) -> Option<Vec<u8>> {
        let payload = self.payload()?;
        let len = u32::try_from(payload.len()).ok()?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&payload);
        Some(frame)
    }

    /// Decodes a complete 4-byte length-prefixed response frame for `request`.
    #[must_use]
    pub fn decode_frame(frame: &[u8], request: &Request) -> Option<Self> {
        let (header, body) = frame.split_at_checked(4)?;
        let header: [u8; 4] = header.try_into().ok()?;
        let len = usize::try_from(u32::from_le_bytes(header)).ok()?;
        if !(1..=MAX_FRAME).contains(&len) || body.len() != len {
            return None;
        }
        Self::from_payload(body, request)
    }
}

#[cfg(all(test, feature = "local-ipc"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn all_verbs_round_trip_canonically_with_version_and_length_prefix() {
        let requests = [
            Request::Status,
            Request::Subsystems,
            Request::ConfigShow,
            Request::Unlock {
                operation: UnlockOperation::Stop,
                token: "PAL-TOKEN-1234".into(),
            },
            Request::Unlock {
                operation: UnlockOperation::Uninstall,
                token: "PAL-UNINSTALL-5678".into(),
            },
            Request::SetTamperLevel {
                level: IpcTamperLevel::Strong,
                reason: "CHG-12345 harden".into(),
            },
            Request::CollectDiagnostics,
            Request::Version,
            Request::Selftest,
            Request::PolicyShow {
                rules: true,
                version_only: false,
            },
            Request::PolicyHistory,
            Request::InventoryFind {
                query: "cmd.exe".into(),
            },
            Request::InventoryStats,
            Request::Identity {
                path: r"C:\Windows\System32\cmd.exe".into(),
            },
            Request::EventsTail {
                event_type: "process.start".into(),
                limit: 50,
            },
            Request::Processes { tree: true },
            Request::CommsStatus,
            Request::UpdateStatus,
            Request::RulesCounters,
            Request::CheckIn {
                rapid: true,
                auth_code: "ADMIN-CODE-1".into(),
            },
            Request::PolicyRollback {
                auth_code: "ADMIN-CODE-2".into(),
            },
            Request::InventoryRescan {
                level: 2,
                auth_code: "ADMIN-CODE-3".into(),
            },
            Request::CacheFlush {
                hash: true,
                catalog: true,
                auth_code: "ADMIN-CODE-4".into(),
            },
            Request::LogLevel {
                level: "debug".into(),
                subsystem: "comms".into(),
                duration_secs: 3600,
                auth_code: "ADMIN-CODE-5".into(),
            },
            Request::DiagCollect {
                etl: true,
                duration_secs: 60,
                include_policy: false,
                redact_pii: true,
                auth_code: "ADMIN-CODE-6".into(),
            },
            Request::ServiceRestart {
                auth_code: "ADMIN-CODE-7".into(),
            },
            Request::GroupsRefresh {
                auth_code: String::new(),
            },
        ];
        for req in requests {
            let payload = req.encode().unwrap();
            assert_eq!(Request::decode(&payload), Ok(req.clone()));
            let frame = req.encode_frame().unwrap();
            assert_eq!(Request::decode_frame(&frame), Ok(req));
        }
    }

    #[test]
    fn rejects_wrong_version_oversized_and_non_canonical_requests() {
        let wrong_version = WireRequest {
            version: 2,
            verb: WireVerb::Status as i32,
            ..WireRequest::default()
        }
        .encode_to_vec();
        assert_eq!(
            Request::decode(&wrong_version),
            Err(FrameError::UnsupportedVersion(2))
        );

        let extra_on_status = WireRequest {
            version: PROTOCOL_VERSION,
            verb: WireVerb::Status as i32,
            reason: "unexpected".into(),
            ..WireRequest::default()
        }
        .encode_to_vec();
        assert_eq!(
            Request::decode(&extra_on_status),
            Err(FrameError::InvalidRequest)
        );

        let mut trailing = Request::Status.encode().unwrap();
        trailing.extend_from_slice(&[0x78, 0x01]);
        assert_eq!(Request::decode(&trailing), Err(FrameError::Malformed));

        let bad_token = Request::Unlock {
            operation: UnlockOperation::Stop,
            token: "has space".into(),
        };
        assert_eq!(bad_token.encode(), Err(FrameError::InvalidRequest));

        let bad_reason = Request::SetTamperLevel {
            level: IpcTamperLevel::Minimal,
            reason: "bad\nnewline".into(),
        };
        assert_eq!(bad_reason.encode(), Err(FrameError::InvalidRequest));

        // Bounds on new verbs.
        assert_eq!(
            Request::InventoryRescan {
                level: 4,
                auth_code: String::new()
            }
            .encode(),
            Err(FrameError::InvalidRequest)
        );
        assert_eq!(
            Request::LogLevel {
                level: "verbose".into(),
                subsystem: String::new(),
                duration_secs: 60,
                auth_code: String::new(),
            }
            .encode(),
            Err(FrameError::InvalidRequest)
        );
        assert_eq!(
            Request::LogLevel {
                level: "debug".into(),
                subsystem: String::new(),
                duration_secs: MAX_LOGLEVEL_DURATION_SECS + 1,
                auth_code: String::new(),
            }
            .encode(),
            Err(FrameError::InvalidRequest)
        );
        assert_eq!(
            Request::DiagCollect {
                etl: true,
                duration_secs: MAX_ETL_DURATION_SECS + 1,
                include_policy: false,
                redact_pii: true,
                auth_code: String::new(),
            }
            .encode(),
            Err(FrameError::InvalidRequest)
        );

        assert_eq!(Request::decode(&[]), Err(FrameError::InvalidLength(0)));
        assert_eq!(
            Request::decode(&vec![0u8; MAX_FRAME + 1]),
            Err(FrameError::InvalidLength(MAX_FRAME + 1))
        );
    }

    #[test]
    fn three_tier_access_policy_enforces_interactive_admin_and_system() {
        let interactive = CallerIdentity {
            tier: AccessTier::Interactive,
            signed_caller: true,
            predates_listener: true,
        };
        let admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: true,
            predates_listener: true,
        };
        let unsigned_admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: false,
            predates_listener: true,
        };
        let fresh_admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: true,
            predates_listener: false,
        };
        let system = CallerIdentity {
            tier: AccessTier::System,
            signed_caller: true,
            predates_listener: true,
        };

        assert_eq!(
            Request::Status.authorize(interactive),
            AuthDecision::Allowed
        );
        assert_eq!(
            Request::Subsystems.authorize(interactive),
            AuthDecision::Denied
        );
        assert_eq!(
            Request::Version.authorize(interactive),
            AuthDecision::Denied
        );
        assert_eq!(Request::Version.authorize(admin), AuthDecision::Allowed);
        assert_eq!(Request::Subsystems.authorize(admin), AuthDecision::Allowed);
        assert_eq!(
            Request::Subsystems.authorize(unsigned_admin),
            AuthDecision::Denied
        );
        assert_eq!(
            Request::Subsystems.authorize(fresh_admin),
            AuthDecision::Reconnect
        );
        assert_eq!(Request::ConfigShow.authorize(admin), AuthDecision::Allowed);
        let set_level = Request::SetTamperLevel {
            level: IpcTamperLevel::Minimal,
            reason: "maintenance".into(),
        };
        assert_eq!(set_level.authorize(admin), AuthDecision::Denied);
        assert_eq!(set_level.authorize(system), AuthDecision::Allowed);
    }

    #[test]
    fn reply_validation_is_strict_per_verb() {
        let cfg_reply = Reply {
            outcome: Outcome::Ok as i32,
            version: PROTOCOL_VERSION,
            config_text: "tamper.level = moderate  # default\n".into(),
            ..Reply::default()
        };
        let frame = cfg_reply.encode_frame().unwrap();
        assert_eq!(
            Reply::decode_frame(&frame, &Request::ConfigShow),
            Some(cfg_reply.clone())
        );
        assert_eq!(Reply::decode_frame(&frame, &Request::Status), None);

        let detail_reply = Reply {
            outcome: Outcome::Ok as i32,
            version: PROTOCOL_VERSION,
            detail: "unlocked".into(),
            ..Reply::default()
        };
        let frame = detail_reply.encode_frame().unwrap();
        assert_eq!(
            Reply::decode_frame(
                &frame,
                &Request::Unlock {
                    operation: UnlockOperation::Stop,
                    token: "TOK".into(),
                }
            ),
            Some(detail_reply)
        );
        assert_eq!(Reply::decode_frame(&frame, &Request::Version), None);

        let json_reply = Reply::json_ok(r#"{"agent":"0.1.0"}"#.into());
        let frame = json_reply.encode_frame().unwrap();
        assert_eq!(
            Reply::decode_frame(&frame, &Request::Version),
            Some(json_reply)
        );
        assert_eq!(Reply::decode_frame(&frame, &Request::Status), None);

        let invalid_json_reply = Reply::json_ok("not json".into());
        let frame = invalid_json_reply.encode_frame().unwrap();
        assert_eq!(Reply::decode_frame(&frame, &Request::Version), None);
    }
}
