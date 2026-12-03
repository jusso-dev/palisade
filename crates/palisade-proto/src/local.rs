//! Versioned local IPC protocol (`\\.\pipe\palisade.agent.v1`, #56, #67, #220).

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
/// Windows SDDL for [`PIPE`].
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
    /// Whether this live process was already observed before the listener rotated.
    pub predates_listener: bool,
}

/// Result of checking a [`CallerIdentity`] against a [`Request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    /// Request may proceed to dispatch.
    Allowed,
    /// Caller is authorised, but must reconnect once so the service pins the live process across pipe instances.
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
    /// Moderate protection.
    Moderate,
    /// Strong protection.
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

crate::impl_display_error!(FrameError, |s, f| match s {
    Self::InvalidLength(len) => write!(f, "IPC frame length {len} outside 1..={MAX_FRAME}"),
    Self::Truncated => f.write_str("IPC frame truncated or has trailing bytes"),
    Self::Malformed => f.write_str("malformed or non-canonical IPC payload"),
    Self::UnsupportedVersion(v) => write!(
        f,
        "unsupported IPC protocol version {v} (expected {PROTOCOL_VERSION})"
    ),
    Self::InvalidRequest => f.write_str("invalid IPC verb or arguments"),
});

/// Supported versioned local IPC requests (#56, #67, #220).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Coarse agent state, with no free text (`Interactive` tier).
    Status,
    /// Named subsystem checks and restart counts (`Admin` tier + signed CLI).
    Subsystems,
    /// Redacted effective agent configuration (`Admin` tier + signed CLI).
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
        /// Short audit reason / ticket reference.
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
        /// Policy-issued local admin code or `#222` unlock token.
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
            _ => AccessTier::Admin,
        }
    }

    /// Whether this verb mutates agent state and requires admin/break-glass authorisation (#222) plus an audit event (#67).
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

    /// Returns the supplied admin/break-glass authorisation code for mutating admin CLI verbs, if applicable.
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
        !matches!(
            self,
            Self::Status
                | Self::Subsystems
                | Self::ConfigShow
                | Self::Unlock { .. }
                | Self::SetTamperLevel { .. }
                | Self::CollectDiagnostics
        )
    }

    /// Whether this verb requires a verified Palisade-signed caller image and PID-reuse pinning across pipe instances.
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
            AuthDecision::Reconnect
        } else {
            AuthDecision::Allowed
        }
    }
}

#[cfg(feature = "local-ipc")]
mod wire {
    use super::*;

    const FLAG_A: u32 = 1 << 0;
    const FLAG_B: u32 = 1 << 1;
    const FLAG_C: u32 = 1 << 2;

    const F_UNLOCK: u8 = 1 << 0;
    const F_TOKEN: u8 = 1 << 1;
    const F_TAMPER: u8 = 1 << 2;
    const F_REASON: u8 = 1 << 3;
    const F_TEXT: u8 = 1 << 4;
    const F_SCOPE: u8 = 1 << 5;
    const F_NUM: u8 = 1 << 6;
    const F_FLAGS: u8 = 1 << 7;

    fn valid_token(t: &str) -> bool {
        (1..=MAX_TOKEN_BYTES).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
    }
    fn valid_opt_auth(c: &str) -> bool {
        c.is_empty() || valid_token(c)
    }
    fn valid_reason(r: &str) -> bool {
        r.len() <= MAX_REASON_BYTES && !r.chars().any(char::is_control)
    }
    pub(super) fn valid_detail(d: &str) -> bool {
        d.len() <= MAX_DETAIL_BYTES && d.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    }
    fn valid_query(q: &str, max: usize) -> bool {
        (1..=max).contains(&q.len()) && !q.chars().any(char::is_control)
    }
    fn valid_opt_ident(s: &str, max: usize) -> bool {
        s.len() <= max
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    }
    fn valid_log_level(l: &str) -> bool {
        matches!(l, "error" | "warn" | "info" | "debug" | "trace")
    }
    fn pack_flags(a: bool, b: bool, c: bool) -> u32 {
        (if a { FLAG_A } else { 0 }) | (if b { FLAG_B } else { 0 }) | (if c { FLAG_C } else { 0 })
    }

    pub(super) fn frame_bytes(payload: &[u8]) -> Option<Vec<u8>> {
        let len = u32::try_from(payload.len()).ok()?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(payload);
        Some(frame)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub(super) enum WireVerb {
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

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    enum WireUnlockOp {
        Unspecified = 0,
        Stop = 1,
        Uninstall = 2,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    enum WireTamperLevel {
        Unspecified = 0,
        Off = 1,
        Minimal = 2,
        Moderate = 3,
        Strong = 4,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct WireRequest {
        #[prost(uint32, tag = "1")]
        pub(super) version: u32,
        #[prost(enumeration = "WireVerb", tag = "2")]
        pub(super) verb: i32,
        #[prost(enumeration = "WireUnlockOp", tag = "3")]
        unlock_op: i32,
        #[prost(string, tag = "4")]
        token: String,
        #[prost(enumeration = "WireTamperLevel", tag = "5")]
        tamper_level: i32,
        #[prost(string, tag = "6")]
        pub(super) reason: String,
        #[prost(string, tag = "7")]
        arg_text: String,
        #[prost(string, tag = "8")]
        arg_scope: String,
        #[prost(uint32, tag = "9")]
        arg_num: u32,
        #[prost(uint32, tag = "10")]
        flags: u32,
    }

    impl WireRequest {
        fn present_mask(&self) -> u8 {
            let mut m = 0;
            if self.unlock_op != 0 {
                m |= F_UNLOCK;
            }
            if !self.token.is_empty() {
                m |= F_TOKEN;
            }
            if self.tamper_level != 0 {
                m |= F_TAMPER;
            }
            if !self.reason.is_empty() {
                m |= F_REASON;
            }
            if !self.arg_text.is_empty() {
                m |= F_TEXT;
            }
            if !self.arg_scope.is_empty() {
                m |= F_SCOPE;
            }
            if self.arg_num != 0 {
                m |= F_NUM;
            }
            if self.flags != 0 {
                m |= F_FLAGS;
            }
            m
        }
        fn check_only(&self, allowed: u8, flag_mask: u32) -> Result<(), FrameError> {
            if (self.present_mask() & !allowed) != 0 || (self.flags & !flag_mask) != 0 {
                return Err(FrameError::InvalidRequest);
            }
            Ok(())
        }
    }

    impl Request {
        /// Encodes this request as a canonical versioned protobuf payload.
        pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
            let base = |verb: WireVerb| WireRequest {
                version: PROTOCOL_VERSION,
                verb: verb as i32,
                ..WireRequest::default()
            };
            let req_auth = |c: &str| {
                valid_opt_auth(c)
                    .then_some(())
                    .ok_or(FrameError::InvalidRequest)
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
                    let op = match operation {
                        UnlockOperation::Stop => WireUnlockOp::Stop,
                        UnlockOperation::Uninstall => WireUnlockOp::Uninstall,
                    };
                    WireRequest {
                        unlock_op: op as i32,
                        token: token.clone(),
                        ..base(WireVerb::Unlock)
                    }
                }
                Self::SetTamperLevel { level, reason } => {
                    if !valid_reason(reason) {
                        return Err(FrameError::InvalidRequest);
                    }
                    let lv = match level {
                        IpcTamperLevel::Off => WireTamperLevel::Off,
                        IpcTamperLevel::Minimal => WireTamperLevel::Minimal,
                        IpcTamperLevel::Moderate => WireTamperLevel::Moderate,
                        IpcTamperLevel::Strong => WireTamperLevel::Strong,
                    };
                    WireRequest {
                        tamper_level: lv as i32,
                        reason: reason.clone(),
                        ..base(WireVerb::SetTamperLevel)
                    }
                }
                Self::PolicyShow {
                    rules,
                    version_only,
                } => WireRequest {
                    flags: pack_flags(*rules, *version_only, false),
                    ..base(WireVerb::PolicyShow)
                },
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
                    if !valid_opt_ident(event_type, 64) || *limit > MAX_EVENTS_TAIL_LIMIT {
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
                    req_auth(auth_code)?;
                    WireRequest {
                        token: auth_code.clone(),
                        flags: u32::from(*rapid),
                        ..base(WireVerb::CheckIn)
                    }
                }
                Self::PolicyRollback { auth_code } => {
                    req_auth(auth_code)?;
                    WireRequest {
                        token: auth_code.clone(),
                        ..base(WireVerb::PolicyRollback)
                    }
                }
                Self::InventoryRescan { level, auth_code } => {
                    if *level > 3 {
                        return Err(FrameError::InvalidRequest);
                    }
                    req_auth(auth_code)?;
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
                    req_auth(auth_code)?;
                    WireRequest {
                        token: auth_code.clone(),
                        flags: pack_flags(*hash, *catalog, false),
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
                        || !valid_opt_ident(subsystem, 64)
                        || *duration_secs == 0
                        || *duration_secs > MAX_LOGLEVEL_DURATION_SECS
                    {
                        return Err(FrameError::InvalidRequest);
                    }
                    req_auth(auth_code)?;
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
                    if *duration_secs > MAX_ETL_DURATION_SECS {
                        return Err(FrameError::InvalidRequest);
                    }
                    req_auth(auth_code)?;
                    WireRequest {
                        token: auth_code.clone(),
                        arg_num: *duration_secs,
                        flags: pack_flags(*etl, *include_policy, *redact_pii),
                        ..base(WireVerb::DiagCollect)
                    }
                }
                Self::ServiceRestart { auth_code } => {
                    req_auth(auth_code)?;
                    WireRequest {
                        token: auth_code.clone(),
                        ..base(WireVerb::ServiceRestart)
                    }
                }
                Self::GroupsRefresh { auth_code } => {
                    req_auth(auth_code)?;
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
        pub fn encode_frame(&self) -> Result<Vec<u8>, FrameError> {
            let payload = self.encode()?;
            frame_bytes(&payload).ok_or(FrameError::InvalidLength(payload.len()))
        }

        /// Decodes a canonical versioned protobuf request payload.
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
            let req_auth = |w: &WireRequest| {
                valid_opt_auth(&w.token)
                    .then_some(())
                    .ok_or(FrameError::InvalidRequest)
            };
            match verb {
                WireVerb::Unspecified => Err(FrameError::InvalidRequest),
                WireVerb::Status => {
                    wire.check_only(0, 0)?;
                    Ok(Self::Status)
                }
                WireVerb::Subsystems => {
                    wire.check_only(0, 0)?;
                    Ok(Self::Subsystems)
                }
                WireVerb::ConfigShow => {
                    wire.check_only(0, 0)?;
                    Ok(Self::ConfigShow)
                }
                WireVerb::CollectDiagnostics => {
                    wire.check_only(0, 0)?;
                    Ok(Self::CollectDiagnostics)
                }
                WireVerb::Version => {
                    wire.check_only(0, 0)?;
                    Ok(Self::Version)
                }
                WireVerb::Selftest => {
                    wire.check_only(0, 0)?;
                    Ok(Self::Selftest)
                }
                WireVerb::PolicyHistory => {
                    wire.check_only(0, 0)?;
                    Ok(Self::PolicyHistory)
                }
                WireVerb::InventoryStats => {
                    wire.check_only(0, 0)?;
                    Ok(Self::InventoryStats)
                }
                WireVerb::CommsStatus => {
                    wire.check_only(0, 0)?;
                    Ok(Self::CommsStatus)
                }
                WireVerb::UpdateStatus => {
                    wire.check_only(0, 0)?;
                    Ok(Self::UpdateStatus)
                }
                WireVerb::RulesCounters => {
                    wire.check_only(0, 0)?;
                    Ok(Self::RulesCounters)
                }
                WireVerb::Unlock => {
                    wire.check_only(F_UNLOCK | F_TOKEN, 0)?;
                    if !valid_token(&wire.token) {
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
                    wire.check_only(F_TAMPER | F_REASON, 0)?;
                    if !valid_reason(&wire.reason) {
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
                    wire.check_only(F_FLAGS, FLAG_A | FLAG_B)?;
                    Ok(Self::PolicyShow {
                        rules: (wire.flags & FLAG_A) != 0,
                        version_only: (wire.flags & FLAG_B) != 0,
                    })
                }
                WireVerb::InventoryFind => {
                    wire.check_only(F_TEXT, 0)?;
                    if !valid_query(&wire.arg_text, MAX_QUERY_BYTES) {
                        return Err(FrameError::InvalidRequest);
                    }
                    Ok(Self::InventoryFind {
                        query: wire.arg_text,
                    })
                }
                WireVerb::Identity => {
                    wire.check_only(F_TEXT, 0)?;
                    if !valid_query(&wire.arg_text, MAX_PATH_BYTES) {
                        return Err(FrameError::InvalidRequest);
                    }
                    Ok(Self::Identity {
                        path: wire.arg_text,
                    })
                }
                WireVerb::EventsTail => {
                    wire.check_only(F_TEXT | F_NUM, 0)?;
                    if !valid_opt_ident(&wire.arg_text, 64) || wire.arg_num > MAX_EVENTS_TAIL_LIMIT
                    {
                        return Err(FrameError::InvalidRequest);
                    }
                    Ok(Self::EventsTail {
                        event_type: wire.arg_text,
                        limit: wire.arg_num,
                    })
                }
                WireVerb::Processes => {
                    wire.check_only(F_FLAGS, FLAG_A)?;
                    Ok(Self::Processes {
                        tree: (wire.flags & FLAG_A) != 0,
                    })
                }
                WireVerb::CheckIn => {
                    wire.check_only(F_TOKEN | F_FLAGS, FLAG_A)?;
                    req_auth(&wire)?;
                    Ok(Self::CheckIn {
                        rapid: (wire.flags & FLAG_A) != 0,
                        auth_code: wire.token,
                    })
                }
                WireVerb::PolicyRollback => {
                    wire.check_only(F_TOKEN, 0)?;
                    req_auth(&wire)?;
                    Ok(Self::PolicyRollback {
                        auth_code: wire.token,
                    })
                }
                WireVerb::InventoryRescan => {
                    wire.check_only(F_TOKEN | F_NUM, 0)?;
                    req_auth(&wire)?;
                    if wire.arg_num > 3 {
                        return Err(FrameError::InvalidRequest);
                    }
                    Ok(Self::InventoryRescan {
                        level: wire.arg_num,
                        auth_code: wire.token,
                    })
                }
                WireVerb::CacheFlush => {
                    wire.check_only(F_TOKEN | F_FLAGS, FLAG_A | FLAG_B)?;
                    req_auth(&wire)?;
                    Ok(Self::CacheFlush {
                        hash: (wire.flags & FLAG_A) != 0,
                        catalog: (wire.flags & FLAG_B) != 0,
                        auth_code: wire.token,
                    })
                }
                WireVerb::LogLevel => {
                    wire.check_only(F_TOKEN | F_TEXT | F_SCOPE | F_NUM, 0)?;
                    req_auth(&wire)?;
                    if !valid_log_level(&wire.arg_text)
                        || !valid_opt_ident(&wire.arg_scope, 64)
                        || wire.arg_num == 0
                        || wire.arg_num > MAX_LOGLEVEL_DURATION_SECS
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
                    wire.check_only(F_TOKEN | F_NUM | F_FLAGS, FLAG_A | FLAG_B | FLAG_C)?;
                    req_auth(&wire)?;
                    if wire.arg_num > MAX_ETL_DURATION_SECS {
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
                WireVerb::ServiceRestart => {
                    wire.check_only(F_TOKEN, 0)?;
                    req_auth(&wire)?;
                    Ok(Self::ServiceRestart {
                        auth_code: wire.token,
                    })
                }
                WireVerb::GroupsRefresh => {
                    wire.check_only(F_TOKEN, 0)?;
                    req_auth(&wire)?;
                    Ok(Self::GroupsRefresh {
                        auth_code: wire.token,
                    })
                }
            }
        }

        /// Decodes a complete 4-byte length-prefixed request frame.
        pub fn decode_frame(frame: &[u8]) -> Result<Self, FrameError> {
            let len_u32 = palisade_core::bytes::u32_le(frame, 0).ok_or(FrameError::Truncated)?;
            let body = frame.get(4..).ok_or(FrameError::Truncated)?;
            let len =
                usize::try_from(len_u32).map_err(|_| FrameError::InvalidLength(usize::MAX))?;
            if len == 0 || len > MAX_FRAME {
                return Err(FrameError::InvalidLength(len));
            }
            if body.len() != len {
                return Err(FrameError::Truncated);
            }
            Self::decode(body)
        }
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
    /// Privileged, bounded subsystem rows.
    #[prost(message, repeated, tag = "3")]
    pub subsystems: Vec<Row>,
    /// Negotiated wire protocol version (`PROTOCOL_VERSION`).
    #[prost(uint32, tag = "4")]
    pub version: u32,
    /// Redacted effective configuration text (`Request::ConfigShow` only).
    #[prost(string, tag = "5")]
    pub config_text: String,
    /// Bounded structured status detail (`Unlock`, `SetTamperLevel`, `CollectDiagnostics`).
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

    /// Decode only the bounded, canonical reply shape for `request`.
    #[must_use]
    pub fn from_payload(bytes: &[u8], request: &Request) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return None;
        }
        let r = Self::decode(bytes).ok()?;
        if r.version != PROTOCOL_VERSION {
            return None;
        }
        let outcome = Outcome::try_from(r.outcome).ok()?;
        let valid_state = matches!(
            r.state.as_str(),
            "starting"
                | "running"
                | "degraded"
                | "stopping"
                | "stopped"
                | "updating"
                | "safe_mode"
                | "fail_safe"
        );
        let no_extra = r.config_text.is_empty() && r.detail.is_empty() && r.payload_json.is_empty();
        let empty_all = r.state.is_empty() && r.subsystems.is_empty() && no_extra;
        let valid = match outcome {
            Outcome::Ok => match request {
                Request::Status => valid_state && r.subsystems.is_empty() && no_extra,
                Request::Subsystems => {
                    valid_state
                        && no_extra
                        && r.subsystems.len() <= crate::comms::health::MAX_HEALTH_ITEMS
                        && r.subsystems.iter().all(|row| {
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
                    r.state.is_empty()
                        && r.subsystems.is_empty()
                        && r.detail.is_empty()
                        && r.payload_json.is_empty()
                        && !r.config_text.is_empty()
                        && r.config_text.len() <= MAX_CONFIG_TEXT_BYTES
                }
                Request::Unlock { .. }
                | Request::SetTamperLevel { .. }
                | Request::CollectDiagnostics => {
                    r.state.is_empty()
                        && r.subsystems.is_empty()
                        && r.config_text.is_empty()
                        && r.payload_json.is_empty()
                        && !r.detail.is_empty()
                        && wire::valid_detail(&r.detail)
                }
                req if req.uses_json_payload() => {
                    r.state.is_empty()
                        && r.subsystems.is_empty()
                        && r.config_text.is_empty()
                        && r.detail.is_empty()
                        && !r.payload_json.is_empty()
                        && r.payload_json.len() <= MAX_PAYLOAD_JSON_BYTES
                        && serde_json::from_str::<serde_json::Value>(&r.payload_json).is_ok()
                }
                _ => false,
            },
            Outcome::Denied
            | Outcome::Unavailable
            | Outcome::Reconnect
            | Outcome::UnsupportedVersion
            | Outcome::InvalidRequest => empty_all,
            Outcome::Unspecified => false,
        };
        (valid && r.encode_to_vec() == bytes).then_some(r)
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
        wire::frame_bytes(&self.payload()?)
    }
    /// Decodes a complete 4-byte length-prefixed response frame for `request`.
    #[must_use]
    pub fn decode_frame(frame: &[u8], request: &Request) -> Option<Self> {
        let len = usize::try_from(palisade_core::bytes::u32_le(frame, 0)?).ok()?;
        let body = frame.get(4..)?;
        if !(1..=MAX_FRAME).contains(&len) || body.len() != len {
            return None;
        }
        Self::from_payload(body, request)
    }
}

#[cfg(all(test, feature = "local-ipc"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::wire::{WireRequest, WireVerb};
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
            assert_eq!(Request::decode(&req.encode().unwrap()), Ok(req.clone()));
            assert_eq!(Request::decode_frame(&req.encode_frame().unwrap()), Ok(req));
        }
    }

    #[test]
    fn rejects_wrong_version_oversized_and_non_canonical_requests() {
        let mut wrong_ver = WireRequest::default();
        (wrong_ver.version, wrong_ver.verb) = (2, WireVerb::Status as i32);
        assert_eq!(
            Request::decode(&wrong_ver.encode_to_vec()),
            Err(FrameError::UnsupportedVersion(2))
        );
        let mut extra_arg = WireRequest::default();
        (extra_arg.version, extra_arg.verb, extra_arg.reason) = (
            PROTOCOL_VERSION,
            WireVerb::Status as i32,
            "unexpected".into(),
        );
        assert_eq!(
            Request::decode(&extra_arg.encode_to_vec()),
            Err(FrameError::InvalidRequest)
        );
        let mut trailing = Request::Status.encode().unwrap();
        trailing.extend_from_slice(&[0x78, 0x01]);
        assert_eq!(Request::decode(&trailing), Err(FrameError::Malformed));
        for bad in [
            Request::Unlock {
                operation: UnlockOperation::Stop,
                token: "has space".into(),
            },
            Request::SetTamperLevel {
                level: IpcTamperLevel::Minimal,
                reason: "bad\nnewline".into(),
            },
            Request::InventoryRescan {
                level: 4,
                auth_code: String::new(),
            },
            Request::LogLevel {
                level: "verbose".into(),
                subsystem: String::new(),
                duration_secs: 60,
                auth_code: String::new(),
            },
            Request::LogLevel {
                level: "debug".into(),
                subsystem: String::new(),
                duration_secs: MAX_LOGLEVEL_DURATION_SECS + 1,
                auth_code: String::new(),
            },
            Request::DiagCollect {
                etl: true,
                duration_secs: MAX_ETL_DURATION_SECS + 1,
                include_policy: false,
                redact_pii: true,
                auth_code: String::new(),
            },
        ] {
            assert_eq!(bad.encode(), Err(FrameError::InvalidRequest));
        }
        assert_eq!(Request::decode(&[]), Err(FrameError::InvalidLength(0)));
        assert_eq!(
            Request::decode(&vec![0u8; MAX_FRAME + 1]),
            Err(FrameError::InvalidLength(MAX_FRAME + 1))
        );
    }

    #[test]
    fn three_tier_access_policy_enforces_interactive_admin_and_system() {
        let id = |tier, signed_caller, predates_listener| CallerIdentity {
            tier,
            signed_caller,
            predates_listener,
        };
        let (interactive, admin, unsigned_admin, fresh_admin, system) = (
            id(AccessTier::Interactive, true, true),
            id(AccessTier::Admin, true, true),
            id(AccessTier::Admin, false, true),
            id(AccessTier::Admin, true, false),
            id(AccessTier::System, true, true),
        );
        let set_level = Request::SetTamperLevel {
            level: IpcTamperLevel::Minimal,
            reason: "maintenance".into(),
        };
        for (req, caller, want) in [
            (&Request::Status, interactive, AuthDecision::Allowed),
            (&Request::Subsystems, interactive, AuthDecision::Denied),
            (&Request::Version, interactive, AuthDecision::Denied),
            (&Request::Version, admin, AuthDecision::Allowed),
            (&Request::Subsystems, admin, AuthDecision::Allowed),
            (&Request::Subsystems, unsigned_admin, AuthDecision::Denied),
            (&Request::Subsystems, fresh_admin, AuthDecision::Reconnect),
            (&Request::ConfigShow, admin, AuthDecision::Allowed),
            (&set_level, admin, AuthDecision::Denied),
            (&set_level, system, AuthDecision::Allowed),
        ] {
            assert_eq!(req.authorize(caller), want);
        }
    }

    #[test]
    fn reply_validation_is_strict_per_verb() {
        let cfg = Reply {
            outcome: Outcome::Ok as i32,
            version: PROTOCOL_VERSION,
            config_text: "tamper.level = moderate  # default\n".into(),
            ..Reply::default()
        };
        let frame = cfg.encode_frame().unwrap();
        assert_eq!(
            (
                Reply::decode_frame(&frame, &Request::ConfigShow),
                Reply::decode_frame(&frame, &Request::Status)
            ),
            (Some(cfg), None)
        );
        let detail = Reply {
            outcome: Outcome::Ok as i32,
            version: PROTOCOL_VERSION,
            detail: "unlocked".into(),
            ..Reply::default()
        };
        let frame = detail.encode_frame().unwrap();
        let unlock = Request::Unlock {
            operation: UnlockOperation::Stop,
            token: "TOK".into(),
        };
        assert_eq!(
            (
                Reply::decode_frame(&frame, &unlock),
                Reply::decode_frame(&frame, &Request::Version)
            ),
            (Some(detail), None)
        );
        let json = Reply::json_ok(r#"{"agent":"0.1.0"}"#.into());
        let frame = json.encode_frame().unwrap();
        assert_eq!(
            (
                Reply::decode_frame(&frame, &Request::Version),
                Reply::decode_frame(&frame, &Request::Status)
            ),
            (Some(json), None)
        );
        assert_eq!(
            Reply::decode_frame(
                &Reply::json_ok("not json".into()).encode_frame().unwrap(),
                &Request::Version
            ),
            None
        );
    }
}
