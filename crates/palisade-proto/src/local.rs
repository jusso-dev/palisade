//! Versioned local IPC protocol (`\\.\pipe\palisade.agent.v1`, #56, #220).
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
//!   CLI (`subsystems`, `config_show`, `unlock`, `collect_diagnostics`).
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

/// Maximum length of a serialized break-glass unlock token in an IPC request.
pub const MAX_TOKEN_BYTES: usize = 4096;

/// Maximum length of an operator/policy reason string in an IPC request.
pub const MAX_REASON_BYTES: usize = 256;

/// Maximum length of redacted configuration text returned by `config_show`.
pub const MAX_CONFIG_TEXT_BYTES: usize = 48 * 1024;

/// Maximum length of a structured status detail string in a reply.
pub const MAX_DETAIL_BYTES: usize = 256;

/// Windows SDDL for [`PIPE`]: `LocalSystem` gets full control, built-in
/// Administrators and Interactive Users get connect/read/write/read-control
/// (`0x0012_0003`). `FILE_APPEND_DATA` (which aliases `FILE_CREATE_PIPE_INSTANCE`)
/// is never granted to non-SYSTEM callers.
pub const PIPE_SDDL_V1: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x00120003;;;BA)(A;;0x00120003;;;IU)";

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

/// Supported versioned local IPC requests (#56, #220).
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
}

impl Request {
    /// Minimum privilege tier required for this verb.
    #[must_use]
    pub const fn required_tier(&self) -> AccessTier {
        match self {
            Self::Status => AccessTier::Interactive,
            Self::Subsystems
            | Self::ConfigShow
            | Self::Unlock { .. }
            | Self::CollectDiagnostics => AccessTier::Admin,
            Self::SetTamperLevel { .. } => AccessTier::System,
        }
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
fn valid_reason(reason: &str) -> bool {
    reason.len() <= MAX_REASON_BYTES && !reason.chars().any(char::is_control)
}

#[cfg(feature = "local-ipc")]
fn valid_detail(detail: &str) -> bool {
    detail.len() <= MAX_DETAIL_BYTES && detail.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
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
}

#[cfg(feature = "local-ipc")]
impl Request {
    /// Encodes this request as a canonical versioned protobuf payload.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::InvalidRequest`] if string arguments violate length
    /// or character bounds, or [`FrameError::InvalidLength`] if the encoded
    /// payload exceeds [`MAX_FRAME`].
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let wire = match self {
            Self::Status => WireRequest {
                version: PROTOCOL_VERSION,
                verb: WireVerb::Status as i32,
                ..WireRequest::default()
            },
            Self::Subsystems => WireRequest {
                version: PROTOCOL_VERSION,
                verb: WireVerb::Subsystems as i32,
                ..WireRequest::default()
            },
            Self::ConfigShow => WireRequest {
                version: PROTOCOL_VERSION,
                verb: WireVerb::ConfigShow as i32,
                ..WireRequest::default()
            },
            Self::Unlock { operation, token } => {
                if !valid_token(token) {
                    return Err(FrameError::InvalidRequest);
                }
                let unlock_op = match operation {
                    UnlockOperation::Stop => WireUnlockOp::Stop,
                    UnlockOperation::Uninstall => WireUnlockOp::Uninstall,
                };
                WireRequest {
                    version: PROTOCOL_VERSION,
                    verb: WireVerb::Unlock as i32,
                    unlock_op: unlock_op as i32,
                    token: token.clone(),
                    ..WireRequest::default()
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
                    version: PROTOCOL_VERSION,
                    verb: WireVerb::SetTamperLevel as i32,
                    tamper_level: tamper_level as i32,
                    reason: reason.clone(),
                    ..WireRequest::default()
                }
            }
            Self::CollectDiagnostics => WireRequest {
                version: PROTOCOL_VERSION,
                verb: WireVerb::CollectDiagnostics as i32,
                ..WireRequest::default()
            },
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
        let no_extra_fields = wire.unlock_op == 0
            && wire.token.is_empty()
            && wire.tamper_level == 0
            && wire.reason.is_empty();
        match verb {
            WireVerb::Unspecified => Err(FrameError::InvalidRequest),
            WireVerb::Status if no_extra_fields => Ok(Self::Status),
            WireVerb::Subsystems if no_extra_fields => Ok(Self::Subsystems),
            WireVerb::ConfigShow if no_extra_fields => Ok(Self::ConfigShow),
            WireVerb::CollectDiagnostics if no_extra_fields => Ok(Self::CollectDiagnostics),
            WireVerb::Unlock => {
                if wire.tamper_level != 0 || !wire.reason.is_empty() || !valid_token(&wire.token) {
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
                if wire.unlock_op != 0 || !wire.token.is_empty() || !valid_reason(&wire.reason) {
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
                }
                Request::Subsystems => {
                    valid_state
                        && reply.config_text.is_empty()
                        && reply.detail.is_empty()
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
                        && !reply.config_text.is_empty()
                        && reply.config_text.len() <= MAX_CONFIG_TEXT_BYTES
                }
                Request::Unlock { .. }
                | Request::SetTamperLevel { .. }
                | Request::CollectDiagnostics => {
                    reply.state.is_empty()
                        && reply.subsystems.is_empty()
                        && reply.config_text.is_empty()
                        && !reply.detail.is_empty()
                        && valid_detail(&reply.detail)
                }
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
        // Same payload rejected if request was Status.
        assert_eq!(Reply::decode_frame(&frame, &Request::Status), None);

        let detail_reply = Reply {
            outcome: Outcome::Ok as i32,
            version: PROTOCOL_VERSION,
            detail: "unlocked".into(),
            ..Reply::default()
        };
        let unlock_req = Request::Unlock {
            operation: UnlockOperation::Stop,
            token: "ABC".into(),
        };
        assert_eq!(
            Reply::from_payload(&detail_reply.payload().unwrap(), &unlock_req),
            Some(detail_reply)
        );
    }
}
