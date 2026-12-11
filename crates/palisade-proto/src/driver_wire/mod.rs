//! Versioned `#[repr(C)]` and canonical wire-encoded driver/agent message ABI (#110).
//!
//! This module defines the canonical wire framing exchanged over `\PalisadePort`
//! between the optional Windows minifilter driver (`palisade-driver`) and the
//! user-mode policy agent (`palisade-agent`):
//!
//! - [`DRIVER_WIRE_MAJOR`] / [`DRIVER_WIRE_MINOR`] with `N-1` minor version
//!   negotiation within the same major version ([`negotiate_version`]).
//! - `#[repr(C)]` fixed ABI structures ([`WireHeader`], [`VerdictRequestFixed`],
//!   [`VerdictReplyFixed`]) for direct cross-boundary inspection and deterministic
//!   canonical binary encoding/decoding ([`VerdictRequest`], [`VerdictReply`],
//!   [`WireMessage`]).
//! - Strict bounds checking and validation on every untrusted input byte so
//!   malformed frames never panic or produce ambiguous state.

#![forbid(unsafe_code)]

use core::fmt;

use serde::{Deserialize, Serialize};

/// Magic bytes prefixing every canonical driver wire frame (`"PLSD"`).
pub const DRIVER_WIRE_MAGIC: [u8; 4] = *b"PLSD";

/// Major version of the driver/agent wire ABI.
///
/// Any major version mismatch is incompatible and forces the driver into its
/// configured failure-mode fallback until driver and agent match.
pub const DRIVER_WIRE_MAJOR: u16 = 1;

/// Minor version of the driver/agent wire ABI.
///
/// Within the same major version, a driver at minor `N` accepts an agent at
/// minor `N` or `N - 1` (`N-1` minor negotiation).
pub const DRIVER_WIRE_MINOR: u16 = 1;

/// Byte size of the canonical [`WireHeader`].
pub const WIRE_HEADER_LEN: usize = 16;

/// Byte size of the fixed prefix of an encoded [`VerdictRequest`] payload.
pub const VERDICT_REQUEST_FIXED_LEN: usize = 144;

/// Exact byte size of an encoded [`VerdictReply`] payload.
pub const VERDICT_REPLY_PAYLOAD_LEN: usize = 36;

/// Maximum UTF-8 byte length accepted for a normalized target path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum UTF-8 byte length accepted for an NTFS alternate data stream name.
pub const MAX_STREAM_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length accepted for a caller string SID (`S-1-...`).
pub const MAX_USER_SID_BYTES: usize = 128;

/// Hard upper bound on a single framed wire message in bytes.
pub const MAX_FRAME_BYTES: usize = 8_192;

/// Flag bit indicating `VerdictRequest::is_ads` is set.
pub const WIRE_REQ_FLAG_IS_ADS: u32 = 1 << 0;

/// Flag bit indicating `VerdictRequest::cached_sha256` is present.
pub const WIRE_REQ_FLAG_HAS_SHA256: u32 = 1 << 1;

/// Mask of all defined `VerdictRequest` wire flag bits.
const WIRE_REQ_FLAGS_KNOWN: u32 = WIRE_REQ_FLAG_IS_ADS | WIRE_REQ_FLAG_HAS_SHA256;

/// Pair of `(major, minor)` wire protocol version numbers.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WireVersion {
    /// Major protocol version (breaking changes).
    pub major: u16,
    /// Minor protocol version (backward-compatible additions within `N-1`).
    pub minor: u16,
}

impl WireVersion {
    /// Current protocol version spoken by this build.
    pub const CURRENT: Self = Self {
        major: DRIVER_WIRE_MAJOR,
        minor: DRIVER_WIRE_MINOR,
    };

    /// Constructs a version pair.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Packs `(major, minor)` into `(major << 16) | minor`.
    #[must_use]
    pub const fn pack(self) -> u32 {
        ((self.major as u32) << 16) | (self.minor as u32)
    }

    /// Unpacks `(major << 16) | minor` into a [`WireVersion`].
    #[must_use]
    pub const fn unpack(packed: u32) -> Self {
        let [lo0, lo1, hi0, hi1] = packed.to_le_bytes();
        Self {
            major: u16::from_le_bytes([hi0, hi1]),
            minor: u16::from_le_bytes([lo0, lo1]),
        }
    }
}

impl fmt::Display for WireVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Result of negotiating wire ABI compatibility between driver and agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionNegotiation {
    /// Exact match or supported `N-1` minor version within the same major.
    Compatible {
        /// Effective negotiated version (the agent's minor when `N-1`).
        negotiated: WireVersion,
    },
    /// Same major version, but the agent minor falls outside `[driver_minor - 1, driver_minor]`.
    MinorIncompatible {
        /// Driver version.
        driver: WireVersion,
        /// Agent version.
        agent: WireVersion,
    },
    /// Different major versions; driver must fall back until upgraded.
    MajorMismatch {
        /// Driver version.
        driver: WireVersion,
        /// Agent version.
        agent: WireVersion,
    },
}

impl VersionNegotiation {
    /// Returns `true` if driver and agent may exchange live verdict frames.
    #[must_use]
    pub const fn is_compatible(self) -> bool {
        matches!(self, Self::Compatible { .. })
    }

    /// Returns the negotiated [`WireVersion`] when compatible.
    #[must_use]
    pub const fn negotiated_version(self) -> Option<WireVersion> {
        match self {
            Self::Compatible { negotiated } => Some(negotiated),
            Self::MinorIncompatible { .. } | Self::MajorMismatch { .. } => None,
        }
    }
}

/// Evaluates `N-1` minor version negotiation between driver and agent.
///
/// Within the same major version, a driver speaking `(M, N)` accepts an agent
/// speaking `(M, N)` or `(M, N - 1)` (when `N > 0`), negotiating down to the
/// agent's minor version. Any major mismatch or minor gap outside `[N-1, N]`
/// is rejected.
#[must_use]
pub const fn negotiate_version(driver: WireVersion, agent: WireVersion) -> VersionNegotiation {
    if driver.major != agent.major {
        return VersionNegotiation::MajorMismatch { driver, agent };
    }
    if agent.minor == driver.minor || (driver.minor > 0 && agent.minor == driver.minor - 1) {
        VersionNegotiation::Compatible { negotiated: agent }
    } else {
        VersionNegotiation::MinorIncompatible { driver, agent }
    }
}

/// Discriminator identifying the payload carried by a [`WireHeader`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireMessageKind {
    /// Section-sync verdict request from driver to agent.
    VerdictRequest = 1,
    /// Verdict reply from agent to driver.
    VerdictReply = 2,
}

impl WireMessageKind {
    /// Decodes a raw little-endian `u32` wire discriminant.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::VerdictRequest),
            2 => Some(Self::VerdictReply),
            _ => None,
        }
    }
}

/// Kind of executable mapping intercepted at section creation.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Primary executable image mapped for a new process (`.exe`).
    ProcessImage = 0,
    /// Dynamic library (`.dll`, `.ocx`, `.cpl`, or renamed PE) mapped into a process.
    Library = 1,
    /// Kernel driver image (`.sys`) loaded into kernel space.
    Driver = 2,
    /// Non-image data section mapped with `PAGE_EXECUTE*` protection.
    DataExec = 3,
}

impl AccessKind {
    /// Decodes a raw `u32` wire discriminant.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::ProcessImage),
            1 => Some(Self::Library),
            2 => Some(Self::Driver),
            3 => Some(Self::DataExec),
            _ => None,
        }
    }

    /// Converts to the `palisade-core` driver ABI [`palisade_core::driver_abi::AccessKind`].
    #[must_use]
    pub const fn to_core(self) -> palisade_core::driver_abi::AccessKind {
        match self {
            Self::ProcessImage => palisade_core::driver_abi::AccessKind::ProcessImage,
            Self::Library => palisade_core::driver_abi::AccessKind::Library,
            Self::Driver => palisade_core::driver_abi::AccessKind::Driver,
            Self::DataExec => palisade_core::driver_abi::AccessKind::DataExec,
        }
    }

    /// Converts from the `palisade-core` driver ABI [`palisade_core::driver_abi::AccessKind`].
    #[must_use]
    pub const fn from_core(kind: palisade_core::driver_abi::AccessKind) -> Self {
        match kind {
            palisade_core::driver_abi::AccessKind::ProcessImage => Self::ProcessImage,
            palisade_core::driver_abi::AccessKind::Library => Self::Library,
            palisade_core::driver_abi::AccessKind::Driver => Self::Driver,
            palisade_core::driver_abi::AccessKind::DataExec => Self::DataExec,
        }
    }
}

/// Caller token elevation type reported by the kernel.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenElevation {
    /// Default token (standard user or non-split token).
    #[default]
    Default = 0,
    /// Full elevated administrator token.
    Full = 1,
    /// Limited (filtered) split token.
    Limited = 2,
}

impl TokenElevation {
    /// Decodes a raw `u32` wire discriminant.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Default),
            1 => Some(Self::Full),
            2 => Some(Self::Limited),
            _ => None,
        }
    }
}

/// Enforcement verdict returned by the agent to the minifilter driver.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Permit the executable mapping.
    Allow = 0,
    /// Deny before execution (`STATUS_ACCESS_DENIED`).
    Deny = 1,
    /// Permit execution and emit an audit / would-block event.
    AuditAllow = 2,
}

impl Verdict {
    /// Decodes a raw `u32` wire discriminant.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Allow),
            1 => Some(Self::Deny),
            2 => Some(Self::AuditAllow),
            _ => None,
        }
    }

    /// Converts to [`palisade_core::driver_abi::VerdictAction`].
    #[must_use]
    pub const fn to_core(self) -> palisade_core::driver_abi::VerdictAction {
        match self {
            Self::Allow => palisade_core::driver_abi::VerdictAction::Allow,
            Self::Deny => palisade_core::driver_abi::VerdictAction::Deny,
            Self::AuditAllow => palisade_core::driver_abi::VerdictAction::AuditAllow,
        }
    }

    /// Converts from [`palisade_core::driver_abi::VerdictAction`].
    #[must_use]
    pub const fn from_core(action: palisade_core::driver_abi::VerdictAction) -> Self {
        match action {
            palisade_core::driver_abi::VerdictAction::Allow => Self::Allow,
            palisade_core::driver_abi::VerdictAction::Deny => Self::Deny,
            palisade_core::driver_abi::VerdictAction::AuditAllow => Self::AuditAllow,
        }
    }
}

/// Fixed 16-byte `#[repr(C)]` frame header prefixed to every canonical driver wire message.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireHeader {
    /// Frame magic bytes ([`DRIVER_WIRE_MAGIC`]).
    pub magic: [u8; 4],
    /// Wire ABI major version.
    pub major: u16,
    /// Wire ABI minor version.
    pub minor: u16,
    /// Raw [`WireMessageKind`] discriminant.
    pub kind: u32,
    /// Byte length of the payload immediately following this header.
    pub payload_len: u32,
}

impl WireHeader {
    /// Builds a header for the current protocol version.
    #[must_use]
    pub const fn new(kind: WireMessageKind, payload_len: u32) -> Self {
        Self::with_version(WireVersion::CURRENT, kind, payload_len)
    }

    /// Builds a header tagged with an explicit [`WireVersion`].
    #[must_use]
    pub const fn with_version(
        version: WireVersion,
        kind: WireMessageKind,
        payload_len: u32,
    ) -> Self {
        Self {
            magic: DRIVER_WIRE_MAGIC,
            major: version.major,
            minor: version.minor,
            kind: kind as u32,
            payload_len,
        }
    }

    /// Returns the [`WireVersion`] carried in this header.
    #[must_use]
    pub const fn version(self) -> WireVersion {
        WireVersion {
            major: self.major,
            minor: self.minor,
        }
    }

    /// Serialises this header into its canonical 16-byte little-endian representation.
    #[must_use]
    pub fn to_bytes(self) -> [u8; WIRE_HEADER_LEN] {
        let [m0, m1, m2, m3] = self.magic;
        let [maj0, maj1] = self.major.to_le_bytes();
        let [min0, min1] = self.minor.to_le_bytes();
        let [k0, k1, k2, k3] = self.kind.to_le_bytes();
        let [l0, l1, l2, l3] = self.payload_len.to_le_bytes();
        [
            m0, m1, m2, m3, maj0, maj1, min0, min1, k0, k1, k2, k3, l0, l1, l2, l3,
        ]
    }

    /// Decodes a 16-byte little-endian header slice.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Truncated`] if fewer than [`WIRE_HEADER_LEN`] bytes remain,
    /// or [`WireError::InvalidMagic`] if the magic prefix does not match [`DRIVER_WIRE_MAGIC`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = LeReader::new(bytes);
        let magic = r.array::<4>()?;
        if magic != DRIVER_WIRE_MAGIC {
            return Err(WireError::InvalidMagic(magic));
        }
        let major = r.u16()?;
        let minor = r.u16()?;
        let kind = r.u32()?;
        let payload_len = r.u32()?;
        Ok(Self {
            magic,
            major,
            minor,
            kind,
            payload_len,
        })
    }
}

/// Fixed-size `#[repr(C)]` prefix of a [`VerdictRequest`] wire payload.
///
/// Variable-length UTF-8 strings (`path`, `stream_name`, `user_sid`) immediately
/// follow this struct in canonical order, sized by `path_len`, `stream_name_len`,
/// and `user_sid_len`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictRequestFixed {
    /// Unique per-request correlation identifier echoed in [`VerdictReply`].
    pub request_id: u64,
    /// Process ID requesting the executable section.
    pub pid: u32,
    /// Thread ID requesting the executable section.
    pub tid: u32,
    /// Parent process ID.
    pub parent_pid: u32,
    /// Terminal Services session ID.
    pub session_id: u32,
    /// Raw [`AccessKind`] discriminant.
    pub access_kind: u32,
    /// Caller token integrity RID (e.g. `0x2000` medium, `0x3000` high, `0x4000` system).
    pub integrity_level: u32,
    /// Raw [`TokenElevation`] discriminant.
    pub token_elevation: u32,
    /// Bitmask of `WIRE_REQ_FLAG_*` flags.
    pub flags: u32,
    /// Process creation timestamp (Windows FILETIME, 100ns ticks).
    pub creation_time: i64,
    /// 128-bit file ID of the hosting process image.
    pub process_image_file_id: [u8; 16],
    /// 128-bit file ID of the target file being mapped.
    pub target_file_id: [u8; 16],
    /// 128-bit volume GUID of the target file.
    pub volume_guid: [u8; 16],
    /// Pre-computed SHA-256 digest (valid only when [`WIRE_REQ_FLAG_HAS_SHA256`] is set;
    /// must be all zeroes otherwise).
    pub cached_sha256: [u8; 32],
    /// Byte length of the trailing normalized `path` UTF-8 slice.
    pub path_len: u32,
    /// Byte length of the trailing `stream_name` UTF-8 slice (`0` when not ADS).
    pub stream_name_len: u32,
    /// Byte length of the trailing `user_sid` UTF-8 slice.
    pub user_sid_len: u32,
    /// Reserved alignment padding (must be zero on the wire).
    pub reserved: u32,
}

/// Fixed-size `#[repr(C)]` layout of a [`VerdictReply`] wire payload.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictReplyFixed {
    /// Echoed correlation ID from [`VerdictRequest::request_id`].
    pub request_id: u64,
    /// Raw [`Verdict`] discriminant.
    pub verdict: u32,
    /// Maximum seconds the driver may cache this verdict (`0` disables caching).
    pub cache_ttl_secs: u32,
    /// Machine-readable reason code for driver telemetry.
    pub reason_code: u32,
    /// Matching policy rule UUID bytes (all zeroes when implicit or fallback).
    pub rule_id: [u8; 16],
}

/// Section-creation verdict request sent from `palisade-driver` to `palisade-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictRequest {
    /// Unique per-request correlation ID echoed in [`VerdictReply`].
    pub request_id: u64,
    /// Requesting process ID.
    pub pid: u32,
    /// Requesting thread ID.
    pub tid: u32,
    /// Parent process ID.
    pub parent_pid: u32,
    /// 128-bit file ID of the requesting process's primary image.
    pub process_image_file_id: [u8; 16],
    /// 128-bit file ID of the target file.
    pub target_file_id: [u8; 16],
    /// 128-bit volume GUID of the target volume.
    pub volume_guid: [u8; 16],
    /// Normalized target file path (UTF-8, non-empty, no embedded NULs).
    pub path: String,
    /// Optional alternate data stream name (non-empty when `is_ads` is `true`, `None` when `false`).
    pub stream_name: Option<String>,
    /// Whether the target is a named NTFS alternate data stream.
    pub is_ads: bool,
    /// Kind of executable mapping intercepted.
    pub access_kind: AccessKind,
    /// Caller user SID in string form (`S-1-...`).
    pub user_sid: String,
    /// Terminal Services session ID.
    pub session_id: u32,
    /// Caller token integrity level RID.
    pub integrity_level: u32,
    /// Caller token elevation level.
    pub token_elevation: TokenElevation,
    /// Process creation timestamp (Windows FILETIME / 100ns ticks).
    pub creation_time: i64,
    /// Optional kernel-cached SHA-256 digest of the target file.
    pub cached_sha256: Option<[u8; 32]>,
}

/// Verdict reply sent from `palisade-agent` to `palisade-driver`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictReply {
    /// Echoed correlation ID from [`VerdictRequest::request_id`].
    pub request_id: u64,
    /// Enforcement verdict (`Allow`, `Deny`, or `AuditAllow`).
    pub verdict: Verdict,
    /// Maximum seconds the driver may cache this verdict (`0` disables caching).
    pub cache_ttl_secs: u32,
    /// Reason code for kernel audit/telemetry records.
    pub reason_code: u32,
    /// Matching policy rule identifier bytes (all zeroes for default/fallback decisions).
    pub rule_id: [u8; 16],
}

/// Decoded canonical wire frame carrying either a [`VerdictRequest`] or [`VerdictReply`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireMessage {
    /// Driver-to-agent section-sync verdict request.
    VerdictRequest(VerdictRequest),
    /// Agent-to-driver verdict reply.
    VerdictReply(VerdictReply),
}

/// Error returned while validating, encoding, or decoding driver wire frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before the expected field completed.
    Truncated,
    /// Extra unconsumed bytes remained after the declared payload.
    TrailingBytes {
        /// Number of unexpected trailing bytes.
        extra: usize,
    },
    /// Frame magic bytes did not equal [`DRIVER_WIRE_MAGIC`].
    InvalidMagic([u8; 4]),
    /// Frame version was incompatible with the local driver/agent version.
    IncompatibleVersion {
        /// Local expected version.
        local: WireVersion,
        /// Remote version carried by the frame.
        remote: WireVersion,
    },
    /// Header carried an unknown [`WireMessageKind`] discriminant.
    UnknownMessageKind(u32),
    /// Frame payload exceeded [`MAX_FRAME_BYTES`] or did not match the expected fixed size.
    InvalidPayloadLength {
        /// Declared payload byte length.
        declared: usize,
    },
    /// Unknown [`AccessKind`] discriminant.
    InvalidAccessKind(u32),
    /// Unknown [`TokenElevation`] discriminant.
    InvalidTokenElevation(u32),
    /// Unknown [`Verdict`] discriminant.
    InvalidVerdict(u32),
    /// Unknown flag bits were set in the request flags bitmask.
    UnknownFlags(u32),
    /// Non-zero bytes appeared in a reserved field.
    NonZeroReserved(u32),
    /// Non-zero digest bytes appeared when [`WIRE_REQ_FLAG_HAS_SHA256`] was clear.
    UnexpectedSha256Bytes,
    /// A string field was empty when required to be non-empty.
    EmptyField(&'static str),
    /// A string field exceeded its configured maximum byte length.
    FieldTooLong {
        /// Name of the field.
        field: &'static str,
        /// Actual byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },
    /// A string field contained invalid UTF-8 bytes.
    InvalidUtf8(&'static str),
    /// A string field contained an embedded NUL byte.
    EmbeddedNul(&'static str),
    /// `is_ads` and `stream_name` disagreed (e.g. `is_ads == true` with no stream name).
    InconsistentAdsFlag,
}

crate::impl_display_error!(WireError, |s, f| match s {
    Self::Truncated => write!(f, "driver wire frame is truncated"),
    Self::TrailingBytes { extra } => {
        write!(f, "driver wire frame has {extra} trailing byte(s)")
    }
    Self::InvalidMagic(m) => write!(f, "invalid driver wire magic: {m:02x?}"),
    Self::IncompatibleVersion { local, remote } => write!(
        f,
        "incompatible driver wire version: local {local}, remote {remote}"
    ),
    Self::UnknownMessageKind(k) => write!(f, "unknown driver wire message kind: {k}"),
    Self::InvalidPayloadLength { declared } => {
        write!(f, "invalid driver wire payload length: {declared}")
    }
    Self::InvalidAccessKind(v) => write!(f, "invalid access kind discriminant: {v}"),
    Self::InvalidTokenElevation(v) => write!(f, "invalid token elevation discriminant: {v}"),
    Self::InvalidVerdict(v) => write!(f, "invalid verdict discriminant: {v}"),
    Self::UnknownFlags(bits) => write!(f, "unknown driver wire flags: {bits:#x}"),
    Self::NonZeroReserved(v) => write!(f, "non-zero reserved field in driver wire frame: {v:#x}"),
    Self::UnexpectedSha256Bytes => {
        write!(f, "cached_sha256 bytes present without HAS_SHA256 flag")
    }
    Self::EmptyField(name) => write!(f, "driver wire field `{name}` must not be empty"),
    Self::FieldTooLong { field, len, max } => {
        write!(
            f,
            "driver wire field `{field}` length {len} exceeds maximum {max}"
        )
    }
    Self::InvalidUtf8(name) => write!(f, "driver wire field `{name}` is not valid UTF-8"),
    Self::EmbeddedNul(name) => write!(f, "driver wire field `{name}` contains an embedded NUL"),
    Self::InconsistentAdsFlag => {
        write!(f, "driver wire `is_ads` flag disagrees with `stream_name`")
    }
});

impl VerdictRequest {
    /// Validates field lengths, UTF-8/NUL invariants, and ADS consistency.
    ///
    /// # Errors
    ///
    /// Returns a [`WireError`] describing the first violated invariant.
    pub fn validate(&self) -> Result<(), WireError> {
        validate_text_field("path", &self.path, MAX_PATH_BYTES, true)?;
        validate_text_field("user_sid", &self.user_sid, MAX_USER_SID_BYTES, false)?;

        match (self.is_ads, &self.stream_name) {
            (true, Some(stream)) => {
                validate_text_field("stream_name", stream, MAX_STREAM_NAME_BYTES, true)?;
            }
            (false, None) => {}
            (true, None) | (false, Some(_)) => {
                return Err(WireError::InconsistentAdsFlag);
            }
        }

        let payload_len = self.encoded_payload_len()?;
        let total = WIRE_HEADER_LEN.saturating_add(payload_len);
        if total > MAX_FRAME_BYTES {
            return Err(WireError::InvalidPayloadLength {
                declared: payload_len,
            });
        }
        Ok(())
    }

    fn encoded_payload_len(&self) -> Result<usize, WireError> {
        let stream_len = self.stream_name.as_ref().map_or(0, String::len);
        VERDICT_REQUEST_FIXED_LEN
            .checked_add(self.path.len())
            .and_then(|n| n.checked_add(stream_len))
            .and_then(|n| n.checked_add(self.user_sid.len()))
            .ok_or(WireError::InvalidPayloadLength {
                declared: usize::MAX,
            })
    }

    /// Builds the `#[repr(C)]` fixed prefix corresponding to this request.
    ///
    /// # Errors
    ///
    /// Returns a [`WireError`] if the request fails validation.
    pub fn to_fixed_prefix(&self) -> Result<VerdictRequestFixed, WireError> {
        self.validate()?;
        let mut flags = 0u32;
        if self.is_ads {
            flags |= WIRE_REQ_FLAG_IS_ADS;
        }
        let cached_sha256 = match self.cached_sha256 {
            Some(digest) => {
                flags |= WIRE_REQ_FLAG_HAS_SHA256;
                digest
            }
            None => [0u8; 32],
        };
        let path_len = u32::try_from(self.path.len()).map_err(|_| WireError::FieldTooLong {
            field: "path",
            len: self.path.len(),
            max: MAX_PATH_BYTES,
        })?;
        let stream_raw_len = self.stream_name.as_ref().map_or(0, String::len);
        let stream_name_len =
            u32::try_from(stream_raw_len).map_err(|_| WireError::FieldTooLong {
                field: "stream_name",
                len: stream_raw_len,
                max: MAX_STREAM_NAME_BYTES,
            })?;
        let user_sid_len =
            u32::try_from(self.user_sid.len()).map_err(|_| WireError::FieldTooLong {
                field: "user_sid",
                len: self.user_sid.len(),
                max: MAX_USER_SID_BYTES,
            })?;

        Ok(VerdictRequestFixed {
            request_id: self.request_id,
            pid: self.pid,
            tid: self.tid,
            parent_pid: self.parent_pid,
            session_id: self.session_id,
            access_kind: self.access_kind as u32,
            integrity_level: self.integrity_level,
            token_elevation: self.token_elevation as u32,
            flags,
            creation_time: self.creation_time,
            process_image_file_id: self.process_image_file_id,
            target_file_id: self.target_file_id,
            volume_guid: self.volume_guid,
            cached_sha256,
            path_len,
            stream_name_len,
            user_sid_len,
            reserved: 0,
        })
    }

    /// Encodes this request as a canonical framed message using [`WireVersion::CURRENT`].
    ///
    /// # Errors
    ///
    /// Returns a [`WireError`] if any field fails validation.
    pub fn encode_frame(&self) -> Result<Vec<u8>, WireError> {
        self.encode_frame_with_version(WireVersion::CURRENT)
    }

    /// Encodes this request as a canonical framed message tagged with `version`.
    ///
    /// # Errors
    ///
    /// Returns a [`WireError`] if any field fails validation.
    pub fn encode_frame_with_version(&self, version: WireVersion) -> Result<Vec<u8>, WireError> {
        let fixed = self.to_fixed_prefix()?;
        let payload_len = self.encoded_payload_len()?;
        let payload_len_u32 =
            u32::try_from(payload_len).map_err(|_| WireError::InvalidPayloadLength {
                declared: payload_len,
            })?;
        let header =
            WireHeader::with_version(version, WireMessageKind::VerdictRequest, payload_len_u32);

        let mut buf = Vec::with_capacity(WIRE_HEADER_LEN + payload_len);
        buf.extend_from_slice(&header.to_bytes());
        buf.extend_from_slice(&fixed.request_id.to_le_bytes());
        buf.extend_from_slice(&fixed.pid.to_le_bytes());
        buf.extend_from_slice(&fixed.tid.to_le_bytes());
        buf.extend_from_slice(&fixed.parent_pid.to_le_bytes());
        buf.extend_from_slice(&fixed.session_id.to_le_bytes());
        buf.extend_from_slice(&fixed.access_kind.to_le_bytes());
        buf.extend_from_slice(&fixed.integrity_level.to_le_bytes());
        buf.extend_from_slice(&fixed.token_elevation.to_le_bytes());
        buf.extend_from_slice(&fixed.flags.to_le_bytes());
        buf.extend_from_slice(&fixed.creation_time.to_le_bytes());
        buf.extend_from_slice(&fixed.process_image_file_id);
        buf.extend_from_slice(&fixed.target_file_id);
        buf.extend_from_slice(&fixed.volume_guid);
        buf.extend_from_slice(&fixed.cached_sha256);
        buf.extend_from_slice(&fixed.path_len.to_le_bytes());
        buf.extend_from_slice(&fixed.stream_name_len.to_le_bytes());
        buf.extend_from_slice(&fixed.user_sid_len.to_le_bytes());
        buf.extend_from_slice(&fixed.reserved.to_le_bytes());
        buf.extend_from_slice(self.path.as_bytes());
        if let Some(stream) = &self.stream_name {
            buf.extend_from_slice(stream.as_bytes());
        }
        buf.extend_from_slice(self.user_sid.as_bytes());
        Ok(buf)
    }

    /// Decodes a [`VerdictRequest`] from a raw payload slice (excluding the 16-byte header).
    ///
    /// # Errors
    ///
    /// Returns a [`WireError`] on truncation, trailing bytes, invalid discriminants,
    /// out-of-bounds lengths, invalid UTF-8, embedded NULs, or flag/field inconsistency.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, WireError> {
        let mut r = LeReader::new(payload);
        let request_id = r.u64()?;
        let pid = r.u32()?;
        let tid = r.u32()?;
        let parent_pid = r.u32()?;
        let session_id = r.u32()?;
        let raw_access_kind = r.u32()?;
        let access_kind = AccessKind::from_raw(raw_access_kind)
            .ok_or(WireError::InvalidAccessKind(raw_access_kind))?;
        let integrity_level = r.u32()?;
        let raw_elevation = r.u32()?;
        let token_elevation = TokenElevation::from_raw(raw_elevation)
            .ok_or(WireError::InvalidTokenElevation(raw_elevation))?;
        let flags = r.u32()?;
        if (flags & !WIRE_REQ_FLAGS_KNOWN) != 0 {
            return Err(WireError::UnknownFlags(flags & !WIRE_REQ_FLAGS_KNOWN));
        }
        let creation_time = r.i64()?;
        let process_image_file_id = r.array::<16>()?;
        let target_file_id = r.array::<16>()?;
        let volume_guid = r.array::<16>()?;
        let raw_sha256 = r.array::<32>()?;
        let path_len = usize::try_from(r.u32()?).map_err(|_| WireError::FieldTooLong {
            field: "path",
            len: usize::MAX,
            max: MAX_PATH_BYTES,
        })?;
        let stream_name_len = usize::try_from(r.u32()?).map_err(|_| WireError::FieldTooLong {
            field: "stream_name",
            len: usize::MAX,
            max: MAX_STREAM_NAME_BYTES,
        })?;
        let user_sid_len = usize::try_from(r.u32()?).map_err(|_| WireError::FieldTooLong {
            field: "user_sid",
            len: usize::MAX,
            max: MAX_USER_SID_BYTES,
        })?;
        let reserved = r.u32()?;
        if reserved != 0 {
            return Err(WireError::NonZeroReserved(reserved));
        }

        if path_len > MAX_PATH_BYTES {
            return Err(WireError::FieldTooLong {
                field: "path",
                len: path_len,
                max: MAX_PATH_BYTES,
            });
        }
        if stream_name_len > MAX_STREAM_NAME_BYTES {
            return Err(WireError::FieldTooLong {
                field: "stream_name",
                len: stream_name_len,
                max: MAX_STREAM_NAME_BYTES,
            });
        }
        if user_sid_len > MAX_USER_SID_BYTES {
            return Err(WireError::FieldTooLong {
                field: "user_sid",
                len: user_sid_len,
                max: MAX_USER_SID_BYTES,
            });
        }

        let is_ads = (flags & WIRE_REQ_FLAG_IS_ADS) != 0;
        let has_sha256 = (flags & WIRE_REQ_FLAG_HAS_SHA256) != 0;
        if !has_sha256 && raw_sha256 != [0u8; 32] {
            return Err(WireError::UnexpectedSha256Bytes);
        }
        let cached_sha256 = has_sha256.then_some(raw_sha256);

        let path_bytes = r.take(path_len)?;
        let stream_bytes = r.take(stream_name_len)?;
        let sid_bytes = r.take(user_sid_len)?;
        r.finish()?;

        let path = decode_text_field("path", path_bytes, MAX_PATH_BYTES, true)?;
        let stream_name = match (is_ads, stream_bytes.is_empty()) {
            (true, false) => Some(decode_text_field(
                "stream_name",
                stream_bytes,
                MAX_STREAM_NAME_BYTES,
                true,
            )?),
            (false, true) => None,
            (true, true) | (false, false) => return Err(WireError::InconsistentAdsFlag),
        };
        let user_sid = decode_text_field("user_sid", sid_bytes, MAX_USER_SID_BYTES, false)?;

        Ok(Self {
            request_id,
            pid,
            tid,
            parent_pid,
            process_image_file_id,
            target_file_id,
            volume_guid,
            path,
            stream_name,
            is_ads,
            access_kind,
            user_sid,
            session_id,
            integrity_level,
            token_elevation,
            creation_time,
            cached_sha256,
        })
    }
}

impl VerdictReply {
    /// Builds the `#[repr(C)]` fixed payload struct for this reply.
    #[must_use]
    pub const fn to_fixed(self) -> VerdictReplyFixed {
        VerdictReplyFixed {
            request_id: self.request_id,
            verdict: self.verdict as u32,
            cache_ttl_secs: self.cache_ttl_secs,
            reason_code: self.reason_code,
            rule_id: self.rule_id,
        }
    }

    /// Encodes this reply as a canonical framed message using [`WireVersion::CURRENT`].
    #[must_use]
    pub fn encode_frame(self) -> [u8; WIRE_HEADER_LEN + VERDICT_REPLY_PAYLOAD_LEN] {
        self.encode_frame_with_version(WireVersion::CURRENT)
    }

    /// Encodes this reply as a canonical framed message tagged with `version`.
    #[must_use]
    pub fn encode_frame_with_version(
        self,
        version: WireVersion,
    ) -> [u8; WIRE_HEADER_LEN + VERDICT_REPLY_PAYLOAD_LEN] {
        let fixed = self.to_fixed();
        let payload_len = u32::try_from(VERDICT_REPLY_PAYLOAD_LEN).unwrap_or(0);
        let header = WireHeader::with_version(version, WireMessageKind::VerdictReply, payload_len);
        let mut out = [0u8; WIRE_HEADER_LEN + VERDICT_REPLY_PAYLOAD_LEN];
        let mut dst = out.as_mut_slice();
        write_bytes(&mut dst, &header.to_bytes());
        write_bytes(&mut dst, &fixed.request_id.to_le_bytes());
        write_bytes(&mut dst, &fixed.verdict.to_le_bytes());
        write_bytes(&mut dst, &fixed.cache_ttl_secs.to_le_bytes());
        write_bytes(&mut dst, &fixed.reason_code.to_le_bytes());
        write_bytes(&mut dst, &fixed.rule_id);
        out
    }

    /// Decodes a [`VerdictReply`] from a raw payload slice (excluding the 16-byte header).
    ///
    /// # Errors
    ///
    /// Returns a [`WireError`] if the payload length is not exactly
    /// [`VERDICT_REPLY_PAYLOAD_LEN`] or the verdict discriminant is unknown.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, WireError> {
        if payload.len() != VERDICT_REPLY_PAYLOAD_LEN {
            return Err(WireError::InvalidPayloadLength {
                declared: payload.len(),
            });
        }
        let mut r = LeReader::new(payload);
        let request_id = r.u64()?;
        let raw_verdict = r.u32()?;
        let verdict =
            Verdict::from_raw(raw_verdict).ok_or(WireError::InvalidVerdict(raw_verdict))?;
        let cache_ttl_secs = r.u32()?;
        let reason_code = r.u32()?;
        let rule_id = r.array::<16>()?;
        r.finish()?;
        Ok(Self {
            request_id,
            verdict,
            cache_ttl_secs,
            reason_code,
            rule_id,
        })
    }
}

/// Encodes a [`WireMessage`] with the current wire ABI version.
///
/// # Errors
///
/// Returns a [`WireError`] if a [`VerdictRequest`] fails validation.
pub fn encode_message(msg: &WireMessage) -> Result<Vec<u8>, WireError> {
    encode_message_with_version(msg, WireVersion::CURRENT)
}

/// Encodes a [`WireMessage`] with an explicit [`WireVersion`].
///
/// # Errors
///
/// Returns a [`WireError`] if a [`VerdictRequest`] fails validation.
pub fn encode_message_with_version(
    msg: &WireMessage,
    version: WireVersion,
) -> Result<Vec<u8>, WireError> {
    match msg {
        WireMessage::VerdictRequest(req) => req.encode_frame_with_version(version),
        WireMessage::VerdictReply(reply) => Ok(reply.encode_frame_with_version(version).to_vec()),
    }
}

/// Decodes a complete framed wire message, checking `N-1` version compatibility
/// against [`WireVersion::CURRENT`].
///
/// # Errors
///
/// Returns a [`WireError`] on invalid framing, incompatible version, truncation,
/// trailing bytes, or invalid payload contents.
pub fn decode_message(frame: &[u8]) -> Result<(WireHeader, WireMessage), WireError> {
    decode_message_for_version(frame, WireVersion::CURRENT)
}

/// Decodes a complete framed wire message, checking `N-1` version compatibility
/// against `local_version` (where `local_version` acts as the driver's version
/// when accepting an `N-1` agent, or exact/N-1 compatible peer).
///
/// # Errors
///
/// Returns a [`WireError`] on invalid framing, incompatible version, truncation,
/// trailing bytes, or invalid payload contents.
pub fn decode_message_for_version(
    frame: &[u8],
    local_version: WireVersion,
) -> Result<(WireHeader, WireMessage), WireError> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(WireError::InvalidPayloadLength {
            declared: frame.len(),
        });
    }
    let header = WireHeader::from_bytes(frame)?;
    let remote = header.version();
    if !negotiate_version(local_version, remote).is_compatible() {
        return Err(WireError::IncompatibleVersion {
            local: local_version,
            remote,
        });
    }
    let kind =
        WireMessageKind::from_raw(header.kind).ok_or(WireError::UnknownMessageKind(header.kind))?;
    let declared =
        usize::try_from(header.payload_len).map_err(|_| WireError::InvalidPayloadLength {
            declared: usize::MAX,
        })?;
    let max_payload = MAX_FRAME_BYTES.saturating_sub(WIRE_HEADER_LEN);
    if declared > max_payload {
        return Err(WireError::InvalidPayloadLength { declared });
    }

    let rest = frame.get(WIRE_HEADER_LEN..).ok_or(WireError::Truncated)?;
    let (payload, trailing) = rest
        .split_at_checked(declared)
        .ok_or(WireError::Truncated)?;
    if !trailing.is_empty() {
        return Err(WireError::TrailingBytes {
            extra: trailing.len(),
        });
    }

    let message = match kind {
        WireMessageKind::VerdictRequest => {
            WireMessage::VerdictRequest(VerdictRequest::decode_payload(payload)?)
        }
        WireMessageKind::VerdictReply => {
            WireMessage::VerdictReply(VerdictReply::decode_payload(payload)?)
        }
    };

    Ok((header, message))
}

fn validate_text_field(
    field: &'static str,
    value: &str,
    max: usize,
    require_non_empty: bool,
) -> Result<(), WireError> {
    if require_non_empty && value.is_empty() {
        return Err(WireError::EmptyField(field));
    }
    if value.len() > max {
        return Err(WireError::FieldTooLong {
            field,
            len: value.len(),
            max,
        });
    }
    if value.as_bytes().contains(&0) {
        return Err(WireError::EmbeddedNul(field));
    }
    Ok(())
}

fn decode_text_field(
    field: &'static str,
    bytes: &[u8],
    max: usize,
    require_non_empty: bool,
) -> Result<String, WireError> {
    let text = core::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8(field))?;
    validate_text_field(field, text, max, require_non_empty)?;
    Ok(text.to_owned())
}

/// Bounds-checked little-endian slice reader (zero unchecked indexing).
struct LeReader<'a> {
    buf: &'a [u8],
}

impl<'a> LeReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let (head, rest) = self.buf.split_at_checked(len).ok_or(WireError::Truncated)?;
        self.buf = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.array::<2>()?))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    fn i64(&mut self) -> Result<i64, WireError> {
        Ok(i64::from_le_bytes(self.array::<8>()?))
    }

    fn finish(self) -> Result<(), WireError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes {
                extra: self.buf.len(),
            })
        }
    }
}

fn write_bytes(dst: &mut &mut [u8], src: &[u8]) {
    let cur = core::mem::take(dst);
    if let Some((head, tail)) = cur.split_at_mut_checked(src.len()) {
        head.copy_from_slice(src);
        *dst = tail;
    }
}

#[cfg(test)]
mod tests;
