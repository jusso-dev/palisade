//! Shared kernel↔agent wire ABI types for the optional minifilter driver (#110, #111, #113).
//!
//! All wire structures in this module are `no_std`-compatible and `#[repr(C)]`
//! with fixed-size inline buffers so `palisade-driver` can exchange messages
//! over `\PalisadePort` without heap allocations or third-party dependencies
//! (ADR 0003).

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;

use crate::ParseError;

/// Major version of the kernel↔agent wire ABI.
///
/// A major version mismatch forces the driver into its configured
/// [`DriverFailureMode`] fallback until the agent upgrades (#112, #113).
pub const ABI_MAJOR_VERSION: u16 = 1;

/// Minor version of the kernel↔agent wire ABI.
///
/// Within the same major version, the driver supports `N-1` agent minor
/// versions (#112).
pub const ABI_MINOR_VERSION: u16 = 0;

/// Packed 32-bit ABI version `(major << 16) | minor`.
pub const ABI_VERSION: u32 = ((ABI_MAJOR_VERSION as u32) << 16) | (ABI_MINOR_VERSION as u32);

/// Kernel filter communication port path (#110).
pub const DRIVER_PORT_NAME: &str = r"\PalisadePort";

/// Maximum UTF-8 byte length of a normalised file path carried in a fixed ABI frame.
pub const MAX_ABI_PATH_BYTES: usize = 512;

/// Maximum UTF-8 byte length of an NTFS alternate data stream name in a fixed ABI frame.
pub const MAX_ABI_STREAM_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a string security identifier (`S-1-...`) in a fixed ABI frame.
pub const MAX_ABI_SID_BYTES: usize = 68;

/// Maximum UTF-8 byte length of a process command line carried in a fixed ABI frame.
pub const MAX_ABI_CMDLINE_BYTES: usize = 512;

/// Default hard verdict timeout in milliseconds (#110, #113).
pub const DEFAULT_VERDICT_TIMEOUT_MS: u32 = 5_000;

/// Default maximum number of in-flight driver verdict requests (#110).
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 256;

/// Verdict request flag: target is a named NTFS alternate data stream.
pub const REQUEST_FLAG_IS_ADS: u32 = 1 << 0;
/// Verdict request flag: target resides on a network (UNC/MUP) volume.
pub const REQUEST_FLAG_IS_NETWORK: u32 = 1 << 1;
/// Verdict request flag: target resides on a removable or hot-pluggable volume.
pub const REQUEST_FLAG_IS_REMOVABLE: u32 = 1 << 2;
/// Verdict request flag: `precomputed_sha256` holds a valid kernel-cached digest.
pub const REQUEST_FLAG_HAS_PREHASH: u32 = 1 << 3;
/// Verdict request flag: requesting process token is elevated or SYSTEM.
pub const REQUEST_FLAG_ELEVATED: u32 = 1 << 4;

/// Verdict reply flag: decision was re-evaluated under the policy-update second-look window (#110).
pub const REPLY_FLAG_SECOND_LOOK: u32 = 1 << 0;
/// Verdict reply flag: kernel may cache this identity/verdict until file write or generation change.
pub const REPLY_FLAG_CACHEABLE: u32 = 1 << 1;
/// Verdict reply flag: reply originated from a fallback path rather than normal policy evaluation.
pub const REPLY_FLAG_FALLBACK: u32 = 1 << 2;

/// Process-create flag: target is a Linux-subsystem or pico process (#111).
pub const PROCESS_FLAG_SUBSYSTEM: u32 = 1 << 0;
/// Process-create flag: command line was truncated to [`MAX_ABI_CMDLINE_BYTES`].
pub const PROCESS_FLAG_CMDLINE_TRUNCATED: u32 = 1 << 1;
/// Process-create flag: creating thread's process differs from reported parent PID.
pub const PROCESS_FLAG_REPARENTED: u32 = 1 << 2;
/// Process-create flag: token runs inside an AppContainer / packaged app sandbox.
pub const PROCESS_FLAG_APPCONTAINER: u32 = 1 << 3;

/// Image-load flag: mapped image is a kernel-mode driver (`SystemModeImage`).
pub const IMAGE_FLAG_SYSTEM_MODE: u32 = 1 << 0;
/// Image-load flag: section-sync verdict was observed before this image load.
pub const IMAGE_FLAG_HAS_SECTION_VERDICT: u32 = 1 << 1;
/// Image-load flag: image is the process's primary executable image.
pub const IMAGE_FLAG_PRIMARY_IMAGE: u32 = 1 << 2;

/// Extracts `(major, minor)` from a packed [`ABI_VERSION`] value.
#[must_use]
pub const fn split_abi_version(version: u32) -> (u16, u16) {
    let [lo0, lo1, hi0, hi1] = version.to_le_bytes();
    (
        u16::from_le_bytes([hi0, hi1]),
        u16::from_le_bytes([lo0, lo1]),
    )
}

/// Packs `(major, minor)` into a 32-bit ABI version word.
#[must_use]
pub const fn pack_abi_version(major: u16, minor: u16) -> u32 {
    let [lo0, lo1] = minor.to_le_bytes();
    let [hi0, hi1] = major.to_le_bytes();
    u32::from_le_bytes([lo0, lo1, hi0, hi1])
}

/// Outcome of negotiating ABI compatibility between driver and agent (#112, #113).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AbiCompatibility {
    /// Exact match or supported `N-1` minor drift within the same major version.
    Compatible,
    /// Same major version, but minor version gap exceeds the `N-1` window.
    MinorIncompatible {
        /// Driver minor version.
        driver_minor: u16,
        /// Agent minor version.
        agent_minor: u16,
    },
    /// Different major versions; driver must enter its configured fallback mode.
    MajorMismatch {
        /// Driver major version.
        driver_major: u16,
        /// Agent major version.
        agent_major: u16,
    },
}

impl AbiCompatibility {
    /// Returns `true` when the driver and agent may exchange live verdict messages.
    #[must_use]
    pub const fn is_compatible(self) -> bool {
        matches!(self, Self::Compatible)
    }
}

/// Evaluates whether a driver speaking `driver_version` can interoperate with an
/// agent speaking `agent_version`.
///
/// Within one major version, the driver accepts an agent at the exact minor
/// version or `driver_minor - 1` (`N-1` compatibility, #112).
#[must_use]
pub const fn check_abi_compatibility(driver_version: u32, agent_version: u32) -> AbiCompatibility {
    let (driver_major, driver_minor) = split_abi_version(driver_version);
    let (agent_major, agent_minor) = split_abi_version(agent_version);
    if driver_major != agent_major {
        return AbiCompatibility::MajorMismatch {
            driver_major,
            agent_major,
        };
    }
    if agent_minor == driver_minor || (driver_minor > 0 && agent_minor == driver_minor - 1) {
        AbiCompatibility::Compatible
    } else {
        AbiCompatibility::MinorIncompatible {
            driver_minor,
            agent_minor,
        }
    }
}

/// Wire message discriminator for `\PalisadePort` frames.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MessageKind {
    /// Section-sync verdict request from driver to agent.
    VerdictRequest = 1,
    /// Verdict reply from agent to driver.
    VerdictReply = 2,
    /// Process-creation notification / veto request (#111).
    ProcessCreate = 3,
    /// Asynchronous image-load attribution record (#111).
    ImageLoad = 4,
    /// Liveness and ABI handshake message.
    Heartbeat = 5,
}

impl MessageKind {
    /// Decodes a raw `u32` wire discriminator.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::VerdictRequest),
            2 => Some(Self::VerdictReply),
            3 => Some(Self::ProcessCreate),
            4 => Some(Self::ImageLoad),
            5 => Some(Self::Heartbeat),
            _ => None,
        }
    }
}

/// Action carried by a [`VerdictReply`] or persisted boot-cache entry (#110).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum VerdictAction {
    /// Permit the image mapping or process launch.
    Allow = 0,
    /// Block before execution (`STATUS_ACCESS_DENIED`).
    Deny = 1,
    /// Permit execution while recording an audit / would-block event.
    AuditAllow = 2,
}

impl VerdictAction {
    /// Decodes a raw `u32` wire value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Allow),
            1 => Some(Self::Deny),
            2 => Some(Self::AuditAllow),
            _ => None,
        }
    }

    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::AuditAllow => "audit_allow",
        }
    }
}

impl fmt::Display for VerdictAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of executable mapping intercepted at section creation (#110).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AccessKind {
    /// Primary executable image mapped for a new process.
    ProcessImage = 0,
    /// Dynamic library (`.dll`, `.ocx`, `.cpl`, or renamed PE) mapped into a process.
    Library = 1,
    /// Kernel driver image (`.sys`) loaded by the system process.
    Driver = 2,
    /// Non-image data section mapped with `PAGE_EXECUTE*` protection.
    DataExec = 3,
}

impl AccessKind {
    /// Decodes a raw `u32` wire value.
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
}

/// Driver behaviour when the agent is absent, disconnected, timing out, or
/// version-mismatched (#113, ADR 0012 / ADR 0018).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DriverFailureMode {
    /// Preserve availability: allow with audit while native policy keeps enforcing.
    #[default]
    FailSafe = 0,
    /// Preserve security: allow only OS-vendor-signed or boot-cached images, deny the rest.
    FailSecure = 1,
}

impl DriverFailureMode {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailSafe => "fail_safe",
            Self::FailSecure => "fail_secure",
        }
    }
}

impl fmt::Display for DriverFailureMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DriverFailureMode {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "fail_safe" => Ok(Self::FailSafe),
            "fail_secure" => Ok(Self::FailSecure),
            _ => Err(ParseError(
                "driver failure mode must be `fail_safe` or `fail_secure`",
            )),
        }
    }
}

/// How Palisade enforces when Windows boots into Safe Mode (#113).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SafeModeBehaviour {
    /// Default: driver does not load in minimal Safe Mode; native Code Integrity still enforces.
    #[default]
    NativeOnly = 0,
    /// Driver registered as boot-start (`Start=0`) and SafeBoot Minimal/Network to keep enforcing.
    DriverEnforce = 1,
    /// Enforcement disabled in Safe Mode (weakens ISM-0846; linter warns).
    Disabled = 2,
}

impl SafeModeBehaviour {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeOnly => "native_only",
            Self::DriverEnforce => "driver_enforce",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for SafeModeBehaviour {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SafeModeBehaviour {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "native_only" => Ok(Self::NativeOnly),
            "driver_enforce" => Ok(Self::DriverEnforce),
            "disabled" => Ok(Self::Disabled),
            _ => Err(ParseError(
                "safe mode behaviour must be `native_only`, `driver_enforce`, or `disabled`",
            )),
        }
    }
}

/// Per-tenant enforcement layering strategy (ADR 0002, #113).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnforcementStrategy {
    /// OS-native Code Integrity and legacy rule-collection policies only (M2 default).
    #[default]
    NativeOnly = 0,
    /// Optional Palisade kernel driver only (experimental; not recommended).
    DriverOnly = 1,
    /// Intersecting native baseline plus Palisade driver for expressive rules (recommended once driver ships).
    Layered = 2,
}

impl EnforcementStrategy {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeOnly => "native_only",
            Self::DriverOnly => "driver_only",
            Self::Layered => "layered",
        }
    }

    /// Whether the strategy uses OS-native enforcement as a baseline layer.
    #[must_use]
    pub const fn uses_native(self) -> bool {
        matches!(self, Self::NativeOnly | Self::Layered)
    }

    /// Whether the strategy expects the optional Palisade kernel driver.
    #[must_use]
    pub const fn uses_driver(self) -> bool {
        matches!(self, Self::DriverOnly | Self::Layered)
    }
}

impl fmt::Display for EnforcementStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EnforcementStrategy {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "native_only" => Ok(Self::NativeOnly),
            "driver_only" => Ok(Self::DriverOnly),
            "layered" => Ok(Self::Layered),
            _ => Err(ParseError(
                "enforcement strategy must be `native_only`, `driver_only`, or `layered`",
            )),
        }
    }
}

/// Fixed-size header shared by framed `\PalisadePort` messages.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiHeader {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Discriminator from [`MessageKind`].
    pub kind: u32,
    /// Byte length of the following payload struct.
    pub payload_len: u32,
    /// Padding for 8-byte alignment.
    pub reserved: u32,
    /// Monotonic sequence number for gap detection (T-driver-04).
    pub sequence: u64,
}

/// Section-creation verdict request sent from `palisade-driver` to `palisade-agent` (#110).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictRequest {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `REQUEST_FLAG_*` constants.
    pub flags: u32,
    /// Unique per-request correlation ID echoed in [`VerdictReply`].
    pub request_id: u64,
    /// Process ID initiating the mapping.
    pub pid: u32,
    /// Thread ID initiating the mapping.
    pub tid: u32,
    /// Parent process ID.
    pub parent_pid: u32,
    /// Terminal Services session ID.
    pub session_id: u32,
    /// Raw [`AccessKind`] discriminant.
    pub access_kind: u32,
    /// Caller token integrity RID (e.g. `0x2000` medium, `0x3000` high, `0x4000` system).
    pub integrity_level: u32,
    /// Token elevation type (`0` default, `1` full, `2` limited).
    pub token_elevation: u32,
    /// Reserved alignment padding.
    pub reserved0: u32,
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit NTFS/ReFS file ID.
    pub file_id: [u8; 16],
    /// Hosting process primary image 128-bit file ID.
    pub process_image_file_id: [u8; 16],
    /// Target file USN or last-write timestamp for cache validation.
    pub usn_or_mtime: i64,
    /// Process creation timestamp (Windows FILETIME / 100ns ticks).
    pub creation_time: i64,
    /// Optional kernel-cached SHA-256 digest when [`REQUEST_FLAG_HAS_PREHASH`] is set.
    pub precomputed_sha256: [u8; 32],
    /// Active byte length in [`Self::path_utf8`].
    pub path_len: u16,
    /// Active byte length in [`Self::stream_utf8`].
    pub stream_len: u16,
    /// Active byte length in [`Self::user_sid`].
    pub sid_len: u16,
    /// Reserved alignment padding.
    pub reserved1: u16,
    /// Normalised target path (UTF-8).
    pub path_utf8: [u8; MAX_ABI_PATH_BYTES],
    /// Optional alternate data stream name (UTF-8).
    pub stream_utf8: [u8; MAX_ABI_STREAM_BYTES],
    /// Caller user SID in string form (UTF-8).
    pub user_sid: [u8; MAX_ABI_SID_BYTES],
}

impl VerdictRequest {
    /// Creates a zero-initialised request tagged with the current [`ABI_VERSION`].
    #[must_use]
    pub const fn new(request_id: u64, pid: u32, access_kind: AccessKind) -> Self {
        Self {
            abi_version: ABI_VERSION,
            flags: 0,
            request_id,
            pid,
            tid: 0,
            parent_pid: 0,
            session_id: 0,
            access_kind: access_kind as u32,
            integrity_level: 0,
            token_elevation: 0,
            reserved0: 0,
            volume_serial: 0,
            file_id: [0; 16],
            process_image_file_id: [0; 16],
            usn_or_mtime: 0,
            creation_time: 0,
            precomputed_sha256: [0; 32],
            path_len: 0,
            stream_len: 0,
            sid_len: 0,
            reserved1: 0,
            path_utf8: [0; MAX_ABI_PATH_BYTES],
            stream_utf8: [0; MAX_ABI_STREAM_BYTES],
            user_sid: [0; MAX_ABI_SID_BYTES],
        }
    }

    /// Copies a UTF-8 path into [`Self::path_utf8`], returning `false` if it exceeds [`MAX_ABI_PATH_BYTES`].
    pub fn set_path(&mut self, path: &str) -> bool {
        copy_utf8_field(path, &mut self.path_utf8, &mut self.path_len)
    }

    /// Returns the path slice if length and UTF-8 encoding are valid.
    #[must_use]
    pub fn path_str(&self) -> Option<&str> {
        read_utf8_field(&self.path_utf8, self.path_len)
    }

    /// Copies a UTF-8 stream name into [`Self::stream_utf8`], returning `false` if too long.
    ///
    /// On success, sets [`REQUEST_FLAG_IS_ADS`] if `stream` is non-empty and clears it if
    /// `stream` is empty. On failure, both the existing stream and flag are preserved unchanged.
    pub fn set_stream(&mut self, stream: &str) -> bool {
        if copy_utf8_field(stream, &mut self.stream_utf8, &mut self.stream_len) {
            if stream.is_empty() {
                self.flags &= !REQUEST_FLAG_IS_ADS;
            } else {
                self.flags |= REQUEST_FLAG_IS_ADS;
            }
            true
        } else {
            false
        }
    }

    /// Returns the alternate data stream name if valid.
    #[must_use]
    pub fn stream_str(&self) -> Option<&str> {
        read_utf8_field(&self.stream_utf8, self.stream_len)
    }

    /// Copies a UTF-8 SID string into [`Self::user_sid`], returning `false` if too long.
    pub fn set_user_sid(&mut self, sid: &str) -> bool {
        copy_utf8_field(sid, &mut self.user_sid, &mut self.sid_len)
    }

    /// Returns the caller SID string if valid.
    #[must_use]
    pub fn user_sid_str(&self) -> Option<&str> {
        read_utf8_field(&self.user_sid, self.sid_len)
    }

    /// Decodes [`Self::access_kind`].
    #[must_use]
    pub const fn kind(&self) -> Option<AccessKind> {
        AccessKind::from_raw(self.access_kind)
    }
}

/// Verdict reply returned from `palisade-agent` to `palisade-driver` (#110).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictReply {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Raw [`VerdictAction`] discriminant.
    pub action: u32,
    /// Echoed correlation ID from [`VerdictRequest::request_id`].
    pub request_id: u64,
    /// Maximum seconds the driver may cache this verdict (0 disables caching).
    pub cache_ttl_secs: u32,
    /// Agent reason code for kernel telemetry.
    pub reason_code: u32,
    /// Active policy generation at evaluation time.
    pub policy_generation: u64,
    /// Active blocklist content version at evaluation time (#125).
    pub blocklist_version: u64,
    /// Bitmask of `REPLY_FLAG_*` constants.
    pub flags: u32,
    /// Reserved alignment padding.
    pub reserved: u32,
    /// Matching rule UUID bytes (all zeroes when implicit or fallback).
    pub rule_id: [u8; 16],
}

impl VerdictReply {
    /// Builds a reply tagged with the current [`ABI_VERSION`].
    #[must_use]
    pub const fn new(
        request_id: u64,
        action: VerdictAction,
        policy_generation: u64,
        blocklist_version: u64,
    ) -> Self {
        Self {
            abi_version: ABI_VERSION,
            action: action as u32,
            request_id,
            cache_ttl_secs: 0,
            reason_code: 0,
            policy_generation,
            blocklist_version,
            flags: 0,
            reserved: 0,
            rule_id: [0; 16],
        }
    }

    /// Decodes [`Self::action`].
    #[must_use]
    pub const fn verdict_action(&self) -> Option<VerdictAction> {
        VerdictAction::from_raw(self.action)
    }
}

/// Process-creation callback message (`PsSetCreateProcessNotifyRoutineEx2`, #111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessCreateMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `PROCESS_FLAG_*` constants.
    pub flags: u32,
    /// Unique request ID for veto replies.
    pub request_id: u64,
    /// New process ID.
    pub pid: u32,
    /// Reported parent process ID.
    pub parent_pid: u32,
    /// Actual creator process ID (`CreatingThreadId.UniqueProcess`), defeating PPID spoofing.
    pub creator_pid: u32,
    /// Actual creator thread ID (`CreatingThreadId.UniqueThread`).
    pub creator_tid: u32,
    /// Terminal Services session ID.
    pub session_id: u32,
    /// Token integrity level RID.
    pub integrity_level: u32,
    /// Token elevation type.
    pub token_elevation: u32,
    /// Reserved alignment padding.
    pub reserved0: u32,
    /// Monotonic process start key (`PsGetProcessStartKey`), defeating PID reuse.
    pub start_key: u64,
    /// Volume serial number of the primary executable image.
    pub volume_serial: u64,
    /// 128-bit file ID of the primary executable image.
    pub image_file_id: [u8; 16],
    /// Active byte length in [`Self::image_path_utf8`].
    pub image_path_len: u16,
    /// Active byte length in [`Self::cmdline_utf8`].
    pub cmdline_len: u16,
    /// Active byte length in [`Self::user_sid`].
    pub sid_len: u16,
    /// Reserved alignment padding.
    pub reserved1: u16,
    /// Normalised image path (UTF-8).
    pub image_path_utf8: [u8; MAX_ABI_PATH_BYTES],
    /// Captured command line (UTF-8; check [`PROCESS_FLAG_CMDLINE_TRUNCATED`]).
    pub cmdline_utf8: [u8; MAX_ABI_CMDLINE_BYTES],
    /// Caller user SID in string form (UTF-8).
    pub user_sid: [u8; MAX_ABI_SID_BYTES],
}

impl ProcessCreateMsg {
    /// Creates a zero-initialised process-create notification for `pid`.
    #[must_use]
    pub const fn new(request_id: u64, pid: u32, parent_pid: u32, creator_pid: u32) -> Self {
        let mut flags = 0;
        if parent_pid != creator_pid {
            flags |= PROCESS_FLAG_REPARENTED;
        }
        Self {
            abi_version: ABI_VERSION,
            flags,
            request_id,
            pid,
            parent_pid,
            creator_pid,
            creator_tid: 0,
            session_id: 0,
            integrity_level: 0,
            token_elevation: 0,
            reserved0: 0,
            start_key: 0,
            volume_serial: 0,
            image_file_id: [0; 16],
            image_path_len: 0,
            cmdline_len: 0,
            sid_len: 0,
            reserved1: 0,
            image_path_utf8: [0; MAX_ABI_PATH_BYTES],
            cmdline_utf8: [0; MAX_ABI_CMDLINE_BYTES],
            user_sid: [0; MAX_ABI_SID_BYTES],
        }
    }

    /// Copies the normalised image path into [`Self::image_path_utf8`].
    pub fn set_image_path(&mut self, path: &str) -> bool {
        copy_utf8_field(path, &mut self.image_path_utf8, &mut self.image_path_len)
    }

    /// Returns the image path if valid UTF-8.
    #[must_use]
    pub fn image_path_str(&self) -> Option<&str> {
        read_utf8_field(&self.image_path_utf8, self.image_path_len)
    }

    /// Copies the command line into [`Self::cmdline_utf8`].
    ///
    /// If `cmdline` exceeds [`MAX_ABI_CMDLINE_BYTES`], truncates cleanly on a
    /// UTF-8 character boundary and sets [`PROCESS_FLAG_CMDLINE_TRUNCATED`].
    pub fn set_cmdline_truncating(&mut self, cmdline: &str) {
        let bytes = cmdline.as_bytes();
        self.cmdline_utf8.fill(0);
        if bytes.len() <= MAX_ABI_CMDLINE_BYTES {
            if let Some(dest) = self.cmdline_utf8.get_mut(..bytes.len()) {
                dest.copy_from_slice(bytes);
                self.cmdline_len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
            }
            self.flags &= !PROCESS_FLAG_CMDLINE_TRUNCATED;
        } else {
            let mut end = MAX_ABI_CMDLINE_BYTES;
            while end > 0 && !cmdline.is_char_boundary(end) {
                end -= 1;
            }
            if let (Some(dest), Some(src)) = (self.cmdline_utf8.get_mut(..end), bytes.get(..end)) {
                dest.copy_from_slice(src);
                self.cmdline_len = u16::try_from(end).unwrap_or(u16::MAX);
            }
            self.flags |= PROCESS_FLAG_CMDLINE_TRUNCATED;
        }
    }

    /// Returns the command line if valid UTF-8.
    #[must_use]
    pub fn cmdline_str(&self) -> Option<&str> {
        read_utf8_field(&self.cmdline_utf8, self.cmdline_len)
    }

    /// Returns whether the process is a Linux-subsystem or pico process.
    #[must_use]
    pub const fn is_subsystem_process(&self) -> bool {
        (self.flags & PROCESS_FLAG_SUBSYSTEM) != 0
    }
}

/// Asynchronous image-load attribution message (`PsSetLoadImageNotifyRoutineEx`, #111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageLoadMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `IMAGE_FLAG_*` constants.
    pub flags: u32,
    /// Monotonic ring-buffer sequence number for drop detection.
    pub sequence: u64,
    /// Process ID into which the image mapped (`0` or `4` for system-mode drivers).
    pub pid: u32,
    /// OS signing level (`SE_SIGNING_LEVEL_*`).
    pub signature_level: u8,
    /// OS signature type (`SE_IMAGE_SIGNATURE_TYPE`).
    pub signature_type: u8,
    /// Active byte length in [`Self::path_utf8`].
    pub path_len: u16,
    /// Monotonic process start key (`PsGetProcessStartKey`).
    pub start_key: u64,
    /// Virtual base address of the mapped image.
    pub image_base: u64,
    /// Mapped image size in bytes.
    pub image_size: u64,
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Normalised image path (UTF-8).
    pub path_utf8: [u8; MAX_ABI_PATH_BYTES],
}

impl ImageLoadMsg {
    /// Creates a zero-initialised image-load record.
    #[must_use]
    pub const fn new(sequence: u64, pid: u32, image_base: u64, image_size: u64) -> Self {
        Self {
            abi_version: ABI_VERSION,
            flags: 0,
            sequence,
            pid,
            signature_level: 0,
            signature_type: 0,
            path_len: 0,
            start_key: 0,
            image_base,
            image_size,
            volume_serial: 0,
            file_id: [0; 16],
            path_utf8: [0; MAX_ABI_PATH_BYTES],
        }
    }

    /// Copies the image path into [`Self::path_utf8`].
    pub fn set_path(&mut self, path: &str) -> bool {
        copy_utf8_field(path, &mut self.path_utf8, &mut self.path_len)
    }

    /// Returns the image path if valid UTF-8.
    #[must_use]
    pub fn path_str(&self) -> Option<&str> {
        read_utf8_field(&self.path_utf8, self.path_len)
    }

    /// Whether the image is a kernel-mode driver (`SystemModeImage`).
    #[must_use]
    pub const fn is_system_mode_image(&self) -> bool {
        (self.flags & IMAGE_FLAG_SYSTEM_MODE) != 0
    }

    /// Whether this image loaded without a preceding section-sync verdict (#111).
    #[must_use]
    pub const fn loaded_without_verdict(&self) -> bool {
        (self.flags & IMAGE_FLAG_HAS_SECTION_VERDICT) == 0
    }
}

fn copy_utf8_field<const N: usize>(value: &str, dest: &mut [u8; N], len_out: &mut u16) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() > N {
        return false;
    }
    let Ok(len) = u16::try_from(bytes.len()) else {
        return false;
    };
    dest.fill(0);
    if let Some(slice) = dest.get_mut(..bytes.len()) {
        slice.copy_from_slice(bytes);
        *len_out = len;
        true
    } else {
        false
    }
}

fn read_utf8_field<const N: usize>(buf: &[u8; N], len: u16) -> Option<&str> {
    let slice = buf.get(..usize::from(len))?;
    core::str::from_utf8(slice).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_compatibility_rules() {
        assert_eq!(
            split_abi_version(ABI_VERSION),
            (ABI_MAJOR_VERSION, ABI_MINOR_VERSION)
        );
        let v1_0 = pack_abi_version(1, 0);
        let v1_1 = pack_abi_version(1, 1);
        let v1_2 = pack_abi_version(1, 2);
        let v2_0 = pack_abi_version(2, 0);

        assert_eq!(
            check_abi_compatibility(v1_1, v1_1),
            AbiCompatibility::Compatible
        );
        assert_eq!(
            check_abi_compatibility(v1_1, v1_0),
            AbiCompatibility::Compatible
        );
        assert_eq!(
            check_abi_compatibility(v1_2, v1_0),
            AbiCompatibility::MinorIncompatible {
                driver_minor: 2,
                agent_minor: 0
            }
        );
        assert_eq!(
            check_abi_compatibility(v1_0, v1_1),
            AbiCompatibility::MinorIncompatible {
                driver_minor: 0,
                agent_minor: 1
            }
        );
        assert_eq!(
            check_abi_compatibility(v2_0, v1_0),
            AbiCompatibility::MajorMismatch {
                driver_major: 2,
                agent_major: 1
            }
        );
    }

    #[test]
    fn repr_c_structs_preserve_fields_and_utf8_truncation() {
        let mut req = VerdictRequest::new(99, 1234, AccessKind::Library);
        assert!(req.set_path(r"C:\Apps\plugin.dll"));
        assert!(req.set_stream("payload.exe"));
        assert!(req.set_user_sid("S-1-5-21-100-200-300-1001"));
        assert_eq!(req.path_str(), Some(r"C:\Apps\plugin.dll"));
        assert_eq!(req.stream_str(), Some("payload.exe"));
        assert_eq!(req.user_sid_str(), Some("S-1-5-21-100-200-300-1001"));
        assert_eq!(req.kind(), Some(AccessKind::Library));
        assert_ne!(req.flags & REQUEST_FLAG_IS_ADS, 0);

        // Failed overlong stream write leaves existing stream and ADS flag unchanged.
        let overlong = "s".repeat(MAX_ABI_STREAM_BYTES + 1);
        assert!(!req.set_stream(&overlong));
        assert_eq!(req.stream_str(), Some("payload.exe"));
        assert_ne!(req.flags & REQUEST_FLAG_IS_ADS, 0);

        // Clearing the stream clears REQUEST_FLAG_IS_ADS.
        assert!(req.set_stream(""));
        assert_eq!(req.stream_str(), Some(""));
        assert_eq!(req.flags & REQUEST_FLAG_IS_ADS, 0);

        let reply = VerdictReply::new(99, VerdictAction::Deny, 7, 3);
        assert_eq!(reply.verdict_action(), Some(VerdictAction::Deny));
        assert_eq!(reply.abi_version, ABI_VERSION);
        assert_eq!(reply.blocklist_version, 3);

        let mut proc_msg = ProcessCreateMsg::new(7, 2000, 100, 300);
        assert_ne!(proc_msg.flags & PROCESS_FLAG_REPARENTED, 0);
        let long_cmd = "a".repeat(MAX_ABI_CMDLINE_BYTES + 25);
        proc_msg.set_cmdline_truncating(&long_cmd);
        assert_ne!(proc_msg.flags & PROCESS_FLAG_CMDLINE_TRUNCATED, 0);
        assert_eq!(
            proc_msg.cmdline_str().map(str::len),
            Some(MAX_ABI_CMDLINE_BYTES)
        );

        let mut img = ImageLoadMsg::new(1, 4, 0xffff_f800_0000_0000, 4096);
        img.flags |= IMAGE_FLAG_SYSTEM_MODE;
        assert!(img.set_path(r"\SystemRoot\System32\drivers\demo.sys"));
        assert!(img.is_system_mode_image());
        assert!(img.loaded_without_verdict());
        assert_eq!(
            img.path_str(),
            Some(r"\SystemRoot\System32\drivers\demo.sys")
        );
    }

    #[test]
    fn strategy_and_mode_parsing() {
        assert_eq!(
            "native_only".parse::<EnforcementStrategy>(),
            Ok(EnforcementStrategy::NativeOnly)
        );
        assert_eq!(
            "driver_only".parse::<EnforcementStrategy>(),
            Ok(EnforcementStrategy::DriverOnly)
        );
        assert_eq!(
            "layered".parse::<EnforcementStrategy>(),
            Ok(EnforcementStrategy::Layered)
        );
        assert!(EnforcementStrategy::Layered.uses_native());
        assert!(EnforcementStrategy::Layered.uses_driver());
        assert!(!EnforcementStrategy::NativeOnly.uses_driver());
        assert_eq!(
            "fail_secure".parse::<DriverFailureMode>(),
            Ok(DriverFailureMode::FailSecure)
        );
        assert_eq!(
            "driver_enforce".parse::<SafeModeBehaviour>(),
            Ok(SafeModeBehaviour::DriverEnforce)
        );
        assert!("bogus".parse::<EnforcementStrategy>().is_err());
    }
}
