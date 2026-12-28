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
pub const ABI_MINOR_VERSION: u16 = 1;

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

/// Maximum UTF-8 byte length of a package family name carried in a fixed ABI frame.
pub const MAX_ABI_PACKAGE_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a registry value name carried in a fixed ABI frame.
pub const MAX_ABI_VALUE_NAME_BYTES: usize = 64;

/// Maximum number of generic memory access rules in one [`CallbackConfigMsg`].
pub const MAX_MEMORY_ACCESS_RULES: usize = 16;

/// Byte length of a version 1.0 [`ProcessCreateMsg`] payload.
///
/// ABI 1.1 appended the parent, creator and package fields (#111). A decoder
/// reads [`AbiHeader::payload_len`] and treats a payload of exactly this
/// length as the 1.0 prefix, whose layout is unchanged.
pub const PROCESS_CREATE_V1_0_PAYLOAD_LEN: usize = 1184;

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

/// Process-create flag: the notification carried no `FileObject` (pico processes).
pub const PROCESS_FLAG_FILE_OBJECT_MISSING: u32 = 1 << 4;
/// Process-create flag: the image path was truncated to [`MAX_ABI_PATH_BYTES`].
pub const PROCESS_FLAG_IMAGE_PATH_TRUNCATED: u32 = 1 << 5;

/// Image-load flag: mapped image is a kernel-mode driver (`SystemModeImage`).
pub const IMAGE_FLAG_SYSTEM_MODE: u32 = 1 << 0;
/// Image-load flag: section-sync verdict was observed before this image load.
pub const IMAGE_FLAG_HAS_SECTION_VERDICT: u32 = 1 << 1;
/// Image-load flag: image is the process's primary executable image.
pub const IMAGE_FLAG_PRIMARY_IMAGE: u32 = 1 << 2;
/// Image-load flag: the primary image is not the file the process was created from
/// (hollowing or image hijack, #108).
pub const IMAGE_FLAG_MAIN_IMAGE_MISMATCH: u32 = 1 << 3;
/// Image-load flag: image architecture conflicts with the process
/// (`PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE`).
pub const IMAGE_FLAG_CONFLICTING_ARCH: u32 = 1 << 4;
/// Image-load flag: a user-mode image loaded into a process with no context entry.
pub const IMAGE_FLAG_UNATTRIBUTED: u32 = 1 << 5;
/// Image-load flag: the image path was truncated to [`MAX_ABI_PATH_BYTES`].
pub const IMAGE_FLAG_PATH_TRUNCATED: u32 = 1 << 6;
/// Image-load flag: section-sync enforcement (#110) was not active, so a
/// missing verdict is expected and not a bypass.
pub const IMAGE_FLAG_SECTION_SYNC_OFF: u32 = 1 << 7;

/// Thread-create flag: the creating process differs from the target process.
pub const THREAD_FLAG_REMOTE: u32 = 1 << 0;
/// Thread-create flag: the start address lies in an image-backed (`MEM_IMAGE`) mapping.
pub const THREAD_FLAG_IMAGE_BACKED: u32 = 1 << 1;
/// Thread-create flag: remote thread whose start address is not image-backed (#108).
pub const THREAD_FLAG_INJECTION_ORIGIN: u32 = 1 << 2;
/// Thread-create flag: the start address or its mapping could not be read.
pub const THREAD_FLAG_START_UNKNOWN: u32 = 1 << 3;

/// Handle-access flag: the operation was a handle duplication (not a create).
pub const HANDLE_FLAG_DUPLICATE: u32 = 1 << 0;
/// Handle-access flag: the object is a thread (otherwise a process).
pub const HANDLE_FLAG_THREAD_OBJECT: u32 = 1 << 1;
/// Handle-access flag: the matching rule only reports; no rights were removed.
pub const HANDLE_FLAG_REPORT_ONLY: u32 = 1 << 2;
/// Handle-access flag: break-glass maintenance suspended stripping for this handle (E09).
pub const HANDLE_FLAG_BREAK_GLASS: u32 = 1 << 3;

/// Registry flag: the operation was denied (`STATUS_ACCESS_DENIED`).
pub const REGISTRY_FLAG_BLOCKED: u32 = 1 << 0;
/// Registry flag: break-glass maintenance allowed an otherwise protected write (E09).
pub const REGISTRY_FLAG_BREAK_GLASS: u32 = 1 << 1;
/// Registry flag: the key path was truncated to [`MAX_ABI_PATH_BYTES`].
pub const REGISTRY_FLAG_PATH_TRUNCATED: u32 = 1 << 2;

/// Callback-config flag: protect the agent's own registry keys (E18).
pub const CONFIG_FLAG_REGISTRY_PROTECTION: u32 = 1 << 0;
/// Callback-config flag: report image-file-execution-options writes.
pub const CONFIG_FLAG_REPORT_IFEO: u32 = 1 << 1;

/// Process tag: Palisade agent, tray or build-host process protected from tampering (E18).
pub const PROCESS_TAG_PROTECTED: u32 = 1 << 0;
/// Process tag: caller trusted to open protected processes with full rights.
pub const PROCESS_TAG_TRUSTED: u32 = 1 << 1;
/// Process tag: process covered by a policy protection rule (#108, E14).
pub const PROCESS_TAG_POLICY_PROTECTED: u32 = 1 << 2;
/// Process tag: Linux-subsystem or pico process.
pub const PROCESS_TAG_SUBSYSTEM: u32 = 1 << 3;

/// Process and thread access-right bits used by the object (handle) callbacks (#111).
pub mod access {
    /// `PROCESS_TERMINATE`.
    pub const PROCESS_TERMINATE: u32 = 0x0001;
    /// `PROCESS_CREATE_THREAD`.
    pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
    /// `PROCESS_VM_OPERATION`.
    pub const PROCESS_VM_OPERATION: u32 = 0x0008;
    /// `PROCESS_VM_READ`.
    pub const PROCESS_VM_READ: u32 = 0x0010;
    /// `PROCESS_VM_WRITE`.
    pub const PROCESS_VM_WRITE: u32 = 0x0020;
    /// `PROCESS_DUP_HANDLE`.
    pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
    /// `PROCESS_CREATE_PROCESS`.
    pub const PROCESS_CREATE_PROCESS: u32 = 0x0080;
    /// `PROCESS_SET_QUOTA`.
    pub const PROCESS_SET_QUOTA: u32 = 0x0100;
    /// `PROCESS_SET_INFORMATION`.
    pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
    /// `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    /// `PROCESS_SET_LIMITED_INFORMATION`.
    pub const PROCESS_SET_LIMITED_INFORMATION: u32 = 0x2000;
    /// `PROCESS_SUSPEND_RESUME`.
    pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    /// `THREAD_TERMINATE`.
    pub const THREAD_TERMINATE: u32 = 0x0001;
    /// `THREAD_SUSPEND_RESUME`.
    pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    /// `THREAD_SET_CONTEXT`.
    pub const THREAD_SET_CONTEXT: u32 = 0x0010;
    /// `THREAD_SET_INFORMATION`.
    pub const THREAD_SET_INFORMATION: u32 = 0x0020;
    /// `THREAD_SET_THREAD_TOKEN`.
    pub const THREAD_SET_THREAD_TOKEN: u32 = 0x0080;
    /// `THREAD_IMPERSONATE`.
    pub const THREAD_IMPERSONATE: u32 = 0x0100;
    /// `THREAD_DIRECT_IMPERSONATION`.
    pub const THREAD_DIRECT_IMPERSONATION: u32 = 0x0200;
    /// `THREAD_SET_LIMITED_INFORMATION`.
    pub const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
    /// Standard `WRITE_DAC` right.
    pub const WRITE_DAC: u32 = 0x0004_0000;
    /// Standard `WRITE_OWNER` right.
    pub const WRITE_OWNER: u32 = 0x0008_0000;

    /// Rights stripped from handles to a protected process by an untrusted caller.
    pub const PROTECTED_PROCESS_STRIP_MASK: u32 = PROCESS_TERMINATE
        | PROCESS_VM_READ
        | PROCESS_VM_WRITE
        | PROCESS_VM_OPERATION
        | PROCESS_CREATE_THREAD
        | PROCESS_CREATE_PROCESS
        | PROCESS_SET_QUOTA
        | PROCESS_SUSPEND_RESUME
        | PROCESS_DUP_HANDLE
        | PROCESS_SET_INFORMATION
        | PROCESS_SET_LIMITED_INFORMATION
        | WRITE_DAC
        | WRITE_OWNER;

    /// Rights stripped from handles to a protected process's threads by an untrusted caller.
    pub const PROTECTED_THREAD_STRIP_MASK: u32 = THREAD_SET_CONTEXT
        | THREAD_SUSPEND_RESUME
        | THREAD_TERMINATE
        | THREAD_SET_INFORMATION
        | THREAD_SET_THREAD_TOKEN
        | THREAD_IMPERSONATE
        | THREAD_DIRECT_IMPERSONATION
        | THREAD_SET_LIMITED_INFORMATION
        | WRITE_DAC
        | WRITE_OWNER;
}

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
    /// Asynchronous process-exit record (#111).
    ProcessExit = 6,
    /// Asynchronous remote-thread record (#111).
    ThreadCreate = 7,
    /// Asynchronous, rate-limited handle-access-stripped record (#111).
    HandleAccess = 8,
    /// Asynchronous protected registry operation record (#111).
    RegistryAccess = 9,
    /// Async ring status with the dropped-events counter (#111).
    RingStatus = 10,
    /// Agent-to-driver callback configuration (#111).
    CallbackConfig = 11,
    /// Agent-to-driver protected-process registration (#111, E18).
    ProtectProcess = 12,
    /// Agent-to-driver break-glass maintenance window (E09).
    BreakGlass = 13,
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
            6 => Some(Self::ProcessExit),
            7 => Some(Self::ThreadCreate),
            8 => Some(Self::HandleAccess),
            9 => Some(Self::RegistryAccess),
            10 => Some(Self::RingStatus),
            11 => Some(Self::CallbackConfig),
            12 => Some(Self::ProtectProcess),
            13 => Some(Self::BreakGlass),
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
    // ABI 1.1 (#111): everything below is appended after the 1.0 layout.
    /// Reported parent's process start key (`0` when the parent has no context entry).
    pub parent_start_key: u64,
    /// Creator's process start key (`0` when the creator has no context entry).
    pub creator_start_key: u64,
    /// Parent primary image file ID from the process context table (zero when unknown).
    pub parent_image_file_id: [u8; 16],
    /// Creator primary image file ID from the process context table (zero when unknown).
    pub creator_image_file_id: [u8; 16],
    /// Active byte length in [`Self::package_family_utf8`].
    pub package_len: u16,
    /// Reserved alignment padding.
    pub reserved2: u16,
    /// Reserved alignment padding.
    pub reserved3: u32,
    /// Package family name for packaged / AppContainer tokens (UTF-8).
    pub package_family_utf8: [u8; MAX_ABI_PACKAGE_BYTES],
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
            parent_start_key: 0,
            creator_start_key: 0,
            parent_image_file_id: [0; 16],
            creator_image_file_id: [0; 16],
            package_len: 0,
            reserved2: 0,
            reserved3: 0,
            package_family_utf8: [0; MAX_ABI_PACKAGE_BYTES],
        }
    }

    /// Copies the normalised image path into [`Self::image_path_utf8`], clearing
    /// [`PROCESS_FLAG_IMAGE_PATH_TRUNCATED`] on success.
    pub fn set_image_path(&mut self, path: &str) -> bool {
        if copy_utf8_field(path, &mut self.image_path_utf8, &mut self.image_path_len) {
            self.flags &= !PROCESS_FLAG_IMAGE_PATH_TRUNCATED;
            true
        } else {
            false
        }
    }

    /// Copies the image path, truncating on a UTF-8 boundary and setting
    /// [`PROCESS_FLAG_IMAGE_PATH_TRUNCATED`] when it does not fit.
    pub fn set_image_path_truncating(&mut self, path: &str) {
        if copy_utf8_truncating(path, &mut self.image_path_utf8, &mut self.image_path_len) {
            self.flags |= PROCESS_FLAG_IMAGE_PATH_TRUNCATED;
        } else {
            self.flags &= !PROCESS_FLAG_IMAGE_PATH_TRUNCATED;
        }
    }

    /// Copies a UTF-8 SID string into [`Self::user_sid`], returning `false` if too long.
    pub fn set_user_sid(&mut self, sid: &str) -> bool {
        copy_utf8_field(sid, &mut self.user_sid, &mut self.sid_len)
    }

    /// Returns the token user SID string if valid.
    #[must_use]
    pub fn user_sid_str(&self) -> Option<&str> {
        read_utf8_field(&self.user_sid, self.sid_len)
    }

    /// Copies the package family name, returning `false` if it is too long.
    ///
    /// A non-empty name sets [`PROCESS_FLAG_APPCONTAINER`].
    pub fn set_package_family(&mut self, family: &str) -> bool {
        if copy_utf8_field(family, &mut self.package_family_utf8, &mut self.package_len) {
            if !family.is_empty() {
                self.flags |= PROCESS_FLAG_APPCONTAINER;
            }
            true
        } else {
            false
        }
    }

    /// Returns the package family name if valid.
    #[must_use]
    pub fn package_family_str(&self) -> Option<&str> {
        read_utf8_field(&self.package_family_utf8, self.package_len)
    }

    /// Whether the command line was truncated.
    #[must_use]
    pub const fn cmdline_truncated(&self) -> bool {
        (self.flags & PROCESS_FLAG_CMDLINE_TRUNCATED) != 0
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
        if copy_utf8_truncating(cmdline, &mut self.cmdline_utf8, &mut self.cmdline_len) {
            self.flags |= PROCESS_FLAG_CMDLINE_TRUNCATED;
        } else {
            self.flags &= !PROCESS_FLAG_CMDLINE_TRUNCATED;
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

    /// Copies the image path into [`Self::path_utf8`], clearing
    /// [`IMAGE_FLAG_PATH_TRUNCATED`] on success.
    pub fn set_path(&mut self, path: &str) -> bool {
        if copy_utf8_field(path, &mut self.path_utf8, &mut self.path_len) {
            self.flags &= !IMAGE_FLAG_PATH_TRUNCATED;
            true
        } else {
            false
        }
    }

    /// Copies the image path, truncating on a UTF-8 boundary and setting
    /// [`IMAGE_FLAG_PATH_TRUNCATED`] when it does not fit.
    pub fn set_path_truncating(&mut self, path: &str) {
        if copy_utf8_truncating(path, &mut self.path_utf8, &mut self.path_len) {
            self.flags |= IMAGE_FLAG_PATH_TRUNCATED;
        } else {
            self.flags &= !IMAGE_FLAG_PATH_TRUNCATED;
        }
    }

    /// Returns the image path if valid UTF-8.
    #[must_use]
    pub fn path_str(&self) -> Option<&str> {
        read_utf8_field(&self.path_utf8, self.path_len)
    }

    /// Whether the primary image is not the file the process was created from.
    #[must_use]
    pub const fn main_image_mismatch(&self) -> bool {
        (self.flags & IMAGE_FLAG_MAIN_IMAGE_MISMATCH) != 0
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

    /// Whether a missing verdict indicates a bypass or cache gap: section-sync
    /// enforcement was active and the image still had no verdict (#111).
    #[must_use]
    pub const fn verdict_gap(&self) -> bool {
        self.loaded_without_verdict() && (self.flags & IMAGE_FLAG_SECTION_SYNC_OFF) == 0
    }
}

/// Policy for Linux-subsystem and pico processes, which native formats cannot control (#111).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SubsystemProcessMode {
    /// Subsystem processes run; the decision still goes through the agent's rules.
    #[default]
    Allow = 0,
    /// Subsystem processes run and every start is recorded as `would_block`.
    Audit = 1,
    /// Subsystem process creation fails with `STATUS_ACCESS_DENIED`.
    Deny = 2,
}

impl SubsystemProcessMode {
    /// Decodes a raw `u32` wire value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Allow),
            1 => Some(Self::Audit),
            2 => Some(Self::Deny),
            _ => None,
        }
    }

    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Audit => "audit",
            Self::Deny => "deny",
        }
    }
}

impl fmt::Display for SubsystemProcessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SubsystemProcessMode {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(Self::Allow),
            "audit" => Ok(Self::Audit),
            "deny" => Ok(Self::Deny),
            _ => Err(ParseError(
                "subsystem process mode must be `allow`, `audit`, or `deny`",
            )),
        }
    }
}

/// Asynchronous process-exit record (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessExitMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Reserved flags (zero).
    pub flags: u32,
    /// Monotonic ring-buffer sequence number.
    pub sequence: u64,
    /// Exiting process ID.
    pub pid: u32,
    /// Process exit status (`NTSTATUS` bits).
    pub exit_status: u32,
    /// Process start key of the exiting instance.
    pub start_key: u64,
    /// Primary image file ID from the process context table (zero when unknown).
    pub image_file_id: [u8; 16],
}

impl ProcessExitMsg {
    /// Creates an exit record for one process instance.
    #[must_use]
    pub const fn new(sequence: u64, pid: u32, start_key: u64) -> Self {
        Self {
            abi_version: ABI_VERSION,
            flags: 0,
            sequence,
            pid,
            exit_status: 0,
            start_key,
            image_file_id: [0; 16],
        }
    }
}

/// Asynchronous thread-creation record for remote threads (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadCreateMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `THREAD_FLAG_*` constants.
    pub flags: u32,
    /// Monotonic ring-buffer sequence number.
    pub sequence: u64,
    /// Process that created the thread.
    pub creator_pid: u32,
    /// Thread that created the thread.
    pub creator_tid: u32,
    /// Process the new thread runs in.
    pub target_pid: u32,
    /// New thread ID.
    pub tid: u32,
    /// Creator process start key (`0` when unknown).
    pub creator_start_key: u64,
    /// Target process start key (`0` when unknown).
    pub target_start_key: u64,
    /// Thread start address in the target process.
    pub start_address: u64,
}

impl ThreadCreateMsg {
    /// Whether the start address lies in an image-backed mapping.
    #[must_use]
    pub const fn start_address_is_image_backed(&self) -> bool {
        (self.flags & THREAD_FLAG_IMAGE_BACKED) != 0
    }

    /// Whether this is an injection-origin event (remote, non-image start address).
    #[must_use]
    pub const fn is_injection_origin(&self) -> bool {
        (self.flags & THREAD_FLAG_INJECTION_ORIGIN) != 0
    }
}

/// Asynchronous, rate-limited `handle_access_stripped` record (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleAccessMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `HANDLE_FLAG_*` constants.
    pub flags: u32,
    /// Monotonic ring-buffer sequence number.
    pub sequence: u64,
    /// Process opening or duplicating the handle.
    pub caller_pid: u32,
    /// Process the handle refers to (owning process for thread objects).
    pub target_pid: u32,
    /// Rights the caller asked for.
    pub desired_access: u32,
    /// Rights the caller was granted after stripping.
    pub granted_access: u32,
    /// Rights removed (or, with [`HANDLE_FLAG_REPORT_ONLY`], that matched a report rule).
    pub stripped_access: u32,
    /// Events the rate limiter suppressed since the previous emitted record.
    pub suppressed: u32,
    /// Caller process start key (`0` when unknown).
    pub caller_start_key: u64,
    /// Target process start key (`0` when unknown).
    pub target_start_key: u64,
    /// Index of the matching rule, or `u32::MAX` for the built-in self-protection rule.
    pub rule_index: u32,
    /// Reserved alignment padding.
    pub reserved: u32,
}

/// Registry operation intercepted by the optional registry callback (#111).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegistryOperation {
    /// Create or open a subkey with write access.
    CreateKey = 0,
    /// Set a value.
    SetValue = 1,
    /// Delete a value.
    DeleteValue = 2,
    /// Delete a key.
    DeleteKey = 3,
    /// Rename a key.
    RenameKey = 4,
    /// Change a key's security descriptor.
    SetSecurity = 5,
}

impl RegistryOperation {
    /// Decodes a raw `u32` wire value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::CreateKey),
            1 => Some(Self::SetValue),
            2 => Some(Self::DeleteValue),
            3 => Some(Self::DeleteKey),
            4 => Some(Self::RenameKey),
            5 => Some(Self::SetSecurity),
            _ => None,
        }
    }
}

/// Asynchronous protected registry operation record (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryAccessMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `REGISTRY_FLAG_*` constants.
    pub flags: u32,
    /// Monotonic ring-buffer sequence number.
    pub sequence: u64,
    /// Calling process.
    pub caller_pid: u32,
    /// Raw [`RegistryOperation`] discriminant.
    pub operation: u32,
    /// Caller process start key (`0` when unknown).
    pub caller_start_key: u64,
    /// Active byte length in [`Self::key_path_utf8`].
    pub key_path_len: u16,
    /// Active byte length in [`Self::value_name_utf8`].
    pub value_name_len: u16,
    /// Raw `RegistryTarget` discriminant from `palisade-driver`.
    pub target: u32,
    /// Kernel key path (UTF-8, `\REGISTRY\MACHINE\...`).
    pub key_path_utf8: [u8; MAX_ABI_PATH_BYTES],
    /// Value name for value operations (UTF-8).
    pub value_name_utf8: [u8; MAX_ABI_VALUE_NAME_BYTES],
}

impl RegistryAccessMsg {
    /// Creates an empty record.
    #[must_use]
    pub const fn new(sequence: u64, caller_pid: u32, operation: RegistryOperation) -> Self {
        Self {
            abi_version: ABI_VERSION,
            flags: 0,
            sequence,
            caller_pid,
            operation: operation as u32,
            caller_start_key: 0,
            key_path_len: 0,
            value_name_len: 0,
            target: 0,
            key_path_utf8: [0; MAX_ABI_PATH_BYTES],
            value_name_utf8: [0; MAX_ABI_VALUE_NAME_BYTES],
        }
    }

    /// Copies the key path, truncating and updating [`REGISTRY_FLAG_PATH_TRUNCATED`].
    pub fn set_key_path_truncating(&mut self, path: &str) {
        if copy_utf8_truncating(path, &mut self.key_path_utf8, &mut self.key_path_len) {
            self.flags |= REGISTRY_FLAG_PATH_TRUNCATED;
        } else {
            self.flags &= !REGISTRY_FLAG_PATH_TRUNCATED;
        }
    }

    /// Returns the key path if valid UTF-8.
    #[must_use]
    pub fn key_path_str(&self) -> Option<&str> {
        read_utf8_field(&self.key_path_utf8, self.key_path_len)
    }

    /// Copies the value name, truncating on a UTF-8 boundary.
    pub fn set_value_name_truncating(&mut self, name: &str) {
        copy_utf8_truncating(name, &mut self.value_name_utf8, &mut self.value_name_len);
    }

    /// Returns the value name if valid UTF-8.
    #[must_use]
    pub fn value_name_str(&self) -> Option<&str> {
        read_utf8_field(&self.value_name_utf8, self.value_name_len)
    }
}

/// Status of the asynchronous ring, sent with every drain (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingStatusMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Records currently queued.
    pub queued: u32,
    /// Ring capacity in records.
    pub capacity: u32,
    /// Reserved alignment padding.
    pub reserved: u32,
    /// Records dropped because the ring was full, since the driver loaded.
    pub dropped_total: u64,
    /// Sequence number the next accepted record will carry.
    pub next_sequence: u64,
}

/// How a [`ProcessSelector`] matches a process (#111).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SelectorKind {
    /// Every process.
    Any = 0,
    /// Processes whose context carries any of the `PROCESS_TAG_*` bits in `tag_mask`.
    Tags = 1,
    /// Processes whose primary image has the given file ID.
    ImageFileId = 2,
    /// Processes whose context carries none of the bits in `tag_mask`.
    NotTags = 3,
}

impl SelectorKind {
    /// Decodes a raw `u32` wire value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Any),
            1 => Some(Self::Tags),
            2 => Some(Self::ImageFileId),
            3 => Some(Self::NotTags),
            _ => None,
        }
    }
}

/// Source or target matcher of a [`MemoryAccessRule`] (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessSelector {
    /// Raw [`SelectorKind`] discriminant.
    pub kind: u32,
    /// `PROCESS_TAG_*` bits for [`SelectorKind::Tags`] and [`SelectorKind::NotTags`].
    pub tag_mask: u32,
    /// Primary image file ID for [`SelectorKind::ImageFileId`].
    pub file_id: [u8; 16],
}

impl ProcessSelector {
    /// Matches every process.
    pub const ANY: Self = Self {
        kind: SelectorKind::Any as u32,
        tag_mask: 0,
        file_id: [0; 16],
    };

    /// Matches processes carrying any of `tags`.
    #[must_use]
    pub const fn tags(tags: u32) -> Self {
        Self {
            kind: SelectorKind::Tags as u32,
            tag_mask: tags,
            file_id: [0; 16],
        }
    }

    /// Matches processes carrying none of `tags`.
    #[must_use]
    pub const fn not_tags(tags: u32) -> Self {
        Self {
            kind: SelectorKind::NotTags as u32,
            tag_mask: tags,
            file_id: [0; 16],
        }
    }

    /// Matches processes whose primary image has `file_id`.
    #[must_use]
    pub const fn image(file_id: [u8; 16]) -> Self {
        Self {
            kind: SelectorKind::ImageFileId as u32,
            tag_mask: 0,
            file_id,
        }
    }

    /// Whether a process with `tags` and primary image `image_file_id` matches.
    ///
    /// An unknown selector kind never matches.
    #[must_use]
    pub fn matches(&self, tags: u32, image_file_id: Option<&[u8; 16]>) -> bool {
        match SelectorKind::from_raw(self.kind) {
            Some(SelectorKind::Any) => true,
            Some(SelectorKind::Tags) => tags & self.tag_mask != 0,
            Some(SelectorKind::NotTags) => tags & self.tag_mask == 0,
            Some(SelectorKind::ImageFileId) => {
                image_file_id.is_some_and(|id| *id == self.file_id && *id != [0; 16])
            }
            None => false,
        }
    }
}

/// Action of a [`MemoryAccessRule`] (#111).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MemoryAccessAction {
    /// Remove the matching rights from the handle.
    Strip = 0,
    /// Grant the handle unchanged and record the access.
    Report = 1,
}

impl MemoryAccessAction {
    /// Decodes a raw `u32` wire value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Strip),
            1 => Some(Self::Report),
            _ => None,
        }
    }
}

/// Rule object bit: the rule applies to process handles.
pub const RULE_OBJECT_PROCESS: u32 = 1 << 0;
/// Rule object bit: the rule applies to thread handles.
pub const RULE_OBJECT_THREAD: u32 = 1 << 1;

/// Generic memory access rule `{source, target, rights mask, action}` for E14 (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryAccessRule {
    /// Which callers the rule covers.
    pub source: ProcessSelector,
    /// Which processes the rule protects.
    pub target: ProcessSelector,
    /// `RULE_OBJECT_*` bits.
    pub objects: u32,
    /// Access rights the rule acts on.
    pub rights_mask: u32,
    /// Raw [`MemoryAccessAction`] discriminant.
    pub action: u32,
    /// Reserved alignment padding.
    pub reserved: u32,
}

impl MemoryAccessRule {
    /// An unused rule slot: matches nothing.
    pub const EMPTY: Self = Self {
        source: ProcessSelector::ANY,
        target: ProcessSelector::ANY,
        objects: 0,
        rights_mask: 0,
        action: MemoryAccessAction::Report as u32,
        reserved: 0,
    };
}

/// Agent-to-driver callback configuration (#111).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallbackConfigMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of `CONFIG_FLAG_*` constants.
    pub flags: u32,
    /// Raw [`SubsystemProcessMode`] discriminant.
    pub subsystem_mode: u32,
    /// Raw [`DriverFailureMode`] discriminant.
    pub failure_mode: u32,
    /// Process-create verdict timeout in milliseconds.
    pub verdict_timeout_ms: u32,
    /// Rate-limit window for `handle_access_stripped` records, in milliseconds.
    pub handle_event_window_ms: u32,
    /// Most `handle_access_stripped` records emitted per window.
    pub handle_events_per_window: u32,
    /// Number of active entries in [`Self::rules`].
    pub rule_count: u32,
    /// Generic memory access rules, evaluated in order after the built-in rule.
    pub rules: [MemoryAccessRule; MAX_MEMORY_ACCESS_RULES],
}

impl CallbackConfigMsg {
    /// Default rate-limit window for handle records (1 second).
    pub const DEFAULT_HANDLE_EVENT_WINDOW_MS: u32 = 1_000;
    /// Default most handle records per window.
    pub const DEFAULT_HANDLE_EVENTS_PER_WINDOW: u32 = 16;

    /// The defaults: subsystem processes allowed, `fail_safe`, the default
    /// verdict timeout, agent-key protection and IFEO reporting on, and no
    /// generic rules.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            abi_version: ABI_VERSION,
            flags: CONFIG_FLAG_REGISTRY_PROTECTION | CONFIG_FLAG_REPORT_IFEO,
            subsystem_mode: SubsystemProcessMode::Allow as u32,
            failure_mode: DriverFailureMode::FailSafe as u32,
            verdict_timeout_ms: DEFAULT_VERDICT_TIMEOUT_MS,
            handle_event_window_ms: Self::DEFAULT_HANDLE_EVENT_WINDOW_MS,
            handle_events_per_window: Self::DEFAULT_HANDLE_EVENTS_PER_WINDOW,
            rule_count: 0,
            rules: [MemoryAccessRule::EMPTY; MAX_MEMORY_ACCESS_RULES],
        }
    }

    /// Appends a rule, returning `false` when all slots are used.
    pub fn push_rule(&mut self, rule: MemoryAccessRule) -> bool {
        let Ok(index) = usize::try_from(self.rule_count) else {
            return false;
        };
        match self.rules.get_mut(index) {
            Some(slot) => {
                *slot = rule;
                self.rule_count += 1;
                true
            }
            None => false,
        }
    }

    /// The active rules.
    #[must_use]
    pub fn active_rules(&self) -> &[MemoryAccessRule] {
        let count = usize::try_from(self.rule_count)
            .unwrap_or(MAX_MEMORY_ACCESS_RULES)
            .min(MAX_MEMORY_ACCESS_RULES);
        self.rules.get(..count).unwrap_or(&[])
    }

    /// Decodes [`Self::subsystem_mode`], defaulting an unknown value to `deny`.
    #[must_use]
    pub const fn subsystem(&self) -> SubsystemProcessMode {
        match SubsystemProcessMode::from_raw(self.subsystem_mode) {
            Some(mode) => mode,
            None => SubsystemProcessMode::Deny,
        }
    }

    /// Decodes [`Self::failure_mode`], defaulting an unknown value to `fail_secure`.
    #[must_use]
    pub const fn failure(&self) -> DriverFailureMode {
        match self.failure_mode {
            0 => DriverFailureMode::FailSafe,
            _ => DriverFailureMode::FailSecure,
        }
    }
}

impl Default for CallbackConfigMsg {
    fn default() -> Self {
        Self::new()
    }
}

/// Agent-to-driver change to a live process's protection tags (#111, E18).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectProcessMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// Process ID.
    pub pid: u32,
    /// Process start key; the change applies only to this instance.
    pub start_key: u64,
    /// `PROCESS_TAG_*` bits to set.
    pub add_tags: u32,
    /// `PROCESS_TAG_*` bits to clear.
    pub remove_tags: u32,
}

/// Agent-to-driver break-glass maintenance window (E09).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakGlassMsg {
    /// Packed [`ABI_VERSION`].
    pub abi_version: u32,
    /// `1` opens the window, `0` closes it.
    pub active: u32,
    /// Window length in milliseconds from receipt (capped by the driver).
    pub duration_ms: u32,
    /// Reserved alignment padding.
    pub reserved: u32,
    /// Agent-side break-glass grant identifier, echoed in records.
    pub grant_id: u64,
}

/// Copies as much of `value` as fits, on a UTF-8 boundary. Returns `true` when truncated.
fn copy_utf8_truncating<const N: usize>(
    value: &str,
    dest: &mut [u8; N],
    len_out: &mut u16,
) -> bool {
    let limit = N.min(usize::from(u16::MAX));
    let mut end = value.len().min(limit);
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    dest.fill(0);
    let bytes = value.as_bytes();
    if let (Some(d), Some(src)) = (dest.get_mut(..end), bytes.get(..end)) {
        d.copy_from_slice(src);
        *len_out = u16::try_from(end).unwrap_or(0);
    } else {
        *len_out = 0;
    }
    end < value.len()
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
    fn abi_1_1_appends_process_fields_after_the_1_0_prefix() {
        assert_eq!(
            core::mem::offset_of!(ProcessCreateMsg, parent_start_key),
            PROCESS_CREATE_V1_0_PAYLOAD_LEN
        );
        assert_eq!(core::mem::size_of::<ProcessCreateMsg>(), 1368);
        assert_eq!(core::mem::size_of::<ProcessExitMsg>(), 48);
        assert_eq!(core::mem::size_of::<ThreadCreateMsg>(), 56);
        assert_eq!(core::mem::size_of::<HandleAccessMsg>(), 64);
        assert_eq!(core::mem::size_of::<MemoryAccessRule>(), 64);
        assert_eq!(
            check_abi_compatibility(ABI_VERSION, pack_abi_version(1, 0)),
            AbiCompatibility::Compatible
        );
        for raw in 1..=13 {
            assert_eq!(MessageKind::from_raw(raw).map(|k| k as u32), Some(raw));
        }
        assert_eq!(MessageKind::from_raw(14), None);
    }

    #[test]
    fn process_create_token_and_truncation_fields() {
        let mut msg = ProcessCreateMsg::new(1, 10, 4, 4);
        assert_eq!(msg.flags & PROCESS_FLAG_REPARENTED, 0);
        assert!(msg.set_user_sid("S-1-5-18"));
        assert_eq!(msg.user_sid_str(), Some("S-1-5-18"));
        assert!(msg.set_package_family("Example.App_8wekyb3d8bbwe"));
        assert_ne!(msg.flags & PROCESS_FLAG_APPCONTAINER, 0);
        assert_eq!(msg.package_family_str(), Some("Example.App_8wekyb3d8bbwe"));
        // Multi-byte text truncates on a character boundary.
        let long = "é".repeat(MAX_ABI_PATH_BYTES);
        msg.set_image_path_truncating(&long);
        assert_ne!(msg.flags & PROCESS_FLAG_IMAGE_PATH_TRUNCATED, 0);
        assert_eq!(msg.image_path_str().map(str::len), Some(MAX_ABI_PATH_BYTES));
        msg.set_image_path_truncating(r"C:\a.exe");
        assert_eq!(msg.flags & PROCESS_FLAG_IMAGE_PATH_TRUNCATED, 0);
        // Non-truncating set_image_path also clears a stale truncation flag on success.
        msg.set_image_path_truncating(&long);
        assert_ne!(msg.flags & PROCESS_FLAG_IMAGE_PATH_TRUNCATED, 0);
        assert!(msg.set_image_path(r"C:\b.exe"));
        assert_eq!(msg.flags & PROCESS_FLAG_IMAGE_PATH_TRUNCATED, 0);
        assert_eq!(msg.image_path_str(), Some(r"C:\b.exe"));

        let mut img = ImageLoadMsg::new(2, 10, 0x1000, 0x2000);
        img.set_path_truncating(&long);
        assert_ne!(img.flags & IMAGE_FLAG_PATH_TRUNCATED, 0);
        assert!(img.set_path(r"C:\c.dll"));
        assert_eq!(img.flags & IMAGE_FLAG_PATH_TRUNCATED, 0);
        assert_eq!(img.path_str(), Some(r"C:\c.dll"));
        msg.set_cmdline_truncating(&"é".repeat(MAX_ABI_CMDLINE_BYTES));
        assert!(msg.cmdline_truncated());
        msg.set_cmdline_truncating("cmd.exe /c dir");
        assert!(!msg.cmdline_truncated());
        assert_eq!(msg.cmdline_str(), Some("cmd.exe /c dir"));
    }

    #[test]
    fn selectors_and_config_rules() {
        let file = [7; 16];
        assert!(ProcessSelector::ANY.matches(0, None));
        assert!(ProcessSelector::tags(PROCESS_TAG_PROTECTED).matches(PROCESS_TAG_PROTECTED, None));
        assert!(!ProcessSelector::tags(PROCESS_TAG_PROTECTED).matches(PROCESS_TAG_TRUSTED, None));
        assert!(ProcessSelector::not_tags(PROCESS_TAG_TRUSTED).matches(0, None));
        assert!(ProcessSelector::image(file).matches(0, Some(&file)));
        assert!(!ProcessSelector::image(file).matches(0, None));
        assert!(!ProcessSelector::image([0; 16]).matches(0, Some(&[0; 16])));
        let bogus = ProcessSelector {
            kind: 99,
            tag_mask: u32::MAX,
            file_id: [0; 16],
        };
        assert!(!bogus.matches(u32::MAX, None));

        let mut cfg = CallbackConfigMsg::new();
        assert_eq!(cfg.subsystem(), SubsystemProcessMode::Allow);
        cfg.subsystem_mode = 77;
        assert_eq!(cfg.subsystem(), SubsystemProcessMode::Deny);
        cfg.failure_mode = 9;
        assert_eq!(cfg.failure(), DriverFailureMode::FailSecure);
        for _ in 0..MAX_MEMORY_ACCESS_RULES {
            assert!(cfg.push_rule(MemoryAccessRule::EMPTY));
        }
        assert!(!cfg.push_rule(MemoryAccessRule::EMPTY));
        assert_eq!(cfg.active_rules().len(), MAX_MEMORY_ACCESS_RULES);
        cfg.rule_count = u32::MAX;
        assert_eq!(cfg.active_rules().len(), MAX_MEMORY_ACCESS_RULES);
        assert_eq!("deny".parse(), Ok(SubsystemProcessMode::Deny));
        assert!("block".parse::<SubsystemProcessMode>().is_err());
    }

    #[test]
    fn registry_record_fields() {
        let mut rec = RegistryAccessMsg::new(3, 500, RegistryOperation::SetValue);
        rec.set_key_path_truncating(r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent");
        rec.set_value_name_truncating("Mode");
        assert_eq!(
            rec.key_path_str(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent")
        );
        assert_eq!(rec.value_name_str(), Some("Mode"));
        assert_eq!(
            RegistryOperation::from_raw(rec.operation),
            Some(RegistryOperation::SetValue)
        );
        rec.set_key_path_truncating(&"k".repeat(MAX_ABI_PATH_BYTES + 1));
        assert_ne!(rec.flags & REGISTRY_FLAG_PATH_TRUNCATED, 0);
        rec.set_key_path_truncating(r"\REGISTRY\MACHINE\SOFTWARE\Palisade");
        assert_eq!(rec.flags & REGISTRY_FLAG_PATH_TRUNCATED, 0);
        assert_eq!(
            rec.key_path_str(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE\Palisade")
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
