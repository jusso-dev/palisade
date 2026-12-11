//! Crash triage, pool tag registry, `KeRegisterBugCheckReasonCallback`
//! secondary data codec, WPP/TraceLogging diagnostic levels, and the
//! boot-read WinRE `Disabled` safe kill switch (#112).

#![forbid(unsafe_code)]

use core::fmt;

use crate::release::DriverVersion;

/// 4-byte Windows kernel pool allocation tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolTag(pub [u8; 4]);

impl PoolTag {
    /// Creates a pool tag from 4 ASCII bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }

    /// Little-endian `ULONG` representation passed to `ExAllocatePool2`.
    #[must_use]
    pub const fn as_u32_le(self) -> u32 {
        u32::from_le_bytes(self.0)
    }

    /// Human-readable ASCII representation (`"PlsD"`, `"PlsC"`, etc.).
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("????")
    }

    /// Returns `true` if all four bytes are printable ASCII (`0x21..=0x7E`).
    #[must_use]
    pub const fn is_printable_ascii(self) -> bool {
        let [a, b, c, d] = self.0;
        is_printable(a) && is_printable(b) && is_printable(c) && is_printable(d)
    }
}

const fn is_printable(b: u8) -> bool {
    b >= 0x21 && b <= 0x7E
}

/// Primary driver allocation pool tag (`PlsD`).
pub const POOL_TAG_DRIVER: PoolTag = PoolTag(*b"PlsD");
/// Process/stream context & identity cache pool tag (`PlsC`).
pub const POOL_TAG_CONTEXT: PoolTag = PoolTag(*b"PlsC");
/// Asynchronous event ring & telemetry record pool tag (`PlsR`).
pub const POOL_TAG_RING: PoolTag = PoolTag(*b"PlsR");
/// Optional ELAM boot observation pool tag (`PlsE`).
pub const POOL_TAG_ELAM: PoolTag = PoolTag(*b"PlsE");
/// Bugcheck secondary-data buffer pool tag (`PlsB`).
pub const POOL_TAG_BUGCHECK: PoolTag = PoolTag(*b"PlsB");

/// One documented entry in the Palisade driver pool tag registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolTagEntry {
    /// 4-byte pool tag.
    pub tag: PoolTag,
    /// Driver subsystem that owns allocations under this tag.
    pub subsystem: &'static str,
    /// Purpose of allocations tagged with this identifier.
    pub description: &'static str,
}

/// Complete documented registry of Palisade kernel pool tags (#112).
pub const POOL_TAG_REGISTRY: &[PoolTagEntry] = &[
    PoolTagEntry {
        tag: POOL_TAG_DRIVER,
        subsystem: "driver-core",
        description: "Minifilter registration state, communication port, and callback engine",
    },
    PoolTagEntry {
        tag: POOL_TAG_CONTEXT,
        subsystem: "context-table",
        description: "Per-process context table, stream contexts, and verdict cache entries",
    },
    PoolTagEntry {
        tag: POOL_TAG_RING,
        subsystem: "event-ring",
        description: "Lossy asynchronous notification ring and telemetry batch buffers",
    },
    PoolTagEntry {
        tag: POOL_TAG_ELAM,
        subsystem: "elam",
        description: "Report-only early-launch boot-driver observation records",
    },
    PoolTagEntry {
        tag: POOL_TAG_BUGCHECK,
        subsystem: "crash-triage",
        description: "Non-paged secondary crash dump buffer for KeRegisterBugCheckReasonCallback",
    },
];

/// Looks up a pool tag in [`POOL_TAG_REGISTRY`].
#[must_use]
pub fn lookup_pool_tag(tag: PoolTag) -> Option<&'static PoolTagEntry> {
    POOL_TAG_REGISTRY.iter().find(|entry| entry.tag == tag)
}

/// Fixed byte length of a serialized [`BugCheckSecondaryData`] blob.
pub const BUGCHECK_SECONDARY_DATA_LEN: usize = 64;

/// 4-byte magic prefix for Palisade bugcheck secondary data (`"PLSB"`).
pub const BUGCHECK_MAGIC: [u8; 4] = *b"PLSB";

/// Current binary format version of [`BugCheckSecondaryData`].
pub const BUGCHECK_FORMAT_VERSION: u16 = 1;

/// Deterministic GUID registered with `KeRegisterBugCheckReasonCallback`
/// (`{9E4B2F10-7C8A-4B5D-A321-6E8F04D1C2B9}`) so `!analyze` and `.enumtag`
/// can locate Palisade's secondary data block in a crash dump.
pub const BUGCHECK_SECONDARY_DATA_GUID: [u8; 16] = [
    0x10, 0x2F, 0x4B, 0x9E, 0x8A, 0x7C, 0x5D, 0x4B, 0xA3, 0x21, 0x6E, 0x8F, 0x04, 0xD1, 0xC2, 0xB9,
];

/// Operating flag: driver is in ABI fail-safe pass-through mode.
pub const BUGCHECK_FLAG_PASS_THROUGH: u16 = 1 << 0;
/// Operating flag: optional ELAM component is active.
pub const BUGCHECK_FLAG_ELAM_ACTIVE: u16 = 1 << 1;
/// Operating flag: driver booted in Safe Mode (`Start=0`).
pub const BUGCHECK_FLAG_SAFE_MODE_BOOT: u16 = 1 << 2;
/// Operating flag: a staged `.sys` upgrade is awaiting reboot.
pub const BUGCHECK_FLAG_UPGRADE_PENDING: u16 = 1 << 3;

/// Secondary crash-dump data registered with `KeRegisterBugCheckReasonCallback`
/// (`KbCallbackSecondaryDumpData`, #112).
///
/// Captures the minimum triage context needed in `!analyze` without exposing
/// user data or secrets: driver version, ABI version, active policy
/// generation, in-flight request count, live process context count, and
/// ring dropped-event total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BugCheckSecondaryData {
    /// Binary schema version (currently [`BUGCHECK_FORMAT_VERSION`]).
    pub format_version: u16,
    /// Bitmask of `BUGCHECK_FLAG_*` state indicators.
    pub flags: u16,
    /// Running driver version (`major.minor.patch.build`).
    pub driver_version: DriverVersion,
    /// Packed driver ABI version.
    pub abi_version: u32,
    /// Active policy generation at the time of the bugcheck.
    pub policy_generation: u64,
    /// Number of verdict requests in flight when the bugcheck occurred.
    pub in_flight_requests: u32,
    /// Number of tracked process contexts in the kernel table.
    pub active_process_contexts: u32,
    /// Cumulative asynchronous events dropped by the ring buffer.
    pub ring_dropped_events: u64,
    /// Secondary dump tag GUID identifying the Palisade block in `!analyze`.
    pub tag_guid: [u8; 16],
}

/// Errors returned when parsing a [`BugCheckSecondaryData`] payload from a crash dump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BugCheckParseError {
    /// Input slice did not match [`BUGCHECK_SECONDARY_DATA_LEN`].
    InvalidLength {
        /// Observed length in bytes.
        actual: usize,
    },
    /// Magic prefix did not equal [`BUGCHECK_MAGIC`].
    BadMagic,
    /// Format version is not supported by this decoder.
    UnsupportedVersion {
        /// Version found in the dump header.
        version: u16,
    },
    /// CRC-32 integrity check failed (corrupt or truncated crash dump block).
    ChecksumMismatch {
        /// Checksum computed over bytes `0..60`.
        expected: u32,
        /// Checksum stored in bytes `60..64`.
        actual: u32,
    },
}

impl BugCheckSecondaryData {
    /// Creates a new secondary data record tagged with the current format version
    /// and [`BUGCHECK_SECONDARY_DATA_GUID`].
    #[must_use]
    pub const fn new(
        driver_version: DriverVersion,
        abi_version: u32,
        policy_generation: u64,
        in_flight_requests: u32,
    ) -> Self {
        Self {
            format_version: BUGCHECK_FORMAT_VERSION,
            flags: 0,
            driver_version,
            abi_version,
            policy_generation,
            in_flight_requests,
            active_process_contexts: 0,
            ring_dropped_events: 0,
            tag_guid: BUGCHECK_SECONDARY_DATA_GUID,
        }
    }

    /// Deterministically serializes this structure into a 64-byte little-endian
    /// binary payload with a trailing IEEE CRC-32 checksum.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BUGCHECK_SECONDARY_DATA_LEN] {
        let mut out = [0u8; BUGCHECK_SECONDARY_DATA_LEN];
        out[0..4].copy_from_slice(&BUGCHECK_MAGIC);
        out[4..6].copy_from_slice(&self.format_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.driver_version.to_le_bytes());
        out[16..20].copy_from_slice(&self.abi_version.to_le_bytes());
        out[20..28].copy_from_slice(&self.policy_generation.to_le_bytes());
        out[28..32].copy_from_slice(&self.in_flight_requests.to_le_bytes());
        out[32..36].copy_from_slice(&self.active_process_contexts.to_le_bytes());
        out[36..44].copy_from_slice(&self.ring_dropped_events.to_le_bytes());
        out[44..60].copy_from_slice(&self.tag_guid);
        let crc = crc32_ieee(&out[0..60]);
        out[60..64].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Parses and validates a 64-byte [`BugCheckSecondaryData`] blob extracted
    /// from a crash dump.
    ///
    /// # Errors
    ///
    /// Returns [`BugCheckParseError`] if the length, magic, version, or CRC-32
    /// checksum is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BugCheckParseError> {
        if bytes.len() != BUGCHECK_SECONDARY_DATA_LEN {
            return Err(BugCheckParseError::InvalidLength {
                actual: bytes.len(),
            });
        }
        if bytes[0..4] != BUGCHECK_MAGIC {
            return Err(BugCheckParseError::BadMagic);
        }
        let format_version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if format_version != BUGCHECK_FORMAT_VERSION {
            return Err(BugCheckParseError::UnsupportedVersion {
                version: format_version,
            });
        }
        let expected_crc = crc32_ieee(&bytes[0..60]);
        let actual_crc = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        if expected_crc != actual_crc {
            return Err(BugCheckParseError::ChecksumMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let mut ver_bytes = [0u8; 8];
        ver_bytes.copy_from_slice(&bytes[8..16]);
        let driver_version = DriverVersion::from_le_bytes(ver_bytes);
        let abi_version = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let policy_generation = u64::from_le_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
        ]);
        let in_flight_requests = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let active_process_contexts =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let ring_dropped_events = u64::from_le_bytes([
            bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43],
        ]);
        let mut tag_guid = [0u8; 16];
        tag_guid.copy_from_slice(&bytes[44..60]);

        Ok(Self {
            format_version,
            flags,
            driver_version,
            abi_version,
            policy_generation,
            in_flight_requests,
            active_process_contexts,
            ring_dropped_events,
            tag_guid,
        })
    }

    /// Formats a human-readable `!analyze` triage summary into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`fmt::Error`] if writing fails.
    pub fn format_analyze_summary(&self, out: &mut impl fmt::Write) -> fmt::Result {
        let (abi_major, abi_minor) = palisade_core::driver_abi::split_abi_version(self.abi_version);
        writeln!(out, "Palisade Driver BugCheck Secondary Data")?;
        writeln!(out, "  DriverVersion    : {}", self.driver_version)?;
        writeln!(out, "  AbiVersion       : {abi_major}.{abi_minor}")?;
        writeln!(out, "  PolicyGeneration : {}", self.policy_generation)?;
        writeln!(out, "  InFlightRequests : {}", self.in_flight_requests)?;
        writeln!(out, "  ProcessContexts  : {}", self.active_process_contexts)?;
        writeln!(out, "  RingDropped      : {}", self.ring_dropped_events)?;
        writeln!(out, "  OperatingFlags   : 0x{:04X}", self.flags)?;
        Ok(())
    }
}

/// WPP / TraceLogging provider GUID for `palisade-driver` diagnostics
/// (`{4F7A1C32-2D19-48E6-B5A0-81C3E9D4A671}`).
pub const TRACE_PROVIDER_GUID: &str = "{4F7A1C32-2D19-48E6-B5A0-81C3E9D4A671}";

/// WPP / TraceLogging keyword: driver load, unload, and kill-switch events.
pub const TRACE_KEYWORD_LIFECYCLE: u64 = 1 << 0;
/// WPP / TraceLogging keyword: section-sync and process verdict path.
pub const TRACE_KEYWORD_VERDICT: u64 = 1 << 1;
/// WPP / TraceLogging keyword: process/image/thread/handle/registry callbacks.
pub const TRACE_KEYWORD_CALLBACK: u64 = 1 << 2;
/// WPP / TraceLogging keyword: ABI handshake and pass-through transitions.
pub const TRACE_KEYWORD_ABI: u64 = 1 << 3;
/// WPP / TraceLogging keyword: tamper resistance and break-glass events.
pub const TRACE_KEYWORD_TAMPER: u64 = 1 << 4;
/// WPP / TraceLogging keyword: staged upgrade and uninstall events.
pub const TRACE_KEYWORD_UPGRADE: u64 = 1 << 5;
/// Bitmask enabling every driver diagnostic keyword.
pub const TRACE_KEYWORD_ALL: u64 = TRACE_KEYWORD_LIFECYCLE
    | TRACE_KEYWORD_VERDICT
    | TRACE_KEYWORD_CALLBACK
    | TRACE_KEYWORD_ABI
    | TRACE_KEYWORD_TAMPER
    | TRACE_KEYWORD_UPGRADE;

/// WPP / TraceLogging severity level controlled by the agent (E04 log levels).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticLevel {
    /// Tracing disabled.
    Off = 0,
    /// Critical / error conditions only.
    Error = 1,
    /// Warnings and errors.
    #[default]
    Warn = 2,
    /// Operational info, warnings, and errors.
    Info = 3,
    /// Verbose debugging diagnostics.
    Debug = 4,
    /// High-volume per-request trace events.
    Trace = 5,
}

impl DiagnosticLevel {
    /// Decodes a numeric level (`0..=5`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Off),
            1 => Some(Self::Error),
            2 => Some(Self::Warn),
            3 => Some(Self::Info),
            4 => Some(Self::Debug),
            5 => Some(Self::Trace),
            _ => None,
        }
    }
}

/// Live WPP/TraceLogging diagnostic level and keyword controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceController {
    level: DiagnosticLevel,
    keywords: u64,
    enabled_by_agent: bool,
}

impl Default for TraceController {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceController {
    /// Creates a controller with default `Warn` level and all keywords armed
    /// (inactive until enabled by the agent or an ETW session).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            level: DiagnosticLevel::Warn,
            keywords: TRACE_KEYWORD_ALL,
            enabled_by_agent: false,
        }
    }

    /// Updates the diagnostic level and keyword mask from an agent control message.
    pub fn configure(&mut self, level: DiagnosticLevel, keywords: u64) {
        self.level = level;
        self.keywords = keywords & TRACE_KEYWORD_ALL;
        self.enabled_by_agent = level != DiagnosticLevel::Off && self.keywords != 0;
    }

    /// Current diagnostic level.
    #[must_use]
    pub const fn level(&self) -> DiagnosticLevel {
        self.level
    }

    /// Active keyword bitmask.
    #[must_use]
    pub const fn keywords(&self) -> u64 {
        self.keywords
    }

    /// Returns `true` when an event at `level` with `keyword` should be emitted.
    #[must_use]
    pub const fn should_emit(&self, level: DiagnosticLevel, keyword: u64) -> bool {
        if !self.enabled_by_agent || matches!(level, DiagnosticLevel::Off) {
            return false;
        }
        (level as u8) <= (self.level as u8) && (self.keywords & keyword) != 0
    }
}

/// Kernel registry path holding the boot-read safe kill switch (protected by E18).
pub const KILL_SWITCH_KEY_PATH: &str =
    r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\PalisadeDriver\Parameters";

/// Registry `REG_DWORD` value name read at `DriverEntry` for WinRE recovery.
pub const KILL_SWITCH_VALUE_NAME: &str = "Disabled";

/// Decision made at boot after reading the `Disabled` registry value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootKillSwitchAction {
    /// `Disabled` was absent or `0`: proceed with normal minifilter and callback load.
    LoadNormal,
    /// `Disabled` was non-zero: abort `DriverEntry` cleanly so WinRE recovery succeeds.
    AbortLoadKillSwitchActive {
        /// Non-zero `REG_DWORD` value read from the registry at boot.
        raw_value: u32,
    },
}

/// Boot-latched safe kill switch read once during `DriverEntry` (#112).
///
/// The underlying registry key is protected at runtime by E18 tamper
/// protection, and an administrator in WinRE can set `Disabled = 1` offline
/// to bypass driver startup on the next boot. Latching the decision once at
/// boot ensures runtime writes cannot silently disable an already-loaded
/// driver without a reboot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootKillSwitch {
    latched: Option<BootKillSwitchAction>,
}

impl BootKillSwitch {
    /// Creates an unevaluated kill switch for `DriverEntry`.
    #[must_use]
    pub const fn new() -> Self {
        Self { latched: None }
    }

    /// Evaluates the `Disabled` registry `REG_DWORD` read at boot and latches
    /// the outcome for the lifetime of this boot session.
    ///
    /// Subsequent calls return the originally latched decision regardless of
    /// any new `registry_value` passed in.
    pub fn evaluate_at_boot(&mut self, registry_value: Option<u32>) -> BootKillSwitchAction {
        if let Some(existing) = self.latched {
            return existing;
        }
        let action = match registry_value {
            None | Some(0) => BootKillSwitchAction::LoadNormal,
            Some(raw_value) => BootKillSwitchAction::AbortLoadKillSwitchActive { raw_value },
        };
        self.latched = Some(action);
        action
    }

    /// Returns the latched boot action, or `None` if `evaluate_at_boot` has not run yet.
    #[must_use]
    pub const fn latched_action(&self) -> Option<BootKillSwitchAction> {
        self.latched
    }
}

/// Standard IEEE 802.3 CRC-32 (reflected polynomial `0xEDB8_8320`) in pure `core`.
#[must_use]
const fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    !crc
}
