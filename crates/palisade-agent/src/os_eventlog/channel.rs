//! Channel definitions, SDDL ACL descriptors, E17 retention evidence, and TraceLogging descriptor (#200).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::{CHANNEL_ADMIN, CHANNEL_DEBUG, CHANNEL_OPERATIONAL, ChannelKind};

/// Default maximum size per Palisade Event Log channel: 100 MiB.
pub const DEFAULT_MAX_CHANNEL_SIZE_BYTES: u64 = 100 * 1024 * 1024;

/// Deterministic NT SERVICE SID for the Palisade Agent service (`NT SERVICE\PalisadeAgent`).
pub const AGENT_SERVICE_SID: &str =
    "S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420";

/// Default SDDL channel ACL restricting write/clear (`0x7`) to the Palisade Agent
/// service SID while granting read-only (`0x1`) to Built-in Administrators (`BA`)
/// and Event Log Readers (`S-1-5-32-573`).
pub const DEFAULT_CHANNEL_ACL_SDDL: &str = "O:BAG:SYD:(A;;0x7;;;S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420)(A;;0x1;;;BA)(A;;0x1;;;S-1-5-32-573)";

/// Schema identifier for the E17 OS Event Log retention-evidence snapshot.
pub const E17_RETENTION_SCHEMA_ID: &str = "palisade.e17.os_eventlog_retention.v1";

/// Diagnostic TraceLogging ETW provider name for low-level agent troubleshooting.
pub const TRACELOGGING_PROVIDER_NAME: &str = "Palisade-Agent-Trace";

/// Static provider GUID for the `Palisade-Agent-Trace` diagnostic TraceLogging provider.
pub const TRACELOGGING_PROVIDER_GUID: &str = "{9C2F1B30-7A4D-4E81-A612-5D4F8E2B0902}";

/// Log wrap / retention behaviour when a channel reaches [`ChannelDefinition::max_size_bytes`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelRetentionMode {
    /// Overwrite oldest events as needed (circular buffer; Windows `<retention>false</retention>`).
    #[default]
    OverwriteAsNeeded,
    /// Archive the full log file when full and start a new log (requires `auto_backup = true`).
    ArchiveWhenFull,
    /// Retain all events without overwriting (Windows `<retention>true</retention>`, `<autoBackup>false</autoBackup>`).
    DoNotOverwrite,
}

impl ChannelRetentionMode {
    /// Value written to `<retention>` in a Windows instrumentation manifest.
    #[must_use]
    pub const fn manifest_retention_flag(self) -> bool {
        matches!(self, Self::ArchiveWhenFull | Self::DoNotOverwrite)
    }
}

/// Caller identity evaluated against a [`ChannelAclDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerIdentity {
    /// The Palisade Agent service account (`AGENT_SERVICE_SID`).
    AgentService,
    /// Local SYSTEM (`SY`).
    System,
    /// Member of Built-in Administrators (`BA`).
    Administrator,
    /// Member of Event Log Readers (`S-1-5-32-573`).
    EventLogReader,
    /// Unprivileged standard user.
    StandardUser,
}

/// Event log operation checked against [`ChannelAclDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChannelOperation {
    /// Reading/querying records (`0x1`).
    Read,
    /// Writing/publishing records (`0x2`).
    Write,
    /// Clearing the channel (`0x4`).
    Clear,
}

/// Structured Windows Event Log channel ACL descriptor backed by an SDDL string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAclDescriptor {
    /// SDDL string applied to the channel (`access="..."` in the manifest).
    pub sddl: String,
    /// Service SID allowed to write and manage the channel.
    pub writer_service_sid: String,
    /// Whether Built-in Administrators (`BA`) have read access (`0x1`).
    pub allow_administrators_read: bool,
    /// Whether Event Log Readers (`S-1-5-32-573`) have read access (`0x1`).
    pub allow_event_log_readers_read: bool,
}

impl Default for ChannelAclDescriptor {
    fn default() -> Self {
        Self::hardened_default()
    }
}

impl ChannelAclDescriptor {
    /// Constructs the hardened default ACL restricting write/clear to the agent
    /// service SID and granting read-only access to Administrators and Event Log Readers.
    #[must_use]
    pub fn hardened_default() -> Self {
        Self::for_service_sid(AGENT_SERVICE_SID)
    }

    /// Constructs a hardened ACL for a specific agent service SID.
    #[must_use]
    pub fn for_service_sid(service_sid: impl Into<String>) -> Self {
        let sid = service_sid.into();
        let sddl = format!("O:BAG:SYD:(A;;0x7;;;{sid})(A;;0x1;;;BA)(A;;0x1;;;S-1-5-32-573)");
        Self {
            sddl,
            writer_service_sid: sid,
            allow_administrators_read: true,
            allow_event_log_readers_read: true,
        }
    }

    /// Evaluates whether `caller` is permitted to perform `operation` on the channel.
    #[must_use]
    pub fn is_allowed(&self, caller: CallerIdentity, operation: ChannelOperation) -> bool {
        match operation {
            ChannelOperation::Write | ChannelOperation::Clear => {
                matches!(caller, CallerIdentity::AgentService)
            }
            ChannelOperation::Read => match caller {
                CallerIdentity::AgentService | CallerIdentity::System => true,
                CallerIdentity::Administrator => self.allow_administrators_read,
                CallerIdentity::EventLogReader => self.allow_event_log_readers_read,
                CallerIdentity::StandardUser => false,
            },
        }
    }

    /// Verifies that the SDDL enforces hardened least-privilege rules:
    /// - Grants `0x7` (or `0x2`) to `writer_service_sid`
    /// - Does NOT grant write (`0x2`), clear (`0x4`), or full (`0x7`) to `WD` (Everyone),
    ///   `AU` (Authenticated Users), `BU` (Users), `BA` (Administrators), or `S-1-5-32-573`.
    #[must_use]
    pub fn is_compliant(&self) -> bool {
        let has_service_write = self
            .sddl
            .contains(&format!("(A;;0x7;;;{})", self.writer_service_sid))
            || self
                .sddl
                .contains(&format!("(A;;0x2;;;{})", self.writer_service_sid));
        let has_ba_read = self.sddl.contains("(A;;0x1;;;BA)");
        let has_readers_read = self.sddl.contains("(A;;0x1;;;S-1-5-32-573)");
        let grants_broad_write = self.sddl.contains(";;;WD)")
            || self.sddl.contains(";;;AU)")
            || self.sddl.contains(";;;BU)")
            || self.sddl.contains("(A;;0x7;;;BA)")
            || self.sddl.contains("(A;;0x2;;;BA)")
            || self.sddl.contains("(A;;0x4;;;BA)")
            || self.sddl.contains("(A;;0x7;;;S-1-5-32-573)")
            || self.sddl.contains("(A;;0x2;;;S-1-5-32-573)");
        has_service_write && has_ba_read && has_readers_read && !grants_broad_write
    }
}

/// Configuration for one registered Palisade OS Event Log channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDefinition {
    /// Full channel name (`Palisade/Operational`, `Palisade/Admin`, `Palisade/Debug`).
    pub name: String,
    /// Channel class.
    pub kind: ChannelKind,
    /// Whether the channel is enabled.
    pub enabled: bool,
    /// Maximum log file size in bytes (default: 100 MiB).
    pub max_size_bytes: u64,
    /// Retention mode when the log file reaches `max_size_bytes`.
    pub retention: ChannelRetentionMode,
    /// Optional auto-backup of full `.evtx` files on rollover.
    pub auto_backup: bool,
    /// Hardened SDDL ACL descriptor.
    pub acl: ChannelAclDescriptor,
}

/// Returns the default set of three Palisade channels (`Operational`, `Admin`, `Debug`).
///
/// - `Palisade/Operational`: enabled, 100 MiB, `OverwriteAsNeeded`, `auto_backup = false`
/// - `Palisade/Admin`: enabled, 100 MiB, `OverwriteAsNeeded`, `auto_backup = false`
/// - `Palisade/Debug`: analytic, **disabled by default**, 100 MiB, `OverwriteAsNeeded`
#[must_use]
pub fn default_channels() -> Vec<ChannelDefinition> {
    vec![
        ChannelDefinition {
            name: CHANNEL_OPERATIONAL.to_owned(),
            kind: ChannelKind::Operational,
            enabled: true,
            max_size_bytes: DEFAULT_MAX_CHANNEL_SIZE_BYTES,
            retention: ChannelRetentionMode::OverwriteAsNeeded,
            auto_backup: false,
            acl: ChannelAclDescriptor::hardened_default(),
        },
        ChannelDefinition {
            name: CHANNEL_ADMIN.to_owned(),
            kind: ChannelKind::Admin,
            enabled: true,
            max_size_bytes: DEFAULT_MAX_CHANNEL_SIZE_BYTES,
            retention: ChannelRetentionMode::OverwriteAsNeeded,
            auto_backup: false,
            acl: ChannelAclDescriptor::hardened_default(),
        },
        ChannelDefinition {
            name: CHANNEL_DEBUG.to_owned(),
            kind: ChannelKind::Debug,
            enabled: false,
            max_size_bytes: DEFAULT_MAX_CHANNEL_SIZE_BYTES,
            retention: ChannelRetentionMode::OverwriteAsNeeded,
            auto_backup: false,
            acl: ChannelAclDescriptor::hardened_default(),
        },
    ]
}

/// Per-channel evidence entry inside an E17 retention-evidence snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRetentionEvidence {
    /// Channel name.
    pub channel: String,
    /// Channel class.
    pub kind: ChannelKind,
    /// Whether the channel is enabled.
    pub enabled: bool,
    /// Configured maximum size in bytes.
    pub max_size_bytes: u64,
    /// Current occupied size in bytes.
    pub current_size_bytes: u64,
    /// Number of retained records currently stored.
    pub record_count: u64,
    /// Timestamp of the oldest retained record, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_record_utc: Option<String>,
    /// Timestamp of the newest retained record, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_record_utc: Option<String>,
    /// Retention mode.
    pub retention: ChannelRetentionMode,
    /// Whether auto-backup rollover is enabled.
    pub auto_backup: bool,
    /// Number of archived rollovers created when `auto_backup` is enabled.
    pub archived_rollovers: u64,
    /// Effective SDDL string on the channel.
    pub acl_sddl: String,
    /// Whether the channel ACL satisfies least-privilege compliance rules.
    pub acl_compliant: bool,
    /// Whether `max_size_bytes` meets or exceeds the required minimum retention size.
    pub meets_min_size: bool,
}

/// E17 logging & retention assessor evidence snapshot for local OS Event Log channels (#200).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionEvidenceSnapshot {
    /// Versioned evidence schema identifier ([`E17_RETENTION_SCHEMA_ID`]).
    pub schema_id: String,
    /// UTC timestamp when the evidence snapshot was captured.
    pub captured_at_utc: String,
    /// Reporting host identifier.
    pub host_id: String,
    /// Minimum required log channel size in bytes used for compliance evaluation.
    pub required_min_size_bytes: u64,
    /// Per-channel status and retention metrics.
    pub channels: Vec<ChannelRetentionEvidence>,
    /// Whether any event type is currently routed to the OS `Application` fallback.
    pub fallback_routing_active: bool,
    /// Event types routed to the OS `Application` fallback, if any.
    pub fallback_event_types: Vec<String>,
    /// Overall E17 compliance verdict (`Operational` and `Admin` enabled, ACL compliant, size compliant).
    pub compliant: bool,
}

/// Descriptor for the `Palisade-Agent-Trace` diagnostic TraceLogging ETW provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceLoggingDescriptor {
    /// ETW TraceLogging provider name (`Palisade-Agent-Trace`).
    pub provider_name: String,
    /// Static provider GUID.
    pub provider_guid: String,
    /// Named diagnostic keyword bitmasks.
    pub keywords: Vec<(String, u64)>,
    /// Default verbosity level (`"verbose"` when attached by an ETW controller).
    pub default_level: String,
    /// Always disabled until an authorised ETW trace session attaches.
    pub enabled_by_default: bool,
}

impl Default for TraceLoggingDescriptor {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceLoggingDescriptor {
    /// Returns the canonical descriptor for the `Palisade-Agent-Trace` provider.
    #[must_use]
    pub fn new() -> Self {
        Self {
            provider_name: TRACELOGGING_PROVIDER_NAME.to_owned(),
            provider_guid: TRACELOGGING_PROVIDER_GUID.to_owned(),
            keywords: vec![
                ("PolicyEval".to_owned(), 0x01),
                ("DriverIpc".to_owned(), 0x02),
                ("SpoolIo".to_owned(), 0x04),
                ("OtlpExport".to_owned(), 0x08),
                ("EventLogEmit".to_owned(), 0x10),
            ],
            default_level: "verbose".to_owned(),
            enabled_by_default: false,
        }
    }
}
