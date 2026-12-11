//! Local OS Event Log provider, stable Event ID table, routing, manifest, and WEF support (#200).
//!
//! Defines the `Palisade` Windows Event Log provider with three structured channels:
//! - [`CHANNEL_OPERATIONAL`] (`Palisade/Operational`): enforcement decisions, approvals,
//!   elevation, and containment events.
//! - [`CHANNEL_ADMIN`] (`Palisade/Admin`): agent lifecycle, health, policy activation,
//!   and tamper signals.
//! - [`CHANNEL_DEBUG`] (`Palisade/Debug`): analytic diagnostics, disabled by default.
//!
//! Individual [`EventType`] values may optionally be routed to the OS [`FALLBACK_APPLICATION_CHANNEL`]
//! (`Application`) log under source [`FALLBACK_APPLICATION_SOURCE`] (`Palisade`). Routing is
//! strictly mutually exclusive per event type so events are never duplicated across channels.

#![forbid(unsafe_code)]

pub mod channel;
pub mod manifest;
pub mod wef;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;

use palisade_proto::events::{Category, Event, EventMode, EventType, Outcome, Severity};
use serde::{Deserialize, Serialize};

pub use channel::{
    AGENT_SERVICE_SID, CallerIdentity, ChannelAclDescriptor, ChannelDefinition, ChannelOperation,
    ChannelRetentionEvidence, ChannelRetentionMode, DEFAULT_CHANNEL_ACL_SDDL,
    DEFAULT_MAX_CHANNEL_SIZE_BYTES, E17_RETENTION_SCHEMA_ID, RetentionEvidenceSnapshot,
    TRACELOGGING_PROVIDER_GUID, TRACELOGGING_PROVIDER_NAME, TraceLoggingDescriptor,
    default_channels,
};
pub use manifest::{
    ManifestConfig, ManifestValidationError, ManifestValidationReport, generate_manifest_xml,
    validate_manifest_xml,
};
pub use wef::{
    ChannelSink, ChannelSinkError, EventViewerQueryConfig, InMemoryChannelSink, OsEventLogEmitter,
    WefContentFormat, WefSubscriptionConfig, WefSubscriptionType, render_event_viewer_query_xml,
    render_wef_subscription_xml,
};

/// Registered Windows Event Log provider name.
pub const PROVIDER_NAME: &str = "Palisade";
/// Static provider GUID for the `Palisade` Event Log instrumentation manifest.
pub const PROVIDER_GUID: &str = "{8A4E7C10-5F3B-4D2A-9B81-7C3E2A1F0401}";
/// Operational channel for enforcement decisions, approvals, elevation, and containment.
pub const CHANNEL_OPERATIONAL: &str = "Palisade/Operational";
/// Admin channel for agent health, lifecycle, policy activation, and tamper detection.
pub const CHANNEL_ADMIN: &str = "Palisade/Admin";
/// Analytic debug channel, disabled by default.
pub const CHANNEL_DEBUG: &str = "Palisade/Debug";
/// Legacy OS fallback channel name.
pub const FALLBACK_APPLICATION_CHANNEL: &str = "Application";
/// Event source name used when writing to the OS `Application` fallback log.
pub const FALLBACK_APPLICATION_SOURCE: &str = "Palisade";

/// Maximum UTF-8 byte length of the `Payload` EventData field (31 KiB = 31,744 bytes).
pub const MAX_PAYLOAD_BYTES: usize = 31 * 1024;
/// Marker appended when a `Payload` value exceeds [`MAX_PAYLOAD_BYTES`].
pub const PAYLOAD_TRUNCATION_SUFFIX: &str = "...[truncated]";

/// Target channel class for a Palisade local OS Event Log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// `Palisade/Operational`.
    Operational,
    /// `Palisade/Admin`.
    Admin,
    /// `Palisade/Debug` (analytic, disabled by default).
    Debug,
    /// OS `Application` log under source `Palisade` (mutually-exclusive fallback).
    ApplicationFallback,
}

impl ChannelKind {
    /// Full Windows Event Log channel name.
    #[must_use]
    pub const fn channel_name(self) -> &'static str {
        match self {
            Self::Operational => CHANNEL_OPERATIONAL,
            Self::Admin => CHANNEL_ADMIN,
            Self::Debug => CHANNEL_DEBUG,
            Self::ApplicationFallback => FALLBACK_APPLICATION_CHANNEL,
        }
    }

    /// Short channel identifier used inside the instrumentation manifest (`chid`).
    #[must_use]
    pub const fn manifest_chid(self) -> &'static str {
        match self {
            Self::Operational => "Operational",
            Self::Admin => "Admin",
            Self::Debug => "Debug",
            Self::ApplicationFallback => "Application",
        }
    }

    /// Windows manifest `<channel type="...">` value.
    #[must_use]
    pub const fn manifest_type(self) -> &'static str {
        match self {
            Self::Operational => "Operational",
            Self::Admin => "Admin",
            Self::Debug => "Analytic",
            Self::ApplicationFallback => "Admin",
        }
    }
}

impl fmt::Display for ChannelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.channel_name())
    }
}

/// Standard Windows Event Log severity level (`win:Critical` .. `win:Verbose`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum WindowsEventLevel {
    /// Level 1: `win:Critical` (canonical severity 9..=10).
    Critical = 1,
    /// Level 2: `win:Error` (canonical severity 8).
    Error = 2,
    /// Level 3: `win:Warning` (canonical severity 6..=7).
    Warning = 3,
    /// Level 4: `win:Informational` (canonical severity 1..=5).
    Informational = 4,
    /// Level 5: `win:Verbose` (canonical severity 0).
    Verbose = 5,
}

impl WindowsEventLevel {
    /// Maps a canonical Palisade [`Severity`] (0..=10) to a Windows Event Log level.
    #[must_use]
    pub const fn from_severity(severity: Severity) -> Self {
        match severity.get() {
            0 => Self::Verbose,
            1..=5 => Self::Informational,
            6 | 7 => Self::Warning,
            8 => Self::Error,
            _ => Self::Critical,
        }
    }

    /// Numeric Windows Event Log level value (1..=5).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Instrumentation manifest `level="..."` literal (`win:Critical`, etc.).
    #[must_use]
    pub const fn manifest_name(self) -> &'static str {
        match self {
            Self::Critical => "win:Critical",
            Self::Error => "win:Error",
            Self::Warning => "win:Warning",
            Self::Informational => "win:Informational",
            Self::Verbose => "win:Verbose",
        }
    }
}

/// Bitmask keywords declared in the Palisade instrumentation manifest.
pub mod keywords {
    /// Execution, script, library, driver, network, web, and device decisions.
    pub const DECISIONS: u64 = 0x01;
    /// Approval workflow requests and decisions.
    pub const APPROVALS: u64 = 0x02;
    /// Privilege elevation lifecycle.
    pub const ELEVATION: u64 = 0x04;
    /// Application containment and credential protection.
    pub const CONTAINMENT: u64 = 0x08;
    /// Agent lifecycle, health, and pipeline diagnostics.
    pub const AGENT: u64 = 0x10;
    /// Policy distribution, activation, mode changes, and integrity checks.
    pub const POLICY: u64 = 0x20;
    /// Tamper, log-clear, boot-tamper, and audit-policy detections.
    pub const TAMPER: u64 = 0x40;
    /// Analytic and diagnostic debug telemetry.
    pub const DEBUG: u64 = 0x80;
}

/// Metadata entry describing one stable Windows Event ID mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventIdMapping {
    /// Canonical Palisade event type.
    pub event_type: EventType,
    /// Immutable numeric Windows Event ID (`1..=65535`).
    pub event_id: u16,
    /// Default Palisade channel (`Operational`, `Admin`, or `Debug`).
    pub default_channel: ChannelKind,
    /// Keyword bitmask (`keywords::*`).
    pub keyword_mask: u64,
    /// Manifest keyword name matching `keyword_mask`.
    pub keyword_name: &'static str,
}

/// Returns the immutable Windows Event Log numeric ID for a canonical [`EventType`].
///
/// IDs are permanently pinned once allocated and verified by a stability test that
/// fails if any existing mapping changes.
#[must_use]
pub const fn event_id_for(event_type: EventType) -> u16 {
    match event_type {
        EventType::ExecDecision => 1001,
        EventType::LibraryDecision => 1002,
        EventType::DriverDecision => 1003,
        EventType::ScriptDecision => 1004,
        EventType::InstallerDecision => 1005,
        EventType::PackagedAppDecision => 1006,
        EventType::ComDecision => 1007,
        EventType::ExecOriginCheck => 1008,
        EventType::PolicyApplied => 1009,
        EventType::PolicyFailed => 1010,
        EventType::PolicyActivated => 1011,
        EventType::AgentStarted => 1012,
        EventType::AgentStopped => 1013,
        EventType::AgentHealth => 1014,
        EventType::AgentTamper => 1015,
        EventType::AgentThrottled => 1016,
        EventType::AgentDropped => 1017,
        EventType::AgentClockUnsynced => 1018,
        EventType::ProcessCreated => 1019,
        EventType::ScriptBlockLogged => 1020,
        EventType::ScriptLanguageAudit => 1021,
        EventType::ContainmentDecision => 1022,
        EventType::DeviceAttached => 1023,
        EventType::DeviceDetached => 1024,
        EventType::StorageDecision => 1025,
        EventType::NetworkAppDecision => 1026,
        EventType::NetworkHostDecision => 1027,
        EventType::WebDecision => 1028,
        EventType::ElevationRequested => 1029,
        EventType::ElevationDecision => 1030,
        EventType::ElevationEnded => 1031,
        EventType::ApprovalRequested => 1032,
        EventType::ApprovalDecided => 1033,
        EventType::ExceptionCreated => 1034,
        EventType::ExceptionChanged => 1035,
        EventType::ExceptionRemoved => 1036,
        EventType::ExceptionExpired => 1037,
        EventType::OtpSessionStarted => 1038,
        EventType::OtpSessionEnded => 1039,
        EventType::AdminAction => 1040,
        EventType::AdminLogin => 1041,
        EventType::AdminLoginFailed => 1042,
        EventType::IdentityLogon => 1043,
        EventType::IdentityLogonFailed => 1044,
        EventType::IdentityLocalGroupChanged => 1045,
        EventType::IdentityGroupChanged => 1046,
        EventType::DetectionLogCleared => 1047,
        EventType::DetectionAuditPolicyChanged => 1048,
        EventType::IntegrityFimChanged => 1049,
        EventType::ComplianceProbeResult => 1050,
        EventType::PolicySignatureInvalid => 1051,
        EventType::PolicyRollbackRejected => 1052,
        EventType::PolicyTargetMismatch => 1053,
        EventType::PolicyStale => 1054,
        EventType::PolicyLkgLoaded => 1055,
        EventType::PolicyEmergencyLoaded => 1056,
        EventType::PolicySchemaUnsupported => 1057,
        EventType::TamperPolicyRollbackSuspected => 1058,
        EventType::LearningItem => 1059,
        EventType::PolicyModeChanged => 1060,
        EventType::PolicyNativeDiagnostic => 1061,
        EventType::AgentChainReset => 1062,
        EventType::AgentIngestLagging => 1063,
        EventType::ProcessExited => 1064,
        EventType::IdentityPrivilegeAssigned => 1065,
        EventType::IdentityAccountChanged => 1066,
        EventType::DetectionServiceChanged => 1067,
        EventType::ScriptHostActivity => 1068,
        EventType::CredentialAccessDenied => 1069,
        EventType::CredentialAccessDetected => 1070,
        EventType::CredentialLsassAccess => 1071,
        EventType::CredentialLureUsed => 1072,
        EventType::BootTamperDenied => 1073,
        EventType::PrivilegeAdminRemoved => 1074,
        EventType::PrivilegeAdminRestored => 1075,
        EventType::PrivilegeGroupChangeReverted => 1076,
        EventType::PrivilegeAccountCreationReverted => 1077,
        EventType::WebDenied => 1078,
        EventType::WebRedirected => 1079,
        EventType::WebAllowed => 1080,
        EventType::WebRequestCreated => 1081,
        EventType::BrowserExtensionBlocked => 1082,
        EventType::BrowserExtensionAllowed => 1083,
        EventType::BrowserExtensionAudited => 1084,
        EventType::BrowserExtensionTampered => 1085,
    }
}

/// Returns the default Palisade channel for a canonical [`EventType`].
#[must_use]
pub const fn default_channel_for(event_type: EventType) -> ChannelKind {
    match event_type {
        // Analytic / verbose diagnostics -> Palisade/Debug (disabled by default).
        EventType::ExecOriginCheck | EventType::PolicyNativeDiagnostic => ChannelKind::Debug,
        // Agent health, lifecycle, policy activation/integrity, tamper -> Palisade/Admin.
        EventType::PolicyApplied
        | EventType::PolicyFailed
        | EventType::PolicyActivated
        | EventType::PolicySignatureInvalid
        | EventType::PolicyRollbackRejected
        | EventType::PolicyTargetMismatch
        | EventType::PolicyStale
        | EventType::PolicyLkgLoaded
        | EventType::PolicyEmergencyLoaded
        | EventType::PolicySchemaUnsupported
        | EventType::PolicyModeChanged
        | EventType::AgentStarted
        | EventType::AgentStopped
        | EventType::AgentHealth
        | EventType::AgentTamper
        | EventType::AgentThrottled
        | EventType::AgentDropped
        | EventType::AgentClockUnsynced
        | EventType::AgentChainReset
        | EventType::AgentIngestLagging
        | EventType::TamperPolicyRollbackSuspected
        | EventType::DetectionLogCleared
        | EventType::DetectionAuditPolicyChanged
        | EventType::DetectionServiceChanged
        | EventType::BootTamperDenied => ChannelKind::Admin,
        // Decisions, approvals, elevation, containment, and operational activity -> Palisade/Operational.
        _ => ChannelKind::Operational,
    }
}

/// Returns the full [`EventIdMapping`] descriptor for `event_type`.
#[must_use]
pub const fn mapping_for(event_type: EventType) -> EventIdMapping {
    let default_channel = default_channel_for(event_type);
    let (keyword_mask, keyword_name) = match default_channel {
        ChannelKind::Debug => (keywords::DEBUG, "Debug"),
        ChannelKind::Admin => match event_type.category() {
            Category::Policy => (keywords::POLICY, "Policy"),
            Category::Detection => (keywords::TAMPER, "Tamper"),
            Category::Agent
                if matches!(
                    event_type,
                    EventType::AgentTamper | EventType::TamperPolicyRollbackSuspected
                ) =>
            {
                (keywords::TAMPER, "Tamper")
            }
            _ => (keywords::AGENT, "Agent"),
        },
        ChannelKind::Operational | ChannelKind::ApplicationFallback => {
            match event_type.category() {
                Category::Approval => (keywords::APPROVALS, "Approvals"),
                Category::Elevation => (keywords::ELEVATION, "Elevation"),
                Category::Containment => (keywords::CONTAINMENT, "Containment"),
                _ => (keywords::DECISIONS, "Decisions"),
            }
        }
    };
    EventIdMapping {
        event_type,
        event_id: event_id_for(event_type),
        default_channel,
        keyword_mask,
        keyword_name,
    }
}

/// Returns all canonical [`EventType`] mappings in deterministic registry order.
#[must_use]
pub fn all_event_id_mappings() -> Vec<EventIdMapping> {
    EventType::ALL.into_iter().map(mapping_for).collect()
}

/// Per-event-type channel routing policy supporting mutually-exclusive fallback
/// to the OS `Application` log under source `Palisade`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsEventLogRoutingPolicy {
    /// Event types routed exclusively to `Application` (source `Palisade`) instead
    /// of their default `Palisade/*` channel.
    fallback_types: BTreeSet<EventType>,
}

impl OsEventLogRoutingPolicy {
    /// Creates a policy where every event type uses its default `Palisade/*` channel.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fallback_types: BTreeSet::new(),
        }
    }

    /// Routes `event_type` exclusively to the OS `Application` log under source `Palisade`.
    pub fn route_to_application_fallback(&mut self, event_type: EventType) {
        self.fallback_types.insert(event_type);
    }

    /// Restores `event_type` to its default `Palisade/*` channel.
    pub fn route_to_palisade_channel(&mut self, event_type: EventType) {
        self.fallback_types.remove(&event_type);
    }

    /// Returns the single mutually-exclusive target [`ChannelKind`] for `event_type`.
    #[must_use]
    pub fn target_channel(&self, event_type: EventType) -> ChannelKind {
        if self.fallback_types.contains(&event_type) {
            ChannelKind::ApplicationFallback
        } else {
            default_channel_for(event_type)
        }
    }

    /// Returns whether any event type is currently routed to the `Application` fallback.
    #[must_use]
    pub fn has_fallback_routes(&self) -> bool {
        !self.fallback_types.is_empty()
    }

    /// Lists all event type names currently routed to the `Application` fallback.
    #[must_use]
    pub fn fallback_event_type_names(&self) -> Vec<String> {
        self.fallback_types
            .iter()
            .map(|t| t.as_str().to_owned())
            .collect()
    }
}

/// A rendered OS Event Log record ready to be written to a [`ChannelSink`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedOsEvent {
    /// Provider name (`"Palisade"`).
    pub provider: String,
    /// Target channel name (`Palisade/Operational`, `Palisade/Admin`, `Palisade/Debug`, or `Application`).
    pub channel: String,
    /// Target channel kind.
    pub channel_kind: ChannelKind,
    /// Event source name (`"Palisade"`).
    pub source: String,
    /// Stable Windows Event ID.
    pub event_id: u16,
    /// Mapped Windows Event Log level.
    pub level: WindowsEventLevel,
    /// Manifest keyword bitmask.
    pub keywords: u64,
    /// Event timestamp formatted in RFC 3339 UTC.
    pub timestamp_utc: String,
    /// Ordered named `<Data Name="...">value</Data>` fields.
    pub event_data: Vec<(String, String)>,
    /// Whether the `Payload` field was truncated to fit [`MAX_PAYLOAD_BYTES`].
    pub payload_truncated: bool,
}

impl RenderedOsEvent {
    /// Looks up a named EventData field value by name.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.event_data
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Approximate encoded byte size of this record for channel retention accounting.
    #[must_use]
    pub fn approx_size_bytes(&self) -> u64 {
        let fields_len: usize = self
            .event_data
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(16))
            .sum();
        u64::try_from(
            128usize
                .saturating_add(self.channel.len())
                .saturating_add(self.timestamp_utc.len())
                .saturating_add(fields_len),
        )
        .unwrap_or(u64::MAX)
    }
}

/// Truncates `input` safely on a UTF-8 character boundary so the returned string
/// is at most `max_bytes` bytes long.
///
/// When truncation occurs and `max_bytes >= PAYLOAD_TRUNCATION_SUFFIX.len()`,
/// [`PAYLOAD_TRUNCATION_SUFFIX`] is appended within the byte budget. Returns
/// `(output, was_truncated)`.
#[must_use]
pub fn truncate_utf8_payload(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let suffix = PAYLOAD_TRUNCATION_SUFFIX;
    if max_bytes < suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return (input[..end].to_owned(), true);
    }
    let budget = max_bytes - suffix.len();
    let mut end = budget;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&input[..end]);
    out.push_str(suffix);
    (out, true)
}

/// Renders a canonical [`Event`] into a [`RenderedOsEvent`] according to `routing`.
#[must_use]
pub fn render_event(event: &Event, routing: &OsEventLogRoutingPolicy) -> RenderedOsEvent {
    let map = mapping_for(event.event_type);
    let target_kind = routing.target_channel(event.event_type);
    let level = WindowsEventLevel::from_severity(event.severity);
    let canonical_json = event
        .to_canonical_json()
        .unwrap_or_else(|_| format!("{{\"event_id\":\"{}\"}}", event.event_id));
    let (payload, payload_truncated) = truncate_utf8_payload(&canonical_json, MAX_PAYLOAD_BYTES);

    let host_name = event
        .host
        .name
        .as_ref()
        .or(event.host.fqdn.as_ref())
        .map_or("", |n| n.as_str());
    let user_name = event
        .user
        .as_ref()
        .and_then(|u| {
            u.name
                .as_ref()
                .map(|n| n.as_str())
                .or_else(|| u.upn.as_ref().map(|u| u.as_str()))
        })
        .unwrap_or("");
    let user_sid = event
        .user
        .as_ref()
        .and_then(|u| u.sid.as_ref().map(|s| s.as_str()))
        .unwrap_or("");
    let process_pid = event
        .process
        .as_ref()
        .and_then(|p| p.pid)
        .map_or_else(String::new, |p| p.to_string());
    let process_path = event
        .process
        .as_ref()
        .and_then(|p| {
            p.image_path_normalised
                .as_ref()
                .or(p.image_path.as_ref())
                .map(|s| s.as_str())
        })
        .unwrap_or("");
    let file_path = event
        .file
        .as_ref()
        .and_then(|f| {
            f.path_normalised
                .as_ref()
                .or(f.path.as_ref())
                .map(|s| s.as_str())
        })
        .or_else(|| {
            event
                .script
                .as_ref()
                .and_then(|s| s.path.as_ref().map(|p| p.as_str()))
        })
        .unwrap_or("");
    let rule_id = event
        .policy
        .as_ref()
        .and_then(|p| p.rule_id.as_ref())
        .map_or_else(String::new, ToString::to_string);
    let policy_version = event
        .policy
        .as_ref()
        .and_then(|p| p.version)
        .map_or_else(String::new, |v| v.to_string());
    let mode_str = event.mode.map_or("", mode_label);

    let event_data = vec![
        ("EventUuid".to_owned(), event.event_id.to_string()),
        ("EventType".to_owned(), event.event_type.as_str().to_owned()),
        (
            "Category".to_owned(),
            category_label(event.category).to_owned(),
        ),
        ("Action".to_owned(), event.action.as_str().to_owned()),
        (
            "Outcome".to_owned(),
            outcome_label(event.outcome).to_owned(),
        ),
        ("Severity".to_owned(), event.severity.get().to_string()),
        ("Mode".to_owned(), mode_str.to_owned()),
        ("TenantId".to_owned(), event.tenant_id.0.to_string()),
        ("HostId".to_owned(), event.host.id.0.to_string()),
        ("HostName".to_owned(), host_name.to_owned()),
        ("UserName".to_owned(), user_name.to_owned()),
        ("UserSid".to_owned(), user_sid.to_owned()),
        ("ProcessPid".to_owned(), process_pid),
        ("ProcessPath".to_owned(), process_path.to_owned()),
        ("FilePath".to_owned(), file_path.to_owned()),
        ("RuleId".to_owned(), rule_id),
        ("PolicyVersion".to_owned(), policy_version),
        (
            "Description".to_owned(),
            event.description.as_str().to_owned(),
        ),
        (
            "PayloadTruncated".to_owned(),
            if payload_truncated { "true" } else { "false" }.to_owned(),
        ),
        ("Payload".to_owned(), payload),
    ];

    RenderedOsEvent {
        provider: PROVIDER_NAME.to_owned(),
        channel: target_kind.channel_name().to_owned(),
        channel_kind: target_kind,
        source: FALLBACK_APPLICATION_SOURCE.to_owned(),
        event_id: map.event_id,
        level,
        keywords: map.keyword_mask,
        timestamp_utc: event.ts.to_string(),
        event_data,
        payload_truncated,
    }
}

const fn category_label(cat: Category) -> &'static str {
    match cat {
        Category::Execution => "execution",
        Category::Script => "script",
        Category::Library => "library",
        Category::Driver => "driver",
        Category::Installer => "installer",
        Category::PackagedApp => "packaged_app",
        Category::Containment => "containment",
        Category::Device => "device",
        Category::Network => "network",
        Category::Web => "web",
        Category::Elevation => "elevation",
        Category::Approval => "approval",
        Category::Exception => "exception",
        Category::Policy => "policy",
        Category::Agent => "agent",
        Category::AdminAudit => "admin_audit",
        Category::Identity => "identity",
        Category::Compliance => "compliance",
        Category::Detection => "detection",
        Category::Integrity => "integrity",
    }
}

const fn outcome_label(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Allowed => "allowed",
        Outcome::Blocked => "blocked",
        Outcome::Audited => "audited",
        Outcome::Elevated => "elevated",
        Outcome::Cancelled => "cancelled",
        Outcome::Failed => "failed",
        Outcome::Info => "info",
    }
}

const fn mode_label(mode: EventMode) -> &'static str {
    match mode {
        EventMode::Enforce => "enforce",
        EventMode::Monitor => "monitor",
        EventMode::Audit => "audit",
        EventMode::Learning => "learning",
        EventMode::Maintenance => "maintenance",
        EventMode::Simulate => "simulate",
    }
}
