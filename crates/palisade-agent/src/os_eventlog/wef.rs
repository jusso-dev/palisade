//! Windows Event Forwarding (WEF) subscription XML, Event Viewer query XML, and `ChannelSink` (#200).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::Mutex;

use palisade_proto::eventlog::os_ids::EVENT_NS;
use palisade_proto::events::Event;

use super::channel::{
    CallerIdentity, ChannelAclDescriptor, ChannelDefinition, ChannelOperation,
    ChannelRetentionEvidence, ChannelRetentionMode, DEFAULT_MAX_CHANNEL_SIZE_BYTES,
    E17_RETENTION_SCHEMA_ID, RetentionEvidenceSnapshot, default_channels,
};
use super::manifest::xml_escape;
use super::{
    CHANNEL_ADMIN, CHANNEL_OPERATIONAL, ChannelKind, FALLBACK_APPLICATION_CHANNEL,
    OsEventLogRoutingPolicy, RenderedOsEvent, WindowsEventLevel, render_event,
};

/// Derives the Windows Event Forwarding subscription XML namespace
/// (`.../2006/03/windows/events/subscription`) from `EVENT_NS`.
#[must_use]
pub fn wef_subscription_namespace() -> String {
    EVENT_NS.replacen(
        "/win/2004/08/events/event",
        "/2006/03/windows/events/subscription",
        1,
    )
}

/// WEF subscription initiation model.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WefSubscriptionType {
    /// Endpoints push events to a central Windows Event Collector (recommended for fleets).
    #[default]
    SourceInitiated,
    /// The central collector pulls events from enumerated endpoints.
    CollectorInitiated,
}

impl WefSubscriptionType {
    const fn as_xml_str(self) -> &'static str {
        match self {
            Self::SourceInitiated => "SourceInitiated",
            Self::CollectorInitiated => "CollectorInitiated",
        }
    }
}

/// WEF delivery payload format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WefContentFormat {
    /// Includes localized message strings alongside structured EventData.
    #[default]
    RenderedText,
    /// Raw structured XML without localized message rendering (lower bandwidth).
    Events,
}

impl WefContentFormat {
    const fn as_xml_str(self) -> &'static str {
        match self {
            Self::RenderedText => "RenderedText",
            Self::Events => "Events",
        }
    }
}

/// Configuration for generating a Windows Event Viewer `<QueryList>` filter XML.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventViewerQueryConfig {
    /// Channels to select (default: `Palisade/Operational` and `Palisade/Admin`).
    pub channels: Vec<String>,
    /// Optional maximum Windows Event Level (`1`=Critical .. `5`=Verbose); `None` selects all.
    pub max_level: Option<WindowsEventLevel>,
    /// Optional explicit set of Event IDs to match; empty selects all IDs.
    pub event_ids: Vec<u16>,
}

impl Default for EventViewerQueryConfig {
    fn default() -> Self {
        Self {
            channels: vec![CHANNEL_OPERATIONAL.to_owned(), CHANNEL_ADMIN.to_owned()],
            max_level: None,
            event_ids: Vec::new(),
        }
    }
}

/// Renders a deterministic Event Viewer / `wevtutil` `<QueryList>` XML filter.
#[must_use]
pub fn render_event_viewer_query_xml(config: &EventViewerQueryConfig) -> String {
    let mut clauses = Vec::new();
    if let Some(max_level) = config.max_level {
        clauses.push(format!("Level&lt;={}", max_level.as_u8()));
    }
    if !config.event_ids.is_empty() {
        let mut sorted = config.event_ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let id_expr: Vec<String> = sorted
            .into_iter()
            .map(|id| format!("EventID={id}"))
            .collect();
        clauses.push(format!("({})", id_expr.join(" or ")));
    }
    let xpath = if clauses.is_empty() {
        "*".to_owned()
    } else {
        format!("*[System[{}]]", clauses.join(" and "))
    };

    let primary_path = config
        .channels
        .first()
        .map_or(CHANNEL_OPERATIONAL, String::as_str);

    let mut xml = String::new();
    xml.push_str("<QueryList>\n");
    let _ = writeln!(
        xml,
        "  <Query Id=\"0\" Path=\"{}\">",
        xml_escape(primary_path)
    );
    for ch in &config.channels {
        let _ = writeln!(
            xml,
            "    <Select Path=\"{}\">{xpath}</Select>",
            xml_escape(ch)
        );
    }
    xml.push_str("  </Query>\n");
    xml.push_str("</QueryList>\n");
    xml
}

/// Configuration for generating a Windows Event Forwarding (WEF) subscription XML.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WefSubscriptionConfig {
    /// Subscription identifier (`SubscriptionId`).
    pub subscription_id: String,
    /// Human-readable description.
    pub description: String,
    /// Initiation mode (`SourceInitiated` or `CollectorInitiated`).
    pub subscription_type: WefSubscriptionType,
    /// Query filter selecting channels, levels, and event IDs.
    pub query: EventViewerQueryConfig,
    /// Target collector log file (default `"ForwardedEvents"`).
    pub target_log_file: String,
    /// Transport protocol (`"HTTPS"` recommended).
    pub transport_name: String,
    /// Delivery content format.
    pub content_format: WefContentFormat,
    /// Whether to forward pre-existing events on initial subscribe.
    pub read_existing_events: bool,
    /// Allowed source computer SDDL for `SourceInitiated` subscriptions.
    pub allowed_source_domain_computers: String,
}

impl Default for WefSubscriptionConfig {
    fn default() -> Self {
        Self {
            subscription_id: "Palisade-Endpoint-Events".to_owned(),
            description: "Forwards Palisade Operational and Admin endpoint events over HTTPS."
                .to_owned(),
            subscription_type: WefSubscriptionType::SourceInitiated,
            query: EventViewerQueryConfig::default(),
            target_log_file: "ForwardedEvents".to_owned(),
            transport_name: "HTTPS".to_owned(),
            content_format: WefContentFormat::RenderedText,
            read_existing_events: false,
            allowed_source_domain_computers: "O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;NS)".to_owned(),
        }
    }
}

/// Renders a deterministic Windows Event Forwarding (WEF) subscription XML document
/// importable via `wecutil cs <file.xml>`.
#[must_use]
pub fn render_wef_subscription_xml(config: &WefSubscriptionConfig) -> String {
    let sub_ns = wef_subscription_namespace();
    let query_xml = render_event_viewer_query_xml(&config.query);

    let mut xml = String::with_capacity(2048);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let _ = writeln!(xml, "<Subscription xmlns=\"{sub_ns}\">");
    let _ = writeln!(
        xml,
        "  <SubscriptionId>{}</SubscriptionId>",
        xml_escape(&config.subscription_id)
    );
    let _ = writeln!(
        xml,
        "  <SubscriptionType>{}</SubscriptionType>",
        config.subscription_type.as_xml_str()
    );
    let _ = writeln!(
        xml,
        "  <Description>{}</Description>",
        xml_escape(&config.description)
    );
    xml.push_str("  <Enabled>true</Enabled>\n");
    xml.push_str("  <Uri>http://schemas.dmtf.org/wbem/wsman/1/windows/EventLog</Uri>\n");
    xml.push_str("  <ConfigurationMode>MinLatency</ConfigurationMode>\n");
    let _ = writeln!(xml, "  <Query><![CDATA[\n{query_xml}]]></Query>");
    let _ = writeln!(
        xml,
        "  <ReadExistingEvents>{}</ReadExistingEvents>",
        config.read_existing_events
    );
    let _ = writeln!(
        xml,
        "  <TransportName>{}</TransportName>",
        xml_escape(&config.transport_name)
    );
    let _ = writeln!(
        xml,
        "  <ContentFormat>{}</ContentFormat>",
        config.content_format.as_xml_str()
    );
    xml.push_str("  <Locale Language=\"en-US\" />\n");
    let _ = writeln!(
        xml,
        "  <LogFile>{}</LogFile>",
        xml_escape(&config.target_log_file)
    );
    if config.subscription_type == WefSubscriptionType::SourceInitiated {
        let _ = writeln!(
            xml,
            "  <AllowedSourceDomainComputers>{}</AllowedSourceDomainComputers>",
            xml_escape(&config.allowed_source_domain_computers)
        );
    }
    xml.push_str("</Subscription>\n");
    xml
}

// ---------------------------------------------------------------------------
// ChannelSink trait & in-memory ACL-enforcing test implementation
// ---------------------------------------------------------------------------

/// Errors returned by [`ChannelSink`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelSinkError {
    /// Caller lacks permission under the channel's SDDL ACL.
    AccessDenied {
        /// Channel name.
        channel: String,
        /// Caller identity that attempted the operation.
        caller: CallerIdentity,
        /// Rejected operation.
        operation: ChannelOperation,
    },
    /// Channel is not registered on this sink.
    UnknownChannel(String),
    /// Channel is currently disabled (for example `Palisade/Debug` by default).
    ChannelDisabled(String),
    /// Channel is full and configured with [`ChannelRetentionMode::DoNotOverwrite`].
    ChannelFull(String),
}

impl fmt::Display for ChannelSinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied {
                channel,
                caller,
                operation,
            } => write!(
                f,
                "access denied on channel `{channel}` for {caller:?} attempting {operation:?}"
            ),
            Self::UnknownChannel(ch) => write!(f, "unknown OS event log channel `{ch}`"),
            Self::ChannelDisabled(ch) => write!(f, "OS event log channel `{ch}` is disabled"),
            Self::ChannelFull(ch) => write!(
                f,
                "OS event log channel `{ch}` is full and configured as do_not_overwrite"
            ),
        }
    }
}

impl std::error::Error for ChannelSinkError {}

/// Pluggable sink for writing, reading, and managing local OS Event Log channels.
pub trait ChannelSink: Send + Sync {
    /// Writes a rendered event record to its target channel on behalf of `caller`.
    /// Returns the monotonically assigned record ID on success.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSinkError`] if the channel is unknown, disabled, full, or
    /// `caller` is denied write access by the channel ACL.
    fn write_record(
        &self,
        caller: CallerIdentity,
        record: RenderedOsEvent,
    ) -> Result<u64, ChannelSinkError>;

    /// Reads all retained records from `channel` on behalf of `caller`.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSinkError`] if the channel is unknown or `caller` lacks read rights.
    fn read_records(
        &self,
        caller: CallerIdentity,
        channel: &str,
    ) -> Result<Vec<RenderedOsEvent>, ChannelSinkError>;

    /// Clears all records from `channel` on behalf of `caller`.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSinkError`] if the channel is unknown or `caller` lacks clear rights.
    fn clear_channel(&self, caller: CallerIdentity, channel: &str) -> Result<(), ChannelSinkError>;

    /// Captures an E17 retention-evidence snapshot for all Palisade channels.
    fn retention_evidence(
        &self,
        host_id: &str,
        captured_at_utc: &str,
        min_size_bytes: u64,
        routing: &OsEventLogRoutingPolicy,
    ) -> RetentionEvidenceSnapshot;
}

#[derive(Clone, Debug)]
struct ChannelBucket {
    definition: ChannelDefinition,
    records: VecDeque<(u64, RenderedOsEvent)>,
    current_size_bytes: u64,
    next_record_id: u64,
    archived_rollovers: u64,
}

impl ChannelBucket {
    fn new(definition: ChannelDefinition) -> Self {
        Self {
            definition,
            records: VecDeque::new(),
            current_size_bytes: 0,
            next_record_id: 1,
            archived_rollovers: 0,
        }
    }
}

/// Deterministic, in-memory [`ChannelSink`] enforcing channel ACLs, disabled-channel
/// checks, size limits, and retention/rollover policies for portable testing.
#[derive(Debug)]
pub struct InMemoryChannelSink {
    channels: Mutex<BTreeMap<String, ChannelBucket>>,
}

impl Default for InMemoryChannelSink {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl InMemoryChannelSink {
    /// Creates an in-memory sink pre-populated with the three default Palisade channels
    /// plus the OS `Application` fallback channel.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut defs = default_channels();
        defs.push(ChannelDefinition {
            name: FALLBACK_APPLICATION_CHANNEL.to_owned(),
            kind: ChannelKind::ApplicationFallback,
            enabled: true,
            max_size_bytes: DEFAULT_MAX_CHANNEL_SIZE_BYTES,
            retention: ChannelRetentionMode::OverwriteAsNeeded,
            auto_backup: false,
            acl: ChannelAclDescriptor::hardened_default(),
        });
        Self::from_definitions(defs)
    }

    /// Creates an in-memory sink from explicit channel definitions.
    #[must_use]
    pub fn from_definitions(defs: Vec<ChannelDefinition>) -> Self {
        let mut map = BTreeMap::new();
        for def in defs {
            map.insert(def.name.clone(), ChannelBucket::new(def));
        }
        Self {
            channels: Mutex::new(map),
        }
    }

    /// Enables or disables a channel (for testing `Palisade/Debug` opt-in).
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSinkError::UnknownChannel`] if `channel` does not exist.
    pub fn set_channel_enabled(
        &self,
        channel: &str,
        enabled: bool,
    ) -> Result<(), ChannelSinkError> {
        let mut guard = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .get_mut(channel)
            .ok_or_else(|| ChannelSinkError::UnknownChannel(channel.to_owned()))?;
        bucket.definition.enabled = enabled;
        Ok(())
    }

    /// Updates a channel's maximum size in bytes (for testing E17 retention compliance).
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSinkError::UnknownChannel`] if `channel` does not exist.
    pub fn set_channel_max_size(
        &self,
        channel: &str,
        max_size_bytes: u64,
    ) -> Result<(), ChannelSinkError> {
        let mut guard = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .get_mut(channel)
            .ok_or_else(|| ChannelSinkError::UnknownChannel(channel.to_owned()))?;
        bucket.definition.max_size_bytes = max_size_bytes;
        Ok(())
    }
}

impl ChannelSink for InMemoryChannelSink {
    fn write_record(
        &self,
        caller: CallerIdentity,
        record: RenderedOsEvent,
    ) -> Result<u64, ChannelSinkError> {
        let mut guard = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .get_mut(&record.channel)
            .ok_or_else(|| ChannelSinkError::UnknownChannel(record.channel.clone()))?;
        if !bucket
            .definition
            .acl
            .is_allowed(caller, ChannelOperation::Write)
        {
            return Err(ChannelSinkError::AccessDenied {
                channel: record.channel,
                caller,
                operation: ChannelOperation::Write,
            });
        }
        if !bucket.definition.enabled {
            return Err(ChannelSinkError::ChannelDisabled(record.channel));
        }

        let rec_size = record.approx_size_bytes();
        let max_size = bucket.definition.max_size_bytes;

        if bucket.current_size_bytes.saturating_add(rec_size) > max_size {
            match bucket.definition.retention {
                ChannelRetentionMode::OverwriteAsNeeded => {
                    while bucket.current_size_bytes.saturating_add(rec_size) > max_size {
                        if let Some((_, evicted)) = bucket.records.pop_front() {
                            bucket.current_size_bytes = bucket
                                .current_size_bytes
                                .saturating_sub(evicted.approx_size_bytes());
                        } else {
                            break;
                        }
                    }
                }
                ChannelRetentionMode::ArchiveWhenFull => {
                    if bucket.definition.auto_backup {
                        bucket.archived_rollovers = bucket.archived_rollovers.saturating_add(1);
                        bucket.records.clear();
                        bucket.current_size_bytes = 0;
                    } else {
                        return Err(ChannelSinkError::ChannelFull(record.channel));
                    }
                }
                ChannelRetentionMode::DoNotOverwrite => {
                    return Err(ChannelSinkError::ChannelFull(record.channel));
                }
            }
        }

        let id = bucket.next_record_id;
        bucket.next_record_id = bucket.next_record_id.saturating_add(1);
        bucket.current_size_bytes = bucket.current_size_bytes.saturating_add(rec_size);
        bucket.records.push_back((id, record));
        Ok(id)
    }

    fn read_records(
        &self,
        caller: CallerIdentity,
        channel: &str,
    ) -> Result<Vec<RenderedOsEvent>, ChannelSinkError> {
        let guard = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .get(channel)
            .ok_or_else(|| ChannelSinkError::UnknownChannel(channel.to_owned()))?;
        if !bucket
            .definition
            .acl
            .is_allowed(caller, ChannelOperation::Read)
        {
            return Err(ChannelSinkError::AccessDenied {
                channel: channel.to_owned(),
                caller,
                operation: ChannelOperation::Read,
            });
        }
        Ok(bucket.records.iter().map(|(_, r)| r.clone()).collect())
    }

    fn clear_channel(&self, caller: CallerIdentity, channel: &str) -> Result<(), ChannelSinkError> {
        let mut guard = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .get_mut(channel)
            .ok_or_else(|| ChannelSinkError::UnknownChannel(channel.to_owned()))?;
        if !bucket
            .definition
            .acl
            .is_allowed(caller, ChannelOperation::Clear)
        {
            return Err(ChannelSinkError::AccessDenied {
                channel: channel.to_owned(),
                caller,
                operation: ChannelOperation::Clear,
            });
        }
        bucket.records.clear();
        bucket.current_size_bytes = 0;
        Ok(())
    }

    fn retention_evidence(
        &self,
        host_id: &str,
        captured_at_utc: &str,
        min_size_bytes: u64,
        routing: &OsEventLogRoutingPolicy,
    ) -> RetentionEvidenceSnapshot {
        let guard = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut entries = Vec::new();
        let mut operational_ok = false;
        let mut admin_ok = false;

        for bucket in guard.values() {
            if bucket.definition.kind == ChannelKind::ApplicationFallback {
                continue;
            }
            let acl_compliant = bucket.definition.acl.is_compliant();
            let meets_min_size = bucket.definition.max_size_bytes >= min_size_bytes;
            let entry = ChannelRetentionEvidence {
                channel: bucket.definition.name.clone(),
                kind: bucket.definition.kind,
                enabled: bucket.definition.enabled,
                max_size_bytes: bucket.definition.max_size_bytes,
                current_size_bytes: bucket.current_size_bytes,
                record_count: u64::try_from(bucket.records.len()).unwrap_or(u64::MAX),
                oldest_record_utc: bucket.records.front().map(|(_, r)| r.timestamp_utc.clone()),
                newest_record_utc: bucket.records.back().map(|(_, r)| r.timestamp_utc.clone()),
                retention: bucket.definition.retention,
                auto_backup: bucket.definition.auto_backup,
                archived_rollovers: bucket.archived_rollovers,
                acl_sddl: bucket.definition.acl.sddl.clone(),
                acl_compliant,
                meets_min_size,
            };
            if entry.kind == ChannelKind::Operational {
                operational_ok = entry.enabled && entry.acl_compliant && entry.meets_min_size;
            } else if entry.kind == ChannelKind::Admin {
                admin_ok = entry.enabled && entry.acl_compliant && entry.meets_min_size;
            }
            entries.push(entry);
        }

        RetentionEvidenceSnapshot {
            schema_id: E17_RETENTION_SCHEMA_ID.to_owned(),
            captured_at_utc: captured_at_utc.to_owned(),
            host_id: host_id.to_owned(),
            required_min_size_bytes: min_size_bytes,
            channels: entries,
            fallback_routing_active: routing.has_fallback_routes(),
            fallback_event_types: routing.fallback_event_type_names(),
            compliant: operational_ok && admin_ok,
        }
    }
}

/// High-level emitter that routes canonical [`Event`]s via [`OsEventLogRoutingPolicy`]
/// into a [`ChannelSink`] as [`CallerIdentity::AgentService`].
pub struct OsEventLogEmitter<S: ChannelSink> {
    sink: S,
    routing: OsEventLogRoutingPolicy,
}

impl<S: ChannelSink> OsEventLogEmitter<S> {
    /// Creates an emitter backed by `sink` and `routing`.
    #[must_use]
    pub const fn new(sink: S, routing: OsEventLogRoutingPolicy) -> Self {
        Self { sink, routing }
    }

    /// Returns a shared reference to the underlying sink.
    #[must_use]
    pub const fn sink(&self) -> &S {
        &self.sink
    }

    /// Returns a shared reference to the routing policy.
    #[must_use]
    pub const fn routing(&self) -> &OsEventLogRoutingPolicy {
        &self.routing
    }

    /// Returns a mutable reference to the routing policy.
    pub fn routing_mut(&mut self) -> &mut OsEventLogRoutingPolicy {
        &mut self.routing
    }

    /// Renders and emits `event` to its single mutually-exclusive target channel.
    ///
    /// # Errors
    ///
    /// Propagates [`ChannelSinkError`] from the underlying sink.
    pub fn emit(&self, event: &Event) -> Result<u64, ChannelSinkError> {
        let rendered = render_event(event, &self.routing);
        self.sink
            .write_record(CallerIdentity::AgentService, rendered)
    }

    /// Captures an E17 retention-evidence snapshot for this emitter's channels.
    #[must_use]
    pub fn retention_evidence(
        &self,
        host_id: &str,
        captured_at_utc: &str,
        min_size_bytes: u64,
    ) -> RetentionEvidenceSnapshot {
        self.sink
            .retention_evidence(host_id, captured_at_utc, min_size_bytes, &self.routing)
    }
}
