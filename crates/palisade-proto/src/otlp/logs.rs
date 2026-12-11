//! Canonical Palisade event -> OTLP `ExportLogsServiceRequest` mapper and encoders (#200).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::Serialize;

use super::wire;
use super::{
    AnyValue, InstrumentationScope, KeyValue, OTEL_SCHEMA_URL, OtlpEncodeError,
    OtlpResourceContext, Resource, is_zero_u32, serialize_u64_as_string,
};
use crate::events::{Category, Direction, Event, EventMode, Outcome, Severity};

/// How [`LogRecord::body`] is populated from a canonical [`Event`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogBodyFormat {
    /// The event's deterministic canonical JSON (`Event::to_canonical_json`).
    #[default]
    CanonicalJson,
    /// A concise human-readable summary line (`[event_type] outcome: description`).
    Summary,
}

/// OpenTelemetry `SeverityNumber` (`opentelemetry.proto.logs.v1.SeverityNumber`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum SeverityNumber {
    /// `SEVERITY_NUMBER_UNSPECIFIED` (0).
    Unspecified = 0,
    /// `SEVERITY_NUMBER_DEBUG` (5) — canonical severity 0.
    Debug = 5,
    /// `SEVERITY_NUMBER_INFO` (9) — canonical severity 1..=3.
    Info = 9,
    /// `SEVERITY_NUMBER_INFO2` (10) — canonical severity 4..=5.
    Info2 = 10,
    /// `SEVERITY_NUMBER_WARN` (13) — canonical severity 6..=7.
    Warn = 13,
    /// `SEVERITY_NUMBER_ERROR` (17) — canonical severity 8.
    Error = 17,
    /// `SEVERITY_NUMBER_FATAL` (21) — canonical severity 9.
    Fatal = 21,
    /// `SEVERITY_NUMBER_FATAL2` (22) — canonical severity 10.
    Fatal2 = 22,
}

impl SeverityNumber {
    /// Maps a canonical Palisade [`Severity`] (0..=10) to an OTel [`SeverityNumber`].
    #[must_use]
    pub const fn from_palisade(severity: Severity) -> Self {
        match severity.get() {
            0 => Self::Debug,
            1..=3 => Self::Info,
            4 | 5 => Self::Info2,
            6 | 7 => Self::Warn,
            8 => Self::Error,
            9 => Self::Fatal,
            _ => Self::Fatal2,
        }
    }

    /// Numeric OTLP `SeverityNumber` code.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Canonical OTel `severityText` string for this level.
    #[must_use]
    pub const fn as_text(self) -> &'static str {
        match self {
            Self::Unspecified => "UNSPECIFIED",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Info2 => "INFO2",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
            Self::Fatal2 => "FATAL2",
        }
    }
}

impl Serialize for SeverityNumber {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.as_u32())
    }
}

/// An OTLP `LogRecord` (`opentelemetry.proto.logs.v1.LogRecord`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogRecord {
    /// Event timestamp in Unix nanoseconds (`timeUnixNano`).
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub time_unix_nano: u64,
    /// Observed timestamp in Unix nanoseconds (`observedTimeUnixNano`).
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub observed_time_unix_nano: u64,
    /// OTel severity number (`severityNumber`).
    pub severity_number: SeverityNumber,
    /// OTel severity text (`severityText`).
    pub severity_text: String,
    /// Structured or text body (`body`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<AnyValue>,
    /// Semantic-convention and `palisade.*` attributes (`attributes`).
    pub attributes: Vec<KeyValue>,
    /// Number of dropped attributes (`droppedAttributesCount`).
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub dropped_attributes_count: u32,
    /// Optional W3C trace flags (`flags`).
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub flags: u32,
}

/// An OTLP `ScopeLogs` container (`opentelemetry.proto.logs.v1.ScopeLogs`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeLogs {
    /// Producer instrumentation scope.
    pub scope: InstrumentationScope,
    /// Ordered log records emitted under this scope.
    pub log_records: Vec<LogRecord>,
    /// Semantic convention schema URL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_url: String,
}

/// An OTLP `ResourceLogs` container (`opentelemetry.proto.logs.v1.ResourceLogs`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceLogs {
    /// Resource describing the producing service, host, and tenant.
    pub resource: Resource,
    /// Scoped log batches.
    pub scope_logs: Vec<ScopeLogs>,
    /// Semantic convention schema URL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_url: String,
}

/// An OTLP `ExportLogsServiceRequest` (`opentelemetry.proto.collector.logs.v1.ExportLogsServiceRequest`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportLogsServiceRequest {
    /// Grouped resource log batches.
    pub resource_logs: Vec<ResourceLogs>,
}

impl ExportLogsServiceRequest {
    /// Total number of [`LogRecord`] entries across all resource and scope batches.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.resource_logs
            .iter()
            .flat_map(|rl| rl.scope_logs.iter())
            .map(|sl| sl.log_records.len())
            .sum()
    }

    /// Serialises this request as deterministic OTLP/JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OtlpEncodeError::Json`] if JSON serialisation fails.
    pub fn to_otlp_json(&self) -> Result<String, OtlpEncodeError> {
        serde_json::to_string(self).map_err(|e| OtlpEncodeError::Json(e.to_string()))
    }

    /// Serialises this request as deterministic OTLP protobuf wire bytes.
    #[must_use]
    pub fn to_otlp_protobuf(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for rl in &self.resource_logs {
            wire::encode_message_field(&mut out, 1, |sub| encode_resource_logs(sub, rl));
        }
        out
    }
}

/// Options controlling canonical [`Event`] -> OTLP [`LogRecord`] mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogMapperOptions {
    /// Producer service name (`service.name`).
    pub service_name: String,
    /// Producer service version (`service.version`).
    pub service_version: String,
    /// Producer instance identifier (`service.instance.id`).
    pub service_instance_id: String,
    /// Body format (`CanonicalJson` or `Summary`).
    pub body_format: LogBodyFormat,
}

impl Default for LogMapperOptions {
    fn default() -> Self {
        Self {
            service_name: "palisade-server".to_owned(),
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            service_instance_id: "default".to_owned(),
            body_format: LogBodyFormat::CanonicalJson,
        }
    }
}

/// Maps a single canonical [`Event`] into an OTLP [`LogRecord`].
///
/// `observed_time_unix_nano` should be supplied by the caller's injectable clock;
/// when `None`, it defaults to the event's own `time_unix_nano`.
#[must_use]
pub fn event_to_log_record(
    event: &Event,
    observed_time_unix_nano: Option<u64>,
    body_format: LogBodyFormat,
) -> LogRecord {
    let time_unix_nano = micros_to_nanos_u64(event.ts.unix_micros());
    let observed = observed_time_unix_nano.unwrap_or(time_unix_nano);
    let severity_number = SeverityNumber::from_palisade(event.severity);
    let severity_text = severity_number.as_text().to_owned();

    let body_text = match body_format {
        LogBodyFormat::CanonicalJson => event
            .to_canonical_json()
            .unwrap_or_else(|_| format_summary(event)),
        LogBodyFormat::Summary => format_summary(event),
    };

    let mut attributes = Vec::with_capacity(24);

    // Host & OS semantic conventions.
    if let Some(host_name) = event
        .host
        .name
        .as_ref()
        .or(event.host.fqdn.as_ref())
        .map(|n| n.as_str())
    {
        attributes.push(KeyValue::string("host.name", host_name));
    }
    attributes.push(KeyValue::string("host.id", event.host.id.0.to_string()));
    if let Some(os_type) = derive_os_type(event.host.os.as_ref().map(|n| n.as_str())) {
        attributes.push(KeyValue::string("os.type", os_type));
    }

    // Process semantic conventions.
    if let Some(proc_info) = &event.process {
        if let Some(pid) = proc_info.pid {
            attributes.push(KeyValue::int("process.pid", i64::from(pid)));
        }
        if let Some(exe_path) = proc_info
            .image_path_normalised
            .as_ref()
            .or(proc_info.image_path.as_ref())
        {
            attributes.push(KeyValue::string(
                "process.executable.path",
                exe_path.as_str(),
            ));
        }
        if let Some(cmdline) = &proc_info.cmdline {
            attributes.push(KeyValue::string("process.command_line", cmdline.as_str()));
        }
        if let Some(parent_pid) = proc_info.parent.as_ref().and_then(|p| p.pid) {
            attributes.push(KeyValue::int("process.parent_pid", i64::from(parent_pid)));
        }
    }

    // User semantic conventions.
    if let Some(user) = &event.user {
        if let Some(user_name) = format_user_name(user) {
            attributes.push(KeyValue::string("user.name", user_name));
        }
        if let Some(sid) = &user.sid {
            attributes.push(KeyValue::string("user.id", sid.as_str()));
        }
    }

    // File semantic conventions.
    let file_path_opt = event
        .file
        .as_ref()
        .and_then(|f| f.path_normalised.as_ref().or(f.path.as_ref()))
        .or_else(|| event.script.as_ref().and_then(|s| s.path.as_ref()));
    if let Some(file_path) = file_path_opt {
        attributes.push(KeyValue::string("file.path", file_path.as_str()));
        if let Some(file_name) = extract_file_name(file_path.as_str()) {
            attributes.push(KeyValue::string("file.name", file_name));
        }
    }

    // Network semantic conventions.
    if let Some(net) = &event.network {
        if let Some(peer) = net
            .remote_ip
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| net.remote_hostname.as_ref().map(|h| h.as_str().to_owned()))
        {
            attributes.push(KeyValue::string("network.peer.address", peer));
        }
        let server_port = match net.direction {
            Some(Direction::Inbound) => net.local_port.or(net.remote_port),
            _ => net.remote_port.or(net.local_port),
        };
        if let Some(port) = server_port {
            attributes.push(KeyValue::int("server.port", i64::from(port)));
        }
    }

    // Palisade domain attributes.
    attributes.push(KeyValue::string(
        "palisade.event.id",
        event.event_id.to_string(),
    ));
    attributes.push(KeyValue::string(
        "palisade.event.type",
        event.event_type.as_str(),
    ));
    attributes.push(KeyValue::string(
        "palisade.category",
        category_as_str(event.category),
    ));
    attributes.push(KeyValue::string("palisade.action", event.action.as_str()));
    if let Some(policy) = &event.policy {
        if let Some(rule_id) = &policy.rule_id {
            attributes.push(KeyValue::string("palisade.rule.id", rule_id.to_string()));
        }
        if let Some(policy_id) = &policy.id {
            attributes.push(KeyValue::string(
                "palisade.policy.id",
                policy_id.to_string(),
            ));
        }
        if let Some(version) = policy.version {
            attributes.push(KeyValue::int(
                "palisade.policy.version",
                i64::try_from(version).unwrap_or(i64::MAX),
            ));
        }
    }
    attributes.push(KeyValue::string(
        "palisade.outcome",
        outcome_as_str(event.outcome),
    ));
    if let Some(mode) = event.mode {
        attributes.push(KeyValue::string("palisade.mode", mode_as_str(mode)));
    }
    attributes.push(KeyValue::string(
        "palisade.tenant.id",
        event.tenant_id.0.to_string(),
    ));

    LogRecord {
        time_unix_nano,
        observed_time_unix_nano: observed,
        severity_number,
        severity_text,
        body: Some(AnyValue::StringValue(body_text)),
        attributes,
        dropped_attributes_count: 0,
        flags: 0,
    }
}

/// Maps a batch of canonical [`Event`]s into a grouped [`ExportLogsServiceRequest`].
///
/// Events are grouped deterministically by `(tenant_id, host_id)` so each
/// `ResourceLogs` envelope carries the matching `host.*`, `service.*`, and
/// `palisade.tenant.id` resource attributes.
#[must_use]
pub fn events_to_export_request(
    events: &[Event],
    observed_time_unix_nano: Option<u64>,
    options: &LogMapperOptions,
) -> ExportLogsServiceRequest {
    let mut grouped: BTreeMap<(String, String), (Resource, Vec<LogRecord>)> = BTreeMap::new();

    for event in events {
        let tenant_str = event.tenant_id.0.to_string();
        let host_id_str = event.host.id.0.to_string();
        let key = (tenant_str.clone(), host_id_str.clone());

        let entry = grouped.entry(key).or_insert_with(|| {
            let ctx = OtlpResourceContext {
                service_name: options.service_name.clone(),
                service_version: event.host.agent_version.as_ref().map_or_else(
                    || options.service_version.clone(),
                    |v| v.as_str().to_owned(),
                ),
                service_instance_id: options.service_instance_id.clone(),
                host_name: event
                    .host
                    .name
                    .as_ref()
                    .or(event.host.fqdn.as_ref())
                    .map(|n| n.as_str().to_owned()),
                host_id: Some(host_id_str),
                os_type: derive_os_type(event.host.os.as_ref().map(|n| n.as_str())),
                host_arch: event.host.arch.as_ref().map(|a| a.as_str().to_owned()),
                tenant_id: Some(tenant_str),
            };
            (ctx.to_resource(), Vec::new())
        });

        let record = event_to_log_record(event, observed_time_unix_nano, options.body_format);
        entry.1.push(record);
    }

    let resource_logs = grouped
        .into_values()
        .map(|(resource, log_records)| ResourceLogs {
            resource,
            scope_logs: vec![ScopeLogs {
                scope: InstrumentationScope::default(),
                log_records,
                schema_url: OTEL_SCHEMA_URL.to_owned(),
            }],
            schema_url: OTEL_SCHEMA_URL.to_owned(),
        })
        .collect();

    ExportLogsServiceRequest { resource_logs }
}

fn micros_to_nanos_u64(micros: i64) -> u64 {
    if micros <= 0 {
        0
    } else {
        micros.cast_unsigned().saturating_mul(1_000)
    }
}

fn format_summary(event: &Event) -> String {
    format!(
        "[{}] {}: {}",
        event.event_type.as_str(),
        outcome_as_str(event.outcome),
        event.description.as_str()
    )
}

fn format_user_name(user: &crate::events::User) -> Option<String> {
    match (&user.domain, &user.name, &user.upn) {
        (Some(domain), Some(name), _) => Some(format!("{}\\{}", domain.as_str(), name.as_str())),
        (None, Some(name), _) => Some(name.as_str().to_owned()),
        (_, None, Some(upn)) => Some(upn.as_str().to_owned()),
        _ => None,
    }
}

fn extract_file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let name = trimmed
        .rsplit_once(['\\', '/'])
        .map_or(trimmed, |(_, tail)| tail);
    (!name.is_empty()).then_some(name)
}

fn derive_os_type(os_field: Option<&str>) -> Option<String> {
    let raw = os_field?;
    let lower = raw.to_ascii_lowercase();
    if lower.contains("windows") {
        Some("windows".to_owned())
    } else if lower.contains("linux") {
        Some("linux".to_owned())
    } else if lower.contains("darwin") || lower.contains("macos") {
        Some("darwin".to_owned())
    } else if lower.is_empty() {
        None
    } else {
        Some(lower)
    }
}

const fn category_as_str(category: Category) -> &'static str {
    match category {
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

const fn outcome_as_str(outcome: Outcome) -> &'static str {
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

const fn mode_as_str(mode: EventMode) -> &'static str {
    match mode {
        EventMode::Enforce => "enforce",
        EventMode::Monitor => "monitor",
        EventMode::Audit => "audit",
        EventMode::Learning => "learning",
        EventMode::Maintenance => "maintenance",
        EventMode::Simulate => "simulate",
    }
}

fn encode_resource_logs(buf: &mut Vec<u8>, rl: &ResourceLogs) {
    wire::encode_message_field(buf, 1, |sub| wire::encode_resource(sub, &rl.resource));
    for sl in &rl.scope_logs {
        wire::encode_message_field(buf, 2, |sub| encode_scope_logs(sub, sl));
    }
    if !rl.schema_url.is_empty() {
        wire::encode_string_field(buf, 3, &rl.schema_url);
    }
}

fn encode_scope_logs(buf: &mut Vec<u8>, sl: &ScopeLogs) {
    wire::encode_message_field(buf, 1, |sub| wire::encode_scope(sub, &sl.scope));
    for lr in &sl.log_records {
        wire::encode_message_field(buf, 2, |sub| encode_log_record(sub, lr));
    }
    if !sl.schema_url.is_empty() {
        wire::encode_string_field(buf, 3, &sl.schema_url);
    }
}

fn encode_log_record(buf: &mut Vec<u8>, lr: &LogRecord) {
    if lr.time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 1, lr.time_unix_nano);
    }
    if lr.severity_number != SeverityNumber::Unspecified {
        wire::encode_varint_field(buf, 2, u64::from(lr.severity_number.as_u32()));
    }
    if !lr.severity_text.is_empty() {
        wire::encode_string_field(buf, 3, &lr.severity_text);
    }
    if let Some(body) = &lr.body {
        wire::encode_message_field(buf, 5, |sub| wire::encode_any_value(sub, body));
    }
    for kv in &lr.attributes {
        wire::encode_message_field(buf, 6, |sub| wire::encode_key_value(sub, kv));
    }
    if lr.dropped_attributes_count > 0 {
        wire::encode_varint_field(buf, 7, u64::from(lr.dropped_attributes_count));
    }
    if lr.flags > 0 {
        wire::encode_fixed32_field(buf, 8, lr.flags);
    }
    if lr.observed_time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 11, lr.observed_time_unix_nano);
    }
}
