//! OTLP `ExportTraceServiceRequest` span model and builders (#200).
//!
//! Covers server management API requests and policy compile/deploy pipelines.

#![forbid(unsafe_code)]

use std::fmt;

use serde::Serialize;

use super::wire;
use super::{
    InstrumentationScope, KeyValue, OTEL_SCHEMA_URL, OtlpEncodeError, OtlpResourceContext,
    Resource, is_zero_u32, serialize_u64_as_string,
};

/// 128-bit W3C trace identifier (`traceId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceId(pub [u8; 16]);

impl TraceId {
    /// Returns the raw 16 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Formats as 32 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        bytes_to_hex(&self.0)
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for TraceId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

/// 64-bit W3C span identifier (`spanId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpanId(pub [u8; 8]);

impl SpanId {
    /// Returns the raw 8 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Formats as 16 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        bytes_to_hex(&self.0)
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for SpanId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

/// OTLP `SpanKind` (`opentelemetry.proto.trace.v1.Span.SpanKind`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum SpanKind {
    /// `SPAN_KIND_UNSPECIFIED` (0).
    Unspecified = 0,
    /// `SPAN_KIND_INTERNAL` (1).
    #[default]
    Internal = 1,
    /// `SPAN_KIND_SERVER` (2).
    Server = 2,
    /// `SPAN_KIND_CLIENT` (3).
    Client = 3,
    /// `SPAN_KIND_PRODUCER` (4).
    Producer = 4,
    /// `SPAN_KIND_CONSUMER` (5).
    Consumer = 5,
}

impl Serialize for SpanKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(*self as u32)
    }
}

/// OTLP `StatusCode` (`opentelemetry.proto.trace.v1.Status.StatusCode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum SpanStatusCode {
    /// `STATUS_CODE_UNSET` (0).
    #[default]
    Unset = 0,
    /// `STATUS_CODE_OK` (1).
    Ok = 1,
    /// `STATUS_CODE_ERROR` (2).
    Error = 2,
}

impl Serialize for SpanStatusCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(*self as u32)
    }
}

/// OTLP `Status` (`opentelemetry.proto.trace.v1.Status`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpanStatus {
    /// Optional human-readable error message.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// Status code (`Unset`, `Ok`, or `Error`).
    pub code: SpanStatusCode,
}

/// A timed event attached to a [`Span`] (`opentelemetry.proto.trace.v1.Span.Event`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpanEvent {
    /// Timestamp in Unix nanoseconds.
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub time_unix_nano: u64,
    /// Event name.
    pub name: String,
    /// Event attributes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<KeyValue>,
}

/// An OTLP `Span` (`opentelemetry.proto.trace.v1.Span`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Span {
    /// 128-bit trace ID.
    pub trace_id: TraceId,
    /// 64-bit span ID.
    pub span_id: SpanId,
    /// Optional parent span ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<SpanId>,
    /// Span operation name.
    pub name: String,
    /// Span kind.
    pub kind: SpanKind,
    /// Span start time in Unix nanoseconds.
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub start_time_unix_nano: u64,
    /// Span end time in Unix nanoseconds.
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub end_time_unix_nano: u64,
    /// Span attributes.
    pub attributes: Vec<KeyValue>,
    /// Dropped attributes count.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub dropped_attributes_count: u32,
    /// Timed span events.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<SpanEvent>,
    /// Terminal span status.
    pub status: SpanStatus,
}

/// An OTLP `ScopeSpans` container (`opentelemetry.proto.trace.v1.ScopeSpans`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeSpans {
    /// Producer instrumentation scope.
    pub scope: InstrumentationScope,
    /// Spans recorded under this scope.
    pub spans: Vec<Span>,
    /// Semantic convention schema URL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_url: String,
}

/// An OTLP `ResourceSpans` container (`opentelemetry.proto.trace.v1.ResourceSpans`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceSpans {
    /// Producing resource.
    pub resource: Resource,
    /// Scoped span collections.
    pub scope_spans: Vec<ScopeSpans>,
    /// Semantic convention schema URL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_url: String,
}

/// An OTLP `ExportTraceServiceRequest` (`opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportTraceServiceRequest {
    /// Resource span batches.
    pub resource_spans: Vec<ResourceSpans>,
}

impl ExportTraceServiceRequest {
    /// Total number of [`Span`] records in this request.
    #[must_use]
    pub fn span_count(&self) -> usize {
        self.resource_spans
            .iter()
            .flat_map(|rs| rs.scope_spans.iter())
            .map(|ss| ss.spans.len())
            .sum()
    }

    /// Wraps `spans` under a single resource and default instrumentation scope.
    #[must_use]
    pub fn from_spans(resource_ctx: &OtlpResourceContext, spans: Vec<Span>) -> Self {
        Self {
            resource_spans: vec![ResourceSpans {
                resource: resource_ctx.to_resource(),
                scope_spans: vec![ScopeSpans {
                    scope: InstrumentationScope::default(),
                    spans,
                    schema_url: OTEL_SCHEMA_URL.to_owned(),
                }],
                schema_url: OTEL_SCHEMA_URL.to_owned(),
            }],
        }
    }

    /// Serialises this request as deterministic OTLP/JSON.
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
        for rs in &self.resource_spans {
            wire::encode_message_field(&mut out, 1, |sub| encode_resource_spans(sub, rs));
        }
        out
    }
}

/// Parameters for building a management server HTTP API request span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRequestSpanInput<'a> {
    /// Trace identifier.
    pub trace_id: TraceId,
    /// Span identifier.
    pub span_id: SpanId,
    /// Optional parent span identifier.
    pub parent_span_id: Option<SpanId>,
    /// HTTP method (`GET`, `POST`, `PUT`, `DELETE`, ...).
    pub method: &'a str,
    /// Route template or path (for example `/api/v1/policies`).
    pub route: &'a str,
    /// HTTP status code (for example `200`, `403`, `500`).
    pub status_code: u16,
    /// Acting tenant ID.
    pub tenant_id: &'a str,
    /// Correlation request ID.
    pub request_id: &'a str,
    /// Span start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// Span end timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u64,
}

/// Builds a [`Span`] representing one server management API request.
#[must_use]
pub fn api_request_span(input: &ApiRequestSpanInput<'_>) -> Span {
    let status = if input.status_code >= 500 {
        SpanStatus {
            message: format!("HTTP {}", input.status_code),
            code: SpanStatusCode::Error,
        }
    } else {
        SpanStatus {
            message: String::new(),
            code: SpanStatusCode::Ok,
        }
    };

    Span {
        trace_id: input.trace_id,
        span_id: input.span_id,
        parent_span_id: input.parent_span_id,
        name: format!("{} {}", input.method, input.route),
        kind: SpanKind::Server,
        start_time_unix_nano: input.start_time_unix_nano,
        end_time_unix_nano: input.end_time_unix_nano,
        attributes: vec![
            KeyValue::string("http.request.method", input.method),
            KeyValue::string("http.route", input.route),
            KeyValue::int("http.response.status_code", i64::from(input.status_code)),
            KeyValue::string("palisade.tenant.id", input.tenant_id),
            KeyValue::string("palisade.request.id", input.request_id),
        ],
        dropped_attributes_count: 0,
        events: Vec::new(),
        status,
    }
}

/// Parameters for building a policy compile or deploy pipeline span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPipelineSpanInput<'a> {
    /// Trace identifier.
    pub trace_id: TraceId,
    /// Span identifier.
    pub span_id: SpanId,
    /// Optional parent span identifier (for linking compile -> deploy stages).
    pub parent_span_id: Option<SpanId>,
    /// Pipeline stage name (`"compile"` or `"deploy"`).
    pub stage: &'a str,
    /// Owning tenant ID.
    pub tenant_id: &'a str,
    /// Policy identifier.
    pub policy_id: &'a str,
    /// Policy revision number.
    pub policy_version: u64,
    /// Optional deployment ring name (for example `"canary"` or `"production"`).
    pub deploy_ring: Option<&'a str>,
    /// Number of rules compiled or target devices in the ring.
    pub item_count: u64,
    /// Span start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// Span end timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u64,
    /// Optional error message if the stage failed.
    pub error: Option<&'a str>,
}

/// Builds a [`Span`] representing a policy compile or deploy pipeline stage.
#[must_use]
pub fn policy_pipeline_span(input: &PolicyPipelineSpanInput<'_>) -> Span {
    let mut attributes = vec![
        KeyValue::string("palisade.tenant.id", input.tenant_id),
        KeyValue::string("palisade.policy.id", input.policy_id),
        KeyValue::int(
            "palisade.policy.version",
            i64::try_from(input.policy_version).unwrap_or(i64::MAX),
        ),
        KeyValue::string("palisade.pipeline.stage", input.stage),
        KeyValue::int(
            "palisade.pipeline.item_count",
            i64::try_from(input.item_count).unwrap_or(i64::MAX),
        ),
    ];
    if let Some(ring) = input.deploy_ring {
        attributes.push(KeyValue::string("palisade.deploy.ring", ring));
    }

    let status = match input.error {
        Some(err) => SpanStatus {
            message: err.to_owned(),
            code: SpanStatusCode::Error,
        },
        None => SpanStatus {
            message: String::new(),
            code: SpanStatusCode::Ok,
        },
    };

    Span {
        trace_id: input.trace_id,
        span_id: input.span_id,
        parent_span_id: input.parent_span_id,
        name: format!("policy.{}", input.stage),
        kind: SpanKind::Internal,
        start_time_unix_nano: input.start_time_unix_nano,
        end_time_unix_nano: input.end_time_unix_nano,
        attributes,
        dropped_attributes_count: 0,
        events: Vec::new(),
        status,
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn encode_resource_spans(buf: &mut Vec<u8>, rs: &ResourceSpans) {
    wire::encode_message_field(buf, 1, |sub| wire::encode_resource(sub, &rs.resource));
    for ss in &rs.scope_spans {
        wire::encode_message_field(buf, 2, |sub| encode_scope_spans(sub, ss));
    }
    if !rs.schema_url.is_empty() {
        wire::encode_string_field(buf, 3, &rs.schema_url);
    }
}

fn encode_scope_spans(buf: &mut Vec<u8>, ss: &ScopeSpans) {
    wire::encode_message_field(buf, 1, |sub| wire::encode_scope(sub, &ss.scope));
    for span in &ss.spans {
        wire::encode_message_field(buf, 2, |sub| encode_span(sub, span));
    }
    if !ss.schema_url.is_empty() {
        wire::encode_string_field(buf, 3, &ss.schema_url);
    }
}

fn encode_span(buf: &mut Vec<u8>, span: &Span) {
    wire::encode_bytes_field(buf, 1, span.trace_id.as_bytes());
    wire::encode_bytes_field(buf, 2, span.span_id.as_bytes());
    if let Some(parent) = &span.parent_span_id {
        wire::encode_bytes_field(buf, 4, parent.as_bytes());
    }
    if !span.name.is_empty() {
        wire::encode_string_field(buf, 5, &span.name);
    }
    if span.kind != SpanKind::Unspecified {
        wire::encode_varint_field(buf, 6, u64::from(span.kind as u32));
    }
    if span.start_time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 7, span.start_time_unix_nano);
    }
    if span.end_time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 8, span.end_time_unix_nano);
    }
    for kv in &span.attributes {
        wire::encode_message_field(buf, 9, |sub| wire::encode_key_value(sub, kv));
    }
    if span.dropped_attributes_count > 0 {
        wire::encode_varint_field(buf, 10, u64::from(span.dropped_attributes_count));
    }
    for ev in &span.events {
        wire::encode_message_field(buf, 11, |sub| {
            if ev.time_unix_nano != 0 {
                wire::encode_fixed64_field(sub, 1, ev.time_unix_nano);
            }
            if !ev.name.is_empty() {
                wire::encode_string_field(sub, 2, &ev.name);
            }
            for kv in &ev.attributes {
                wire::encode_message_field(sub, 3, |attr| wire::encode_key_value(attr, kv));
            }
        });
    }
    if span.status.code != SpanStatusCode::Unset || !span.status.message.is_empty() {
        wire::encode_message_field(buf, 15, |sub| {
            if !span.status.message.is_empty() {
                wire::encode_string_field(sub, 2, &span.status.message);
            }
            if span.status.code != SpanStatusCode::Unset {
                wire::encode_varint_field(sub, 3, u64::from(span.status.code as u32));
            }
        });
    }
}
