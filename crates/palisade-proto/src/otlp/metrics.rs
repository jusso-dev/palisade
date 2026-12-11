//! OTLP `ExportMetricsServiceRequest` builders for agent and server metrics (#200).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::wire;
use super::{
    InstrumentationScope, KeyValue, OTEL_SCHEMA_URL, OtlpEncodeError, OtlpResourceContext,
    Resource, serialize_u64_as_string, serialize_u64_slice_as_strings,
};

/// OTLP `AggregationTemporality` (`opentelemetry.proto.metrics.v1.AggregationTemporality`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AggregationTemporality {
    /// `AGGREGATION_TEMPORALITY_DELTA` (1).
    Delta = 1,
    /// `AGGREGATION_TEMPORALITY_CUMULATIVE` (2).
    Cumulative = 2,
}

impl Serialize for AggregationTemporality {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(*self as u32)
    }
}

/// Numeric value carried by an OTLP `NumberDataPoint`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MetricNumber {
    /// IEEE-754 double (`asDouble`, protobuf field 4).
    Double(f64),
    /// Signed 64-bit integer (`asInt`, protobuf field 6).
    Int(i64),
}

/// An OTLP `NumberDataPoint` (`opentelemetry.proto.metrics.v1.NumberDataPoint`).
#[derive(Clone, Debug, PartialEq)]
pub struct NumberDataPoint {
    /// Optional start of the measurement window in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// Measurement timestamp in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Measured value.
    pub value: MetricNumber,
    /// Dimension attributes.
    pub attributes: Vec<KeyValue>,
}

impl Serialize for NumberDataPoint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(None)?;
        if !self.attributes.is_empty() {
            map.serialize_entry("attributes", &self.attributes)?;
        }
        if self.start_time_unix_nano != 0 {
            map.serialize_entry("startTimeUnixNano", &self.start_time_unix_nano.to_string())?;
        }
        map.serialize_entry("timeUnixNano", &self.time_unix_nano.to_string())?;
        match self.value {
            MetricNumber::Double(d) => map.serialize_entry("asDouble", &d)?,
            MetricNumber::Int(i) => map.serialize_entry("asInt", &i.to_string())?,
        }
        map.end()
    }
}

/// An OTLP `HistogramDataPoint` (`opentelemetry.proto.metrics.v1.HistogramDataPoint`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistogramDataPoint {
    /// Dimension attributes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<KeyValue>,
    /// Start of the aggregation window in Unix nanoseconds.
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub start_time_unix_nano: u64,
    /// Observation timestamp in Unix nanoseconds.
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub time_unix_nano: u64,
    /// Total observation count.
    #[serde(serialize_with = "serialize_u64_as_string")]
    pub count: u64,
    /// Sum of observed values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sum: Option<f64>,
    /// Counts per bucket (`explicit_bounds.len() + 1`).
    #[serde(serialize_with = "serialize_u64_slice_as_strings")]
    pub bucket_counts: Vec<u64>,
    /// Upper bounds of finite buckets in ascending order.
    pub explicit_bounds: Vec<f64>,
    /// Minimum observed value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    /// Maximum observed value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

/// An OTLP `Gauge` (`opentelemetry.proto.metrics.v1.Gauge`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gauge {
    /// Instantaneous sample points.
    pub data_points: Vec<NumberDataPoint>,
}

/// An OTLP `Sum` (`opentelemetry.proto.metrics.v1.Sum`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sum {
    /// Counter or up-down sum data points.
    pub data_points: Vec<NumberDataPoint>,
    /// Aggregation temporality.
    pub aggregation_temporality: AggregationTemporality,
    /// Whether the sum is monotonically non-decreasing.
    pub is_monotonic: bool,
}

/// An OTLP `Histogram` (`opentelemetry.proto.metrics.v1.Histogram`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Histogram {
    /// Histogram data points.
    pub data_points: Vec<HistogramDataPoint>,
    /// Aggregation temporality.
    pub aggregation_temporality: AggregationTemporality,
}

/// Typed OTLP metric payload.
#[derive(Clone, Debug, PartialEq)]
pub enum MetricData {
    /// Instantaneous gauge (protobuf field 5).
    Gauge(Gauge),
    /// Counter or sum (protobuf field 7).
    Sum(Sum),
    /// Explicit-bucket histogram (protobuf field 9).
    Histogram(Histogram),
}

/// A single OTLP `Metric` (`opentelemetry.proto.metrics.v1.Metric`).
#[derive(Clone, Debug, PartialEq)]
pub struct Metric {
    /// Dotted metric name (for example `palisade.agent.decisions.total`).
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// UCUM unit (for example `"ms"`, `"By"`, `"%"`, `"1"`).
    pub unit: String,
    /// Metric series data.
    pub data: MetricData,
}

impl Serialize for Metric {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        if !self.description.is_empty() {
            map.serialize_entry("description", &self.description)?;
        }
        if !self.unit.is_empty() {
            map.serialize_entry("unit", &self.unit)?;
        }
        match &self.data {
            MetricData::Gauge(g) => map.serialize_entry("gauge", g)?,
            MetricData::Sum(s) => map.serialize_entry("sum", s)?,
            MetricData::Histogram(h) => map.serialize_entry("histogram", h)?,
        }
        map.end()
    }
}

/// An OTLP `ScopeMetrics` container (`opentelemetry.proto.metrics.v1.ScopeMetrics`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeMetrics {
    /// Producer instrumentation scope.
    pub scope: InstrumentationScope,
    /// Metrics recorded under this scope.
    pub metrics: Vec<Metric>,
    /// Semantic convention schema URL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_url: String,
}

/// An OTLP `ResourceMetrics` container (`opentelemetry.proto.metrics.v1.ResourceMetrics`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceMetrics {
    /// Producing resource.
    pub resource: Resource,
    /// Scoped metric collections.
    pub scope_metrics: Vec<ScopeMetrics>,
    /// Semantic convention schema URL.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_url: String,
}

/// An OTLP `ExportMetricsServiceRequest` (`opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportMetricsServiceRequest {
    /// Resource metric batches.
    pub resource_metrics: Vec<ResourceMetrics>,
}

impl ExportMetricsServiceRequest {
    /// Total number of [`Metric`] series across all resource and scope batches.
    #[must_use]
    pub fn metric_count(&self) -> usize {
        self.resource_metrics
            .iter()
            .flat_map(|rm| rm.scope_metrics.iter())
            .map(|sm| sm.metrics.len())
            .sum()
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
        for rm in &self.resource_metrics {
            wire::encode_message_field(&mut out, 1, |sub| encode_resource_metrics(sub, rm));
        }
        out
    }
}

/// Snapshot of an explicit-bucket latency histogram.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HistogramSnapshot {
    /// Explicit bucket upper bounds in ascending order (for example `[0.5, 1.0, 5.0, 25.0, 100.0]`).
    pub explicit_bounds: Vec<f64>,
    /// Observation counts per bucket (`explicit_bounds.len() + 1`).
    pub bucket_counts: Vec<u64>,
    /// Total observation count.
    pub count: u64,
    /// Sum of observed values.
    pub sum: f64,
    /// Optional minimum observed value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    /// Optional maximum observed value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

/// Snapshot of Palisade endpoint agent operational metrics (#200).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentMetricsSnapshot {
    /// Cumulative decisions keyed by `(outcome, category)`.
    pub decisions: BTreeMap<(String, String), u64>,
    /// Policy evaluation latency histogram in milliseconds.
    pub decision_latency_ms: HistogramSnapshot,
    /// Policy lookup cache hit rate (`0.0..=1.0`).
    pub cache_hit_rate: f64,
    /// Local durable event spool size in bytes.
    pub spool_size_bytes: u64,
    /// Local durable event spool queued record count.
    pub spool_events: u64,
    /// Total dropped events.
    pub dropped_count: u64,
    /// Total throttled events.
    pub throttled_count: u64,
    /// Kernel driver / enforcement hook health (`true` = healthy).
    pub driver_healthy: bool,
    /// Agent process CPU utilisation percentage (`0.0..=100.0`).
    pub cpu_percent: f64,
    /// Agent process resident memory usage in bytes.
    pub memory_bytes: u64,
}

/// Snapshot of Palisade management server operational metrics (#200).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerMetricsSnapshot {
    /// Current event ingestion rate (events per second).
    pub ingest_events_per_sec: f64,
    /// Cumulative events ingested since server start.
    pub ingest_events_total: u64,
    /// Current outbound queue depths keyed by destination name.
    pub queue_depths: BTreeMap<String, u64>,
    /// Management API request latency histogram in milliseconds.
    pub api_latency_ms: HistogramSnapshot,
    /// Active database pool connections.
    pub db_pool_active: u64,
    /// Idle database pool connections.
    pub db_pool_idle: u64,
    /// Configured maximum database pool connections.
    pub db_pool_max: u64,
    /// Cumulative alert rule evaluations.
    pub alert_rule_evaluations_total: u64,
    /// Cumulative alert rule matches.
    pub alert_rule_matches_total: u64,
}

/// Builds an OTLP [`ExportMetricsServiceRequest`] from an [`AgentMetricsSnapshot`].
#[must_use]
pub fn build_agent_metrics_request(
    resource_ctx: &OtlpResourceContext,
    snapshot: &AgentMetricsSnapshot,
    start_time_unix_nano: u64,
    time_unix_nano: u64,
) -> ExportMetricsServiceRequest {
    let decision_points: Vec<NumberDataPoint> = snapshot
        .decisions
        .iter()
        .map(|((outcome, category), &count)| NumberDataPoint {
            start_time_unix_nano,
            time_unix_nano,
            value: MetricNumber::Int(i64::try_from(count).unwrap_or(i64::MAX)),
            attributes: vec![
                KeyValue::string("palisade.outcome", outcome),
                KeyValue::string("palisade.category", category),
            ],
        })
        .collect();

    let metrics = vec![
        Metric {
            name: "palisade.agent.decisions.total".to_owned(),
            description: "Total endpoint enforcement decisions by outcome and category".to_owned(),
            unit: "{decision}".to_owned(),
            data: MetricData::Sum(Sum {
                data_points: decision_points,
                aggregation_temporality: AggregationTemporality::Cumulative,
                is_monotonic: true,
            }),
        },
        Metric {
            name: "palisade.agent.decision.latency".to_owned(),
            description: "Endpoint policy decision latency distribution".to_owned(),
            unit: "ms".to_owned(),
            data: MetricData::Histogram(Histogram {
                data_points: vec![histogram_point(
                    &snapshot.decision_latency_ms,
                    start_time_unix_nano,
                    time_unix_nano,
                    Vec::new(),
                )],
                aggregation_temporality: AggregationTemporality::Cumulative,
            }),
        },
        gauge_double(
            "palisade.agent.cache.hit_rate",
            "Policy evaluation cache hit ratio",
            "1",
            snapshot.cache_hit_rate,
            time_unix_nano,
            Vec::new(),
        ),
        gauge_int(
            "palisade.agent.spool.size",
            "Local durable event spool disk footprint",
            "By",
            snapshot.spool_size_bytes,
            time_unix_nano,
            Vec::new(),
        ),
        gauge_int(
            "palisade.agent.spool.events",
            "Events currently buffered in the local durable spool",
            "{event}",
            snapshot.spool_events,
            time_unix_nano,
            Vec::new(),
        ),
        sum_int(
            "palisade.agent.events.dropped",
            "Total events dropped by the endpoint pipeline",
            "{event}",
            snapshot.dropped_count,
            start_time_unix_nano,
            time_unix_nano,
            Vec::new(),
        ),
        sum_int(
            "palisade.agent.events.throttled",
            "Total events throttled by the endpoint pipeline",
            "{event}",
            snapshot.throttled_count,
            start_time_unix_nano,
            time_unix_nano,
            Vec::new(),
        ),
        gauge_int(
            "palisade.agent.driver.health",
            "Endpoint enforcement driver health status (1=healthy, 0=degraded)",
            "1",
            u64::from(snapshot.driver_healthy),
            time_unix_nano,
            Vec::new(),
        ),
        gauge_double(
            "palisade.agent.cpu.utilization",
            "Endpoint agent CPU utilisation percentage",
            "%",
            snapshot.cpu_percent,
            time_unix_nano,
            Vec::new(),
        ),
        gauge_int(
            "palisade.agent.memory.usage",
            "Endpoint agent resident memory usage",
            "By",
            snapshot.memory_bytes,
            time_unix_nano,
            Vec::new(),
        ),
    ];

    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: resource_ctx.to_resource(),
            scope_metrics: vec![ScopeMetrics {
                scope: InstrumentationScope::default(),
                metrics,
                schema_url: OTEL_SCHEMA_URL.to_owned(),
            }],
            schema_url: OTEL_SCHEMA_URL.to_owned(),
        }],
    }
}

/// Builds an OTLP [`ExportMetricsServiceRequest`] from a [`ServerMetricsSnapshot`].
#[must_use]
pub fn build_server_metrics_request(
    resource_ctx: &OtlpResourceContext,
    snapshot: &ServerMetricsSnapshot,
    start_time_unix_nano: u64,
    time_unix_nano: u64,
) -> ExportMetricsServiceRequest {
    let queue_points: Vec<NumberDataPoint> = snapshot
        .queue_depths
        .iter()
        .map(|(destination, &depth)| NumberDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano,
            value: MetricNumber::Int(i64::try_from(depth).unwrap_or(i64::MAX)),
            attributes: vec![KeyValue::string("palisade.destination", destination)],
        })
        .collect();

    let db_pool_points = vec![
        NumberDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano,
            value: MetricNumber::Int(i64::try_from(snapshot.db_pool_active).unwrap_or(i64::MAX)),
            attributes: vec![KeyValue::string("state", "active")],
        },
        NumberDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano,
            value: MetricNumber::Int(i64::try_from(snapshot.db_pool_idle).unwrap_or(i64::MAX)),
            attributes: vec![KeyValue::string("state", "idle")],
        },
        NumberDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano,
            value: MetricNumber::Int(i64::try_from(snapshot.db_pool_max).unwrap_or(i64::MAX)),
            attributes: vec![KeyValue::string("state", "max")],
        },
    ];

    let metrics = vec![
        gauge_double(
            "palisade.server.ingest.rate",
            "Current server event ingestion rate",
            "{event}/s",
            snapshot.ingest_events_per_sec,
            time_unix_nano,
            Vec::new(),
        ),
        sum_int(
            "palisade.server.ingest.events.total",
            "Total events ingested by the management server",
            "{event}",
            snapshot.ingest_events_total,
            start_time_unix_nano,
            time_unix_nano,
            Vec::new(),
        ),
        Metric {
            name: "palisade.server.export.queue_depth".to_owned(),
            description: "Current pending export queue depth per destination".to_owned(),
            unit: "{event}".to_owned(),
            data: MetricData::Gauge(Gauge {
                data_points: queue_points,
            }),
        },
        Metric {
            name: "palisade.server.api.latency".to_owned(),
            description: "Management REST API request latency distribution".to_owned(),
            unit: "ms".to_owned(),
            data: MetricData::Histogram(Histogram {
                data_points: vec![histogram_point(
                    &snapshot.api_latency_ms,
                    start_time_unix_nano,
                    time_unix_nano,
                    Vec::new(),
                )],
                aggregation_temporality: AggregationTemporality::Cumulative,
            }),
        },
        Metric {
            name: "palisade.server.db.pool.connections".to_owned(),
            description: "Database connection pool utilisation by state".to_owned(),
            unit: "{connection}".to_owned(),
            data: MetricData::Gauge(Gauge {
                data_points: db_pool_points,
            }),
        },
        sum_int(
            "palisade.server.alert.evaluations.total",
            "Total alert rule evaluations executed",
            "{evaluation}",
            snapshot.alert_rule_evaluations_total,
            start_time_unix_nano,
            time_unix_nano,
            Vec::new(),
        ),
        sum_int(
            "palisade.server.alert.matches.total",
            "Total alert rule matches fired",
            "{match}",
            snapshot.alert_rule_matches_total,
            start_time_unix_nano,
            time_unix_nano,
            Vec::new(),
        ),
    ];

    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: resource_ctx.to_resource(),
            scope_metrics: vec![ScopeMetrics {
                scope: InstrumentationScope::default(),
                metrics,
                schema_url: OTEL_SCHEMA_URL.to_owned(),
            }],
            schema_url: OTEL_SCHEMA_URL.to_owned(),
        }],
    }
}

fn gauge_double(
    name: &str,
    description: &str,
    unit: &str,
    value: f64,
    time_unix_nano: u64,
    attributes: Vec<KeyValue>,
) -> Metric {
    Metric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: MetricData::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                start_time_unix_nano: 0,
                time_unix_nano,
                value: MetricNumber::Double(value),
                attributes,
            }],
        }),
    }
}

fn gauge_int(
    name: &str,
    description: &str,
    unit: &str,
    value: u64,
    time_unix_nano: u64,
    attributes: Vec<KeyValue>,
) -> Metric {
    Metric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: MetricData::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                start_time_unix_nano: 0,
                time_unix_nano,
                value: MetricNumber::Int(i64::try_from(value).unwrap_or(i64::MAX)),
                attributes,
            }],
        }),
    }
}

fn sum_int(
    name: &str,
    description: &str,
    unit: &str,
    value: u64,
    start_time_unix_nano: u64,
    time_unix_nano: u64,
    attributes: Vec<KeyValue>,
) -> Metric {
    Metric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: MetricData::Sum(Sum {
            data_points: vec![NumberDataPoint {
                start_time_unix_nano,
                time_unix_nano,
                value: MetricNumber::Int(i64::try_from(value).unwrap_or(i64::MAX)),
                attributes,
            }],
            aggregation_temporality: AggregationTemporality::Cumulative,
            is_monotonic: true,
        }),
    }
}

fn histogram_point(
    snap: &HistogramSnapshot,
    start_time_unix_nano: u64,
    time_unix_nano: u64,
    attributes: Vec<KeyValue>,
) -> HistogramDataPoint {
    HistogramDataPoint {
        attributes,
        start_time_unix_nano,
        time_unix_nano,
        count: snap.count,
        sum: Some(snap.sum),
        bucket_counts: snap.bucket_counts.clone(),
        explicit_bounds: snap.explicit_bounds.clone(),
        min: snap.min,
        max: snap.max,
    }
}

fn encode_resource_metrics(buf: &mut Vec<u8>, rm: &ResourceMetrics) {
    wire::encode_message_field(buf, 1, |sub| wire::encode_resource(sub, &rm.resource));
    for sm in &rm.scope_metrics {
        wire::encode_message_field(buf, 2, |sub| encode_scope_metrics(sub, sm));
    }
    if !rm.schema_url.is_empty() {
        wire::encode_string_field(buf, 3, &rm.schema_url);
    }
}

fn encode_scope_metrics(buf: &mut Vec<u8>, sm: &ScopeMetrics) {
    wire::encode_message_field(buf, 1, |sub| wire::encode_scope(sub, &sm.scope));
    for metric in &sm.metrics {
        wire::encode_message_field(buf, 2, |sub| encode_metric(sub, metric));
    }
    if !sm.schema_url.is_empty() {
        wire::encode_string_field(buf, 3, &sm.schema_url);
    }
}

fn encode_metric(buf: &mut Vec<u8>, m: &Metric) {
    if !m.name.is_empty() {
        wire::encode_string_field(buf, 1, &m.name);
    }
    if !m.description.is_empty() {
        wire::encode_string_field(buf, 2, &m.description);
    }
    if !m.unit.is_empty() {
        wire::encode_string_field(buf, 3, &m.unit);
    }
    match &m.data {
        MetricData::Gauge(g) => {
            wire::encode_message_field(buf, 5, |sub| {
                for dp in &g.data_points {
                    wire::encode_message_field(sub, 1, |elem| encode_number_dp(elem, dp));
                }
            });
        }
        MetricData::Sum(s) => {
            wire::encode_message_field(buf, 7, |sub| {
                for dp in &s.data_points {
                    wire::encode_message_field(sub, 1, |elem| encode_number_dp(elem, dp));
                }
                wire::encode_varint_field(sub, 2, u64::from(s.aggregation_temporality as u32));
                if s.is_monotonic {
                    wire::encode_bool_field(sub, 3, true);
                }
            });
        }
        MetricData::Histogram(h) => {
            wire::encode_message_field(buf, 9, |sub| {
                for dp in &h.data_points {
                    wire::encode_message_field(sub, 1, |elem| encode_histogram_dp(elem, dp));
                }
                wire::encode_varint_field(sub, 2, u64::from(h.aggregation_temporality as u32));
            });
        }
    }
}

fn encode_number_dp(buf: &mut Vec<u8>, dp: &NumberDataPoint) {
    if dp.start_time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 2, dp.start_time_unix_nano);
    }
    if dp.time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 3, dp.time_unix_nano);
    }
    match dp.value {
        MetricNumber::Double(d) => wire::encode_double_field(buf, 4, d),
        MetricNumber::Int(i) => wire::encode_sfixed64_field(buf, 6, i),
    }
    for kv in &dp.attributes {
        wire::encode_message_field(buf, 7, |sub| wire::encode_key_value(sub, kv));
    }
}

fn encode_histogram_dp(buf: &mut Vec<u8>, dp: &HistogramDataPoint) {
    if dp.start_time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 2, dp.start_time_unix_nano);
    }
    if dp.time_unix_nano != 0 {
        wire::encode_fixed64_field(buf, 3, dp.time_unix_nano);
    }
    wire::encode_fixed64_field(buf, 4, dp.count);
    if let Some(sum) = dp.sum {
        wire::encode_double_field(buf, 5, sum);
    }
    wire::encode_packed_fixed64_field(buf, 6, &dp.bucket_counts);
    wire::encode_packed_double_field(buf, 7, &dp.explicit_bounds);
    for kv in &dp.attributes {
        wire::encode_message_field(buf, 9, |sub| wire::encode_key_value(sub, kv));
    }
    if let Some(min) = dp.min {
        wire::encode_double_field(buf, 11, min);
    }
    if let Some(max) = dp.max {
        wire::encode_double_field(buf, 12, max);
    }
}
