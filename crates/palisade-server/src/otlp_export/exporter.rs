//! Tenant-isolated OTLP batch exporter and pluggable collector transport (#200).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use palisade_proto::events::{
    CURRENT, Category, Description, Event, EventMode, EventType, Host, HostId, Name, Outcome,
    Severity, TenantId, Timestamp, Token, Uuid7,
};
use palisade_proto::otlp::logs::{LogBodyFormat, LogMapperOptions, events_to_export_request};
use palisade_proto::otlp::metrics::{
    ExportMetricsServiceRequest, ServerMetricsSnapshot, build_server_metrics_request,
};
use palisade_proto::otlp::traces::{ExportTraceServiceRequest, Span};
use palisade_proto::otlp::{
    OtlpCompression, OtlpConfigError, OtlpExportMode, OtlpExporterConfig, OtlpProtocol,
    OtlpResourceContext, OtlpTlsConfig,
};
use palisade_proto::pki::Clock;
use serde::Serialize;

use super::transport::HttpOtlpTransport;
use crate::mgmt::tracked::{Part, Tracked, lock_tracked, part};
use crate::siem_export::destination::gzip;
use crate::webhooks::ssrf::SsrfPolicy;

/// Maximum pending canonical events buffered per tenant before oldest-drop protection triggers.
pub const MAX_PENDING_EVENTS_PER_TENANT: usize = 50_000;
/// Maximum pending trace spans buffered per tenant.
pub const MAX_PENDING_SPANS_PER_TENANT: usize = 10_000;
/// Default tick interval for the periodic background OTLP flush worker.
pub const DEFAULT_FLUSH_WORKER_TICK: Duration = Duration::from_secs(1);
/// Maximum number of tenants flushed concurrently during one periodic flush pass.
pub const MAX_CONCURRENT_TENANT_FLUSHES: usize = 8;
/// Maximum batches per signal drained per tenant during one periodic flush tick.
pub const MAX_BATCHES_PER_TICK: usize = 16;

/// OTLP telemetry signal class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpSignal {
    /// Logs (`ExportLogsServiceRequest`).
    Logs,
    /// Metrics (`ExportMetricsServiceRequest`).
    Metrics,
    /// Traces (`ExportTraceServiceRequest`).
    Traces,
}

impl OtlpSignal {
    /// Signal path token (`"logs"`, `"metrics"`, or `"traces"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logs => "logs",
            Self::Metrics => "metrics",
            Self::Traces => "traces",
        }
    }
}

/// One encoded OTLP delivery payload handed to an [`OtlpTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpDeliveryRequest {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Telemetry signal (`logs`, `metrics`, or `traces`).
    pub signal: OtlpSignal,
    /// Wire protocol (`grpc`, `http_protobuf`, or `http_json`).
    pub protocol: OtlpProtocol,
    /// Resolved HTTPS signal endpoint URL.
    pub endpoint: String,
    /// Wire `Content-Type`.
    pub content_type: String,
    /// Optional `Content-Encoding` (`Some("gzip")` when compressed).
    pub content_encoding: Option<String>,
    /// Outbound header names mapped to **secret-ref names only**.
    pub header_refs: BTreeMap<String, String>,
    /// TLS CA and optional mutual-TLS secret-ref settings.
    pub tls: OtlpTlsConfig,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Encoded (and optionally gzip-compressed) wire payload bytes.
    pub payload: Vec<u8>,
    /// Number of events, metric series, or spans in this payload.
    pub item_count: usize,
}

/// Successful response from an OTLP collector transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OtlpDeliveryResponse {
    /// HTTP status code (or mapped gRPC status).
    pub status_code: u16,
    /// Short human-readable delivery status detail.
    pub detail: String,
}

/// Transport-layer failure returned by [`OtlpTransport::send`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpTransportError {
    /// Failure description (never contains secret values).
    pub detail: String,
    /// Whether the failure is transient and eligible for retry.
    pub retryable: bool,
    /// Optional HTTP status returned by the collector.
    pub status_code: Option<u16>,
}

impl fmt::Display for OtlpTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for OtlpTransportError {}

/// Pluggable asynchronous transport for delivering OTLP payloads to a collector.
pub trait OtlpTransport: Send + Sync {
    /// Sends one encoded OTLP delivery request to the configured collector.
    fn send<'a>(
        &'a self,
        request: OtlpDeliveryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OtlpDeliveryResponse, OtlpTransportError>> + Send + 'a>>;
}

/// Default transport used when no live network OTLP collector transport is attached.
#[derive(Clone, Debug, Default)]
pub struct NoopOtlpTransport;

impl OtlpTransport for NoopOtlpTransport {
    fn send<'a>(
        &'a self,
        request: OtlpDeliveryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OtlpDeliveryResponse, OtlpTransportError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(OtlpDeliveryResponse {
                status_code: 200,
                detail: format!(
                    "accepted {} {} payload ({} bytes, local noop transport)",
                    request.item_count,
                    request.signal.as_str(),
                    request.payload.len()
                ),
            })
        })
    }
}

/// Recording mock collector transport for integration and unit tests.
#[derive(Debug, Default)]
pub struct MockOtlpTransport {
    deliveries: Mutex<Vec<OtlpDeliveryRequest>>,
    next_error: Mutex<Option<OtlpTransportError>>,
}

impl MockOtlpTransport {
    /// Creates an empty recording mock transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures a failure returned by the next [`OtlpTransport::send`] call.
    pub fn fail_next(&self, err: OtlpTransportError) {
        *self
            .next_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(err);
    }

    /// Returns a snapshot of all recorded delivery requests in send order.
    #[must_use]
    pub fn deliveries(&self) -> Vec<OtlpDeliveryRequest> {
        self.deliveries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl OtlpTransport for MockOtlpTransport {
    fn send<'a>(
        &'a self,
        request: OtlpDeliveryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OtlpDeliveryResponse, OtlpTransportError>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Some(err) = self
                .next_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                return Err(err);
            }
            let len = request.payload.len();
            let count = request.item_count;
            let sig = request.signal.as_str();
            self.deliveries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(request);
            Ok(OtlpDeliveryResponse {
                status_code: 200,
                detail: format!("mock collector accepted {count} {sig} items ({len} bytes)"),
            })
        })
    }
}

/// Service-level errors returned by [`OtlpExportService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtlpExportError {
    /// Exporter configuration failed validation.
    InvalidConfig(OtlpConfigError),
    /// Collector endpoint was refused by the SSRF egress policy.
    InvalidEndpoint(String),
    /// Tenant has no OTLP exporter configured.
    NotConfigured,
    /// Tenant OTLP mode does not include server-side export (`mode = agent_direct`).
    ServerModeDisabled,
    /// Another flush is already in progress for this tenant.
    FlushInProgress,
    /// Payload encoding failed.
    Encode(String),
    /// Collector transport returned an error.
    Transport(OtlpTransportError),
}

impl fmt::Display for OtlpExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(e) => write!(f, "{e}"),
            Self::InvalidEndpoint(msg) => write!(f, "invalid OTLP endpoint: {msg}"),
            Self::NotConfigured => f.write_str("no OTLP exporter is configured for this tenant"),
            Self::ServerModeDisabled => {
                f.write_str("OTLP exporter is configured for agent_direct mode only")
            }
            Self::FlushInProgress => {
                f.write_str("an OTLP flush is already in progress for this tenant")
            }
            Self::Encode(msg) => write!(f, "OTLP encoding error: {msg}"),
            Self::Transport(e) => write!(f, "OTLP collector delivery failed: {e}"),
        }
    }
}

impl std::error::Error for OtlpExportError {}

/// Per-tenant operational status for `/api/v1/integrations/otlp/status`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OtlpTenantStatus {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Whether an OTLP exporter is configured for this tenant.
    pub configured: bool,
    /// Configured export topology mode, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<OtlpExportMode>,
    /// Configured wire protocol, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<OtlpProtocol>,
    /// Configured collector HTTPS endpoint, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Configured compression, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<OtlpCompression>,
    /// Currently queued events awaiting flush.
    pub queue_depth: usize,
    /// Currently queued trace spans awaiting flush.
    pub pending_span_count: usize,
    /// Successful OTLP batches delivered.
    pub batches_sent: u64,
    /// Failed OTLP batch attempts.
    pub batches_failed: u64,
    /// Total canonical events exported.
    pub events_exported: u64,
    /// Total events dropped due to tenant queue overflow.
    pub events_dropped: u64,
    /// Total metric snapshots exported.
    pub metrics_exported: u64,
    /// Total trace spans exported.
    pub spans_exported: u64,
    /// Unix timestamp in milliseconds of the last successful export, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_export_unix_ms: Option<i64>,
    /// Most recent delivery error, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Result returned by `/api/v1/integrations/otlp/test`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OtlpTestResult {
    /// Whether the collector accepted the synthetic probe.
    pub ok: bool,
    /// Configured protocol used.
    pub protocol: OtlpProtocol,
    /// Resolved HTTPS logs endpoint probed.
    pub endpoint: String,
    /// Collector status code, if a response was received.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Diagnostic detail.
    pub detail: String,
}

/// Summary returned by `/api/v1/integrations/otlp/flush`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FlushReport {
    /// Number of canonical log events exported in this flush.
    pub events_exported: usize,
    /// Number of log batches transmitted.
    pub log_batches_sent: usize,
    /// Whether a server metrics snapshot was exported.
    pub metrics_exported: bool,
    /// Number of trace spans exported in this flush.
    pub spans_exported: usize,
    /// Remaining queued events after this flush.
    pub remaining_queue_depth: usize,
    /// Remaining queued trace spans after this flush.
    pub remaining_span_count: usize,
}

#[derive(Clone, Debug, Default)]
struct TenantOtlpState {
    pending_events: VecDeque<Event>,
    pending_spans: VecDeque<Span>,
    pending_metrics: Option<ServerMetricsSnapshot>,
    latest_metrics: ServerMetricsSnapshot,
    batches_sent: u64,
    batches_failed: u64,
    events_exported: u64,
    events_dropped: u64,
    metrics_exported: u64,
    spans_exported: u64,
    last_export_unix_ms: Option<i64>,
    last_error: Option<String>,
    last_flush_attempt_unix_ms: Option<i64>,
    flushing: bool,
}

/// Tenant-isolated server OTLP export service (#200).
///
/// The configuration is stored. The queues and counters are this process's:
/// they hold copies of events and measurements on their way out.
pub struct OtlpExportService {
    configs: Tracked<BTreeMap<String, OtlpExporterConfig>>,
    tenants: Mutex<BTreeMap<String, TenantOtlpState>>,
    transport: Arc<dyn OtlpTransport>,
    ssrf: SsrfPolicy,
    allow_http: bool,
    service_instance_id: String,
}

impl std::fmt::Debug for OtlpExportService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpExportService")
            .field("service_instance_id", &self.service_instance_id)
            .field("allow_http", &self.allow_http)
            .finish()
    }
}

impl Default for OtlpExportService {
    fn default() -> Self {
        Self::new(Arc::new(NoopOtlpTransport))
    }
}

impl OtlpExportService {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.configs, "otlp_export", self, |k, _| Some(
            k.clone()
        ))]
    }

    fn sends_from_server(&self, tenant_id: &str) -> bool {
        lock_tracked(&self.configs)
            .get(tenant_id)
            .is_some_and(|c| c.mode.includes_server())
    }

    /// Creates a production OTLP export service backed by [`HttpOtlpTransport::production`]
    /// with strict [`SsrfPolicy::default`] egress enforcement.
    #[must_use]
    pub fn production() -> Self {
        Self::new(Arc::new(HttpOtlpTransport::production()))
    }

    /// Creates a new service using `transport` for collector delivery and strict
    /// [`SsrfPolicy::default`] save-time endpoint validation.
    #[must_use]
    pub fn new(transport: Arc<dyn OtlpTransport>) -> Self {
        Self::with_ssrf_policy(transport, SsrfPolicy::default(), false)
    }

    /// Creates a new service with an explicit [`SsrfPolicy`] and optional plain-HTTP
    /// override (for administrator-allowlisted on-premises collectors or localhost tests).
    #[must_use]
    pub fn with_ssrf_policy(
        transport: Arc<dyn OtlpTransport>,
        ssrf: SsrfPolicy,
        allow_http: bool,
    ) -> Self {
        Self {
            configs: Tracked::default(),
            tenants: Mutex::new(BTreeMap::new()),
            transport,
            ssrf,
            allow_http,
            service_instance_id: "palisade-server-01".to_owned(),
        }
    }

    /// Returns the tenant's configured [`OtlpExporterConfig`], if set.
    #[must_use]
    pub fn get_config(&self, tenant_id: &str) -> Option<OtlpExporterConfig> {
        lock_tracked(&self.configs).get(tenant_id).cloned()
    }

    /// Validates and stores the tenant's [`OtlpExporterConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`OtlpExportError::InvalidConfig`] or [`OtlpExportError::InvalidEndpoint`]
    /// if any config invariant or SSRF policy check fails.
    pub fn set_config(
        &self,
        tenant_id: &str,
        config: OtlpExporterConfig,
    ) -> Result<OtlpExporterConfig, OtlpExportError> {
        config
            .validate_parameters()
            .map_err(OtlpExportError::InvalidConfig)?;
        if config.endpoint.contains('?') || config.endpoint.contains('#') {
            return Err(OtlpExportError::InvalidConfig(
                OtlpConfigError::InvalidEndpoint(
                    "endpoint must not contain query strings or fragments",
                ),
            ));
        }
        self.ssrf
            .validate_url(&config.endpoint, self.allow_http)
            .map_err(|e| OtlpExportError::InvalidEndpoint(e.to_string()))?;
        lock_tracked(&self.configs).insert(tenant_id.to_owned(), config.clone());
        let mut guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(tenant_id.to_owned()).or_default();
        entry.last_error = None;
        Ok(config)
    }

    /// Enqueues a canonical [`Event`] for server-mode OTLP batch export under `tenant_id`.
    ///
    /// Returns `true` if queued, or `false` if the tenant has no server-mode OTLP
    /// configuration active.
    pub fn enqueue_event(&self, tenant_id: &str, event: Event) -> bool {
        if !self.sends_from_server(tenant_id) {
            return false;
        }
        let mut guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.entry(tenant_id.to_owned()).or_default();
        if state.pending_events.len() >= MAX_PENDING_EVENTS_PER_TENANT {
            let _ = state.pending_events.pop_front();
            state.events_dropped = state.events_dropped.saturating_add(1);
        }
        state.pending_events.push_back(event);
        true
    }

    /// Enqueues a server trace [`Span`] for `tenant_id`.
    pub fn enqueue_span(&self, tenant_id: &str, span: Span) -> bool {
        if !self.sends_from_server(tenant_id) {
            return false;
        }
        let mut guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.entry(tenant_id.to_owned()).or_default();
        if state.pending_spans.len() >= MAX_PENDING_SPANS_PER_TENANT {
            let _ = state.pending_spans.pop_front();
        }
        state.pending_spans.push_back(span);
        true
    }

    /// Records the latest [`ServerMetricsSnapshot`] for `tenant_id` and marks it
    /// pending for the next OTLP flush.
    pub fn record_metrics_snapshot(&self, tenant_id: &str, snapshot: ServerMetricsSnapshot) {
        let mut guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(tenant_id.to_owned()).or_default();
        entry.latest_metrics = snapshot.clone();
        entry.pending_metrics = Some(snapshot);
    }

    /// Builds an OTLP [`ExportMetricsServiceRequest`] for `tenant_id`'s current server metrics.
    #[must_use]
    pub fn build_metrics_export(
        &self,
        tenant_id: &str,
        start_time_unix_nano: u64,
        time_unix_nano: u64,
    ) -> (ServerMetricsSnapshot, ExportMetricsServiceRequest) {
        let snap = {
            let guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut snapshot = guard
                .get(tenant_id)
                .map(|s| s.latest_metrics.clone())
                .unwrap_or_default();
            if let Some(st) = guard.get(tenant_id) {
                snapshot.queue_depths.insert(
                    "otlp".to_owned(),
                    u64::try_from(st.pending_events.len()).unwrap_or(u64::MAX),
                );
            }
            snapshot
        };
        let resource_ctx = self.resource_context(tenant_id);
        let req = build_server_metrics_request(
            &resource_ctx,
            &snap,
            start_time_unix_nano,
            time_unix_nano,
        );
        (snap, req)
    }

    /// Returns the operational status summary for `tenant_id`.
    #[must_use]
    pub fn status(&self, tenant_id: &str) -> OtlpTenantStatus {
        let config = self.get_config(tenant_id);
        let guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.get(tenant_id).cloned().unwrap_or_default();
        OtlpTenantStatus {
            tenant_id: tenant_id.to_owned(),
            configured: config.is_some(),
            mode: config.as_ref().map(|c| c.mode),
            protocol: config.as_ref().map(|c| c.protocol),
            endpoint: config.as_ref().map(|c| c.endpoint.clone()),
            compression: config.as_ref().map(|c| c.compression),
            queue_depth: state.pending_events.len(),
            pending_span_count: state.pending_spans.len(),
            batches_sent: state.batches_sent,
            batches_failed: state.batches_failed,
            events_exported: state.events_exported,
            events_dropped: state.events_dropped,
            metrics_exported: state.metrics_exported,
            spans_exported: state.spans_exported,
            last_export_unix_ms: state.last_export_unix_ms,
            last_error: state.last_error.clone(),
        }
    }

    /// Sends a synthetic test `ExportLogsServiceRequest` probe to `tenant_id`'s
    /// configured collector without disturbing queued events.
    ///
    /// # Errors
    ///
    /// Returns [`OtlpExportError::NotConfigured`] if the tenant has no config.
    pub async fn test_connection(
        &self,
        tenant_id: &str,
        now_unix_micros: i64,
    ) -> Result<OtlpTestResult, OtlpExportError> {
        let cfg = self
            .get_config(tenant_id)
            .ok_or(OtlpExportError::NotConfigured)?;
        let observed_ns = micros_to_nanos(now_unix_micros);
        let probe_event = synthetic_probe_event(tenant_id, now_unix_micros)?;
        let opts = LogMapperOptions {
            service_name: "palisade-server".to_owned(),
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            service_instance_id: self.service_instance_id.clone(),
            body_format: LogBodyFormat::CanonicalJson,
        };
        let export_req = events_to_export_request(&[probe_event], Some(observed_ns), &opts);
        let delivery = build_delivery(
            tenant_id,
            OtlpSignal::Logs,
            &cfg,
            1,
            || {
                export_req
                    .to_otlp_json()
                    .map(String::into_bytes)
                    .map_err(|e| OtlpExportError::Encode(e.to_string()))
            },
            || export_req.to_otlp_protobuf(),
        )?;
        let endpoint = delivery.endpoint.clone();
        match self.transport.send(delivery).await {
            Ok(resp) => Ok(OtlpTestResult {
                ok: true,
                protocol: cfg.protocol,
                endpoint,
                status_code: Some(resp.status_code),
                detail: resp.detail,
            }),
            Err(err) => Ok(OtlpTestResult {
                ok: false,
                protocol: cfg.protocol,
                endpoint,
                status_code: err.status_code,
                detail: err.detail,
            }),
        }
    }

    /// Flushes `tenant_id`'s queued events (in `batch_max_size` chunks), pending
    /// metrics snapshot, and pending trace spans to the configured OTLP collector.
    ///
    /// # Errors
    ///
    /// Returns [`OtlpExportError`] if not configured, server mode is disabled,
    /// another flush is already in progress for `tenant_id`, or collector
    /// delivery fails (re-queuing unsent items within queue bounds on retryable
    /// transport failure).
    pub async fn flush(
        &self,
        tenant_id: &str,
        now_unix_micros: i64,
    ) -> Result<FlushReport, OtlpExportError> {
        let cfg = self
            .get_config(tenant_id)
            .ok_or(OtlpExportError::NotConfigured)?;
        if !cfg.mode.includes_server() {
            return Err(OtlpExportError::ServerModeDisabled);
        }
        let _guard = self.try_claim_manual_flush(tenant_id)?;
        self.flush_claimed(tenant_id, &cfg, now_unix_micros, None)
            .await
    }

    fn try_claim_manual_flush(&self, tenant_id: &str) -> Result<FlushGuard<'_>, OtlpExportError> {
        let mut guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.entry(tenant_id.to_owned()).or_default();
        if state.flushing {
            return Err(OtlpExportError::FlushInProgress);
        }
        state.flushing = true;
        Ok(FlushGuard {
            service: self,
            tenant_id: tenant_id.to_owned(),
        })
    }

    async fn flush_claimed(
        &self,
        tenant_id: &str,
        cfg: &OtlpExporterConfig,
        now_unix_micros: i64,
        max_batches: Option<usize>,
    ) -> Result<FlushReport, OtlpExportError> {
        let now_ns = micros_to_nanos(now_unix_micros);
        let now_ms = now_unix_micros.div_euclid(1_000);
        let initial_events = {
            let mut guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let state = guard.entry(tenant_id.to_owned()).or_default();
            state.last_flush_attempt_unix_ms = Some(now_ms);
            state.pending_events.len()
        };
        let mut report = FlushReport::default();

        // 1. Flush logs per batch up to `cfg.batch_max_size`, draining only one
        //    batch at a time so metrics, spans, and later batches are never lost
        //    on error or cancellation.
        let log_opts = LogMapperOptions {
            service_name: "palisade-server".to_owned(),
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            service_instance_id: self.service_instance_id.clone(),
            body_format: LogBodyFormat::CanonicalJson,
        };
        let chunk_size = cfg.batch_max_size.max(1);
        let mut remaining_event_budget = initial_events;
        let mut log_batches_attempted = 0usize;
        while remaining_event_budget > 0
            && max_batches.is_none_or(|cap| log_batches_attempted < cap)
        {
            let take = chunk_size.min(remaining_event_budget);
            let batch: Vec<Event> = {
                let mut guard = self
                    .tenants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(st) = guard.get_mut(tenant_id) else {
                    break;
                };
                let n = take.min(st.pending_events.len());
                st.pending_events.drain(..n).collect()
            };
            if batch.is_empty() {
                break;
            }
            remaining_event_budget = remaining_event_budget.saturating_sub(batch.len());
            log_batches_attempted = log_batches_attempted.saturating_add(1);

            let export_req = events_to_export_request(&batch, Some(now_ns), &log_opts);
            let delivery = build_delivery(
                tenant_id,
                OtlpSignal::Logs,
                cfg,
                batch.len(),
                || {
                    export_req
                        .to_otlp_json()
                        .map(String::into_bytes)
                        .map_err(|e| OtlpExportError::Encode(e.to_string()))
                },
                || export_req.to_otlp_protobuf(),
            )?;
            if let Err(err) = self.transport.send(delivery).await {
                let mut guard = self
                    .tenants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(st) = guard.get_mut(tenant_id) {
                    st.batches_failed = st.batches_failed.saturating_add(1);
                    st.last_error = Some(err.detail.clone());
                    if err.retryable {
                        requeue_events_bounded(st, &batch);
                    }
                }
                return Err(OtlpExportError::Transport(err));
            }
            report.events_exported = report.events_exported.saturating_add(batch.len());
            report.log_batches_sent = report.log_batches_sent.saturating_add(1);
            {
                let mut guard = self
                    .tenants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(st) = guard.get_mut(tenant_id) {
                    st.batches_sent = st.batches_sent.saturating_add(1);
                    st.events_exported = st
                        .events_exported
                        .saturating_add(u64::try_from(batch.len()).unwrap_or(u64::MAX));
                    st.last_export_unix_ms = Some(now_ms);
                    st.last_error = None;
                }
            }
        }

        // 2. Drain and flush pending metrics snapshot only right before sending.
        let metrics_to_send = {
            let mut guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get_mut(tenant_id)
                .and_then(|st| st.pending_metrics.take())
        };
        if let Some(snap) = metrics_to_send {
            let resource_ctx = self.resource_context(tenant_id);
            let m_req = build_server_metrics_request(&resource_ctx, &snap, now_ns, now_ns);
            let delivery = build_delivery(
                tenant_id,
                OtlpSignal::Metrics,
                cfg,
                m_req.metric_count(),
                || {
                    m_req
                        .to_otlp_json()
                        .map(String::into_bytes)
                        .map_err(|e| OtlpExportError::Encode(e.to_string()))
                },
                || m_req.to_otlp_protobuf(),
            )?;
            if let Err(err) = self.transport.send(delivery).await {
                let mut guard = self
                    .tenants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(st) = guard.get_mut(tenant_id) {
                    st.batches_failed = st.batches_failed.saturating_add(1);
                    st.last_error = Some(err.detail.clone());
                    if err.retryable && st.pending_metrics.is_none() {
                        st.pending_metrics = Some(snap);
                    }
                }
                return Err(OtlpExportError::Transport(err));
            }
            report.metrics_exported = true;
            let mut guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = guard.get_mut(tenant_id) {
                st.batches_sent = st.batches_sent.saturating_add(1);
                st.metrics_exported = st.metrics_exported.saturating_add(1);
                st.last_export_unix_ms = Some(now_ms);
                st.last_error = None;
            }
        }

        // 3. Drain and flush pending trace spans in `batch_max_size` chunks.
        let initial_spans = {
            let guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(tenant_id).map_or(0, |st| st.pending_spans.len())
        };
        let mut remaining_span_budget = initial_spans;
        let mut span_batches_attempted = 0usize;
        while remaining_span_budget > 0
            && max_batches.is_none_or(|cap| span_batches_attempted < cap)
        {
            let take = chunk_size.min(remaining_span_budget);
            let batch: Vec<Span> = {
                let mut guard = self
                    .tenants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(st) = guard.get_mut(tenant_id) else {
                    break;
                };
                let n = take.min(st.pending_spans.len());
                st.pending_spans.drain(..n).collect()
            };
            if batch.is_empty() {
                break;
            }
            remaining_span_budget = remaining_span_budget.saturating_sub(batch.len());
            span_batches_attempted = span_batches_attempted.saturating_add(1);

            let resource_ctx = self.resource_context(tenant_id);
            let span_count = batch.len();
            let t_req = ExportTraceServiceRequest::from_spans(&resource_ctx, batch.clone());
            let delivery = build_delivery(
                tenant_id,
                OtlpSignal::Traces,
                cfg,
                span_count,
                || {
                    t_req
                        .to_otlp_json()
                        .map(String::into_bytes)
                        .map_err(|e| OtlpExportError::Encode(e.to_string()))
                },
                || t_req.to_otlp_protobuf(),
            )?;
            if let Err(err) = self.transport.send(delivery).await {
                let mut guard = self
                    .tenants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(st) = guard.get_mut(tenant_id) {
                    st.batches_failed = st.batches_failed.saturating_add(1);
                    st.last_error = Some(err.detail.clone());
                    if err.retryable {
                        requeue_spans_bounded(st, &batch);
                    }
                }
                return Err(OtlpExportError::Transport(err));
            }
            report.spans_exported = report.spans_exported.saturating_add(span_count);
            let mut guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = guard.get_mut(tenant_id) {
                st.batches_sent = st.batches_sent.saturating_add(1);
                st.spans_exported = st
                    .spans_exported
                    .saturating_add(u64::try_from(span_count).unwrap_or(u64::MAX));
                st.last_export_unix_ms = Some(now_ms);
                st.last_error = None;
            }
        }

        {
            let guard = self
                .tenants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(st) = guard.get(tenant_id) {
                report.remaining_queue_depth = st.pending_events.len();
                report.remaining_span_count = st.pending_spans.len();
            }
        }
        Ok(report)
    }

    /// Flushes every server-mode tenant whose pending queue has reached
    /// `batch_max_size` (while healthy) or whose `batch_flush_secs` interval
    /// has elapsed since the previous flush attempt.
    ///
    /// Runs due tenants with bounded concurrency ([`MAX_CONCURRENT_TENANT_FLUSHES`])
    /// and bounded batches per tick ([`MAX_BATCHES_PER_TICK`]) so one slow
    /// collector cannot starve other tenants. Never holds any lock across `.await`.
    pub async fn flush_due(
        self: &Arc<Self>,
        now_unix_micros: i64,
    ) -> BTreeMap<String, Result<FlushReport, OtlpExportError>> {
        let candidates: Vec<(String, OtlpExporterConfig)> = {
            let configs = lock_tracked(&self.configs);
            configs
                .iter()
                .filter(|(_, cfg)| cfg.mode.includes_server())
                .map(|(tenant_id, cfg)| (tenant_id.clone(), cfg.clone()))
                .collect()
        };

        let now_ms = now_unix_micros.div_euclid(1_000);
        let mut outcomes = BTreeMap::new();
        let mut join_set = tokio::task::JoinSet::new();

        for (tenant_id, cfg) in candidates {
            let Some(guard) = self.try_claim_due_flush(
                &tenant_id,
                cfg.batch_max_size,
                cfg.batch_flush_secs,
                now_ms,
            ) else {
                continue;
            };
            while join_set.len() >= MAX_CONCURRENT_TENANT_FLUSHES {
                if let Some(Ok((tid, res))) = join_set.join_next().await {
                    outcomes.insert(tid, res);
                }
            }
            let svc = Arc::clone(self);
            join_set.spawn(async move {
                let _guard = guard;
                let res = svc
                    .flush_claimed(
                        &tenant_id,
                        &cfg,
                        now_unix_micros,
                        Some(MAX_BATCHES_PER_TICK),
                    )
                    .await;
                (tenant_id, res)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            if let Ok((tid, res)) = joined {
                outcomes.insert(tid, res);
            }
        }
        outcomes
    }

    fn try_claim_due_flush(
        self: &Arc<Self>,
        tenant_id: &str,
        batch_max_size: usize,
        batch_flush_secs: u64,
        now_ms: i64,
    ) -> Option<OwnedFlushGuard> {
        let mut guard = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.get_mut(tenant_id)?;
        if state.flushing {
            return None;
        }
        let has_pending = !state.pending_events.is_empty()
            || !state.pending_spans.is_empty()
            || state.pending_metrics.is_some();
        if !has_pending {
            return None;
        }
        let threshold = batch_max_size.max(1);
        let batch_ready = state.last_error.is_none()
            && (state.pending_events.len() >= threshold || state.pending_spans.len() >= threshold);
        let interval_ms = i64::try_from(batch_flush_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000);
        let interval_elapsed = match state.last_flush_attempt_unix_ms {
            None => true,
            Some(last_ms) => now_ms.saturating_sub(last_ms) >= interval_ms,
        };
        if !batch_ready && !interval_elapsed {
            return None;
        }
        state.flushing = true;
        Some(OwnedFlushGuard {
            service: Arc::clone(self),
            tenant_id: tenant_id.to_owned(),
        })
    }

    fn resource_context(&self, tenant_id: &str) -> OtlpResourceContext {
        OtlpResourceContext {
            service_name: "palisade-server".to_owned(),
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            service_instance_id: self.service_instance_id.clone(),
            host_name: None,
            host_id: None,
            os_type: None,
            host_arch: None,
            tenant_id: Some(tenant_id.to_owned()),
        }
    }
}

fn requeue_events_bounded(st: &mut TenantOtlpState, batch: &[Event]) {
    let avail = MAX_PENDING_EVENTS_PER_TENANT.saturating_sub(st.pending_events.len());
    let dropped = batch.len().saturating_sub(avail);
    if dropped > 0 {
        st.events_dropped = st
            .events_dropped
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
    }
    for ev in batch[dropped..].iter().rev() {
        st.pending_events.push_front(ev.clone());
    }
}

fn requeue_spans_bounded(st: &mut TenantOtlpState, batch: &[Span]) {
    let avail = MAX_PENDING_SPANS_PER_TENANT.saturating_sub(st.pending_spans.len());
    let dropped = batch.len().saturating_sub(avail);
    for sp in batch[dropped..].iter().rev() {
        st.pending_spans.push_front(sp.clone());
    }
}

struct FlushGuard<'a> {
    service: &'a OtlpExportService,
    tenant_id: String,
}

impl Drop for FlushGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .service
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = guard.get_mut(&self.tenant_id) {
            state.flushing = false;
        }
    }
}

struct OwnedFlushGuard {
    service: Arc<OtlpExportService>,
    tenant_id: String,
}

impl Drop for OwnedFlushGuard {
    fn drop(&mut self) {
        let mut guard = self
            .service
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = guard.get_mut(&self.tenant_id) {
            state.flushing = false;
        }
    }
}

/// Runs the periodic background OTLP flush worker until `shutdown` signals `true`
/// or its sender is dropped.
///
/// On each `tick`, flushes every tenant whose server-mode queue is due according
/// to its configured `batch_max_size` and `batch_flush_secs`, observing shutdown
/// cancellation promptly even if a collector is stalled mid-flush. Never holds
/// any lock across `.await`.
pub async fn run_flush_worker(
    service: Arc<OtlpExportService>,
    clock: Arc<dyn Clock + Send + Sync>,
    tick: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut timer = tokio::time::interval(tick.max(Duration::from_millis(10)));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = timer.tick() => {
                let now_micros = clock.now().unix_micros();
                let flush_fut = service.flush_due(now_micros);
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    results = flush_fut => {
                        for (tenant_id, outcome) in results {
                            if let Err(err) = outcome {
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    error = %err,
                                    "periodic OTLP flush failed"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

fn build_delivery(
    tenant_id: &str,
    signal: OtlpSignal,
    cfg: &OtlpExporterConfig,
    item_count: usize,
    encode_json: impl FnOnce() -> Result<Vec<u8>, OtlpExportError>,
    encode_protobuf: impl FnOnce() -> Vec<u8>,
) -> Result<OtlpDeliveryRequest, OtlpExportError> {
    let raw_payload = match cfg.protocol {
        OtlpProtocol::HttpJson => encode_json()?,
        OtlpProtocol::HttpProtobuf | OtlpProtocol::Grpc => encode_protobuf(),
    };
    let (payload, content_encoding) = match cfg.compression {
        OtlpCompression::Gzip => (gzip(&raw_payload), Some("gzip".to_owned())),
        OtlpCompression::None => (raw_payload, None),
    };
    Ok(OtlpDeliveryRequest {
        tenant_id: tenant_id.to_owned(),
        signal,
        protocol: cfg.protocol,
        endpoint: cfg.signal_endpoint(signal.as_str()),
        content_type: cfg.protocol.content_type().to_owned(),
        content_encoding,
        header_refs: cfg.headers.clone(),
        tls: cfg.tls.clone(),
        timeout_secs: cfg.timeout_secs,
        payload,
        item_count,
    })
}

fn micros_to_nanos(micros: i64) -> u64 {
    if micros <= 0 {
        0
    } else {
        micros.cast_unsigned().saturating_mul(1_000)
    }
}

fn synthetic_probe_event(tenant_id: &str, now_unix_micros: i64) -> Result<Event, OtlpExportError> {
    let fallback_uuid = Uuid7::from_str("01950000-0000-7000-8000-000000000001")
        .map_err(|e| OtlpExportError::Encode(format!("probe uuid: {e}")))?;
    let parsed_tenant = Uuid7::from_str(tenant_id).unwrap_or(fallback_uuid);
    let ts = Timestamp::from_unix_micros(now_unix_micros).unwrap_or(Timestamp::MIN);
    let action = Token::from_str("probe")
        .map_err(|e| OtlpExportError::Encode(format!("probe action: {e}")))?;
    let description = Description::new("Palisade OTLP collector connectivity test probe")
        .map_err(|e| OtlpExportError::Encode(format!("probe description: {e}")))?;

    Ok(Event {
        schema_version: CURRENT,
        event_id: fallback_uuid,
        event_type: EventType::AgentStarted,
        category: Category::Agent,
        action,
        outcome: Outcome::Info,
        severity: Severity::new(2).unwrap_or(Severity::MAX),
        mode: Some(EventMode::Audit),
        description,
        ts,
        ts_agent_monotonic: None,
        clock_synced: true,
        clock_skew_ms: None,
        tenant_id: TenantId(parsed_tenant),
        host: Host {
            id: HostId(fallback_uuid),
            name: Name::new("palisade-server").ok(),
            fqdn: None,
            domain: None,
            os: None,
            os_build: None,
            arch: None,
            agent_version: Name::new(env!("CARGO_PKG_VERSION")).ok(),
            ips: Default::default(),
            groups: Default::default(),
        },
        user: None,
        policy: None,
        seq: 0,
        prev_hash: None,
        labels: Default::default(),
        source: None,
        process: None,
        file: None,
        script: None,
        native: None,
        agent: None,
        network: None,
        device: None,
        registry: None,
        elevation: None,
        approval: None,
        admin: None,
        identity: None,
        audit_policy: None,
        restriction: None,
        probe: None,
        fim: None,
        aggregate: None,
        learning: None,
        mode_change: None,
        time_source: None,
        local_ts: None,
    })
}
