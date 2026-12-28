//! Server-side OTLP/OpenTelemetry export service and management REST API (#200).
//!
//! Provides tenant-isolated batch export of ingested canonical Palisade events,
//! server metrics snapshots, and trace spans over a pluggable [`OtlpTransport`],
//! plus management endpoints under `/api/v1/integrations/otlp/...`.

#![forbid(unsafe_code)]

pub mod exporter;
pub mod routes;
pub mod transport;

#[cfg(test)]
mod tests;

pub use exporter::{
    DEFAULT_FLUSH_WORKER_TICK, FlushReport, MAX_BATCHES_PER_TICK, MAX_CONCURRENT_TENANT_FLUSHES,
    MockOtlpTransport, NoopOtlpTransport, OtlpDeliveryRequest, OtlpDeliveryResponse,
    OtlpExportError, OtlpExportService, OtlpSignal, OtlpTenantStatus, OtlpTestResult,
    OtlpTransport, OtlpTransportError, run_flush_worker,
};
pub use transport::{
    HttpOtlpTransport, MAX_RESPONSE_BYTES, OTLP_USER_AGENT, OtlpEnvSecrets, scoped_secret_name,
};
