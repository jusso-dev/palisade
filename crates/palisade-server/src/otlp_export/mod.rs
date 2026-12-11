//! Server-side OTLP/OpenTelemetry export service and management REST API (#200).
//!
//! Provides tenant-isolated batch export of ingested canonical Palisade events,
//! server metrics snapshots, and trace spans over a pluggable [`OtlpTransport`],
//! plus management endpoints under `/api/v1/integrations/otlp/...`.

#![forbid(unsafe_code)]

pub mod exporter;
pub mod routes;

#[cfg(test)]
mod tests;

pub use exporter::{
    FlushReport, MockOtlpTransport, NoopOtlpTransport, OtlpDeliveryRequest, OtlpDeliveryResponse,
    OtlpExportError, OtlpExportService, OtlpSignal, OtlpTenantStatus, OtlpTestResult,
    OtlpTransport, OtlpTransportError,
};
