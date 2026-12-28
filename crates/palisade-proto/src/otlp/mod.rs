//! OpenTelemetry Protocol (OTLP) export types, configuration, and encoders (#200).
//!
//! Provides deterministic OTLP/JSON and OTLP/protobuf wire encoders for:
//! - [`logs`]: Canonical Palisade [`crate::events::Event`] -> OTLP `ExportLogsServiceRequest`
//!   mapping with OpenTelemetry semantic conventions and `palisade.*` attributes.
//! - [`metrics`]: Agent and server operational metrics -> OTLP `ExportMetricsServiceRequest`.
//! - [`traces`]: Server API request and policy compile/deploy pipeline spans ->
//!   OTLP `ExportTraceServiceRequest`.
//!
//! All configuration fields that reference credentials or TLS material store
//! **secret-ref names only**; plaintext credentials and PEM material are rejected
//! by [`OtlpExporterConfig::validate`].

#![forbid(unsafe_code)]

pub mod logs;
pub mod metrics;
pub mod traces;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// OpenTelemetry semantic-conventions schema URL emitted on resource envelopes.
pub const OTEL_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.28.0";

/// Default instrumentation scope name for Palisade OTLP producers.
pub const DEFAULT_SCOPE_NAME: &str = "palisade.otlp";

/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;
/// Minimum allowed request timeout in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed request timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// Default maximum batch size (number of log records or spans per request).
pub const DEFAULT_BATCH_MAX_SIZE: usize = 512;
/// Minimum allowed batch size.
pub const MIN_BATCH_MAX_SIZE: usize = 1;
/// Maximum allowed batch size.
pub const MAX_BATCH_MAX_SIZE: usize = 10_000;

/// Default batch flush interval in seconds.
pub const DEFAULT_BATCH_FLUSH_SECS: u64 = 5;
/// Minimum allowed batch flush interval in seconds.
pub const MIN_BATCH_FLUSH_SECS: u64 = 1;
/// Maximum allowed batch flush interval in seconds.
pub const MAX_BATCH_FLUSH_SECS: u64 = 3_600;

/// Maximum number of custom header secret-ref entries.
pub const MAX_HEADERS: usize = 32;

/// Wire transport protocol for an OTLP exporter.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OtlpProtocol {
    /// OTLP/gRPC (`application/grpc`, HTTP/2 protobuf framing).
    Grpc,
    /// OTLP/HTTP with binary protobuf payloads (`application/x-protobuf`).
    #[default]
    HttpProtobuf,
    /// OTLP/HTTP with canonical JSON payloads (`application/json`).
    HttpJson,
}

impl OtlpProtocol {
    /// Wire `Content-Type` header value for this protocol.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Grpc => "application/grpc",
            Self::HttpProtobuf => "application/x-protobuf",
            Self::HttpJson => "application/json",
        }
    }

    /// Standard OTLP path suffix for the given signal (`"logs"`, `"metrics"`, `"traces"`).
    #[must_use]
    pub const fn signal_path(self, signal: &str) -> &'static str {
        match (self, signal.as_bytes()) {
            (Self::Grpc, b"logs") => "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
            (Self::Grpc, b"metrics") => {
                "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
            }
            (Self::Grpc, b"traces") => {
                "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
            }
            (_, b"logs") => "/v1/logs",
            (_, b"metrics") => "/v1/metrics",
            (_, b"traces") => "/v1/traces",
            _ => "/v1/logs",
        }
    }

    /// Lowercase configuration name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grpc => "grpc",
            Self::HttpProtobuf => "http_protobuf",
            Self::HttpJson => "http_json",
        }
    }
}

impl fmt::Display for OtlpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OtlpProtocol {
    type Err = OtlpConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "grpc" => Ok(Self::Grpc),
            "http_protobuf" | "http/protobuf" => Ok(Self::HttpProtobuf),
            "http_json" | "http/json" => Ok(Self::HttpJson),
            _ => Err(OtlpConfigError::InvalidProtocol(s.to_owned())),
        }
    }
}

/// Payload compression for OTLP export requests.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OtlpCompression {
    /// RFC 1952 gzip compression (`Content-Encoding: gzip`).
    #[default]
    Gzip,
    /// Uncompressed payloads.
    None,
}

impl OtlpCompression {
    /// Lowercase configuration name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::None => "none",
        }
    }
}

impl fmt::Display for OtlpCompression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where OTLP export runs in the Palisade deployment topology.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OtlpExportMode {
    /// Endpoints export directly to the configured OTLP collector.
    AgentDirect,
    /// The central management server batches and exports ingested telemetry.
    #[default]
    Server,
    /// Both endpoints and the central server export telemetry.
    Both,
}

impl OtlpExportMode {
    /// Whether server-side batch export is active in this mode.
    #[must_use]
    pub const fn includes_server(self) -> bool {
        matches!(self, Self::Server | Self::Both)
    }

    /// Whether agent-direct export is active in this mode.
    #[must_use]
    pub const fn includes_agent(self) -> bool {
        matches!(self, Self::AgentDirect | Self::Both)
    }

    /// Lowercase configuration name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentDirect => "agent_direct",
            Self::Server => "server",
            Self::Both => "both",
        }
    }
}

impl fmt::Display for OtlpExportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// TLS verification and mutual-TLS secret-reference settings for an OTLP exporter.
///
/// Every field holds a **secret-ref name** (never inline PEM or private key data).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OtlpTlsConfig {
    /// Optional secret-ref name for a custom root CA PEM bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_ref: Option<String>,
    /// Optional secret-ref name for a mutual-TLS client certificate chain PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_ref: Option<String>,
    /// Optional secret-ref name for a mutual-TLS client private key PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_ref: Option<String>,
}

impl OtlpTlsConfig {
    /// Validates all TLS secret-ref names and mutual-TLS pairing.
    ///
    /// # Errors
    ///
    /// Returns an [`OtlpConfigError`] if a secret-ref name is invalid or only
    /// one half of the client certificate/key pair is configured.
    pub fn validate(&self) -> Result<(), OtlpConfigError> {
        if let Some(ca) = &self.ca_pem_ref {
            validate_secret_ref("tls.ca_pem_ref", ca)?;
        }
        if let Some(cert) = &self.client_cert_ref {
            validate_secret_ref("tls.client_cert_ref", cert)?;
        }
        if let Some(key) = &self.client_key_ref {
            validate_secret_ref("tls.client_key_ref", key)?;
        }
        if self.client_cert_ref.is_some() != self.client_key_ref.is_some() {
            return Err(OtlpConfigError::IncompleteMutualTls);
        }
        Ok(())
    }
}

/// Configuration for exporting Palisade telemetry via OTLP (#200).
///
/// Security invariants enforced by [`OtlpExporterConfig::validate`]:
/// - `endpoint` must be a valid `https://` URL with no embedded userinfo.
/// - `headers` maps HTTP/gRPC header names to **secret-ref names only**;
///   plaintext tokens, bearer strings, and raw credentials are rejected.
/// - `tls` references CA and client certificate/key material by secret-ref only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OtlpExporterConfig {
    /// OTLP wire protocol (`grpc`, `http_protobuf`, or `http_json`).
    #[serde(default)]
    pub protocol: OtlpProtocol,
    /// Collector HTTPS endpoint (for example `https://otel.example.org:4318`).
    pub endpoint: String,
    /// Outbound header names mapped to **secret-ref names** (never plaintext secrets).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Payload compression (`gzip` or `none`).
    #[serde(default)]
    pub compression: OtlpCompression,
    /// TLS CA and optional mutual-TLS secret references.
    #[serde(default)]
    pub tls: OtlpTlsConfig,
    /// Per-request timeout in seconds (`1..=300`).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum items per exported batch (`1..=10000`).
    #[serde(default = "default_batch_max_size")]
    pub batch_max_size: usize,
    /// Maximum seconds before flushing a partial batch (`1..=3600`).
    #[serde(default = "default_batch_flush_secs")]
    pub batch_flush_secs: u64,
    /// Export topology mode (`agent_direct`, `server`, or `both`).
    #[serde(default)]
    pub mode: OtlpExportMode,
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

const fn default_batch_max_size() -> usize {
    DEFAULT_BATCH_MAX_SIZE
}

const fn default_batch_flush_secs() -> u64 {
    DEFAULT_BATCH_FLUSH_SECS
}

impl OtlpExporterConfig {
    /// Creates a new configuration targeting `endpoint` with safe defaults.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            protocol: OtlpProtocol::HttpProtobuf,
            endpoint: endpoint.into(),
            headers: BTreeMap::new(),
            compression: OtlpCompression::Gzip,
            tls: OtlpTlsConfig::default(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            batch_max_size: DEFAULT_BATCH_MAX_SIZE,
            batch_flush_secs: DEFAULT_BATCH_FLUSH_SECS,
            mode: OtlpExportMode::Server,
        }
    }

    /// Validates all security and operational invariants on this exporter configuration.
    ///
    /// # Errors
    ///
    /// Returns an [`OtlpConfigError`] describing the first violated rule.
    pub fn validate(&self) -> Result<(), OtlpConfigError> {
        validate_https_endpoint(&self.endpoint)?;
        self.validate_parameters()
    }

    /// Validates headers, TLS secret references, and numeric tuning parameters
    /// without running the default public-only endpoint SSRF check.
    ///
    /// Callers that apply a custom `SsrfPolicy` (for example to permit an
    /// administrator-allowlisted on-premises collector or a localhost test
    /// listener) should call this method alongside their policy's URL check.
    ///
    /// # Errors
    ///
    /// Returns an [`OtlpConfigError`] describing the first violated rule.
    pub fn validate_parameters(&self) -> Result<(), OtlpConfigError> {
        if self.headers.len() > MAX_HEADERS {
            return Err(OtlpConfigError::TooManyHeaders(self.headers.len()));
        }
        for (name, secret_ref) in &self.headers {
            validate_header_name(name)?;
            validate_secret_ref(name, secret_ref)?;
        }
        self.tls.validate()?;
        if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs) {
            return Err(OtlpConfigError::OutOfRange {
                field: "timeout_secs",
                min: MIN_TIMEOUT_SECS,
                max: MAX_TIMEOUT_SECS,
                actual: self.timeout_secs,
            });
        }
        if !(MIN_BATCH_MAX_SIZE..=MAX_BATCH_MAX_SIZE).contains(&self.batch_max_size) {
            return Err(OtlpConfigError::OutOfRange {
                field: "batch_max_size",
                min: u64::try_from(MIN_BATCH_MAX_SIZE).unwrap_or(1),
                max: u64::try_from(MAX_BATCH_MAX_SIZE).unwrap_or(10_000),
                actual: u64::try_from(self.batch_max_size).unwrap_or(u64::MAX),
            });
        }
        if !(MIN_BATCH_FLUSH_SECS..=MAX_BATCH_FLUSH_SECS).contains(&self.batch_flush_secs) {
            return Err(OtlpConfigError::OutOfRange {
                field: "batch_flush_secs",
                min: MIN_BATCH_FLUSH_SECS,
                max: MAX_BATCH_FLUSH_SECS,
                actual: self.batch_flush_secs,
            });
        }
        Ok(())
    }

    /// Resolves the full target URL for the given signal (`"logs"`, `"metrics"`, or `"traces"`).
    #[must_use]
    pub fn signal_endpoint(&self, signal: &str) -> String {
        let base = self.endpoint.trim_end_matches('/');
        let suffix = self.protocol.signal_path(signal);
        if base.ends_with(suffix) {
            base.to_owned()
        } else {
            format!("{base}{suffix}")
        }
    }
}

/// Configuration validation errors for [`OtlpExporterConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtlpConfigError {
    /// Unrecognised protocol string.
    InvalidProtocol(String),
    /// Endpoint is not a valid `https://` URL.
    InvalidEndpoint(&'static str),
    /// Header name is empty or contains non-token HTTP characters.
    InvalidHeaderName(String),
    /// Header count exceeds [`MAX_HEADERS`].
    TooManyHeaders(usize),
    /// A secret-ref field is empty, malformed, or looks like a plaintext credential.
    InvalidSecretRef {
        /// Config field or header name.
        field: String,
        /// Why the value was rejected.
        reason: &'static str,
    },
    /// Only one of `tls.client_cert_ref` or `tls.client_key_ref` was provided.
    IncompleteMutualTls,
    /// Numeric tuning parameter is outside its allowed bounds.
    OutOfRange {
        /// Config field name.
        field: &'static str,
        /// Minimum inclusive bound.
        min: u64,
        /// Maximum inclusive bound.
        max: u64,
        /// Supplied value.
        actual: u64,
    },
}

crate::impl_display_error!(OtlpConfigError, |s, f| match s {
    Self::InvalidProtocol(p) => {
        write!(
            f,
            "unknown OTLP protocol `{p}`; expected grpc, http_protobuf, or http_json"
        )
    }
    Self::InvalidEndpoint(reason) => write!(f, "invalid OTLP endpoint: {reason}"),
    Self::InvalidHeaderName(h) => write!(f, "invalid OTLP header name `{h}`"),
    Self::TooManyHeaders(n) => {
        write!(f, "too many OTLP headers ({n}); maximum is {MAX_HEADERS}")
    }
    Self::InvalidSecretRef { field, reason } => {
        write!(f, "invalid secret reference for `{field}`: {reason}")
    }
    Self::IncompleteMutualTls => {
        f.write_str(
            "tls.client_cert_ref and tls.client_key_ref must either both be set or both be omitted",
        )
    }
    Self::OutOfRange {
        field,
        min,
        max,
        actual,
    } => write!(f, "{field} must be between {min} and {max} (got {actual})"),
});

/// Errors returned when serialising OTLP payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtlpEncodeError {
    /// JSON serialisation failed.
    Json(String),
}

crate::impl_display_error!(OtlpEncodeError, |s, f| match s {
    Self::Json(msg) => write!(f, "failed to encode OTLP JSON payload: {msg}"),
});

/// Validates that `endpoint` is a strict, publicly routable `https://` collector URL
/// with no embedded userinfo, non-canonical IPv4 spellings, internal hostnames, or
/// private/reserved IP literals.
pub fn validate_https_endpoint(endpoint: &str) -> Result<(), OtlpConfigError> {
    if endpoint.is_empty() || endpoint.len() > 2048 {
        return Err(OtlpConfigError::InvalidEndpoint(
            "endpoint must be between 1 and 2048 characters",
        ));
    }
    if endpoint
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'?' || b == b'#')
    {
        return Err(OtlpConfigError::InvalidEndpoint(
            "endpoint must not contain whitespace, control, non-ASCII characters, query strings, or fragments",
        ));
    }
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return Err(OtlpConfigError::InvalidEndpoint(
            "endpoint must use the https:// scheme",
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(OtlpConfigError::InvalidEndpoint("endpoint host is empty"));
    }
    if authority.contains('@') {
        return Err(OtlpConfigError::InvalidEndpoint(
            "endpoint must not embed userinfo credentials",
        ));
    }
    if authority.contains('\\') || authority.contains('%') {
        return Err(OtlpConfigError::InvalidEndpoint(
            "host contains invalid characters",
        ));
    }
    let (host, is_ipv6_literal, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(OtlpConfigError::InvalidEndpoint(
                "unterminated IPv6 host literal",
            ));
        };
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(OtlpConfigError::InvalidEndpoint(
                "malformed IPv6 host literal",
            ));
        }
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':').ok_or(OtlpConfigError::InvalidEndpoint(
                "invalid port separator after IPv6 host",
            ))?),
        };
        (ipv6.to_ascii_lowercase(), true, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_ascii_lowercase(), false, Some(p))
    } else {
        (authority.to_ascii_lowercase(), false, None)
    };
    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(OtlpConfigError::InvalidEndpoint(
                "port must be a valid 1..=65535 integer",
            ));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            OtlpConfigError::InvalidEndpoint("port must be a valid 1..=65535 integer")
        })?;
        if port == 0 {
            return Err(OtlpConfigError::InvalidEndpoint("port must not be 0"));
        }
    }
    if is_ipv6_literal {
        let ip = host
            .parse::<Ipv6Addr>()
            .map_err(|_| OtlpConfigError::InvalidEndpoint("malformed IPv6 host literal"))?;
        if !is_public_ip(IpAddr::V6(ip)) {
            return Err(OtlpConfigError::InvalidEndpoint(
                "endpoint address is not publicly routable",
            ));
        }
        return Ok(());
    }
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() || host.len() > 253 {
        return Err(OtlpConfigError::InvalidEndpoint(
            "endpoint host is empty or too long",
        ));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if !is_public_ip(IpAddr::V4(ip)) {
            return Err(OtlpConfigError::InvalidEndpoint(
                "endpoint address is not publicly routable",
            ));
        }
        return Ok(());
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        let ok = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(OtlpConfigError::InvalidEndpoint(
                "host contains invalid characters",
            ));
        }
    }
    if labels.last().is_some_and(|last| {
        last.bytes().all(|b| b.is_ascii_digit())
            || (last.starts_with("0x")
                && last.len() > 2
                && last[2..].bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return Err(OtlpConfigError::InvalidEndpoint(
            "host looks like a non-canonical IP address",
        ));
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(OtlpConfigError::InvalidEndpoint(
            "endpoint host is internal and not publicly routable",
        ));
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4_in_v6(v6) {
                return is_public_v4(v4);
            }
            is_public_v6(v6)
        }
    }
}

fn embedded_v4_in_v6(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = ip.segments();
    let o = ip.octets();
    let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    if s[..6].iter().all(|x| *x == 0) && (s[6] != 0 || s[7] > 1) {
        return Some(tail);
    }
    if s[..4].iter().all(|x| *x == 0) && s[4] == 0xFFFF && s[5] == 0 {
        return Some(tail);
    }
    if s[0] == 0x0064 && s[1] == 0xFF9B && s[2..6].iter().all(|x| *x == 0) {
        return Some(tail);
    }
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    None
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || (a == 100 && (b & 0xC0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b & 0xFE) == 18)
        || a >= 240;
    !reserved
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s0 = ip.segments()[0];
    let s1 = ip.segments()[1];
    let reserved = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s0 & 0xFE00) == 0xFC00
        || (s0 & 0xFFC0) == 0xFE80
        || (s0 & 0xFFC0) == 0xFEC0
        || (s0 == 0x2001 && s1 == 0)
        || (s0 == 0x0064 && s1 == 0xFF9B && ip.segments()[2] == 1)
        || (s0 == 0x2001 && s1 == 0x0002 && ip.segments()[2] == 0)
        || (s0 == 0x2001 && s1 == 0x0DB8)
        || (s0 == 0x3FFF && (s1 & 0xF000) == 0)
        || (s0 == 0x0100 && s1 == 0 && ip.segments()[2] == 0 && ip.segments()[3] == 0);
    !reserved
}

/// Returns `true` if `name` is a transport-managed or hop-by-hop HTTP header
/// that callers must not override via custom `headers` secret references.
#[must_use]
pub fn is_forbidden_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("content-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("expect")
        || name.eq_ignore_ascii_case("user-agent")
}

fn validate_header_name(name: &str) -> Result<(), OtlpConfigError> {
    if name.is_empty() || name.len() > 128 {
        return Err(OtlpConfigError::InvalidHeaderName(name.to_owned()));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || is_forbidden_header_name(name) {
        return Err(OtlpConfigError::InvalidHeaderName(name.to_owned()));
    }
    Ok(())
}

/// Validates that `secret_ref` is a secret-reference name and never plaintext secret material.
pub fn validate_secret_ref(field: &str, secret_ref: &str) -> Result<(), OtlpConfigError> {
    if secret_ref.is_empty() || secret_ref.len() > 128 {
        return Err(OtlpConfigError::InvalidSecretRef {
            field: field.to_owned(),
            reason: "secret reference must be 1..=128 characters",
        });
    }
    let lower = secret_ref.to_ascii_lowercase();
    if lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("token ")
        || lower.starts_with("pal_")
        || secret_ref.contains("-----BEGIN")
        || secret_ref.contains('=')
        || secret_ref.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(OtlpConfigError::InvalidSecretRef {
            field: field.to_owned(),
            reason: "plaintext credentials or PEM material are forbidden; supply a secret-ref name",
        });
    }
    let mut bytes = secret_ref.bytes();
    let first_ok = bytes.next().is_some_and(|b| b.is_ascii_alphanumeric());
    let rest_ok =
        bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'));
    if !first_ok || !rest_ok {
        return Err(OtlpConfigError::InvalidSecretRef {
            field: field.to_owned(),
            reason: "secret reference must start with an ASCII alphanumeric character and contain only [A-Za-z0-9._:/-]",
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OTLP Common & Resource Data Model
// ---------------------------------------------------------------------------

/// An OTLP `AnyValue` (`opentelemetry.proto.common.v1.AnyValue`).
#[derive(Clone, Debug, PartialEq)]
pub enum AnyValue {
    /// UTF-8 string (`stringValue`, protobuf field 1).
    StringValue(String),
    /// Boolean (`boolValue`, protobuf field 2).
    BoolValue(bool),
    /// Signed 64-bit integer (`intValue`, protobuf field 3).
    IntValue(i64),
    /// IEEE-754 double (`doubleValue`, protobuf field 4).
    DoubleValue(f64),
    /// Ordered array (`arrayValue`, protobuf field 5).
    ArrayValue(Vec<Self>),
    /// Key-value list (`kvlistValue`, protobuf field 6).
    KvlistValue(Vec<KeyValue>),
    /// Raw bytes (`bytesValue`, protobuf field 7).
    BytesValue(Vec<u8>),
}

impl Serialize for AnyValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::StringValue(s) => map.serialize_entry("stringValue", s)?,
            Self::BoolValue(b) => map.serialize_entry("boolValue", b)?,
            Self::IntValue(i) => map.serialize_entry("intValue", &i.to_string())?,
            Self::DoubleValue(d) => map.serialize_entry("doubleValue", d)?,
            Self::ArrayValue(vals) => {
                #[derive(Serialize)]
                struct Arr<'a> {
                    values: &'a [AnyValue],
                }
                map.serialize_entry("arrayValue", &Arr { values: vals })?;
            }
            Self::KvlistValue(kvs) => {
                #[derive(Serialize)]
                struct KvList<'a> {
                    values: &'a [KeyValue],
                }
                map.serialize_entry("kvlistValue", &KvList { values: kvs })?;
            }
            Self::BytesValue(bytes) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                map.serialize_entry("bytesValue", &encoded)?;
            }
        }
        map.end()
    }
}

/// An OTLP `KeyValue` attribute (`opentelemetry.proto.common.v1.KeyValue`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct KeyValue {
    /// Attribute key (for example `host.name` or `palisade.rule.id`).
    pub key: String,
    /// Attribute value.
    pub value: AnyValue,
}

impl KeyValue {
    /// Creates a string attribute.
    #[must_use]
    pub fn string(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: AnyValue::StringValue(value.into()),
        }
    }

    /// Creates a signed 64-bit integer attribute.
    #[must_use]
    pub fn int(key: impl Into<String>, value: i64) -> Self {
        Self {
            key: key.into(),
            value: AnyValue::IntValue(value),
        }
    }

    /// Creates a boolean attribute.
    #[must_use]
    pub fn bool(key: impl Into<String>, value: bool) -> Self {
        Self {
            key: key.into(),
            value: AnyValue::BoolValue(value),
        }
    }

    /// Creates a floating-point attribute.
    #[must_use]
    pub fn double(key: impl Into<String>, value: f64) -> Self {
        Self {
            key: key.into(),
            value: AnyValue::DoubleValue(value),
        }
    }
}

/// An OTLP `Resource` (`opentelemetry.proto.resource.v1.Resource`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    /// Resource attributes (`service.*`, `host.*`, `palisade.tenant.id`).
    pub attributes: Vec<KeyValue>,
    /// Number of dropped attributes, if any.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub dropped_attributes_count: u32,
}

/// An OTLP `InstrumentationScope` (`opentelemetry.proto.common.v1.InstrumentationScope`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstrumentationScope {
    /// Instrumentation scope name.
    pub name: String,
    /// Instrumentation scope version.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Optional scope attributes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<KeyValue>,
    /// Dropped attributes count.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub dropped_attributes_count: u32,
}

impl Default for InstrumentationScope {
    fn default() -> Self {
        Self {
            name: DEFAULT_SCOPE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            attributes: Vec::new(),
            dropped_attributes_count: 0,
        }
    }
}

/// Resource metadata used to populate OTLP `Resource` attributes consistently across
/// logs, metrics, and traces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpResourceContext {
    /// `service.name` (for example `"palisade-agent"` or `"palisade-server"`).
    pub service_name: String,
    /// `service.version`.
    pub service_version: String,
    /// `service.instance.id`.
    pub service_instance_id: String,
    /// Optional `host.name`.
    pub host_name: Option<String>,
    /// Optional `host.id`.
    pub host_id: Option<String>,
    /// Optional `os.type` (for example `"windows"` or `"linux"`).
    pub os_type: Option<String>,
    /// Optional `host.arch` (for example `"x86_64"` or `"aarch64"`).
    pub host_arch: Option<String>,
    /// Optional `palisade.tenant.id`.
    pub tenant_id: Option<String>,
}

impl OtlpResourceContext {
    /// Converts this context into a deterministic OTLP [`Resource`].
    #[must_use]
    pub fn to_resource(&self) -> Resource {
        let mut attrs = vec![
            KeyValue::string("service.name", &self.service_name),
            KeyValue::string("service.version", &self.service_version),
            KeyValue::string("service.instance.id", &self.service_instance_id),
        ];
        if let Some(host_name) = &self.host_name {
            attrs.push(KeyValue::string("host.name", host_name));
        }
        if let Some(host_id) = &self.host_id {
            attrs.push(KeyValue::string("host.id", host_id));
        }
        if let Some(os_type) = &self.os_type {
            attrs.push(KeyValue::string("os.type", os_type));
        }
        if let Some(host_arch) = &self.host_arch {
            attrs.push(KeyValue::string("host.arch", host_arch));
        }
        if let Some(tenant_id) = &self.tenant_id {
            attrs.push(KeyValue::string("palisade.tenant.id", tenant_id));
        }
        Resource {
            attributes: attrs,
            dropped_attributes_count: 0,
        }
    }
}

pub(crate) const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

pub(crate) fn serialize_u64_as_string<S: serde::Serializer>(
    value: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_string())
}

pub(crate) fn serialize_u64_slice_as_strings<S: serde::Serializer>(
    values: &[u64],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut seq = serializer.serialize_seq(Some(values.len()))?;
    for v in values {
        seq.serialize_element(&v.to_string())?;
    }
    seq.end()
}

// ---------------------------------------------------------------------------
// Deterministic Protobuf Wire Encoder (zero external proto deps, no unsafe)
// ---------------------------------------------------------------------------

pub(crate) mod wire {
    //! Minimal, `#![forbid(unsafe_code)]`, deterministic protobuf v3 wire encoder
    //! matching the official `opentelemetry.proto.*.v1` field numbers.

    use super::{AnyValue, InstrumentationScope, KeyValue, Resource};

    /// Protobuf wire type: varint (int32/int64/uint32/uint64/bool/enum).
    pub(crate) const WIRE_VARINT: u32 = 0;
    /// Protobuf wire type: 64-bit fixed (`fixed64`, `sfixed64`, `double`).
    pub(crate) const WIRE_64BIT: u32 = 1;
    /// Protobuf wire type: length-delimited (`string`, `bytes`, submessage, packed).
    pub(crate) const WIRE_LEN: u32 = 2;
    /// Protobuf wire type: 32-bit fixed (`fixed32`, `sfixed32`, `float`).
    pub(crate) const WIRE_32BIT: u32 = 5;

    pub(crate) fn encode_tag(buf: &mut Vec<u8>, field_number: u32, wire_type: u32) {
        let key = (u64::from(field_number) << 3) | u64::from(wire_type);
        encode_varint(buf, key);
    }

    pub(crate) fn encode_varint(buf: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = u8::try_from(value & 0x7f).unwrap_or(0);
            value >>= 7;
            if value == 0 {
                buf.push(byte);
                break;
            }
            buf.push(byte | 0x80);
        }
    }

    pub(crate) fn encode_varint_field(buf: &mut Vec<u8>, field: u32, value: u64) {
        encode_tag(buf, field, WIRE_VARINT);
        encode_varint(buf, value);
    }

    pub(crate) fn encode_bool_field(buf: &mut Vec<u8>, field: u32, value: bool) {
        encode_varint_field(buf, field, u64::from(value));
    }

    pub(crate) fn encode_int64_field(buf: &mut Vec<u8>, field: u32, value: i64) {
        encode_tag(buf, field, WIRE_VARINT);
        encode_varint(buf, value.cast_unsigned());
    }

    pub(crate) fn encode_fixed64_field(buf: &mut Vec<u8>, field: u32, value: u64) {
        encode_tag(buf, field, WIRE_64BIT);
        buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn encode_sfixed64_field(buf: &mut Vec<u8>, field: u32, value: i64) {
        encode_tag(buf, field, WIRE_64BIT);
        buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn encode_double_field(buf: &mut Vec<u8>, field: u32, value: f64) {
        encode_tag(buf, field, WIRE_64BIT);
        buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn encode_fixed32_field(buf: &mut Vec<u8>, field: u32, value: u32) {
        encode_tag(buf, field, WIRE_32BIT);
        buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn encode_bytes_field(buf: &mut Vec<u8>, field: u32, bytes: &[u8]) {
        encode_tag(buf, field, WIRE_LEN);
        encode_varint(buf, u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        buf.extend_from_slice(bytes);
    }

    pub(crate) fn encode_string_field(buf: &mut Vec<u8>, field: u32, text: &str) {
        encode_bytes_field(buf, field, text.as_bytes());
    }

    pub(crate) fn encode_message_field(
        buf: &mut Vec<u8>,
        field: u32,
        write_body: impl FnOnce(&mut Vec<u8>),
    ) {
        let mut inner = Vec::new();
        write_body(&mut inner);
        encode_bytes_field(buf, field, &inner);
    }

    pub(crate) fn encode_packed_fixed64_field(buf: &mut Vec<u8>, field: u32, values: &[u64]) {
        if values.is_empty() {
            return;
        }
        let mut inner = Vec::with_capacity(values.len().saturating_mul(8));
        for &v in values {
            inner.extend_from_slice(&v.to_le_bytes());
        }
        encode_bytes_field(buf, field, &inner);
    }

    pub(crate) fn encode_packed_double_field(buf: &mut Vec<u8>, field: u32, values: &[f64]) {
        if values.is_empty() {
            return;
        }
        let mut inner = Vec::with_capacity(values.len().saturating_mul(8));
        for &v in values {
            inner.extend_from_slice(&v.to_le_bytes());
        }
        encode_bytes_field(buf, field, &inner);
    }

    pub(crate) fn encode_any_value(buf: &mut Vec<u8>, value: &AnyValue) {
        match value {
            AnyValue::StringValue(s) => encode_string_field(buf, 1, s),
            AnyValue::BoolValue(b) => encode_bool_field(buf, 2, *b),
            AnyValue::IntValue(i) => encode_int64_field(buf, 3, *i),
            AnyValue::DoubleValue(d) => encode_double_field(buf, 4, *d),
            AnyValue::ArrayValue(items) => {
                encode_message_field(buf, 5, |sub| {
                    for item in items {
                        encode_message_field(sub, 1, |elem| encode_any_value(elem, item));
                    }
                });
            }
            AnyValue::KvlistValue(kvs) => {
                encode_message_field(buf, 6, |sub| {
                    for kv in kvs {
                        encode_message_field(sub, 1, |elem| encode_key_value(elem, kv));
                    }
                });
            }
            AnyValue::BytesValue(bytes) => encode_bytes_field(buf, 7, bytes),
        }
    }

    pub(crate) fn encode_key_value(buf: &mut Vec<u8>, kv: &KeyValue) {
        if !kv.key.is_empty() {
            encode_string_field(buf, 1, &kv.key);
        }
        encode_message_field(buf, 2, |sub| encode_any_value(sub, &kv.value));
    }

    pub(crate) fn encode_resource(buf: &mut Vec<u8>, resource: &Resource) {
        for kv in &resource.attributes {
            encode_message_field(buf, 1, |sub| encode_key_value(sub, kv));
        }
        if resource.dropped_attributes_count > 0 {
            encode_varint_field(buf, 2, u64::from(resource.dropped_attributes_count));
        }
    }

    pub(crate) fn encode_scope(buf: &mut Vec<u8>, scope: &InstrumentationScope) {
        if !scope.name.is_empty() {
            encode_string_field(buf, 1, &scope.name);
        }
        if !scope.version.is_empty() {
            encode_string_field(buf, 2, &scope.version);
        }
        for kv in &scope.attributes {
            encode_message_field(buf, 3, |sub| encode_key_value(sub, kv));
        }
        if scope.dropped_attributes_count > 0 {
            encode_varint_field(buf, 4, u64::from(scope.dropped_attributes_count));
        }
    }
}
