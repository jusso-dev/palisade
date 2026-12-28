//! RFC 3161 Timestamp Authority (TSA) with EKU `1.3.6.1.5.5.7.3.8`
//! (`id-kp-timeStamping`) and SSRF-guarded external HTTP(S) RFC 3161 client (#166).

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use palisade_fileid::authenticode::{CertSummary, Curve, KeyAlgorithm};
use ring::rand::{SecureRandom as _, SystemRandom};
use rustls::ClientConfig;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use super::ca::{
    CertificateRecord, CertificateStatus, OID_EKU_TIME_STAMPING, decode_hex_bytes,
    encode_generalized_time,
};
#[cfg(test)]
use super::kms::der_set;
use super::kms::{
    DigestAlgorithm, KeyStore, KmsError, SigningKeyAlgorithm, der_boolean, der_integer,
    der_octet_string, der_oid_str, der_sequence, der_tlv, hex_lower, verify_with_spki_der,
};
use crate::notify::NotifyError;
use crate::notify::channels::{Connector, TcpConnector, tls_client_config, tls_connect};
use crate::notify::egress::{ParsedUrl, Resolver, SystemResolver, parse_url};
use crate::webhooks::ssrf::SsrfPolicy;

/// Default Palisade TSA policy OID embedded in RFC 3161 `TSTInfo`.
pub const DEFAULT_TSA_POLICY_OID: &str = "1.3.6.1.4.1.62472.1.3.1";

/// RFC 3161 §3.4 HTTP request `Content-Type`.
pub const CONTENT_TYPE_TIMESTAMP_QUERY: &str = "application/timestamp-query";

/// RFC 3161 §3.4 HTTP response `Content-Type`.
pub const CONTENT_TYPE_TIMESTAMP_REPLY: &str = "application/timestamp-reply";

/// Maximum accepted external RFC 3161 response body size (256 KiB).
pub const MAX_TSA_RESPONSE_BYTES: usize = 256 * 1024;

/// Default TCP connect timeout per address for external RFC 3161 requests.
pub const DEFAULT_TSA_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default total timeout (connect + TLS + HTTP exchange + body read).
pub const DEFAULT_TSA_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// `User-Agent` header sent to external RFC 3161 TSAs.
pub const TSA_USER_AGENT: &str = concat!("palisade-tsa/", env!("CARGO_PKG_VERSION"));

/// Maximum certificates parsed from an external CMS `SignedData.certificates` set.
const MAX_CMS_CERTIFICATES: usize = 16;

/// CMS `id-signedData` OID (`1.2.840.113549.1.7.2`).
const OID_CMS_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
/// RFC 3161 `id-ct-TSTInfo` OID (`1.2.840.113549.1.9.16.1.4`).
const OID_CT_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
/// CMS `id-contentType` attribute OID (`1.2.840.113549.1.9.3`).
const OID_ATTR_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
/// CMS `id-messageDigest` attribute OID (`1.2.840.113549.1.9.4`).
const OID_ATTR_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";

/// SHA-256 OID (`2.16.840.1.101.3.4.2.1`).
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
/// SHA-384 OID (`2.16.840.1.101.3.4.2.2`).
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
/// SHA-512 OID (`2.16.840.1.101.3.4.2.3`).
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

/// `rsaEncryption` OID (`1.2.840.113549.1.1.1`).
const OID_RSA_ENCRYPTION_STR: &str = "1.2.840.113549.1.1.1";
/// `sha256WithRSAEncryption` OID (`1.2.840.113549.1.1.11`).
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
/// `sha384WithRSAEncryption` OID (`1.2.840.113549.1.1.12`).
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
/// `sha512WithRSAEncryption` OID (`1.2.840.113549.1.1.13`).
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
/// `id-ecPublicKey` OID (`1.2.840.10045.2.1`).
const OID_EC_PUBLIC_KEY_STR: &str = "1.2.840.10045.2.1";
/// `ecdsa-with-SHA256` OID (`1.2.840.10045.4.3.2`).
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
/// `ecdsa-with-SHA384` OID (`1.2.840.10045.4.3.3`).
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

/// Tenant configuration for timestamping signatures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum TsaConfig {
    /// Use the server's built-in RFC 3161 TSA (works in air-gapped deployments).
    #[default]
    Internal,
    /// Delegate timestamping to an external HTTPS RFC 3161 TSA URL.
    External {
        /// HTTPS endpoint of the external TSA.
        url: String,
        /// Whether to fall back to the internal TSA when offline / unreachable.
        #[serde(default)]
        fallback_to_internal: bool,
    },
}

impl TsaConfig {
    /// Validates an external TSA URL against the default SSRF policy (HTTPS only,
    /// no private/loopback/metadata literals or internal host names).
    pub fn validate(&self) -> Result<(), TsaError> {
        self.validate_with_policy(&SsrfPolicy::default(), false)
    }

    /// Validates an external TSA URL against an explicit [`SsrfPolicy`].
    pub fn validate_with_policy(
        &self,
        ssrf: &SsrfPolicy,
        allow_http: bool,
    ) -> Result<(), TsaError> {
        if let Self::External { url, .. } = self {
            validate_external_tsa_url(url, ssrf, allow_http)?;
        }
        Ok(())
    }
}

/// Provenance of how a [`TimestampToken`] was issued.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TsaTokenSource {
    /// Issued directly by the tenant's built-in internal RFC 3161 TSA.
    #[default]
    Internal,
    /// Obtained from and verified against an external RFC 3161 HTTP(S) TSA.
    External,
    /// External TSA was unreachable/failed and `fallback_to_internal` was enabled,
    /// so the tenant's internal TSA issued this token as an explicit fallback.
    InternalFallback,
}

/// Request to issue an RFC 3161-style timestamp token over a message imprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TimestampRequest {
    /// Hex-encoded hash digest (`messageImprint.hashedMessage`).
    pub message_imprint_hex: String,
    /// Hash algorithm used to compute `message_imprint_hex`.
    #[serde(default)]
    pub hash_algorithm: DigestAlgorithm,
    /// Optional client replay-protection nonce.
    #[serde(default)]
    pub nonce: Option<u64>,
    /// Optional override external TSA URL for this request.
    #[serde(default)]
    pub external_tsa_url: Option<String>,
}

/// Verifiable signed RFC 3161-style timestamp token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TimestampToken {
    /// RFC 3161 `TSTInfo` version (always `1`).
    pub version: u8,
    /// TSA policy OID.
    pub policy_oid: String,
    /// Monotonically increasing token serial number.
    pub serial_number: u64,
    /// Authoritative signing timestamp (Unix seconds).
    pub gen_time_secs: i64,
    /// RFC 3339 UTC timestamp string.
    pub gen_time_rfc3339: String,
    /// Hash algorithm of `message_imprint_hex`.
    pub hash_algorithm: DigestAlgorithm,
    /// Lowercase hex message imprint.
    pub message_imprint_hex: String,
    /// Echoed client nonce, if supplied (or generated for external RFC 3161 requests).
    pub nonce: Option<u64>,
    /// Internal TSA certificate ID (or `"external"` for external RFC 3161 tokens).
    pub tsa_cert_id: String,
    /// TSA certificate subject CN.
    pub tsa_subject_cn: String,
    /// Base64-encoded DER TSA certificate (carries EKU `1.3.6.1.5.5.7.3.8`).
    pub tsa_cert_der_b64: String,
    /// DER-encoded RFC 3161 `TSTInfo` structure.
    pub tst_info_der: Vec<u8>,
    /// Base64-encoded `tst_info_der`.
    pub tst_info_der_b64: String,
    /// Key algorithm of the TSA signing key.
    pub signature_key_algorithm: SigningKeyAlgorithm,
    /// Digest algorithm used for the TSA signature.
    pub signature_digest_algorithm: DigestAlgorithm,
    /// Cryptographic signature over `tst_info_der` (or CMS `SignedAttributes`).
    pub signature: Vec<u8>,
    /// Base64-encoded `signature`.
    pub signature_b64: String,
    /// External TSA URL ONLY when this token was actually obtained from an external TSA.
    pub external_tsa_url: Option<String>,
    /// Provenance indicating internal, external, or explicit internal-fallback issuance.
    #[serde(default)]
    pub source: TsaTokenSource,
    /// Reason why internal fallback was used (populated only for [`TsaTokenSource::InternalFallback`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    /// Base64-encoded verbatim DER CMS `ContentInfo(SignedData)` `timeStampToken`
    /// returned by an external RFC 3161 TSA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_token_der_b64: Option<String>,
}

/// Errors produced by TSA issuance or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsaError {
    /// No active internal TSA certificate is configured for this tenant.
    TsaNotConfigured,
    /// TSA certificate lacks the mandatory `1.3.6.1.5.5.7.3.8` EKU or is not active.
    InvalidTsaCertificate(String),
    /// Supplied message imprint is malformed or wrong length for the digest algorithm.
    InvalidMessageImprint(String),
    /// External TSA URL failed syntax or scheme validation.
    InvalidExternalUrl(String),
    /// External TSA destination was refused by the SSRF policy (never falls back).
    SsrfBlocked(String),
    /// External RFC 3161 TSA transport, HTTP status, timeout, size limit, or PKIStatus error.
    ExternalTsaFailed(String),
    /// Token verification failed (signature, imprint, nonce, DER structure, or EKU mismatch).
    VerificationFailed(String),
    /// Cryptographic signing error.
    Kms(KmsError),
}

impl fmt::Display for TsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TsaNotConfigured => {
                f.write_str("no active internal TSA certificate is configured")
            }
            Self::InvalidTsaCertificate(msg) => write!(f, "invalid TSA certificate: {msg}"),
            Self::InvalidMessageImprint(msg) => write!(f, "invalid message imprint: {msg}"),
            Self::InvalidExternalUrl(msg) => write!(f, "invalid external TSA URL: {msg}"),
            Self::SsrfBlocked(msg) => write!(f, "external TSA blocked by SSRF policy: {msg}"),
            Self::ExternalTsaFailed(msg) => write!(f, "external TSA request failed: {msg}"),
            Self::VerificationFailed(msg) => {
                write!(f, "timestamp token verification failed: {msg}")
            }
            Self::Kms(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for TsaError {}

impl From<KmsError> for TsaError {
    fn from(value: KmsError) -> Self {
        Self::Kms(value)
    }
}

/// Validates an external TSA URL syntax, scheme, and static SSRF rules.
pub fn validate_external_tsa_url(
    raw: &str,
    ssrf: &SsrfPolicy,
    allow_http: bool,
) -> Result<ParsedUrl, TsaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TsaError::InvalidExternalUrl(
            "external TSA URL must not be empty".to_owned(),
        ));
    }
    let _parsed = parse_url(trimmed, allow_http).map_err(|e| {
        let reason = match e {
            NotifyError::Egress(m) => m,
            other => other.to_string(),
        };
        TsaError::InvalidExternalUrl(reason)
    })?;
    ssrf.validate_url(trimmed, allow_http)
        .map_err(|e| TsaError::SsrfBlocked(e.to_string()))
}

// ============================================================================
// SSRF-guarded external RFC 3161 HTTP(S) client
// ============================================================================

/// SSRF-guarded HTTP/HTTPS RFC 3161 TSA client.
///
/// For every request:
/// 1. Validates the URL and resolves the host through [`SsrfPolicy::resolve`],
///    refusing non-public, loopback, RFC 1918, link-local, metadata, and
///    internal names unless explicitly allowlisted in the policy.
/// 2. Connects strictly to the resolved, checked IP addresses (preventing DNS
///    rebinding) over TCP + TLS (for `https://`) with bounded connect and total
///    timeouts.
/// 3. POSTs a DER-encoded RFC 3161 `TimeStampReq` (`application/timestamp-query`)
///    carrying a fresh CSPRNG nonce and `certReq = TRUE`.
/// 4. Refuses redirects (`3xx`), non-`200` HTTP statuses, unexpected
///    `Content-Type` values, and response bodies exceeding `max_response_bytes`
///    (default 256 KiB).
/// 5. Strictly parses and verifies the DER `TimeStampResp` (`PKIStatus`,
///    CMS `SignedData`, `id-ct-TSTInfo`, `TSTInfo` `messageImprint` algorithm
///    & digest, `nonce`, `SignedAttributes` digest, and embedded TSA signer
///    certificate EKU, validity window, and cryptographic signature).
#[derive(Clone)]
pub struct ExternalTsaClient {
    ssrf: SsrfPolicy,
    allow_http: bool,
    resolver: Arc<dyn Resolver>,
    connector: Arc<dyn Connector>,
    tls: Option<Arc<ClientConfig>>,
    connect_timeout: Duration,
    total_timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for ExternalTsaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalTsaClient")
            .field("ssrf", &self.ssrf)
            .field("allow_http", &self.allow_http)
            .field("connect_timeout", &self.connect_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for ExternalTsaClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ExternalTsaClient {
    /// Creates a production client enforcing HTTPS-only egress, the default
    /// [`SsrfPolicy`], OS root certificates, 5s connect / 15s total timeouts,
    /// and a 256 KiB response size cap.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ssrf: SsrfPolicy::default(),
            allow_http: false,
            resolver: Arc::new(SystemResolver),
            connector: Arc::new(TcpConnector {
                timeout: DEFAULT_TSA_CONNECT_TIMEOUT,
            }),
            tls: None,
            connect_timeout: DEFAULT_TSA_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TSA_TOTAL_TIMEOUT,
            max_response_bytes: MAX_TSA_RESPONSE_BYTES,
        }
    }

    /// Replaces the [`SsrfPolicy`] (for administrator allowlists or tests).
    #[must_use]
    pub fn with_ssrf_policy(mut self, ssrf: SsrfPolicy) -> Self {
        self.ssrf = ssrf;
        self
    }

    /// Replaces the DNS [`Resolver`].
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Replaces the TCP [`Connector`].
    #[must_use]
    pub fn with_connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.connector = connector;
        self
    }

    /// Supplies a custom rustls [`ClientConfig`] (e.g. trusting a test CA).
    #[must_use]
    pub fn with_tls_config(mut self, tls: Arc<ClientConfig>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Overrides connect and total request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, total_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.total_timeout = total_timeout;
        self.connector = Arc::new(TcpConnector {
            timeout: connect_timeout,
        });
        self
    }

    /// Overrides the maximum response body size in bytes.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Permits plain `http://` endpoints in test builds only (for loopback
    /// integration tests alongside real loopback TLS tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_allow_http_for_tests(mut self, allow_http: bool) -> Self {
        self.allow_http = allow_http;
        self
    }

    /// Validates an external TSA URL against this client's scheme and SSRF policy.
    pub fn validate_url(&self, raw: &str) -> Result<ParsedUrl, TsaError> {
        validate_external_tsa_url(raw, &self.ssrf, self.allow_http)
    }

    /// Sends a real RFC 3161 `TimeStampReq` to `url` and parses/verifies the
    /// returned `TimeStampResp`.
    pub async fn request_timestamp(
        &self,
        url: &str,
        req: &TimestampRequest,
    ) -> Result<TimestampToken, TsaError> {
        let imprint_bytes = decode_imprint(&req.message_imprint_hex, req.hash_algorithm)?;
        let nonce = match req.nonce {
            Some(n) => n,
            None => generate_tsa_nonce()?,
        };
        let tsq_der = build_timestamp_req_der(req.hash_algorithm, &imprint_bytes, nonce)?;

        let parsed = self.validate_url(url)?;
        let resp_der = tokio::time::timeout(self.total_timeout, async {
            let target = self
                .ssrf
                .resolve(&parsed, self.resolver.as_ref())
                .await
                .map_err(|e| {
                    if e.retryable {
                        TsaError::ExternalTsaFailed(e.to_string())
                    } else {
                        TsaError::SsrfBlocked(e.to_string())
                    }
                })?;
            self.exchange_http(&parsed, &target, tsq_der).await
        })
        .await
        .map_err(|_| {
            TsaError::ExternalTsaFailed(format!(
                "external TSA request timed out after {}ms",
                self.total_timeout.as_millis()
            ))
        })??;

        parse_and_verify_timestamp_resp(
            &resp_der,
            url.trim(),
            &imprint_bytes,
            req.hash_algorithm,
            nonce,
        )
    }

    async fn exchange_http(
        &self,
        parsed: &ParsedUrl,
        target: &crate::notify::egress::CheckedTarget,
        tsq_der: Vec<u8>,
    ) -> Result<Vec<u8>, TsaError> {
        let io = self.connector.connect(target).await.map_err(|e| {
            TsaError::ExternalTsaFailed(format!("cannot connect to `{}`: {e}", target.host))
        })?;

        let io = if parsed.https {
            let tls = match &self.tls {
                Some(cfg) => Arc::clone(cfg),
                None => default_tsa_tls_config()?,
            };
            tls_connect(&tls, &target.host, io)
                .await
                .map_err(|e| TsaError::ExternalTsaFailed(e.to_string()))?
        } else {
            io
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| TsaError::ExternalTsaFailed(format!("HTTP handshake failed: {e}")))?;

        let request = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(parsed.path_and_query.as_str())
            .header(hyper::header::HOST, parsed.authority())
            .header(hyper::header::USER_AGENT, TSA_USER_AGENT)
            .header(hyper::header::CONTENT_TYPE, CONTENT_TYPE_TIMESTAMP_QUERY)
            .header(hyper::header::ACCEPT, CONTENT_TYPE_TIMESTAMP_REPLY)
            .header(hyper::header::CONNECTION, "close")
            .body(Full::new(Bytes::from(tsq_der)))
            .map_err(|e| {
                TsaError::ExternalTsaFailed(format!("failed to build HTTP TSA request: {e}"))
            })?;

        let max_bytes = self.max_response_bytes;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let response = sender
            .send_request(request)
            .await
            .map_err(|e| TsaError::ExternalTsaFailed(format!("HTTP request failed: {e}")))?;
        drop(sender);

        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(TsaError::ExternalTsaFailed(format!(
                "external TSA returned redirect HTTP {status}; redirects are refused"
            )));
        }
        if status != 200 {
            return Err(TsaError::ExternalTsaFailed(format!(
                "external TSA returned HTTP {status}"
            )));
        }

        let content_type = response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !is_timestamp_reply_content_type(content_type) {
            return Err(TsaError::ExternalTsaFailed(format!(
                "unexpected external TSA Content-Type `{content_type}` (expected `{CONTENT_TYPE_TIMESTAMP_REPLY}`)"
            )));
        }

        if let Some(cl) = response
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            && cl > max_bytes
        {
            return Err(TsaError::ExternalTsaFailed(format!(
                "external TSA response Content-Length {cl} exceeds {max_bytes}-byte limit"
            )));
        }

        let body = Limited::new(response.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| {
                TsaError::ExternalTsaFailed(format!(
                    "external TSA response body failed or exceeded {max_bytes}-byte limit: {e}"
                ))
            })?
            .to_bytes()
            .to_vec();

        if body.is_empty() {
            return Err(TsaError::ExternalTsaFailed(
                "external TSA returned an empty response body".to_owned(),
            ));
        }
        Ok(body)
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn default_tsa_tls_config() -> Result<Arc<ClientConfig>, TsaError> {
    static DEFAULT_TSA_TLS: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    DEFAULT_TSA_TLS
        .get_or_init(|| {
            tls_client_config(true, &[])
                .map_err(|e| format!("TLS client configuration failed: {e}"))
        })
        .clone()
        .map_err(TsaError::ExternalTsaFailed)
}

fn is_timestamp_reply_content_type(header_val: &str) -> bool {
    header_val.split(';').next().is_some_and(|media| {
        media
            .trim()
            .eq_ignore_ascii_case(CONTENT_TYPE_TIMESTAMP_REPLY)
    })
}

fn generate_tsa_nonce() -> Result<u64, TsaError> {
    let rng = SystemRandom::new();
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        rng.fill(&mut bytes).map_err(|_| {
            TsaError::Kms(KmsError::Crypto(
                "CSPRNG failure generating RFC 3161 nonce".to_owned(),
            ))
        })?;
        let n = u64::from_be_bytes(bytes);
        if n != 0 {
            return Ok(n);
        }
    }
    Err(TsaError::Kms(KmsError::Crypto(
        "CSPRNG returned zero RFC 3161 nonce".to_owned(),
    )))
}

fn decode_imprint(hex_str: &str, hash_alg: DigestAlgorithm) -> Result<Vec<u8>, TsaError> {
    let imprint_bytes =
        decode_hex_bytes(hex_str).map_err(|e| TsaError::InvalidMessageImprint(e.to_string()))?;
    if imprint_bytes.len() != hash_alg.output_len() {
        return Err(TsaError::InvalidMessageImprint(format!(
            "expected {} bytes for {}, got {}",
            hash_alg.output_len(),
            hash_alg.as_str(),
            imprint_bytes.len()
        )));
    }
    Ok(imprint_bytes)
}

// ============================================================================
// Internal TSA issuance & verification
// ============================================================================

/// Issues a verifiable signed RFC 3161-style [`TimestampToken`] using the
/// tenant's active internal TSA certificate (`EKU 1.3.6.1.5.5.7.3.8`).
///
/// Refuses requests carrying `external_tsa_url` so an internal key can never
/// silently forge a response claiming an external TSA succeeded; use
/// [`ExternalTsaClient`] or [`issue_internal_fallback_timestamp_token`] with
/// explicit fallback provenance instead.
pub fn issue_timestamp_token(
    tsa_cert: &CertificateRecord,
    keystore: &Arc<dyn KeyStore>,
    req: &TimestampRequest,
    serial_number: u64,
    now_secs: i64,
) -> Result<TimestampToken, TsaError> {
    if req.external_tsa_url.is_some() {
        return Err(TsaError::ExternalTsaFailed(
            "cannot satisfy external_tsa_url with synchronous internal TSA signer".to_owned(),
        ));
    }
    issue_internal_token_with_provenance(
        tsa_cert,
        keystore,
        req,
        serial_number,
        now_secs,
        TsaTokenSource::Internal,
        None,
    )
}

/// Issues an internal TSA token explicitly marked as
/// [`TsaTokenSource::InternalFallback`] after a permitted external TSA fallback.
pub fn issue_internal_fallback_timestamp_token(
    tsa_cert: &CertificateRecord,
    keystore: &Arc<dyn KeyStore>,
    req: &TimestampRequest,
    serial_number: u64,
    now_secs: i64,
    fallback_reason: String,
) -> Result<TimestampToken, TsaError> {
    issue_internal_token_with_provenance(
        tsa_cert,
        keystore,
        req,
        serial_number,
        now_secs,
        TsaTokenSource::InternalFallback,
        Some(fallback_reason),
    )
}

fn issue_internal_token_with_provenance(
    tsa_cert: &CertificateRecord,
    keystore: &Arc<dyn KeyStore>,
    req: &TimestampRequest,
    serial_number: u64,
    now_secs: i64,
    source: TsaTokenSource,
    fallback_reason: Option<String>,
) -> Result<TimestampToken, TsaError> {
    validate_tsa_certificate(tsa_cert, now_secs)?;

    let imprint_bytes = decode_imprint(&req.message_imprint_hex, req.hash_algorithm)?;

    let tsa_key_id = tsa_cert.key_id.as_deref().ok_or_else(|| {
        TsaError::InvalidTsaCertificate("TSA certificate has no online private key".to_owned())
    })?;

    let tst_info_der = build_tst_info_der(
        DEFAULT_TSA_POLICY_OID,
        req.hash_algorithm,
        &imprint_bytes,
        serial_number,
        now_secs,
        req.nonce,
    )?;

    let sig_digest = tsa_cert.algorithm.default_digest();
    let signature = keystore.sign(tsa_key_id, sig_digest, &tst_info_der)?;

    let gen_time_rfc3339 = jiff::Timestamp::from_second(now_secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    Ok(TimestampToken {
        version: 1,
        policy_oid: DEFAULT_TSA_POLICY_OID.to_owned(),
        serial_number,
        gen_time_secs: now_secs,
        gen_time_rfc3339,
        hash_algorithm: req.hash_algorithm,
        message_imprint_hex: hex_lower(&imprint_bytes),
        nonce: req.nonce,
        tsa_cert_id: tsa_cert.id.clone(),
        tsa_subject_cn: tsa_cert.subject_cn.clone(),
        tsa_cert_der_b64: tsa_cert.cert_der_b64.clone(),
        tst_info_der_b64: B64.encode(&tst_info_der),
        tst_info_der,
        signature_key_algorithm: tsa_cert.algorithm,
        signature_digest_algorithm: sig_digest,
        signature_b64: B64.encode(&signature),
        signature,
        external_tsa_url: None,
        source,
        fallback_reason,
        timestamp_token_der_b64: None,
    })
}

/// Cryptographically verifies an internal (or internal-fallback) [`TimestampToken`]
/// against the expected message imprint, hash algorithm, optional nonce, and TSA certificate.
pub fn verify_timestamp_token(
    token: &TimestampToken,
    tsa_cert: &CertificateRecord,
    expected_imprint_hex: &str,
    expected_hash_alg: DigestAlgorithm,
    expected_nonce: Option<u64>,
) -> Result<(), TsaError> {
    if token.source == TsaTokenSource::External {
        return verify_external_timestamp_token(
            token,
            expected_imprint_hex,
            expected_hash_alg,
            expected_nonce,
        );
    }
    if !tsa_cert
        .eku_oids
        .iter()
        .any(|oid| oid == OID_EKU_TIME_STAMPING)
    {
        return Err(TsaError::VerificationFailed(format!(
            "TSA certificate is missing mandatory EKU {OID_EKU_TIME_STAMPING}"
        )));
    }
    if token.hash_algorithm != expected_hash_alg {
        return Err(TsaError::VerificationFailed(format!(
            "hash algorithm mismatch: token has {}, expected {}",
            token.hash_algorithm.as_str(),
            expected_hash_alg.as_str()
        )));
    }
    if !token
        .message_imprint_hex
        .eq_ignore_ascii_case(expected_imprint_hex.trim())
    {
        return Err(TsaError::VerificationFailed(
            "message imprint does not match artefact digest".to_owned(),
        ));
    }
    if let Some(expected_n) = expected_nonce
        && token.nonce != Some(expected_n)
    {
        return Err(TsaError::VerificationFailed(
            "timestamp nonce mismatch".to_owned(),
        ));
    }
    if token.gen_time_secs < tsa_cert.not_before_secs
        || token.gen_time_secs > tsa_cert.not_after_secs
    {
        return Err(TsaError::VerificationFailed(
            "timestamp gen_time falls outside TSA certificate validity window".to_owned(),
        ));
    }

    // Reconstruct expected TSTInfo DER and confirm byte-for-byte match before
    // verifying the cryptographic signature.
    let imprint_bytes = decode_hex_bytes(&token.message_imprint_hex)
        .map_err(|e| TsaError::VerificationFailed(e.to_string()))?;
    let expected_tst = build_tst_info_der(
        &token.policy_oid,
        token.hash_algorithm,
        &imprint_bytes,
        token.serial_number,
        token.gen_time_secs,
        token.nonce,
    )?;
    if expected_tst != token.tst_info_der {
        return Err(TsaError::VerificationFailed(
            "TSTInfo DER structure does not match token fields".to_owned(),
        ));
    }

    let ok = verify_with_spki_der(
        &tsa_cert.spki_der,
        token.signature_key_algorithm,
        token.signature_digest_algorithm,
        &token.tst_info_der,
        &token.signature,
    )?;
    if !ok {
        return Err(TsaError::VerificationFailed(
            "cryptographic signature verification failed".to_owned(),
        ));
    }
    Ok(())
}

/// Verifies an external RFC 3161 [`TimestampToken`] by re-parsing and verifying
/// its embedded DER CMS `TimeStampToken` against the expected imprint, algorithm,
/// and optional nonce.
pub fn verify_external_timestamp_token(
    token: &TimestampToken,
    expected_imprint_hex: &str,
    expected_hash_alg: DigestAlgorithm,
    expected_nonce: Option<u64>,
) -> Result<(), TsaError> {
    if token.source != TsaTokenSource::External {
        return Err(TsaError::VerificationFailed(
            "token is not an external RFC 3161 timestamp token".to_owned(),
        ));
    }
    let b64 = token.timestamp_token_der_b64.as_deref().ok_or_else(|| {
        TsaError::VerificationFailed(
            "external timestamp token is missing embedded CMS timeStampToken DER".to_owned(),
        )
    })?;
    let cms_der = B64.decode(b64.trim()).map_err(|_| {
        TsaError::VerificationFailed("invalid base64 in timestamp_token_der_b64".to_owned())
    })?;
    let imprint_bytes = decode_imprint(expected_imprint_hex, expected_hash_alg)
        .map_err(|e| TsaError::VerificationFailed(e.to_string()))?;

    let parsed = parse_and_verify_cms_timestamp_token(
        &cms_der,
        token.external_tsa_url.as_deref(),
        &imprint_bytes,
        expected_hash_alg,
        expected_nonce,
    )?;
    if parsed.tst_info_der != token.tst_info_der || parsed.signature != token.signature {
        return Err(TsaError::VerificationFailed(
            "token fields do not match embedded CMS timeStampToken".to_owned(),
        ));
    }
    Ok(())
}

fn validate_tsa_certificate(cert: &CertificateRecord, now_secs: i64) -> Result<(), TsaError> {
    if cert.status != CertificateStatus::Active {
        return Err(TsaError::InvalidTsaCertificate(
            "TSA certificate is not active".to_owned(),
        ));
    }
    if now_secs < cert.not_before_secs || now_secs > cert.not_after_secs {
        return Err(TsaError::InvalidTsaCertificate(
            "TSA certificate is outside its validity window".to_owned(),
        ));
    }
    if !cert.eku_oids.iter().any(|oid| oid == OID_EKU_TIME_STAMPING) {
        return Err(TsaError::InvalidTsaCertificate(format!(
            "TSA certificate lacks mandatory EKU {OID_EKU_TIME_STAMPING}"
        )));
    }
    Ok(())
}

// ============================================================================
// RFC 3161 DER encoding (TimeStampReq & TSTInfo)
// ============================================================================

/// Builds an RFC 3161 §2.4.1 DER `TimeStampReq` (`version = v1(1)`,
/// `messageImprint`, `nonce`, `certReq = TRUE`).
pub fn build_timestamp_req_der(
    hash_alg: DigestAlgorithm,
    imprint: &[u8],
    nonce: u64,
) -> Result<Vec<u8>, TsaError> {
    if imprint.len() != hash_alg.output_len() {
        return Err(TsaError::InvalidMessageImprint(format!(
            "expected {} bytes for {}, got {}",
            hash_alg.output_len(),
            hash_alg.as_str(),
            imprint.len()
        )));
    }
    let hash_alg_id = der_sequence(&[der_oid_str(hash_alg.oid_str())?, der_tlv(0x05, &[])?])?;
    let message_imprint = der_sequence(&[hash_alg_id, der_octet_string(imprint)?])?;
    let version = der_integer(&[1])?;
    let nonce_der = der_integer(&nonce.to_be_bytes())?;
    let cert_req = der_boolean(true)?;
    Ok(der_sequence(&[
        version,
        message_imprint,
        nonce_der,
        cert_req,
    ])?)
}

/// Builds an RFC 3161 §2.4.2 DER `TSTInfo` structure.
pub(crate) fn build_tst_info_der(
    policy_oid: &str,
    hash_alg: DigestAlgorithm,
    imprint: &[u8],
    serial_number: u64,
    gen_time_secs: i64,
    nonce: Option<u64>,
) -> Result<Vec<u8>, KmsError> {
    let hash_alg_id = der_sequence(&[der_oid_str(hash_alg.oid_str())?, der_tlv(0x05, &[])?])?;
    let message_imprint = der_sequence(&[hash_alg_id, der_octet_string(imprint)?])?;

    let mut parts = vec![
        der_integer(&[1])?, // version v1(1)
        der_oid_str(policy_oid)?,
        message_imprint,
        der_integer(&serial_number.to_be_bytes())?,
        encode_generalized_time(gen_time_secs)?,
    ];
    if let Some(n) = nonce {
        parts.push(der_integer(&n.to_be_bytes())?);
    }
    der_sequence(&parts)
}

/// Builds a standards-compliant RFC 3161 `TimeStampResp` wrapping a real CMS
/// `SignedData` (`id-ct-TSTInfo` with `signedAttrs`, embedded TSA certificate,
/// and cryptographic signature) for loopback/unit testing.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rfc3161_timestamp_resp(
    tsa_cert: &CertificateRecord,
    keystore: &Arc<dyn KeyStore>,
    pki_status: u8,
    policy_oid: &str,
    hash_alg: DigestAlgorithm,
    imprint: &[u8],
    serial_number: u64,
    gen_time_secs: i64,
    nonce: Option<u64>,
    embed_cert: bool,
) -> Result<Vec<u8>, TsaError> {
    let status_info = der_sequence(&[der_integer(&[pki_status])?])?;
    if pki_status != 0 && pki_status != 1 {
        return Ok(der_sequence(&[status_info])?);
    }

    let tst_info_der = build_tst_info_der(
        policy_oid,
        hash_alg,
        imprint,
        serial_number,
        gen_time_secs,
        nonce,
    )?;

    let sig_digest = tsa_cert.algorithm.default_digest();
    let tst_digest = sig_digest.hash(&tst_info_der);

    let signed_attrs_set = der_set(&[
        der_sequence(&[
            der_oid_str(OID_ATTR_CONTENT_TYPE)?,
            der_set(&[der_oid_str(OID_CT_TST_INFO)?])?,
        ])?,
        der_sequence(&[
            der_oid_str(OID_ATTR_MESSAGE_DIGEST)?,
            der_set(&[der_octet_string(&tst_digest)?])?,
        ])?,
    ])?;

    let tsa_key_id = tsa_cert.key_id.as_deref().ok_or_else(|| {
        TsaError::InvalidTsaCertificate("TSA certificate has no online private key".to_owned())
    })?;
    let signature = keystore.sign(tsa_key_id, sig_digest, &signed_attrs_set)?;

    // Extract exact DER issuer and serial magnitude from `tsa_cert.cert_der` so
    // `IssuerAndSerialNumber` matches byte-for-byte.
    let parsed_cert = parse_x509_tbs_fields(&tsa_cert.cert_der)?;
    let issuer_and_serial = der_sequence(&[
        parsed_cert.issuer_raw.to_vec(),
        der_integer(parsed_cert.serial_mag)?,
    ])?;

    let digest_alg_id = der_sequence(&[der_oid_str(sig_digest.oid_str())?, der_tlv(0x05, &[])?])?;
    let sig_alg_id = super::ca::signature_alg_identifier(tsa_cert.algorithm, sig_digest)?;

    let mut implicit_signed_attrs = signed_attrs_set;
    if let Some(first) = implicit_signed_attrs.first_mut() {
        *first = 0xa0;
    }

    let signer_info = der_sequence(&[
        der_integer(&[1])?, // CMSVersion 1 (IssuerAndSerialNumber)
        issuer_and_serial,
        digest_alg_id.clone(),
        implicit_signed_attrs,
        sig_alg_id,
        der_octet_string(&signature)?,
    ])?;

    let encap_content_info = der_sequence(&[
        der_oid_str(OID_CT_TST_INFO)?,
        der_tlv(0xa0, &der_octet_string(&tst_info_der)?)?,
    ])?;

    let mut signed_data_parts = vec![
        der_integer(&[3])?, // CMSVersion 3 (non-id-data eContentType)
        der_set(&[digest_alg_id])?,
        encap_content_info,
    ];
    if embed_cert {
        signed_data_parts.push(der_tlv(0xa0, &tsa_cert.cert_der)?);
    }
    signed_data_parts.push(der_set(&[signer_info])?);

    let signed_data = der_sequence(&signed_data_parts)?;
    let content_info = der_sequence(&[
        der_oid_str(OID_CMS_SIGNED_DATA)?,
        der_tlv(0xa0, &signed_data)?,
    ])?;

    Ok(der_sequence(&[status_info, content_info])?)
}

/// Parses a DER-encoded RFC 3161 `TimeStampReq` into `(hash_alg, imprint, nonce)`.
#[cfg(test)]
pub(crate) fn parse_timestamp_req_der(
    der: &[u8],
) -> Result<(DigestAlgorithm, Vec<u8>, Option<u64>), TsaError> {
    let mut outer = DerReader::new(der);
    let seq = outer.expect_tag(0x30)?;
    outer.expect_empty()?;

    let mut r = DerReader::new(seq.value);
    let ver = decode_der_u64(r.expect_tag(0x02)?.value)?;
    if ver != 1 {
        return Err(TsaError::VerificationFailed(format!(
            "unsupported TimeStampReq version {ver}"
        )));
    }
    let mi = r.expect_tag(0x30)?;
    let mut mi_r = DerReader::new(mi.value);
    let alg_seq = mi_r.expect_tag(0x30)?;
    let hash_oid = parse_algorithm_identifier_oid(alg_seq.value)?;
    let hash_alg = match hash_oid.as_str() {
        OID_SHA256 => DigestAlgorithm::Sha256,
        OID_SHA384 => DigestAlgorithm::Sha384,
        other => {
            return Err(TsaError::VerificationFailed(format!(
                "unsupported TimeStampReq hash OID {other}"
            )));
        }
    };
    let imprint = mi_r.expect_tag(0x04)?.value.to_vec();
    mi_r.expect_empty()?;

    // Optional reqPolicy (OID 0x06)
    if r.peek_tag() == Some(0x06) {
        let _ = r.expect_tag(0x06)?;
    }
    // Optional nonce (INTEGER 0x02)
    let nonce = if r.peek_tag() == Some(0x02) {
        Some(decode_der_u64(r.expect_tag(0x02)?.value)?)
    } else {
        None
    };
    // Optional certReq (BOOLEAN 0x01)
    if r.peek_tag() == Some(0x01) {
        let _ = r.expect_tag(0x01)?;
    }
    // Optional extensions ([0] 0xa0)
    if r.peek_tag() == Some(0xa0) {
        let _ = r.expect_tag(0xa0)?;
    }
    r.expect_empty()?;
    Ok((hash_alg, imprint, nonce))
}

// ============================================================================
// RFC 3161 TimeStampResp & CMS SignedData strict DER parser + verifier
// ============================================================================

/// Strictly parses and verifies an RFC 3161 DER `TimeStampResp` against the
/// expected message imprint, hash algorithm, and replay-protection nonce.
pub fn parse_and_verify_timestamp_resp(
    resp_der: &[u8],
    external_tsa_url: &str,
    expected_imprint: &[u8],
    expected_hash_alg: DigestAlgorithm,
    expected_nonce: u64,
) -> Result<TimestampToken, TsaError> {
    if expected_imprint.len() != expected_hash_alg.output_len() {
        return Err(TsaError::InvalidMessageImprint(format!(
            "expected {} bytes for {}, got {}",
            expected_hash_alg.output_len(),
            expected_hash_alg.as_str(),
            expected_imprint.len()
        )));
    }

    let mut outer = DerReader::new(resp_der);
    let resp_seq = outer.expect_tag(0x30)?;
    outer.expect_empty()?;

    let mut r = DerReader::new(resp_seq.value);
    let status_tlv = r.expect_tag(0x30)?;
    let (status, status_text) = parse_pki_status_info(status_tlv.value)?;
    if status != 0 && status != 1 {
        let detail = status_text.map(|s| format!(" ({s})")).unwrap_or_default();
        return Err(TsaError::ExternalTsaFailed(format!(
            "external TSA rejected request with PKIStatus={status}{detail}"
        )));
    }

    let token_tlv = r.expect_tag(0x30).map_err(|_| {
        TsaError::VerificationFailed(
            "external TSA granted response is missing timeStampToken".to_owned(),
        )
    })?;
    r.expect_empty()?;

    parse_and_verify_cms_timestamp_token(
        token_tlv.raw,
        Some(external_tsa_url),
        expected_imprint,
        expected_hash_alg,
        Some(expected_nonce),
    )
}

fn parse_pki_status_info(body: &[u8]) -> Result<(u64, Option<String>), TsaError> {
    let mut r = DerReader::new(body);
    let status = decode_der_u64(r.expect_tag(0x02)?.value)?;
    let mut status_text = None;
    if r.peek_tag() == Some(0x30) {
        let free_text = r.expect_tag(0x30)?;
        let mut ft_r = DerReader::new(free_text.value);
        let mut parts = Vec::new();
        while !ft_r.is_empty() && parts.len() < 4 {
            let item = ft_r.read_tlv()?;
            // UTF8String (0x0c), PrintableString (0x13), IA5String (0x16), TeletexString (0x14)
            if let Ok(s) = std::str::from_utf8(item.value) {
                let clean: String = s.chars().filter(|c| !c.is_control()).take(128).collect();
                if !clean.is_empty() {
                    parts.push(clean);
                }
            }
        }
        if !parts.is_empty() {
            status_text = Some(parts.join("; "));
        }
    }
    if r.peek_tag() == Some(0x03) {
        let _ = r.expect_tag(0x03)?; // Optional PKIFailureInfo BIT STRING
    }
    r.expect_empty()?;
    Ok((status, status_text))
}

#[derive(Debug)]
enum SignerId<'a> {
    IssuerAndSerial {
        issuer_raw: &'a [u8],
        serial_mag: &'a [u8],
    },
    SubjectKeyId(&'a [u8]),
}

#[derive(Debug)]
struct ParsedSignerInfo<'a> {
    sid: SignerId<'a>,
    digest_oid: String,
    signed_attrs_raw: Option<&'a [u8]>,
    sig_alg_oid: String,
    signature: Vec<u8>,
}

#[derive(Debug)]
struct ParsedTstInfo {
    policy_oid: String,
    serial_number: u64,
    gen_time_secs: i64,
    nonce: Option<u64>,
}

struct X509TbsFields<'a> {
    serial_mag: &'a [u8],
    issuer_raw: &'a [u8],
    spki_raw: &'a [u8],
}

fn parse_and_verify_cms_timestamp_token(
    cms_der: &[u8],
    external_tsa_url: Option<&str>,
    expected_imprint: &[u8],
    expected_hash_alg: DigestAlgorithm,
    expected_nonce: Option<u64>,
) -> Result<TimestampToken, TsaError> {
    // 1. ContentInfo { contentType id-signedData, content [0] EXPLICIT SignedData }
    let mut ci_outer = DerReader::new(cms_der);
    let ci_seq = ci_outer.expect_tag(0x30)?;
    ci_outer.expect_empty()?;

    let mut ci_r = DerReader::new(ci_seq.value);
    let content_type_oid = decode_der_oid(ci_r.expect_tag(0x06)?.value)?;
    if content_type_oid != OID_CMS_SIGNED_DATA {
        return Err(TsaError::VerificationFailed(format!(
            "timeStampToken contentType `{content_type_oid}` is not CMS signedData"
        )));
    }
    let content_wrapper = ci_r.expect_tag(0xa0)?;
    ci_r.expect_empty()?;

    let mut sd_outer = DerReader::new(content_wrapper.value);
    let sd_seq = sd_outer.expect_tag(0x30)?;
    sd_outer.expect_empty()?;

    // 2. SignedData
    let mut sd_r = DerReader::new(sd_seq.value);
    let _cms_version = decode_der_u64(sd_r.expect_tag(0x02)?.value)?;
    let _digest_algs = sd_r.expect_tag(0x31)?; // SET OF DigestAlgorithmIdentifier

    // encapContentInfo
    let eci_tlv = sd_r.expect_tag(0x30)?;
    let tst_info_der = parse_encap_tst_info(eci_tlv.value)?;

    // Optional certificates [0] IMPLICIT
    let mut certs: Vec<&[u8]> = Vec::new();
    if sd_r.peek_tag() == Some(0xa0) {
        let cert_set = sd_r.expect_tag(0xa0)?;
        let mut cr = DerReader::new(cert_set.value);
        while !cr.is_empty() {
            let item = cr.read_tlv()?;
            if item.tag == 0x30 && certs.len() < MAX_CMS_CERTIFICATES {
                certs.push(item.raw);
            }
        }
    }

    // Optional crls [1] IMPLICIT
    if sd_r.peek_tag() == Some(0xa1) {
        let _ = sd_r.expect_tag(0xa1)?;
    }

    // signerInfos SET OF SignerInfo (RFC 3161 §2.4.2 requires exactly 1)
    let si_set = sd_r.expect_tag(0x31)?;
    sd_r.expect_empty()?;

    let mut si_r = DerReader::new(si_set.value);
    let mut signer_infos = Vec::new();
    while !si_r.is_empty() {
        let si_tlv = si_r.expect_tag(0x30)?;
        signer_infos.push(parse_signer_info(si_tlv.value)?);
    }
    if signer_infos.len() != 1 {
        return Err(TsaError::VerificationFailed(format!(
            "RFC 3161 timeStampToken must contain exactly 1 SignerInfo, got {}",
            signer_infos.len()
        )));
    }
    let signer_info = &signer_infos[0];

    // 3. Parse and verify TSTInfo (version, policy, messageImprint, serial, genTime, nonce)
    let tst_info = parse_and_verify_tst_info(
        &tst_info_der,
        expected_imprint,
        expected_hash_alg,
        expected_nonce,
    )?;

    // 4. Verify SignedAttributes (contentType == id-ct-TSTInfo and messageDigest == hash(TSTInfo))
    let signed_payload: Vec<u8> = if let Some(attrs_raw) = signer_info.signed_attrs_raw {
        verify_signed_attributes(attrs_raw, &signer_info.digest_oid, &tst_info_der)?;
        let mut set_der = attrs_raw.to_vec();
        if let Some(first) = set_der.first_mut() {
            *first = 0x31; // RFC 5652 §5.4: verify over EXPLICIT SET OF tag (0x31)
        }
        set_der
    } else {
        tst_info_der.clone()
    };

    // 5. Require the embedded TSA signer certificate (requested via certReq = TRUE),
    //    verify id-kp-timeStamping EKU + validity at genTime + cryptographic signature.
    if certs.is_empty() {
        return Err(TsaError::VerificationFailed(
            "external TSA timeStampToken omitted signer certificate".to_owned(),
        ));
    }

    let (cert_raw, summary, tbs) = find_matching_signer_cert(&certs, &signer_info.sid)?;
    let has_ts_eku = summary.extended_key_usage.as_ref().is_some_and(|ekus| {
        ekus.iter()
            .any(|e| e.oid.to_string() == OID_EKU_TIME_STAMPING)
    });
    if !has_ts_eku {
        return Err(TsaError::VerificationFailed(format!(
            "external TSA signer certificate lacks mandatory EKU {OID_EKU_TIME_STAMPING}"
        )));
    }
    if tst_info.gen_time_secs < summary.not_before || tst_info.gen_time_secs > summary.not_after {
        return Err(TsaError::VerificationFailed(
            "external TSA genTime falls outside signer certificate validity window".to_owned(),
        ));
    }

    let tsa_subject_cn = summary
        .subject
        .common_name()
        .map_or_else(|| "external-tsa".to_owned(), str::to_owned);
    let tsa_cert_der_b64 = B64.encode(cert_raw);

    let (sig_key_alg, sig_digest_alg) = if let Some((key_alg, digest_alg)) =
        resolve_cms_verify_algorithms(&summary, &signer_info.digest_oid, &signer_info.sig_alg_oid)
    {
        let ok = verify_with_spki_der(
            tbs.spki_raw,
            key_alg,
            digest_alg,
            &signed_payload,
            &signer_info.signature,
        )?;
        if !ok {
            return Err(TsaError::VerificationFailed(
                "external TSA CMS cryptographic signature verification failed".to_owned(),
            ));
        }
        (key_alg, digest_alg)
    } else if is_rsa_sha512_cms(&summary, &signer_info.digest_oid, &signer_info.sig_alg_oid) {
        let key_alg = match summary.key_bits {
            Some(3072) => SigningKeyAlgorithm::Rsa3072,
            Some(4096) => SigningKeyAlgorithm::Rsa4096,
            _ => SigningKeyAlgorithm::Rsa2048,
        };
        let spki_pk = extract_spki_bit_string(tbs.spki_raw)?;
        let verifier = ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA512,
            spki_pk,
        );
        if verifier
            .verify(&signed_payload, &signer_info.signature)
            .is_err()
        {
            return Err(TsaError::VerificationFailed(
                "external TSA CMS RSA-SHA512 signature verification failed".to_owned(),
            ));
        }
        (key_alg, DigestAlgorithm::Sha384)
    } else {
        return Err(TsaError::VerificationFailed(format!(
            "unsupported external TSA CMS signature algorithm `{}` / digest `{}`",
            signer_info.sig_alg_oid, signer_info.digest_oid
        )));
    };

    let gen_time_rfc3339 = jiff::Timestamp::from_second(tst_info.gen_time_secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    Ok(TimestampToken {
        version: 1,
        policy_oid: tst_info.policy_oid,
        serial_number: tst_info.serial_number,
        gen_time_secs: tst_info.gen_time_secs,
        gen_time_rfc3339,
        hash_algorithm: expected_hash_alg,
        message_imprint_hex: hex_lower(expected_imprint),
        nonce: tst_info.nonce,
        tsa_cert_id: "external".to_owned(),
        tsa_subject_cn,
        tsa_cert_der_b64,
        tst_info_der_b64: B64.encode(&tst_info_der),
        tst_info_der,
        signature_key_algorithm: sig_key_alg,
        signature_digest_algorithm: sig_digest_alg,
        signature_b64: B64.encode(&signer_info.signature),
        signature: signer_info.signature.clone(),
        external_tsa_url: external_tsa_url.map(str::to_owned),
        source: TsaTokenSource::External,
        fallback_reason: None,
        timestamp_token_der_b64: Some(B64.encode(cms_der)),
    })
}

fn parse_encap_tst_info(body: &[u8]) -> Result<Vec<u8>, TsaError> {
    let mut r = DerReader::new(body);
    let e_content_type = decode_der_oid(r.expect_tag(0x06)?.value)?;
    if e_content_type != OID_CT_TST_INFO {
        return Err(TsaError::VerificationFailed(format!(
            "encapContentInfo eContentType `{e_content_type}` is not id-ct-TSTInfo"
        )));
    }
    let wrapper = r.expect_tag(0xa0).map_err(|_| {
        TsaError::VerificationFailed("encapContentInfo is missing eContent TSTInfo".to_owned())
    })?;
    r.expect_empty()?;

    let mut inner = DerReader::new(wrapper.value);
    let octets = inner.expect_tag(0x04)?;
    inner.expect_empty()?;
    if octets.value.is_empty() {
        return Err(TsaError::VerificationFailed(
            "encapContentInfo eContent TSTInfo is empty".to_owned(),
        ));
    }
    Ok(octets.value.to_vec())
}

fn parse_signer_info(body: &[u8]) -> Result<ParsedSignerInfo<'_>, TsaError> {
    let mut r = DerReader::new(body);
    let _version = decode_der_u64(r.expect_tag(0x02)?.value)?;

    let sid = match r.peek_tag() {
        Some(0x30) => {
            let ias = r.expect_tag(0x30)?;
            let mut ias_r = DerReader::new(ias.value);
            let issuer = ias_r.read_tlv()?;
            let serial = ias_r.expect_tag(0x02)?;
            ias_r.expect_empty()?;
            SignerId::IssuerAndSerial {
                issuer_raw: issuer.raw,
                serial_mag: decode_der_uint_bytes(serial.value)?,
            }
        }
        Some(0x80) => {
            let ski = r.expect_tag(0x80)?;
            SignerId::SubjectKeyId(ski.value)
        }
        _ => {
            return Err(TsaError::VerificationFailed(
                "unsupported CMS SignerIdentifier encoding".to_owned(),
            ));
        }
    };

    let digest_alg_tlv = r.expect_tag(0x30)?;
    let digest_oid = parse_algorithm_identifier_oid(digest_alg_tlv.value)?;

    let signed_attrs_raw = if r.peek_tag() == Some(0xa0) {
        Some(r.expect_tag(0xa0)?.raw)
    } else {
        None
    };

    let sig_alg_tlv = r.expect_tag(0x30)?;
    let sig_alg_oid = parse_algorithm_identifier_oid(sig_alg_tlv.value)?;

    let sig_tlv = r.expect_tag(0x04)?;
    if sig_tlv.value.is_empty() {
        return Err(TsaError::VerificationFailed(
            "CMS SignerInfo signature is empty".to_owned(),
        ));
    }

    // Optional unsignedAttrs [1] IMPLICIT
    if r.peek_tag() == Some(0xa1) {
        let _ = r.expect_tag(0xa1)?;
    }
    r.expect_empty()?;

    Ok(ParsedSignerInfo {
        sid,
        digest_oid,
        signed_attrs_raw,
        sig_alg_oid,
        signature: sig_tlv.value.to_vec(),
    })
}

fn verify_signed_attributes(
    attrs_raw: &[u8],
    digest_oid: &str,
    tst_info_der: &[u8],
) -> Result<(), TsaError> {
    let mut outer = DerReader::new(attrs_raw);
    let attrs_tlv = outer.expect_tag(0xa0)?;
    outer.expect_empty()?;

    let mut r = DerReader::new(attrs_tlv.value);
    let mut seen_content_type = false;
    let mut seen_message_digest = false;

    while !r.is_empty() {
        let attr = r.expect_tag(0x30)?;
        let mut ar = DerReader::new(attr.value);
        let oid = decode_der_oid(ar.expect_tag(0x06)?.value)?;
        let val_set = ar.expect_tag(0x31)?;
        ar.expect_empty()?;

        match oid.as_str() {
            OID_ATTR_CONTENT_TYPE => {
                if seen_content_type {
                    return Err(TsaError::VerificationFailed(
                        "duplicate contentType signed attribute".to_owned(),
                    ));
                }
                seen_content_type = true;
                let mut vr = DerReader::new(val_set.value);
                let ct = decode_der_oid(vr.expect_tag(0x06)?.value)?;
                vr.expect_empty()?;
                if ct != OID_CT_TST_INFO {
                    return Err(TsaError::VerificationFailed(format!(
                        "signed attribute contentType `{ct}` does not match id-ct-TSTInfo"
                    )));
                }
            }
            OID_ATTR_MESSAGE_DIGEST => {
                if seen_message_digest {
                    return Err(TsaError::VerificationFailed(
                        "duplicate messageDigest signed attribute".to_owned(),
                    ));
                }
                seen_message_digest = true;
                let mut vr = DerReader::new(val_set.value);
                let digest_bytes = vr.expect_tag(0x04)?.value;
                vr.expect_empty()?;
                let expected = compute_cms_digest(digest_oid, tst_info_der)?;
                if digest_bytes != expected.as_slice() {
                    return Err(TsaError::VerificationFailed(
                        "signed attribute messageDigest does not match TSTInfo hash".to_owned(),
                    ));
                }
            }
            _ => {}
        }
    }

    if !seen_content_type || !seen_message_digest {
        return Err(TsaError::VerificationFailed(
            "CMS signedAttrs must include both contentType and messageDigest".to_owned(),
        ));
    }
    Ok(())
}

fn compute_cms_digest(digest_oid: &str, data: &[u8]) -> Result<Vec<u8>, TsaError> {
    match digest_oid {
        OID_SHA256 => Ok(Sha256::digest(data).to_vec()),
        OID_SHA384 => Ok(Sha384::digest(data).to_vec()),
        OID_SHA512 => Ok(Sha512::digest(data).to_vec()),
        other => Err(TsaError::VerificationFailed(format!(
            "unsupported CMS SignerInfo digest algorithm `{other}`"
        ))),
    }
}

fn parse_and_verify_tst_info(
    tst_info_der: &[u8],
    expected_imprint: &[u8],
    expected_hash_alg: DigestAlgorithm,
    expected_nonce: Option<u64>,
) -> Result<ParsedTstInfo, TsaError> {
    let mut outer = DerReader::new(tst_info_der);
    let seq = outer.expect_tag(0x30)?;
    outer.expect_empty()?;

    let mut r = DerReader::new(seq.value);
    let version = decode_der_u64(r.expect_tag(0x02)?.value)?;
    if version != 1 {
        return Err(TsaError::VerificationFailed(format!(
            "unsupported TSTInfo version {version} (expected 1)"
        )));
    }

    let policy_oid = decode_der_oid(r.expect_tag(0x06)?.value)?;

    // messageImprint SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
    let mi_tlv = r.expect_tag(0x30)?;
    let mut mi_r = DerReader::new(mi_tlv.value);
    let alg_tlv = mi_r.expect_tag(0x30)?;
    let alg_oid = parse_algorithm_identifier_oid_strict_hash(alg_tlv.value)?;
    if alg_oid != expected_hash_alg.oid_str() {
        return Err(TsaError::VerificationFailed(format!(
            "TSTInfo messageImprint hash algorithm `{alg_oid}` does not match requested `{}`",
            expected_hash_alg.oid_str()
        )));
    }
    let hashed_msg = mi_r.expect_tag(0x04)?.value;
    mi_r.expect_empty()?;
    if hashed_msg != expected_imprint {
        return Err(TsaError::VerificationFailed(
            "TSTInfo messageImprint digest does not match request".to_owned(),
        ));
    }

    // serialNumber INTEGER (accepts arbitrarily wide positive serials from public TSAs)
    let serial_number = decode_der_serial_u64(r.expect_tag(0x02)?.value)?;

    // genTime GeneralizedTime
    let gen_time_secs = decode_generalized_time(r.expect_tag(0x18)?.value)?;

    // Optional accuracy SEQUENCE (0x30)
    if r.peek_tag() == Some(0x30) {
        let _ = r.expect_tag(0x30)?;
    }

    // Optional ordering BOOLEAN (0x01)
    if r.peek_tag() == Some(0x01) {
        let ord = r.expect_tag(0x01)?;
        if ord.value.len() != 1 {
            return Err(TsaError::VerificationFailed(
                "invalid DER BOOLEAN in TSTInfo.ordering".to_owned(),
            ));
        }
    }

    // Optional nonce INTEGER (0x02)
    let nonce = if r.peek_tag() == Some(0x02) {
        Some(decode_der_u64(r.expect_tag(0x02)?.value)?)
    } else {
        None
    };

    if let Some(exp_nonce) = expected_nonce
        && nonce != Some(exp_nonce)
    {
        return Err(TsaError::VerificationFailed(
            "TSTInfo nonce is missing or does not match request nonce".to_owned(),
        ));
    }

    // Optional tsa [0] GeneralName (0xa0)
    if r.peek_tag() == Some(0xa0) {
        let _ = r.expect_tag(0xa0)?;
    }

    // Optional extensions [1] IMPLICIT Extensions (0xa1)
    if r.peek_tag() == Some(0xa1) {
        let _ = r.expect_tag(0xa1)?;
    }

    r.expect_empty()?;

    Ok(ParsedTstInfo {
        policy_oid,
        serial_number,
        gen_time_secs,
        nonce,
    })
}

fn find_matching_signer_cert<'a>(
    certs: &[&'a [u8]],
    sid: &SignerId<'a>,
) -> Result<(&'a [u8], CertSummary, X509TbsFields<'a>), TsaError> {
    for &cert_raw in certs {
        let Ok(summary) = CertSummary::from_der(cert_raw) else {
            continue;
        };
        let Ok(tbs) = parse_x509_tbs_fields(cert_raw) else {
            continue;
        };
        let matched = match sid {
            SignerId::IssuerAndSerial {
                issuer_raw,
                serial_mag,
            } => tbs.issuer_raw == *issuer_raw && tbs.serial_mag == *serial_mag,
            SignerId::SubjectKeyId(ski) => summary
                .subject_key_id
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(&hex_lower(ski))),
        };
        if matched {
            return Ok((cert_raw, summary, tbs));
        }
    }
    Err(TsaError::VerificationFailed(
        "external TSA SignerInfo does not match any embedded certificate".to_owned(),
    ))
}

fn parse_x509_tbs_fields(cert_der: &[u8]) -> Result<X509TbsFields<'_>, TsaError> {
    let mut outer = DerReader::new(cert_der);
    let cert_seq = outer.expect_tag(0x30)?;
    outer.expect_empty()?;

    let mut cert_r = DerReader::new(cert_seq.value);
    let tbs = cert_r.expect_tag(0x30)?;

    let mut r = DerReader::new(tbs.value);
    // Optional [0] EXPLICIT version
    if r.peek_tag() == Some(0xa0) {
        let _ = r.expect_tag(0xa0)?;
    }
    let serial_tlv = r.expect_tag(0x02)?;
    let serial_mag = decode_der_uint_bytes(serial_tlv.value)?;
    let _sig_alg = r.expect_tag(0x30)?;
    let issuer_tlv = r.expect_tag(0x30)?;
    let _validity = r.expect_tag(0x30)?;
    let _subject = r.expect_tag(0x30)?;
    let spki_tlv = r.expect_tag(0x30)?;

    Ok(X509TbsFields {
        serial_mag,
        issuer_raw: issuer_tlv.raw,
        spki_raw: spki_tlv.raw,
    })
}

fn resolve_cms_verify_algorithms(
    summary: &CertSummary,
    digest_oid: &str,
    sig_alg_oid: &str,
) -> Option<(SigningKeyAlgorithm, DigestAlgorithm)> {
    let key_alg = match (&summary.public_key_alg, summary.key_bits) {
        (KeyAlgorithm::Rsa, Some(2048)) => SigningKeyAlgorithm::Rsa2048,
        (KeyAlgorithm::Rsa, Some(3072)) => SigningKeyAlgorithm::Rsa3072,
        (KeyAlgorithm::Rsa, Some(4096)) => SigningKeyAlgorithm::Rsa4096,
        (KeyAlgorithm::Rsa, _) => SigningKeyAlgorithm::Rsa2048,
        (KeyAlgorithm::Ec(Curve::P256), _) => SigningKeyAlgorithm::EcdsaP256,
        (KeyAlgorithm::Ec(Curve::P384), _) => SigningKeyAlgorithm::EcdsaP384,
        _ => return None,
    };

    let digest_alg = match (key_alg.is_rsa(), sig_alg_oid, digest_oid) {
        (true, OID_SHA256_WITH_RSA | OID_RSA_ENCRYPTION_STR, OID_SHA256) => DigestAlgorithm::Sha256,
        (true, OID_SHA384_WITH_RSA | OID_RSA_ENCRYPTION_STR, OID_SHA384) => DigestAlgorithm::Sha384,
        (false, OID_ECDSA_WITH_SHA256 | OID_EC_PUBLIC_KEY_STR, OID_SHA256) => {
            DigestAlgorithm::Sha256
        }
        (false, OID_ECDSA_WITH_SHA384 | OID_EC_PUBLIC_KEY_STR, OID_SHA384) => {
            DigestAlgorithm::Sha384
        }
        _ => return None,
    };

    Some((key_alg, digest_alg))
}

fn is_rsa_sha512_cms(summary: &CertSummary, digest_oid: &str, sig_alg_oid: &str) -> bool {
    matches!(summary.public_key_alg, KeyAlgorithm::Rsa)
        && digest_oid == OID_SHA512
        && matches!(sig_alg_oid, OID_SHA512_WITH_RSA | OID_RSA_ENCRYPTION_STR)
}

fn extract_spki_bit_string(spki_der: &[u8]) -> Result<&[u8], TsaError> {
    let mut outer = DerReader::new(spki_der);
    let seq = outer.expect_tag(0x30)?;
    outer.expect_empty()?;
    let mut r = DerReader::new(seq.value);
    let _alg = r.expect_tag(0x30)?;
    let bs = r.expect_tag(0x03)?;
    r.expect_empty()?;
    if bs.value.is_empty() || bs.value[0] != 0 {
        return Err(TsaError::VerificationFailed(
            "invalid SPKI BIT STRING padding".to_owned(),
        ));
    }
    Ok(&bs.value[1..])
}

// ============================================================================
// Minimal strict DER reader & primitive decoders
// ============================================================================

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

struct DerReader<'a> {
    data: &'a [u8],
}

impl<'a> DerReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    fn expect_empty(&self) -> Result<(), TsaError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(TsaError::VerificationFailed(
                "unexpected trailing DER bytes".to_owned(),
            ))
        }
    }

    fn expect_tag(&mut self, expected: u8) -> Result<DerTlv<'a>, TsaError> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected {
            return Err(TsaError::VerificationFailed(format!(
                "unexpected DER tag 0x{:02x} (expected 0x{expected:02x})",
                tlv.tag
            )));
        }
        Ok(tlv)
    }

    fn read_tlv(&mut self) -> Result<DerTlv<'a>, TsaError> {
        if self.data.len() < 2 {
            return Err(TsaError::VerificationFailed(
                "truncated DER TLV header".to_owned(),
            ));
        }
        let tag = self.data[0];
        if (tag & 0x1f) == 0x1f {
            return Err(TsaError::VerificationFailed(
                "high-tag-number DER tags are unsupported".to_owned(),
            ));
        }
        let len_byte = self.data[1];
        let (header_len, len) = if len_byte < 0x80 {
            (2usize, usize::from(len_byte))
        } else if len_byte == 0x80 {
            return Err(TsaError::VerificationFailed(
                "indefinite BER length is forbidden in DER".to_owned(),
            ));
        } else {
            let count = usize::from(len_byte & 0x7f);
            if count == 0 || count > 4 || self.data.len() < 2 + count {
                return Err(TsaError::VerificationFailed(
                    "invalid or truncated DER length".to_owned(),
                ));
            }
            if self.data[2] == 0x00 {
                return Err(TsaError::VerificationFailed(
                    "non-minimal DER length encoding".to_owned(),
                ));
            }
            let mut n = 0usize;
            for &b in &self.data[2..2 + count] {
                n = (n << 8) | usize::from(b);
            }
            if n < 0x80 {
                return Err(TsaError::VerificationFailed(
                    "non-minimal DER long-form length".to_owned(),
                ));
            }
            (2 + count, n)
        };

        let total = header_len
            .checked_add(len)
            .ok_or_else(|| TsaError::VerificationFailed("DER length overflow".to_owned()))?;
        if total > self.data.len() {
            return Err(TsaError::VerificationFailed(
                "DER element extends past buffer".to_owned(),
            ));
        }

        let raw = &self.data[..total];
        let value = &self.data[header_len..total];
        self.data = &self.data[total..];
        Ok(DerTlv { tag, value, raw })
    }
}

fn parse_algorithm_identifier_oid(body: &[u8]) -> Result<String, TsaError> {
    let mut r = DerReader::new(body);
    let oid = decode_der_oid(r.expect_tag(0x06)?.value)?;
    if !r.is_empty() {
        let _params = r.read_tlv()?;
    }
    r.expect_empty()?;
    Ok(oid)
}

fn parse_algorithm_identifier_oid_strict_hash(body: &[u8]) -> Result<String, TsaError> {
    let mut r = DerReader::new(body);
    let oid = decode_der_oid(r.expect_tag(0x06)?.value)?;
    if !r.is_empty() {
        let null_tlv = r.expect_tag(0x05)?;
        if !null_tlv.value.is_empty() {
            return Err(TsaError::VerificationFailed(
                "invalid non-empty DER NULL in hash AlgorithmIdentifier".to_owned(),
            ));
        }
    }
    r.expect_empty()?;
    Ok(oid)
}

fn decode_der_oid(bytes: &[u8]) -> Result<String, TsaError> {
    if bytes.is_empty() {
        return Err(TsaError::VerificationFailed("empty DER OID".to_owned()));
    }
    let mut idx = 0usize;
    let first = read_oid_subidentifier(bytes, &mut idx)?;
    let (arc0, arc1) = if first < 40 {
        (0u64, first)
    } else if first < 80 {
        (1u64, first - 40)
    } else {
        (2u64, first - 80)
    };
    let mut out = format!("{arc0}.{arc1}");
    while idx < bytes.len() {
        let arc = read_oid_subidentifier(bytes, &mut idx)?;
        out.push('.');
        out.push_str(&arc.to_string());
    }
    Ok(out)
}

fn read_oid_subidentifier(bytes: &[u8], idx: &mut usize) -> Result<u64, TsaError> {
    if *idx >= bytes.len() {
        return Err(TsaError::VerificationFailed(
            "truncated DER OID subidentifier".to_owned(),
        ));
    }
    if bytes[*idx] == 0x80 {
        return Err(TsaError::VerificationFailed(
            "non-minimal DER OID subidentifier".to_owned(),
        ));
    }
    let mut val = 0u64;
    loop {
        if *idx >= bytes.len() {
            return Err(TsaError::VerificationFailed(
                "unterminated DER OID subidentifier".to_owned(),
            ));
        }
        let b = bytes[*idx];
        *idx += 1;
        if val > (u64::MAX >> 7) {
            return Err(TsaError::VerificationFailed(
                "DER OID arc overflow".to_owned(),
            ));
        }
        val = (val << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Ok(val);
        }
    }
}

fn decode_der_uint_bytes(bytes: &[u8]) -> Result<&[u8], TsaError> {
    if bytes.is_empty() {
        return Err(TsaError::VerificationFailed("empty DER INTEGER".to_owned()));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(TsaError::VerificationFailed(
            "negative DER INTEGER is not permitted".to_owned(),
        ));
    }
    if bytes.len() > 1 && bytes[0] == 0x00 {
        if bytes[1] & 0x80 == 0 {
            return Err(TsaError::VerificationFailed(
                "non-minimal DER INTEGER encoding".to_owned(),
            ));
        }
        return Ok(&bytes[1..]);
    }
    Ok(bytes)
}

fn decode_der_u64(bytes: &[u8]) -> Result<u64, TsaError> {
    let mag = decode_der_uint_bytes(bytes)?;
    if mag.len() > 8 {
        return Err(TsaError::VerificationFailed(
            "DER INTEGER exceeds u64 range".to_owned(),
        ));
    }
    let mut val = 0u64;
    for &b in mag {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn decode_der_serial_u64(bytes: &[u8]) -> Result<u64, TsaError> {
    let mag = decode_der_uint_bytes(bytes)?;
    let tail = if mag.len() > 8 {
        &mag[mag.len() - 8..]
    } else {
        mag
    };
    let mut val = 0u64;
    for &b in tail {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn decode_generalized_time(bytes: &[u8]) -> Result<i64, TsaError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| TsaError::VerificationFailed("non-ASCII GeneralizedTime".to_owned()))?;
    let Some(body) = s.strip_suffix('Z') else {
        return Err(TsaError::VerificationFailed(
            "GeneralizedTime must be UTC (ending in 'Z')".to_owned(),
        ));
    };
    let main = match body.split_once('.') {
        Some((whole, frac)) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TsaError::VerificationFailed(
                    "invalid fractional seconds in GeneralizedTime".to_owned(),
                ));
            }
            whole
        }
        None => body,
    };
    if main.len() != 14 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TsaError::VerificationFailed(
            "GeneralizedTime must match YYYYMMDDHHMMSS(.fff)?Z".to_owned(),
        ));
    }
    let rfc3339 = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &main[0..4],
        &main[4..6],
        &main[6..8],
        &main[8..10],
        &main[10..12],
        &main[12..14]
    );
    let ts: jiff::Timestamp = rfc3339
        .parse()
        .map_err(|_| TsaError::VerificationFailed("out-of-range GeneralizedTime".to_owned()))?;
    Ok(ts.as_second())
}
