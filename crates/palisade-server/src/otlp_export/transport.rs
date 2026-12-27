//! SSRF-guarded OTLP/HTTP transport using hyper + rustls + pinned-IP egress (#200).
//!
//! Delivers OTLP HTTP/Protobuf (`application/x-protobuf`) and HTTP/JSON
//! (`application/json`) payloads over TLS 1.2+ (or plain HTTP only when
//! explicitly enabled for local integration tests):
//!
//! 1. Validates and resolves the endpoint with [`SsrfPolicy::check`] right
//!    before every send so DNS rebinding cannot redirect traffic to loopback,
//!    RFC 1918, CGNAT, link-local/metadata, or reserved addresses.
//! 2. Connects strictly to the resolved [`crate::notify::egress::CheckedTarget`]
//!    socket addresses via [`Connector`] (never re-resolving DNS).
//! 3. Resolves tenant-scoped secret references (`header_refs`, optional custom
//!    CA PEM, and optional mutual-TLS client cert/key) via [`SecretResolver`]
//!    without ever logging or echoing secret values.
//! 4. Enforces total request timeouts, bounded response body reads
//!    ([`MAX_RESPONSE_BYTES`]), and refuses redirects.

#![forbid(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use hyper_util::rt::TokioIo;
use palisade_proto::otlp::{
    MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS, OtlpProtocol, is_forbidden_header_name, validate_secret_ref,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use super::exporter::{
    OtlpDeliveryRequest, OtlpDeliveryResponse, OtlpTransport, OtlpTransportError,
};
use crate::notify::channels::{Connector, TcpConnector, tls_connect};
use crate::notify::egress::{Resolver, SystemResolver};
use crate::notify::{NotifyError, SecretRef, SecretResolver};
use crate::secret::Secret;
use crate::webhooks::ssrf::SsrfPolicy;

/// Maximum response body bytes read from an OTLP collector.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// `User-Agent` sent on outbound OTLP collector requests.
pub const OTLP_USER_AGENT: &str = concat!("palisade-otlp/", env!("CARGO_PKG_VERSION"));

/// Builds the tenant-scoped server secret name (without the `PALISADE_` prefix)
/// for an OTLP secret reference: `OTLP_<TENANT>_<NAME>`.
///
/// `<TENANT>` is `tenant_id` with hyphens removed, uppercased, and restricted
/// to 1..=64 ASCII alphanumeric characters so the tenant/secret boundary is
/// unambiguous and a tenant cannot reach server secrets or another tenant's
/// OTLP secrets.
#[must_use]
pub fn scoped_secret_name(tenant_id: &str, secret_name: &str) -> Option<String> {
    let tenant: String = tenant_id
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if tenant.is_empty() || tenant.len() > 64 || !tenant.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    if validate_secret_ref("secret_ref", secret_name).is_err() {
        return None;
    }
    let name: String = secret_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    Some(format!("OTLP_{tenant}_{name}"))
}

/// Resolves tenant-scoped OTLP secrets from the environment or `..._FILE` paths:
/// for tenant `tenant-a`, `otlp-api-key` maps to `PALISADE_OTLP_TENANTA_OTLP_API_KEY`
/// (or `PALISADE_OTLP_TENANTA_OTLP_API_KEY_FILE`).
///
/// Unscoped [`SecretResolver::resolve`] calls always fail closed.
#[derive(Clone, Copy, Debug, Default)]
pub struct OtlpEnvSecrets;

impl OtlpEnvSecrets {
    /// Resolves `secret` for `tenant_id` using the supplied environment lookup.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Secret`] if `tenant_id` or `secret.name` is invalid, or if
    /// the scoped variable/file is missing or unreadable.
    pub fn resolve_with_env(
        tenant_id: &str,
        secret: &SecretRef,
        env: impl FnMut(&str) -> Option<String>,
    ) -> Result<Secret<String>, NotifyError> {
        let Some(name) = scoped_secret_name(tenant_id, &secret.name) else {
            return Err(NotifyError::Secret(secret.name.clone()));
        };
        let spec = crate::secret::SecretSpec {
            name: &name,
            max_len: 64 * 1024,
            trim_trailing_newline: true,
        };
        crate::secret::resolve_secret_string(&spec, env, None)
            .map_err(|_| NotifyError::Secret(secret.name.clone()))
    }
}

impl SecretResolver for OtlpEnvSecrets {
    fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError> {
        Err(NotifyError::Secret(secret.name.clone()))
    }

    fn resolve_for_tenant(
        &self,
        tenant_id: &str,
        secret: &SecretRef,
    ) -> Result<Secret<String>, NotifyError> {
        Self::resolve_with_env(tenant_id, secret, |k| std::env::var(k).ok())
    }
}

/// Aborts a spawned hyper connection driver task if the enclosing request future
/// finishes early, times out, or is cancelled.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Builds a [`RootCertStore`] from OS trust-store certificates, skipping
/// individual legacy or unparseable certificates rather than failing the whole store.
pub(crate) fn root_store_from_os_certs(
    certs: impl IntoIterator<Item = CertificateDer<'static>>,
) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        let _ = roots.add(cert);
    }
    roots
}

/// Builds a default no-client-auth rustls [`ClientConfig`] from `roots`.
pub(crate) fn client_config_from_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    if roots.is_empty() {
        return Err("no trusted root certificates available for OTLP TLS".to_owned());
    }
    let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("OTLP TLS policy rejected: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Returns the cached OS [`RootCertStore`] loaded at most once per process.
fn cached_os_root_store() -> &'static RootCertStore {
    static OS_ROOT_STORE: OnceLock<RootCertStore> = OnceLock::new();
    OS_ROOT_STORE
        .get_or_init(|| root_store_from_os_certs(rustls_native_certs::load_native_certs().certs))
}

/// Returns the cached default rustls [`ClientConfig`] backed by OS root certificates.
fn default_os_tls_config() -> Result<Arc<ClientConfig>, OtlpTransportError> {
    static DEFAULT_OS_TLS: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let cached =
        DEFAULT_OS_TLS.get_or_init(|| client_config_from_roots(cached_os_root_store().clone()));
    cached.clone().map_err(|detail| OtlpTransportError {
        detail,
        retryable: false,
        status_code: None,
    })
}

/// Real SSRF-guarded OTLP HTTP/Protobuf and HTTP/JSON transport over hyper + rustls.
#[derive(Clone)]
pub struct HttpOtlpTransport {
    connector: Arc<dyn Connector>,
    resolver: Arc<dyn Resolver>,
    secrets: Arc<dyn SecretResolver>,
    ssrf: SsrfPolicy,
    use_os_roots: bool,
    extra_roots: Vec<CertificateDer<'static>>,
    allow_http: bool,
}

impl fmt::Debug for HttpOtlpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpOtlpTransport")
            .field("ssrf", &self.ssrf)
            .field("use_os_roots", &self.use_os_roots)
            .field("extra_roots_count", &self.extra_roots.len())
            .field("allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

impl Default for HttpOtlpTransport {
    fn default() -> Self {
        Self::production()
    }
}

impl HttpOtlpTransport {
    /// Creates a production OTLP/HTTP transport with strict [`SsrfPolicy::default`],
    /// system DNS resolution, pinned-IP TCP connections, OS root TLS validation,
    /// HTTPS-only egress, and tenant-scoped [`OtlpEnvSecrets`].
    #[must_use]
    pub fn production() -> Self {
        Self {
            connector: Arc::new(TcpConnector::default()),
            resolver: Arc::new(SystemResolver),
            secrets: Arc::new(OtlpEnvSecrets),
            ssrf: SsrfPolicy::default(),
            use_os_roots: true,
            extra_roots: Vec::new(),
            allow_http: false,
        }
    }

    /// Replaces the stream [`Connector`] (for custom timeouts or in-process tests).
    #[must_use]
    pub fn with_connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.connector = connector;
        self
    }

    /// Replaces the DNS [`Resolver`].
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Replaces the [`SecretResolver`] used for header and TLS secret references.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretResolver>) -> Self {
        self.secrets = secrets;
        self
    }

    /// Replaces the [`SsrfPolicy`] enforced before every outbound connect.
    #[must_use]
    pub fn with_ssrf_policy(mut self, ssrf: SsrfPolicy) -> Self {
        self.ssrf = ssrf;
        self
    }

    /// Configures whether OS root certificates are trusted when no custom
    /// `tls.ca_pem_ref` is set on the delivery request.
    #[must_use]
    pub const fn with_os_roots(mut self, use_os_roots: bool) -> Self {
        self.use_os_roots = use_os_roots;
        self
    }

    /// Adds extra trusted root CA certificates (for private CAs and TLS tests).
    #[must_use]
    pub fn with_extra_roots(mut self, extra_roots: Vec<CertificateDer<'static>>) -> Self {
        self.extra_roots = extra_roots;
        self
    }

    /// Permits plain `http://` targets when `true` (opt-in for local integration tests only).
    #[must_use]
    pub const fn with_allow_http(mut self, allow_http: bool) -> Self {
        self.allow_http = allow_http;
        self
    }

    /// Returns the active [`SsrfPolicy`].
    #[must_use]
    pub const fn ssrf_policy(&self) -> &SsrfPolicy {
        &self.ssrf
    }

    /// Whether plain `http://` is permitted by this transport.
    #[must_use]
    pub const fn allows_http(&self) -> bool {
        self.allow_http
    }

    fn resolve_headers(
        &self,
        request: &OtlpDeliveryRequest,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, OtlpTransportError> {
        let mut resolved = Vec::with_capacity(request.header_refs.len());
        for (raw_name, secret_ref) in &request.header_refs {
            if is_forbidden_header_name(raw_name) {
                return Err(OtlpTransportError {
                    detail: format!(
                        "OTLP header `{raw_name}` cannot be overridden via header_refs"
                    ),
                    retryable: false,
                    status_code: None,
                });
            }
            let header_name =
                HeaderName::from_bytes(raw_name.as_bytes()).map_err(|_| OtlpTransportError {
                    detail: format!("invalid OTLP HTTP header name `{raw_name}`"),
                    retryable: false,
                    status_code: None,
                })?;
            let secret = self
                .secrets
                .resolve_for_tenant(&request.tenant_id, &SecretRef::new(secret_ref.clone()))
                .map_err(|_| OtlpTransportError {
                    detail: format!("OTLP secret reference `{secret_ref}` is unavailable"),
                    retryable: false,
                    status_code: None,
                })?;
            let val = secret.expose();
            if val.bytes().any(|b| b == b'\r' || b == b'\n') {
                return Err(OtlpTransportError {
                    detail: format!(
                        "resolved value for OTLP header `{raw_name}` contains forbidden newline characters"
                    ),
                    retryable: false,
                    status_code: None,
                });
            }
            let header_value = HeaderValue::from_str(val).map_err(|_| OtlpTransportError {
                detail: format!(
                    "resolved value for OTLP header `{raw_name}` is not a valid HTTP header value"
                ),
                retryable: false,
                status_code: None,
            })?;
            resolved.push((header_name, header_value));
        }
        Ok(resolved)
    }

    fn build_tls_config(
        &self,
        request: &OtlpDeliveryRequest,
    ) -> Result<Arc<ClientConfig>, OtlpTransportError> {
        let tls = &request.tls;
        if tls.client_cert_ref.is_some() != tls.client_key_ref.is_some() {
            return Err(OtlpTransportError {
                detail: "incomplete OTLP mutual TLS configuration".to_owned(),
                retryable: false,
                status_code: None,
            });
        }

        if tls.ca_pem_ref.is_none()
            && tls.client_cert_ref.is_none()
            && self.use_os_roots
            && self.extra_roots.is_empty()
        {
            return default_os_tls_config();
        }

        let mut roots = RootCertStore::empty();
        if let Some(ca_ref) = &tls.ca_pem_ref {
            let ca_pem = self
                .secrets
                .resolve_for_tenant(&request.tenant_id, &SecretRef::new(ca_ref.clone()))
                .map_err(|_| OtlpTransportError {
                    detail: format!("OTLP TLS CA secret reference `{ca_ref}` is unavailable"),
                    retryable: false,
                    status_code: None,
                })?;
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(ca_pem.expose().as_bytes())
                    .collect::<Result<_, _>>()
                    .map_err(|_| OtlpTransportError {
                        detail: format!("OTLP TLS CA secret `{ca_ref}` is not valid PEM"),
                        retryable: false,
                        status_code: None,
                    })?;
            if certs.is_empty() {
                return Err(OtlpTransportError {
                    detail: format!("OTLP TLS CA secret `{ca_ref}` holds no certificates"),
                    retryable: false,
                    status_code: None,
                });
            }
            for cert in certs {
                roots.add(cert).map_err(|e| OtlpTransportError {
                    detail: format!("unusable OTLP CA certificate in `{ca_ref}`: {e}"),
                    retryable: false,
                    status_code: None,
                })?;
            }
        } else {
            if self.use_os_roots {
                roots = cached_os_root_store().clone();
            }
            for cert in &self.extra_roots {
                roots.add(cert.clone()).map_err(|e| OtlpTransportError {
                    detail: format!("unusable extra OTLP root CA: {e}"),
                    retryable: false,
                    status_code: None,
                })?;
            }
        }

        if roots.is_empty() {
            return Err(OtlpTransportError {
                detail: "no trusted root certificates available for OTLP TLS".to_owned(),
                retryable: false,
                status_code: None,
            });
        }

        let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| OtlpTransportError {
                detail: format!("OTLP TLS policy rejected: {e}"),
                retryable: false,
                status_code: None,
            })?
            .with_root_certificates(roots);

        let config = match (&tls.client_cert_ref, &tls.client_key_ref) {
            (Some(cert_ref), Some(key_ref)) => {
                let cert_pem = self
                    .secrets
                    .resolve_for_tenant(&request.tenant_id, &SecretRef::new(cert_ref.clone()))
                    .map_err(|_| OtlpTransportError {
                        detail: format!(
                            "OTLP client certificate secret reference `{cert_ref}` is unavailable"
                        ),
                        retryable: false,
                        status_code: None,
                    })?;
                let key_pem = self
                    .secrets
                    .resolve_for_tenant(&request.tenant_id, &SecretRef::new(key_ref.clone()))
                    .map_err(|_| OtlpTransportError {
                        detail: format!(
                            "OTLP client key secret reference `{key_ref}` is unavailable"
                        ),
                        retryable: false,
                        status_code: None,
                    })?;
                let certs: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(cert_pem.expose().as_bytes())
                        .collect::<Result<_, _>>()
                        .map_err(|_| OtlpTransportError {
                            detail: format!(
                                "OTLP client certificate secret `{cert_ref}` is not valid PEM"
                            ),
                            retryable: false,
                            status_code: None,
                        })?;
                if certs.is_empty() {
                    return Err(OtlpTransportError {
                        detail: format!(
                            "OTLP client certificate secret `{cert_ref}` holds no certificates"
                        ),
                        retryable: false,
                        status_code: None,
                    });
                }
                let key =
                    PrivateKeyDer::from_pem_slice(key_pem.expose().as_bytes()).map_err(|_| {
                        OtlpTransportError {
                            detail: format!(
                                "OTLP client key secret `{key_ref}` is not a valid PEM private key"
                            ),
                            retryable: false,
                            status_code: None,
                        }
                    })?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| OtlpTransportError {
                        detail: format!("OTLP client certificate was refused: {e}"),
                        retryable: false,
                        status_code: None,
                    })?
            }
            _ => builder.with_no_client_auth(),
        };

        Ok(Arc::new(config))
    }

    async fn exchange(
        &self,
        request: OtlpDeliveryRequest,
    ) -> Result<OtlpDeliveryResponse, OtlpTransportError> {
        match request.protocol {
            OtlpProtocol::HttpProtobuf | OtlpProtocol::HttpJson => {}
            OtlpProtocol::Grpc => {
                return Err(OtlpTransportError {
                    detail: "OTLP/gRPC protocol is not supported by HttpOtlpTransport; use http_protobuf or http_json".to_owned(),
                    retryable: false,
                    status_code: None,
                });
            }
        }

        let (url, target) = self
            .ssrf
            .check(&request.endpoint, self.allow_http, self.resolver.as_ref())
            .await
            .map_err(|e| OtlpTransportError {
                detail: e.to_string(),
                retryable: e.retryable,
                status_code: None,
            })?;

        let custom_headers = self.resolve_headers(&request)?;
        let tls_config = if url.https {
            Some(self.build_tls_config(&request)?)
        } else {
            None
        };

        let mut builder = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(url.path_and_query.as_str())
            .header(hyper::header::HOST, url.authority())
            .header(hyper::header::USER_AGENT, OTLP_USER_AGENT)
            .header(hyper::header::CONTENT_TYPE, request.content_type.as_str());
        if let Some(encoding) = &request.content_encoding {
            builder = builder.header(hyper::header::CONTENT_ENCODING, encoding.as_str());
        }
        for (name, value) in custom_headers {
            builder = builder.header(name, value);
        }
        let payload_len = request.payload.len();
        let item_count = request.item_count;
        let signal = request.signal.as_str();
        let http_request = builder
            .body(Full::new(Bytes::from(request.payload)))
            .map_err(|_| OtlpTransportError {
                detail: "failed to construct OTLP HTTP request".to_owned(),
                retryable: false,
                status_code: None,
            })?;

        let io = self
            .connector
            .connect(&target)
            .await
            .map_err(|e| OtlpTransportError {
                detail: format!("cannot connect to OTLP collector `{}`: {e}", target.host),
                retryable: true,
                status_code: None,
            })?;
        let io = match tls_config {
            Some(tls) => {
                tls_connect(&tls, &target.host, io)
                    .await
                    .map_err(|e| OtlpTransportError {
                        detail: e.to_string(),
                        retryable: e.is_retryable(),
                        status_code: None,
                    })?
            }
            None => io,
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| OtlpTransportError {
                detail: format!("OTLP HTTP handshake failed: {e}"),
                retryable: true,
                status_code: None,
            })?;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let response = sender
            .send_request(http_request)
            .await
            .map_err(|e| OtlpTransportError {
                detail: format!("OTLP HTTP request failed: {e}"),
                retryable: true,
                status_code: None,
            })?;
        drop(sender);

        let status = response.status().as_u16();
        // Drain a bounded prefix of the response body so memory remains strictly capped.
        let _ = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await;

        match status {
            200..=299 => Ok(OtlpDeliveryResponse {
                status_code: status,
                detail: format!(
                    "collector accepted {item_count} {signal} items ({payload_len} bytes, HTTP {status})"
                ),
            }),
            300..=399 => Err(OtlpTransportError {
                detail: format!(
                    "OTLP collector answered with redirect {status}; redirects are not followed"
                ),
                retryable: false,
                status_code: Some(status),
            }),
            408 | 425 | 429 | 500..=599 => Err(OtlpTransportError {
                detail: format!("OTLP collector answered HTTP {status}"),
                retryable: true,
                status_code: Some(status),
            }),
            _ => Err(OtlpTransportError {
                detail: format!("OTLP collector answered HTTP {status}"),
                retryable: false,
                status_code: Some(status),
            }),
        }
    }
}

impl OtlpTransport for HttpOtlpTransport {
    fn send<'a>(
        &'a self,
        request: OtlpDeliveryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OtlpDeliveryResponse, OtlpTransportError>> + Send + 'a>>
    {
        Box::pin(async move {
            let timeout = Duration::from_secs(
                request
                    .timeout_secs
                    .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS),
            );
            tokio::time::timeout(timeout, self.exchange(request))
                .await
                .map_err(|_| OtlpTransportError {
                    detail: "OTLP collector request timed out".to_owned(),
                    retryable: true,
                    status_code: None,
                })?
        })
    }
}
