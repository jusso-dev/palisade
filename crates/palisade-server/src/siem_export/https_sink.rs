//! Generic HTTPS JSON and NDJSON output (#199).
//!
//! Posts batches as a JSON array or as newline-delimited JSON, optionally
//! wrapped in a custom body template, with one of the auth modes
//! `none | bearer | basic | header | oauth2_cc | mtls`. Mutual TLS is a
//! property of the transport: build it with [`mtls_client_config`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use palisade_proto::pki::Clock;
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};

use super::dcr::{OAuth2Client, OAuth2Settings};
use super::destination::{
    DestinationKind, DestinationMetrics, EncodedBatch, ExportDestination, ExportError, ExportEvent,
    HttpTarget, RetryPolicy, chunk_items, deliver, gzip, join, json_array,
};
use crate::notify::channels::HttpTransport;
use crate::notify::egress::{EgressPolicy, Resolver};
use crate::notify::{NotifyError, SecretRef, SecretResolver};
use crate::secret::Secret;

/// How the destination authenticates the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum HttpsAuth {
    /// No authentication.
    None,
    /// `Authorization: Bearer <token>`.
    Bearer {
        /// The token, by reference.
        token: SecretRef,
    },
    /// HTTP basic authentication.
    Basic {
        /// User name.
        username: String,
        /// Password, by reference.
        password: SecretRef,
    },
    /// A custom header carrying a secret value.
    Header {
        /// Header name.
        name: String,
        /// Header value, by reference.
        value: SecretRef,
    },
    /// OAuth2 client credentials; the token is sent as a bearer token.
    Oauth2Cc(OAuth2Settings),
    /// Mutual TLS: the transport presents a client certificate.
    Mtls,
}

/// The request body shape.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadFormat {
    /// `[{...},{...}]` as `application/json`.
    #[default]
    JsonArray,
    /// One JSON object per line as `application/x-ndjson`.
    Ndjson,
}

/// A generic HTTPS destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsConfig {
    /// Destination name.
    pub name: String,
    /// Target URL.
    pub url: String,
    /// Authentication.
    pub auth: HttpsAuth,
    /// Body shape.
    #[serde(default)]
    pub payload: PayloadFormat,
    /// Optional body template. `{{events}}` is replaced by the encoded
    /// batch, `{{count}}` by the number of events and `{{destination}}` by
    /// the JSON-quoted destination name.
    #[serde(default)]
    pub body_template: Option<String>,
    /// Gzip the body.
    #[serde(default)]
    pub gzip: bool,
    /// Largest number of events per request.
    #[serde(default = "default_max_events")]
    pub batch_max_events: usize,
    /// Largest uncompressed body, in bytes.
    #[serde(default = "default_max_bytes")]
    pub batch_max_bytes: usize,
}

const fn default_max_events() -> usize {
    500
}
const fn default_max_bytes() -> usize {
    1024 * 1024
}

/// Renders the custom body template.
#[must_use]
pub fn render_template(template: &str, name: &str, events: &[u8], count: usize) -> Vec<u8> {
    let quoted = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".into());
    let mut out = Vec::with_capacity(template.len() + events.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.extend_from_slice(&rest.as_bytes()[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.extend_from_slice(&rest.as_bytes()[start..]);
            rest = "";
            break;
        };
        match after[..end].trim() {
            "events" => out.extend_from_slice(events),
            "count" => out.extend_from_slice(count.to_string().as_bytes()),
            "destination" => out.extend_from_slice(quoted.as_bytes()),
            other => {
                out.extend_from_slice(b"{{");
                out.extend_from_slice(other.as_bytes());
                out.extend_from_slice(b"}}");
            }
        }
        rest = &after[end + 2..];
    }
    out.extend_from_slice(rest.as_bytes());
    out
}

/// A TLS client configuration that presents `chain` and `key`, for the
/// `mtls` auth mode.
///
/// # Errors
///
/// [`NotifyError::Config`] when rustls refuses the key or no root is usable.
pub fn mtls_client_config(
    use_os_roots: bool,
    extra_roots: &[CertificateDer<'static>],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, NotifyError> {
    let mut roots = rustls::RootCertStore::empty();
    if use_os_roots {
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
    }
    for cert in extra_roots {
        roots
            .add(cert.clone())
            .map_err(|e| NotifyError::Config(format!("unusable extra root: {e}")))?;
    }
    if roots.is_empty() {
        return Err(NotifyError::Config(
            "no trusted roots for export TLS".into(),
        ));
    }
    let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NotifyError::Config(format!("TLS policy rejected: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| NotifyError::Config(format!("client certificate rejected: {e}")))?;
    Ok(Arc::new(config))
}

/// Sends events to a generic HTTPS endpoint.
pub struct HttpsSink {
    /// The configuration.
    pub config: HttpsConfig,
    /// HTTP transport (with a client certificate for `mtls`).
    pub transport: Arc<dyn HttpTransport>,
    /// Resolver for egress checks.
    pub resolver: Arc<dyn Resolver>,
    /// Egress policy.
    pub egress: EgressPolicy,
    /// Secret store.
    pub secrets: Arc<dyn SecretResolver>,
    /// Token client for `oauth2_cc`.
    pub oauth: Option<OAuth2Client>,
    /// Retry schedule.
    pub retry: RetryPolicy,
    /// Delivery counters.
    pub metrics: Arc<DestinationMetrics>,
}

impl std::fmt::Debug for HttpsSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsSink")
            .field("name", &self.config.name)
            .finish_non_exhaustive()
    }
}

impl ExportDestination for HttpsSink {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> DestinationKind {
        DestinationKind::Https
    }

    fn encode_batch(&self, events: &[ExportEvent]) -> Result<Vec<EncodedBatch>, ExportError> {
        let items = events
            .iter()
            .map(|e| serde_json::to_vec(&e.body))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ExportError::permanent(format!("cannot encode event: {e}")))?;
        let (sep, overhead, content_type) = match self.config.payload {
            PayloadFormat::JsonArray => (1, 2, "application/json"),
            PayloadFormat::Ndjson => (1, 1, "application/x-ndjson"),
        };
        let overhead = overhead + self.config.body_template.as_ref().map_or(0, String::len);
        Ok(chunk_items(
            items,
            self.config.batch_max_events,
            self.config.batch_max_bytes,
            sep,
            overhead,
        )
        .into_iter()
        .map(|chunk| {
            let encoded = match self.config.payload {
                PayloadFormat::JsonArray => json_array(&chunk),
                PayloadFormat::Ndjson => {
                    let mut b = join(&chunk, b"\n");
                    b.push(b'\n');
                    b
                }
            };
            let raw = match &self.config.body_template {
                Some(t) => render_template(t, &self.config.name, &encoded, chunk.len()),
                None => encoded,
            };
            let mut headers = Vec::new();
            let body = if self.config.gzip {
                headers.push(("Content-Encoding".to_owned(), "gzip".to_owned()));
                gzip(&raw)
            } else {
                raw
            };
            EncodedBatch {
                route: String::new(),
                content_type: content_type.into(),
                headers,
                body,
                event_count: chunk.len(),
            }
        })
        .collect())
    }
}

impl HttpsSink {
    /// A sink with the default retry schedule.
    #[must_use]
    pub fn new(
        config: HttpsConfig,
        transport: Arc<dyn HttpTransport>,
        resolver: Arc<dyn Resolver>,
        egress: EgressPolicy,
        secrets: Arc<dyn SecretResolver>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let oauth = match &config.auth {
            HttpsAuth::Oauth2Cc(settings) => Some(OAuth2Client::new(
                settings.clone(),
                transport.clone(),
                resolver.clone(),
                egress.clone(),
                secrets.clone(),
                clock,
            )),
            _ => None,
        };
        Self {
            config,
            transport,
            resolver,
            egress,
            secrets,
            oauth,
            retry: RetryPolicy::default(),
            metrics: Arc::new(DestinationMetrics::default()),
        }
    }

    /// The authentication header for one request, if any.
    async fn auth_header(&self) -> Result<Option<(String, Secret<String>)>, ExportError> {
        Ok(match &self.config.auth {
            HttpsAuth::None | HttpsAuth::Mtls => None,
            HttpsAuth::Bearer { token } => {
                let t = self.secrets.resolve(token)?;
                Some((
                    "Authorization".into(),
                    Secret::new(format!("Bearer {}", t.expose())),
                ))
            }
            HttpsAuth::Basic { username, password } => {
                let p = self.secrets.resolve(password)?;
                let raw = Secret::new(format!("{username}:{}", p.expose()));
                Some((
                    "Authorization".into(),
                    Secret::new(format!("Basic {}", BASE64.encode(raw.expose()))),
                ))
            }
            HttpsAuth::Header { name, value } => {
                let v = self.secrets.resolve(value)?;
                Some((name.clone(), Secret::new(v.expose().clone())))
            }
            HttpsAuth::Oauth2Cc(_) => {
                let client = self
                    .oauth
                    .as_ref()
                    .ok_or_else(|| ExportError::permanent("OAuth2 client not configured"))?;
                let t = client.token().await?;
                Some((
                    "Authorization".into(),
                    Secret::new(format!("Bearer {}", t.expose())),
                ))
            }
        })
    }

    /// Sends `events`, returning how many were delivered.
    ///
    /// # Errors
    ///
    /// The first batch that failed permanently or exhausted its retries.
    pub async fn send(&self, events: &[ExportEvent]) -> Result<usize, ExportError> {
        let target =
            HttpTarget::resolve(&self.config.url, &self.egress, self.resolver.as_ref()).await?;
        self.metrics.set_backlog(events.len());
        let mut sent = 0;
        for batch in self.encode_batch(events)? {
            let mut headers = batch.headers.clone();
            if let Some((name, value)) = self.auth_header().await? {
                headers.push((name, value.expose().clone()));
            }
            if let Err(e) = deliver(
                self.transport.as_ref(),
                self,
                target.request(&batch.content_type, headers, batch.body),
                &self.metrics,
                &self.retry,
            )
            .await
            {
                self.metrics.record_failed(events.len() - sent);
                return Err(e);
            }
            sent += batch.event_count;
            self.metrics.add_sent(batch.event_count);
            self.metrics.set_backlog(events.len() - sent);
        }
        Ok(sent)
    }
}
