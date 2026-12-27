//! CI pipeline workload identity federation (OIDC) and short-lived fallback
//! API token validation (#167).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use palisade_policy::build_trust::CertProfile;
use ring::signature::{self, UnparsedPublicKey};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mgmt::identity::oidc::{CLOCK_SKEW_SECS, Jwk, Jwks, https_host};
use crate::notify::channels::{Connector, TcpConnector, tls_connect};
use crate::notify::egress::{ParsedUrl, Resolver, SystemResolver, parse_url};
use crate::notify::{BoxFuture, NotifyError};
use crate::webhooks::ssrf::SsrfPolicy;

/// Maximum lifetime allowed for a fallback CI API token (24 hours).
pub const MAX_FALLBACK_TOKEN_TTL_SECS: i64 = 24 * 60 * 60;

/// Scope required on fallback CI API tokens.
pub const REQUIRED_FALLBACK_SCOPE: &str = "signing:submit";

/// Maximum compact JWS size accepted for workload OIDC tokens (64 KiB).
const MAX_OIDC_TOKEN_BYTES: usize = 64 * 1024;

/// Maximum accepted OIDC discovery or JWKS HTTP response body size (256 KiB).
pub const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;

/// Default TCP connect timeout per address for outbound OIDC JWKS requests.
pub const DEFAULT_JWKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default total timeout bounding DNS, discovery, and JWKS HTTP fetch.
pub const DEFAULT_JWKS_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Default TTL for cached issuer JWKS documents (15 minutes).
pub const DEFAULT_JWKS_CACHE_TTL_SECS: i64 = 15 * 60;

/// Minimum cooldown between forced `kid`-miss JWKS refreshes per issuer (60 seconds),
/// preventing attacker-controlled unknown `kid` amplification DoS.
pub const DEFAULT_JWKS_REFRESH_COOLDOWN_SECS: i64 = 60;

/// Maximum number of distinct issuers retained in the in-memory JWKS cache.
pub const MAX_CACHED_ISSUERS: usize = 128;

/// Maximum number of JWK entries accepted in a single issuer's JWKS response.
pub const MAX_JWKS_KEYS_PER_ISSUER: usize = 64;

/// `User-Agent` header sent on outbound OIDC discovery and JWKS fetches.
pub const JWKS_USER_AGENT: &str = concat!("palisade-ci-oidc/", env!("CARGO_PKG_VERSION"));

/// Maximum NumericDate accepted for JWT timestamp claims (year 9999).
const MAX_NUMERIC_DATE: i64 = 253_402_300_799;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Failure reasons during CI workload identity verification or claim mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CiIdentityError {
    /// OIDC provider configuration is invalid.
    InvalidProvider(String),
    /// Claim mapping rule configuration is invalid.
    InvalidMapping(String),
    /// Token structure, header, algorithm, or cryptographic signature failed.
    InvalidToken(String),
    /// Required JWKS key set could not be resolved.
    JwksUnavailable(String),
    /// Token claims failed validation (issuer, audience, expiry, or missing claim).
    ClaimValidation(String),
    /// Repository or git ref is not permitted by any claim mapping rule.
    RepositoryOrRefRejected {
        /// Observed repository claim.
        repository: String,
        /// Observed git ref claim.
        git_ref: String,
        /// Human-readable reason for rejection.
        reason: String,
    },
    /// Workflow, environment, actor, or run_id claim did not satisfy mapping rules.
    MappingRejected(String),
    /// Fallback API token is expired, missing scope, or exceeds 24h TTL.
    FallbackTokenRejected(String),
}

impl fmt::Display for CiIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProvider(m) => write!(f, "invalid OIDC provider: {m}"),
            Self::InvalidMapping(m) => write!(f, "invalid claim mapping: {m}"),
            Self::InvalidToken(m) => write!(f, "invalid CI OIDC token: {m}"),
            Self::JwksUnavailable(m) => write!(f, "JWKS unavailable: {m}"),
            Self::ClaimValidation(m) => write!(f, "OIDC claim validation failed: {m}"),
            Self::RepositoryOrRefRejected {
                repository,
                git_ref,
                reason,
            } => write!(
                f,
                "repository `{repository}` ref `{git_ref}` rejected: {reason}"
            ),
            Self::MappingRejected(m) => write!(f, "CI claim mapping rejected: {m}"),
            Self::FallbackTokenRejected(m) => write!(f, "fallback API token rejected: {m}"),
        }
    }
}

impl std::error::Error for CiIdentityError {}

/// Non-fatal lint warning surfaced during pipeline authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintWarning {
    /// Stable machine-readable warning code.
    pub code: String,
    /// Human-readable guidance.
    pub message: String,
}

/// Generic OIDC workload identity provider configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcProviderConfig {
    /// Stable provider identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Pinned `https://` OIDC issuer URL (`iss` claim must match exactly).
    pub issuer: String,
    /// Expected audience (`aud` claim must contain this value).
    pub audience: String,
    /// Optional explicit `https://` JWKS discovery URI. Defaults to
    /// `<issuer>/.well-known/jwks.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Optional cached or inline public JWK set used by [`InlineJwksResolver`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_jwks: Option<Jwks>,
    /// Whether this provider is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

impl OidcProviderConfig {
    /// Validates issuer, audience, and optional JWKS URI.
    pub fn validate(&self) -> Result<(), CiIdentityError> {
        if self.id.trim().is_empty() {
            return Err(CiIdentityError::InvalidProvider(
                "provider id must not be empty".to_owned(),
            ));
        }
        if self.name.trim().is_empty() {
            return Err(CiIdentityError::InvalidProvider(
                "provider name must not be empty".to_owned(),
            ));
        }
        https_host(&self.issuer)
            .map_err(|e| CiIdentityError::InvalidProvider(format!("issuer: {e}")))?;
        if self.audience.trim().is_empty() {
            return Err(CiIdentityError::InvalidProvider(
                "audience must not be empty".to_owned(),
            ));
        }
        if let Some(uri) = &self.jwks_uri {
            https_host(uri)
                .map_err(|e| CiIdentityError::InvalidProvider(format!("jwks_uri: {e}")))?;
        }
        Ok(())
    }

    /// Returns the effective JWKS URI (`jwks_uri` or `<issuer>/.well-known/jwks.json`).
    #[must_use]
    pub fn effective_jwks_uri(&self) -> String {
        if let Some(uri) = &self.jwks_uri {
            uri.clone()
        } else {
            format!(
                "{}/.well-known/jwks.json",
                self.issuer.trim_end_matches('/')
            )
        }
    }
}

/// Pluggable seam for resolving the public JWKS of an OIDC workload provider.
pub trait JwksResolver: Send + Sync {
    /// Resolves the public [`Jwks`] for `provider`.
    fn resolve(&self, provider: &OidcProviderConfig) -> Result<Jwks, CiIdentityError>;
}

/// Default [`JwksResolver`] backed by `OidcProviderConfig::inline_jwks`.
#[derive(Debug, Default, Clone, Copy)]
pub struct InlineJwksResolver;

impl JwksResolver for InlineJwksResolver {
    fn resolve(&self, provider: &OidcProviderConfig) -> Result<Jwks, CiIdentityError> {
        provider.inline_jwks.clone().ok_or_else(|| {
            CiIdentityError::JwksUnavailable(format!(
                "no cached or inline JWKS configured for provider `{}` ({})",
                provider.id,
                provider.effective_jwks_uri()
            ))
        })
    }
}

/// Asynchronous seam for resolving the public JWKS of an OIDC workload provider.
pub trait AsyncJwksResolver: Send + Sync {
    /// Validates provider URLs (`issuer` and optional `jwks_uri`) against this
    /// resolver's egress / SSRF policy.
    fn validate_provider_urls(
        &self,
        _provider: &OidcProviderConfig,
    ) -> Result<(), CiIdentityError> {
        Ok(())
    }

    /// Resolves the public [`Jwks`] for `provider` at `now_secs`.
    ///
    /// When `required_kid` is absent from a cached JWKS or `force_refresh` is
    /// `true`, implementations may re-fetch from the remote provider subject to
    /// cooldown rate limiting.
    fn resolve_async<'a>(
        &'a self,
        provider: &'a OidcProviderConfig,
        required_kid: Option<&'a str>,
        force_refresh: bool,
        now_secs: i64,
    ) -> BoxFuture<'a, Result<Jwks, CiIdentityError>>;
}

/// Adapter exposing any synchronous [`JwksResolver`] through [`AsyncJwksResolver`].
#[derive(Clone)]
pub struct SyncJwksAdapter {
    inner: Arc<dyn JwksResolver>,
}

impl fmt::Debug for SyncJwksAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncJwksAdapter").finish_non_exhaustive()
    }
}

impl SyncJwksAdapter {
    /// Wraps a synchronous [`JwksResolver`].
    #[must_use]
    pub fn new(inner: Arc<dyn JwksResolver>) -> Self {
        Self { inner }
    }
}

impl AsyncJwksResolver for SyncJwksAdapter {
    fn resolve_async<'a>(
        &'a self,
        provider: &'a OidcProviderConfig,
        _required_kid: Option<&'a str>,
        _force_refresh: bool,
        _now_secs: i64,
    ) -> BoxFuture<'a, Result<Jwks, CiIdentityError>> {
        Box::pin(async move { self.inner.resolve(provider) })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct JwksCacheKey {
    issuer: String,
    jwks_uri: Option<String>,
}

#[derive(Clone, Debug)]
struct CachedJwksEntry {
    jwks: Jwks,
    fetched_at_secs: i64,
    last_refresh_attempt_secs: Option<i64>,
}

#[derive(Default)]
struct JwksCacheState {
    entries: BTreeMap<JwksCacheKey, CachedJwksEntry>,
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    issuer: String,
    jwks_uri: String,
}

/// SSRF-guarded live HTTPS OIDC discovery and JWKS resolver with a bounded
/// per-issuer cache and rate-limited `kid`-miss refresh cooldown.
///
/// For each remote fetch:
/// 1. Validates the issuer URL (and explicit or discovered `jwks_uri`) against
///    [`SsrfPolicy`] and HTTPS-only rules (no redirects followed).
/// 2. Resolves DNS and pins the TCP connection to the checked IP addresses
///    inside a single `total_timeout` budget.
/// 3. Uses a process-cached OS root [`RootCertStore`] (skipping malformed OS
///    certificates) and aborts the hyper connection driver via an RAII drop
///    guard on cancellation or timeout.
/// 4. Enforces a `256 KiB` response cap and `MAX_JWKS_KEYS_PER_ISSUER` limit.
/// 5. Caches resolved key sets per `(issuer, jwks_uri)` with TTL and a 60s
///    minimum cooldown between `kid`-miss refreshes.
#[derive(Clone)]
pub struct HttpsJwksResolver {
    ssrf: SsrfPolicy,
    allow_http: bool,
    resolver: Arc<dyn Resolver>,
    connector: Arc<dyn Connector>,
    tls: Option<Arc<ClientConfig>>,
    connect_timeout: Duration,
    total_timeout: Duration,
    max_response_bytes: usize,
    cache_ttl_secs: i64,
    refresh_cooldown_secs: i64,
    max_cached_issuers: usize,
    max_keys_per_issuer: usize,
    cache: Arc<Mutex<JwksCacheState>>,
}

impl fmt::Debug for HttpsJwksResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsJwksResolver")
            .field("ssrf", &self.ssrf)
            .field("allow_http", &self.allow_http)
            .field("connect_timeout", &self.connect_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .field("refresh_cooldown_secs", &self.refresh_cooldown_secs)
            .field("max_cached_issuers", &self.max_cached_issuers)
            .field("max_keys_per_issuer", &self.max_keys_per_issuer)
            .finish_non_exhaustive()
    }
}

impl Default for HttpsJwksResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpsJwksResolver {
    /// Creates a production resolver with HTTPS-only egress, default
    /// [`SsrfPolicy`], OS root certificates, 5s connect / 15s total timeouts,
    /// 256 KiB response limit, 15m cache TTL, and 60s `kid`-miss cooldown.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ssrf: SsrfPolicy::default(),
            allow_http: false,
            resolver: Arc::new(SystemResolver),
            connector: Arc::new(TcpConnector {
                timeout: DEFAULT_JWKS_CONNECT_TIMEOUT,
            }),
            tls: None,
            connect_timeout: DEFAULT_JWKS_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_JWKS_TOTAL_TIMEOUT,
            max_response_bytes: MAX_OIDC_RESPONSE_BYTES,
            cache_ttl_secs: DEFAULT_JWKS_CACHE_TTL_SECS,
            refresh_cooldown_secs: DEFAULT_JWKS_REFRESH_COOLDOWN_SECS,
            max_cached_issuers: MAX_CACHED_ISSUERS,
            max_keys_per_issuer: MAX_JWKS_KEYS_PER_ISSUER,
            cache: Arc::new(Mutex::new(JwksCacheState::default())),
        }
    }

    /// Replaces the [`SsrfPolicy`] (e.g. administrator allowlist or test override).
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

    /// Overrides cache TTL and `kid`-miss refresh cooldown (in seconds).
    #[must_use]
    pub fn with_cache_policy(
        mut self,
        cache_ttl_secs: i64,
        refresh_cooldown_secs: i64,
        max_cached_issuers: usize,
    ) -> Self {
        self.cache_ttl_secs = cache_ttl_secs.max(1);
        self.refresh_cooldown_secs = refresh_cooldown_secs.max(0);
        self.max_cached_issuers = max_cached_issuers.max(1);
        self
    }

    /// Overrides the maximum JWK count accepted per issuer.
    #[must_use]
    pub fn with_max_keys_per_issuer(mut self, max_keys: usize) -> Self {
        self.max_keys_per_issuer = max_keys.max(1);
        self
    }

    /// Permits plain `http://` URLs in test builds only.
    #[cfg(test)]
    #[must_use]
    pub fn with_allow_http_for_tests(mut self, allow_http: bool) -> Self {
        self.allow_http = allow_http;
        self
    }

    /// Validates an OIDC issuer or JWKS URL against scheme and [`SsrfPolicy`] rules.
    pub fn validate_url(&self, raw: &str) -> Result<ParsedUrl, CiIdentityError> {
        validate_oidc_url(raw, &self.ssrf, self.allow_http)
    }

    /// Returns the number of cached issuer entries (for diagnostics/tests).
    #[must_use]
    pub fn cached_issuer_count(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Validates an OIDC issuer URL (rejecting leading/trailing whitespace,
    /// query components per OIDC Discovery 1.0 §3, non-HTTPS, and SSRF targets).
    pub fn validate_issuer_url(&self, raw: &str) -> Result<ParsedUrl, CiIdentityError> {
        validate_oidc_issuer_url(raw, &self.ssrf, self.allow_http)
    }

    async fn fetch_provider_jwks(
        &self,
        provider: &OidcProviderConfig,
    ) -> Result<Jwks, CiIdentityError> {
        // Always validate the pinned issuer URL (no whitespace/query, HTTPS & SSRF rules) first.
        let _issuer_parsed = self.validate_issuer_url(&provider.issuer)?;

        let jwks_url = if let Some(explicit_uri) = &provider.jwks_uri {
            let _ = self.validate_url(explicit_uri)?;
            explicit_uri.clone()
        } else {
            let discovery_url = format!(
                "{}/.well-known/openid-configuration",
                provider.issuer.trim_end_matches('/')
            );
            let discovery_body = self
                .get_json_bytes(&discovery_url, "OIDC discovery")
                .await?;
            let doc: OidcDiscoveryDocument =
                serde_json::from_slice(&discovery_body).map_err(|_| {
                    CiIdentityError::JwksUnavailable(
                        "OIDC discovery document is malformed JSON".to_owned(),
                    )
                })?;
            if doc.issuer != provider.issuer {
                return Err(CiIdentityError::JwksUnavailable(
                    "OIDC discovery `issuer` does not match pinned provider issuer".to_owned(),
                ));
            }
            // Re-validate discovered `jwks_uri` through HTTPS-only & SsrfPolicy!
            let _ = self.validate_url(&doc.jwks_uri)?;
            doc.jwks_uri
        };

        let jwks_body = self.get_json_bytes(&jwks_url, "OIDC JWKS").await?;
        let jwks: Jwks = serde_json::from_slice(&jwks_body).map_err(|_| {
            CiIdentityError::JwksUnavailable("OIDC JWKS response is malformed JSON".to_owned())
        })?;
        if jwks.keys.is_empty() {
            return Err(CiIdentityError::JwksUnavailable(
                "OIDC provider returned an empty JWKS key set".to_owned(),
            ));
        }
        if jwks.keys.len() > self.max_keys_per_issuer {
            return Err(CiIdentityError::JwksUnavailable(format!(
                "OIDC JWKS key count {} exceeds maximum {}",
                jwks.keys.len(),
                self.max_keys_per_issuer
            )));
        }
        Ok(jwks)
    }

    async fn get_json_bytes(&self, url: &str, label: &str) -> Result<Vec<u8>, CiIdentityError> {
        let parsed = self.validate_url(url)?;
        let target = self
            .ssrf
            .resolve(&parsed, self.resolver.as_ref())
            .await
            .map_err(|e| CiIdentityError::JwksUnavailable(format!("{label}: {e}")))?;

        let io = self.connector.connect(&target).await.map_err(|e| {
            CiIdentityError::JwksUnavailable(format!(
                "{label}: cannot connect to `{}`: {e}",
                target.host
            ))
        })?;

        let io = if parsed.https {
            let tls = match &self.tls {
                Some(cfg) => Arc::clone(cfg),
                None => default_oidc_tls_config()?,
            };
            tls_connect(&tls, &target.host, io)
                .await
                .map_err(|e| CiIdentityError::JwksUnavailable(format!("{label}: {e}")))?
        } else {
            io
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| {
                CiIdentityError::JwksUnavailable(format!("{label}: HTTP handshake failed: {e}"))
            })?;

        let request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(parsed.path_and_query.as_str())
            .header(hyper::header::HOST, parsed.authority())
            .header(hyper::header::USER_AGENT, JWKS_USER_AGENT)
            .header(hyper::header::ACCEPT, "application/json")
            .header(hyper::header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| {
                CiIdentityError::JwksUnavailable(format!("{label}: invalid HTTP request: {e}"))
            })?;

        let max_bytes = self.max_response_bytes;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let response = sender.send_request(request).await.map_err(|e| {
            CiIdentityError::JwksUnavailable(format!("{label}: HTTP request failed: {e}"))
        })?;
        drop(sender);

        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(CiIdentityError::JwksUnavailable(format!(
                "{label}: returned redirect HTTP {status}; redirects are refused"
            )));
        }
        if status != 200 {
            return Err(CiIdentityError::JwksUnavailable(format!(
                "{label}: returned HTTP {status}"
            )));
        }

        if let Some(cl) = response
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            && cl > max_bytes
        {
            return Err(CiIdentityError::JwksUnavailable(format!(
                "{label}: response Content-Length {cl} exceeds {max_bytes}-byte limit"
            )));
        }

        let body = Limited::new(response.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| {
                CiIdentityError::JwksUnavailable(format!(
                    "{label}: response body failed or exceeded {max_bytes}-byte limit: {e}"
                ))
            })?
            .to_bytes()
            .to_vec();

        if body.is_empty() {
            return Err(CiIdentityError::JwksUnavailable(format!(
                "{label}: returned empty response body"
            )));
        }
        Ok(body)
    }
}

impl AsyncJwksResolver for HttpsJwksResolver {
    fn validate_provider_urls(&self, provider: &OidcProviderConfig) -> Result<(), CiIdentityError> {
        let _ = self
            .validate_issuer_url(&provider.issuer)
            .map_err(|e| match e {
                CiIdentityError::JwksUnavailable(m) => {
                    CiIdentityError::InvalidProvider(format!("issuer: {m}"))
                }
                other => other,
            })?;
        if let Some(uri) = &provider.jwks_uri {
            let _ = self.validate_url(uri).map_err(|e| match e {
                CiIdentityError::JwksUnavailable(m) => {
                    CiIdentityError::InvalidProvider(format!("jwks_uri: {m}"))
                }
                other => other,
            })?;
        }
        Ok(())
    }

    fn resolve_async<'a>(
        &'a self,
        provider: &'a OidcProviderConfig,
        required_kid: Option<&'a str>,
        force_refresh: bool,
        now_secs: i64,
    ) -> BoxFuture<'a, Result<Jwks, CiIdentityError>> {
        Box::pin(async move {
            if let Some(inline) = &provider.inline_jwks {
                return Ok(inline.clone());
            }

            let cache_key = JwksCacheKey {
                issuer: provider.issuer.clone(),
                jwks_uri: provider.jwks_uri.clone(),
            };

            // Check in-memory cache synchronously without holding lock across `.await`.
            {
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.entries.get_mut(&cache_key) {
                    let is_fresh = now_secs >= entry.fetched_at_secs
                        && now_secs.saturating_sub(entry.fetched_at_secs) < self.cache_ttl_secs;
                    if is_fresh {
                        let has_required_kid = required_kid.is_none_or(|kid| {
                            entry
                                .jwks
                                .keys
                                .iter()
                                .any(|k| k.kid.as_deref() == Some(kid))
                        });
                        if !force_refresh && has_required_kid {
                            return Ok(entry.jwks.clone());
                        }
                        // Missing `kid` or forced refresh: honour per-issuer cooldown
                        // so unknown-`kid` probes cannot trigger outbound request floods.
                        let in_cooldown = entry.last_refresh_attempt_secs.is_some_and(|last| {
                            now_secs >= last
                                && now_secs.saturating_sub(last) < self.refresh_cooldown_secs
                        });
                        if in_cooldown {
                            return Ok(entry.jwks.clone());
                        }
                        entry.last_refresh_attempt_secs = Some(now_secs);
                    }
                }
            }

            let fresh =
                tokio::time::timeout(self.total_timeout, self.fetch_provider_jwks(provider))
                    .await
                    .map_err(|_| {
                        CiIdentityError::JwksUnavailable(format!(
                            "OIDC JWKS fetch timed out after {}ms",
                            self.total_timeout.as_millis()
                        ))
                    })??;

            // Update bounded cache (evicting oldest entry when full).
            {
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                let prev_refresh = guard
                    .entries
                    .get(&cache_key)
                    .and_then(|e| e.last_refresh_attempt_secs);
                if !guard.entries.contains_key(&cache_key)
                    && guard.entries.len() >= self.max_cached_issuers
                    && let Some(oldest_key) = guard
                        .entries
                        .iter()
                        .min_by_key(|(_, e)| e.fetched_at_secs)
                        .map(|(k, _)| k.clone())
                {
                    let _ = guard.entries.remove(&oldest_key);
                }
                guard.entries.insert(
                    cache_key,
                    CachedJwksEntry {
                        jwks: fresh.clone(),
                        fetched_at_secs: now_secs,
                        last_refresh_attempt_secs: prev_refresh,
                    },
                );
            }

            Ok(fresh)
        })
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Validates an OIDC URL (rejecting leading/trailing whitespace, syntax/scheme
/// violations, and static [`SsrfPolicy`] blocks).
pub fn validate_oidc_url(
    raw: &str,
    ssrf: &SsrfPolicy,
    allow_http: bool,
) -> Result<ParsedUrl, CiIdentityError> {
    if raw.is_empty() {
        return Err(CiIdentityError::JwksUnavailable(
            "OIDC URL must not be empty".to_owned(),
        ));
    }
    if raw != raw.trim() {
        return Err(CiIdentityError::JwksUnavailable(
            "OIDC URL must not contain leading or trailing whitespace".to_owned(),
        ));
    }
    let _ = parse_url(raw, allow_http).map_err(|e| {
        let msg = match e {
            NotifyError::Egress(m) => m,
            other => other.to_string(),
        };
        CiIdentityError::JwksUnavailable(msg)
    })?;
    ssrf.validate_url(raw, allow_http)
        .map_err(|e| CiIdentityError::JwksUnavailable(e.to_string()))
}

/// Validates an OIDC issuer URL per OIDC Discovery 1.0 §3 (no whitespace, no
/// query component, HTTPS-only unless explicitly allowed, and SSRF-checked).
pub fn validate_oidc_issuer_url(
    raw: &str,
    ssrf: &SsrfPolicy,
    allow_http: bool,
) -> Result<ParsedUrl, CiIdentityError> {
    let parsed = validate_oidc_url(raw, ssrf, allow_http)?;
    if parsed.path_and_query.contains('?') {
        return Err(CiIdentityError::JwksUnavailable(
            "OIDC issuer URL must not contain a query component".to_owned(),
        ));
    }
    Ok(parsed)
}

pub(crate) fn root_store_from_os_certs(
    certs: impl IntoIterator<Item = rustls::pki_types::CertificateDer<'static>>,
) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        let _ = roots.add(cert);
    }
    roots
}

fn cached_os_root_store() -> &'static RootCertStore {
    static OS_ROOTS: OnceLock<RootCertStore> = OnceLock::new();
    OS_ROOTS
        .get_or_init(|| root_store_from_os_certs(rustls_native_certs::load_native_certs().certs))
}

fn default_oidc_tls_config() -> Result<Arc<ClientConfig>, CiIdentityError> {
    static DEFAULT_OIDC_TLS: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    DEFAULT_OIDC_TLS
        .get_or_init(|| {
            let roots = cached_os_root_store().clone();
            if roots.is_empty() {
                return Err("no trusted OS root certificates available for OIDC TLS".to_owned());
            }
            let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("OIDC TLS policy rejected: {e}"))
                .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
        })
        .clone()
        .map_err(CiIdentityError::JwksUnavailable)
}

/// Pre-validates a compact OIDC JWS envelope (provider enabled, token size,
/// 3-segment structure, JOSE header `alg` + forbidden key-ref headers, and
/// payload `iss`/`aud`/`exp`/`iat`/`nbf`) before any remote JWKS fetch,
/// returning the header `kid` if present.
pub(crate) fn extract_jwt_kid_if_valid_envelope(
    token: &str,
    provider: &OidcProviderConfig,
    now_secs: i64,
) -> Result<Option<String>, CiIdentityError> {
    if !provider.enabled {
        return Err(CiIdentityError::InvalidProvider(format!(
            "OIDC provider `{}` is disabled",
            provider.id
        )));
    }
    if token.len() > MAX_OIDC_TOKEN_BYTES {
        return Err(CiIdentityError::InvalidToken(
            "OIDC token exceeds maximum size".to_owned(),
        ));
    }

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(_sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CiIdentityError::InvalidToken(
            "token must be a 3-segment compact JWS".to_owned(),
        ));
    };

    let header_bytes = decode_b64url(header_b64)?;
    let header: JoseHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| CiIdentityError::InvalidToken("malformed JOSE header".to_owned()))?;
    if header.crit.is_some() {
        return Err(CiIdentityError::InvalidToken(
            "critical JOSE header parameters are not supported".to_owned(),
        ));
    }
    if header.jku.is_some() || header.jwk.is_some() || header.x5u.is_some() {
        return Err(CiIdentityError::InvalidToken(
            "embedded or remote key references in JOSE header are refused".to_owned(),
        ));
    }
    if !is_allowed_alg(&header.alg) {
        return Err(CiIdentityError::InvalidToken(format!(
            "unsupported or forbidden JWS algorithm `{}`",
            header.alg
        )));
    }

    let payload_bytes = decode_b64url(payload_b64)?;
    let claims: serde_json::Map<String, Value> = serde_json::from_slice(&payload_bytes)
        .map_err(|_| CiIdentityError::InvalidToken("malformed JWT payload".to_owned()))?;

    let issuer = required_str(&claims, "iss")?;
    if issuer != provider.issuer {
        return Err(CiIdentityError::ClaimValidation(
            "token `iss` does not match pinned provider issuer".to_owned(),
        ));
    }
    let audience = extract_audience(&claims)?;
    if !audience.iter().any(|a| a == &provider.audience) {
        return Err(CiIdentityError::ClaimValidation(
            "token `aud` does not include expected audience".to_owned(),
        ));
    }
    let exp = required_num(&claims, "exp")?;
    if now_secs > exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CiIdentityError::ClaimValidation(
            "OIDC workload token is expired".to_owned(),
        ));
    }
    let iat = optional_num(&claims, "iat")?.unwrap_or(now_secs);
    if iat > now_secs.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CiIdentityError::ClaimValidation(
            "OIDC workload token `iat` is in the future".to_owned(),
        ));
    }
    if let Some(nbf) = optional_num(&claims, "nbf")?
        && now_secs.saturating_add(CLOCK_SKEW_SECS) < nbf
    {
        return Err(CiIdentityError::ClaimValidation(
            "OIDC workload token is not yet valid (`nbf`)".to_owned(),
        ));
    }

    Ok(header.kid)
}

/// Claim-based mapping rule binding verified OIDC workload claims to a signing
/// certificate profile, certificate ID, and target ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMappingRule {
    /// Stable mapping identifier.
    pub id: String,
    /// Owning [`OidcProviderConfig::id`].
    pub provider_id: String,
    /// Certificate profile authorised by this rule (`release`, `ring-test`, or `ring-dev`).
    pub cert_profile: CertProfile,
    /// Signing certificate ID authorised by this rule.
    pub cert_id: String,
    /// Initial deployment ring for builds authenticated by this rule (e.g. `ring:canary`, `ring-dev`).
    pub target_ring: String,
    /// Allowed `repository` patterns (exact or `*` glob; must be non-empty).
    pub allowed_repositories: Vec<String>,
    /// Allowed `ref` patterns (for example `refs/heads/main`, `refs/tags/v*`; must be non-empty).
    pub allowed_refs: Vec<String>,
    /// Optional allowed `workflow` patterns (empty permits any workflow).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_workflows: Vec<String>,
    /// Optional allowed `environment` names (empty permits any environment).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_environments: Vec<String>,
    /// Optional allowed `actor` patterns (empty permits any actor).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_actors: Vec<String>,
    /// Whether `run_id` claim is mandatory (default `true`).
    #[serde(default = "default_true")]
    pub require_run_id: bool,
}

impl ClaimMappingRule {
    /// Validates rule invariants (fail-closed: repositories and refs must be explicit).
    pub fn validate(&self) -> Result<(), CiIdentityError> {
        if self.id.trim().is_empty() {
            return Err(CiIdentityError::InvalidMapping(
                "mapping id must not be empty".to_owned(),
            ));
        }
        if self.provider_id.trim().is_empty() {
            return Err(CiIdentityError::InvalidMapping(
                "provider_id must not be empty".to_owned(),
            ));
        }
        if self.cert_id.trim().is_empty() {
            return Err(CiIdentityError::InvalidMapping(
                "cert_id must not be empty".to_owned(),
            ));
        }
        if self.target_ring.trim().is_empty() {
            return Err(CiIdentityError::InvalidMapping(
                "target_ring must not be empty".to_owned(),
            ));
        }
        if self.allowed_repositories.is_empty()
            || self
                .allowed_repositories
                .iter()
                .any(|r| r.trim().is_empty())
        {
            return Err(CiIdentityError::InvalidMapping(
                "allowed_repositories must contain at least one non-empty pattern".to_owned(),
            ));
        }
        if self.allowed_refs.is_empty() || self.allowed_refs.iter().any(|r| r.trim().is_empty()) {
            return Err(CiIdentityError::InvalidMapping(
                "allowed_refs must contain at least one non-empty pattern".to_owned(),
            ));
        }
        if self.cert_profile.is_dev_only()
            && !palisade_policy::build_trust::is_dev_ring_name(&self.target_ring)
        {
            return Err(CiIdentityError::InvalidMapping(
                "ring-dev certificate mappings must target ring-dev".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Verified OIDC workload claims extracted from a CI pipeline identity token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadClaims {
    /// Issuer (`iss`).
    pub issuer: String,
    /// Subject (`sub`).
    pub subject: String,
    /// Audience list (`aud`).
    pub audience: Vec<String>,
    /// Source repository (`repository`, e.g. `org/app`).
    pub repository: String,
    /// Git ref (`ref`, e.g. `refs/heads/main`).
    pub git_ref: String,
    /// Workflow name or path (`workflow` or `job_workflow_ref`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// Deployment environment (`environment`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Triggering actor (`actor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// CI pipeline run identifier (`run_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Git commit SHA (`sha`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Token issued-at Unix seconds (`iat`).
    pub issued_at: i64,
    /// Token expiry Unix seconds (`exp`).
    pub expires_at: i64,
}

/// Short-lived fallback API token descriptor for CI systems without OIDC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackTokenSpec {
    /// Stable identifier of the scoped API token (never the raw secret).
    /// Populated server-side from the verified bearer credential on HTTP submit.
    #[serde(default)]
    pub token_id: String,
    /// Granted scopes (must contain `signing:submit`).
    /// Populated server-side from the verified bearer credential on HTTP submit.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// UTC Unix seconds when the token was minted.
    /// Populated server-side from the verified bearer credential on HTTP submit.
    #[serde(default)]
    pub issued_at_secs: i64,
    /// UTC Unix seconds when the token expires (`expires_at - issued_at <= 86400`).
    /// Populated server-side from the verified bearer credential on HTTP submit.
    #[serde(default)]
    pub expires_at_secs: i64,
    /// Repository bound to this fallback token.
    pub repository: String,
    /// Git ref bound to this fallback token.
    pub git_ref: String,
    /// Certificate profile authorised for this fallback token.
    pub cert_profile: CertProfile,
    /// Certificate ID authorised for this fallback token.
    pub cert_id: String,
    /// Target ring authorised for this fallback token.
    pub target_ring: String,
    /// Optional actor label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Optional CI workflow label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// Optional CI run identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Optional commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Authentication mechanism used by a CI signing submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiAuthMethod {
    /// Federated OIDC workload identity (recommended).
    OidcWorkloadIdentity,
    /// Short-lived scoped API token (`<= 24h`, emits lint warning).
    FallbackApiToken,
}

/// Authenticated and authorised CI pipeline identity ready for signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedCiIdentity {
    /// Authentication method used.
    pub method: CiAuthMethod,
    /// Builder identifier recorded in provenance.
    pub builder_id: String,
    /// Verified source repository.
    pub repository: String,
    /// Verified git ref.
    pub git_ref: String,
    /// Workflow name or ref.
    pub workflow: String,
    /// Optional environment name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Optional actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Optional run identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Optional commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Authorised certificate profile.
    pub cert_profile: CertProfile,
    /// Authorised signing certificate ID.
    pub cert_id: String,
    /// Authorised initial deployment ring.
    pub target_ring: String,
    /// Non-fatal lint warnings emitted during authentication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lint_warnings: Vec<LintWarning>,
}

#[derive(Debug, Deserialize)]
struct JoseHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
    #[serde(default)]
    jku: Option<Value>,
    #[serde(default)]
    jwk: Option<Value>,
    #[serde(default)]
    x5u: Option<Value>,
}

/// Verifies a compact OIDC workload identity JWS against `provider` and `jwks`
/// at `now_secs`, returning structured [`WorkloadClaims`].
pub fn verify_oidc_workload_token(
    token: &str,
    provider: &OidcProviderConfig,
    jwks: &Jwks,
    now_secs: i64,
) -> Result<WorkloadClaims, CiIdentityError> {
    if !provider.enabled {
        return Err(CiIdentityError::InvalidProvider(format!(
            "OIDC provider `{}` is disabled",
            provider.id
        )));
    }
    if token.len() > MAX_OIDC_TOKEN_BYTES {
        return Err(CiIdentityError::InvalidToken(
            "OIDC token exceeds maximum size".to_owned(),
        ));
    }

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CiIdentityError::InvalidToken(
            "token must be a 3-segment compact JWS".to_owned(),
        ));
    };

    let header_bytes = decode_b64url(header_b64)?;
    let header: JoseHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| CiIdentityError::InvalidToken("malformed JOSE header".to_owned()))?;

    if header.crit.is_some() {
        return Err(CiIdentityError::InvalidToken(
            "critical JOSE header parameters are not supported".to_owned(),
        ));
    }
    if header.jku.is_some() || header.jwk.is_some() || header.x5u.is_some() {
        return Err(CiIdentityError::InvalidToken(
            "embedded or remote key references in JOSE header are refused".to_owned(),
        ));
    }
    if !is_allowed_alg(&header.alg) {
        return Err(CiIdentityError::InvalidToken(format!(
            "unsupported or forbidden JWS algorithm `{}`",
            header.alg
        )));
    }

    let sig_bytes = decode_b64url(sig_b64)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    verify_against_jwks(
        &header.alg,
        header.kid.as_deref(),
        jwks,
        signing_input.as_bytes(),
        &sig_bytes,
    )?;

    let payload_bytes = decode_b64url(payload_b64)?;
    let claims: serde_json::Map<String, Value> = serde_json::from_slice(&payload_bytes)
        .map_err(|_| CiIdentityError::InvalidToken("malformed JWT payload".to_owned()))?;

    let issuer = required_str(&claims, "iss")?;
    if issuer != provider.issuer {
        return Err(CiIdentityError::ClaimValidation(
            "token `iss` does not match pinned provider issuer".to_owned(),
        ));
    }

    let audience = extract_audience(&claims)?;
    if !audience.iter().any(|a| a == &provider.audience) {
        return Err(CiIdentityError::ClaimValidation(
            "token `aud` does not include expected audience".to_owned(),
        ));
    }

    let exp = required_num(&claims, "exp")?;
    if now_secs > exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CiIdentityError::ClaimValidation(
            "OIDC workload token is expired".to_owned(),
        ));
    }
    let iat = optional_num(&claims, "iat")?.unwrap_or(now_secs);
    if iat > now_secs.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CiIdentityError::ClaimValidation(
            "OIDC workload token `iat` is in the future".to_owned(),
        ));
    }
    if let Some(nbf) = optional_num(&claims, "nbf")?
        && now_secs.saturating_add(CLOCK_SKEW_SECS) < nbf
    {
        return Err(CiIdentityError::ClaimValidation(
            "OIDC workload token is not yet valid (`nbf`)".to_owned(),
        ));
    }

    let subject = required_str(&claims, "sub")?;
    let repository = required_str(&claims, "repository")?;
    let git_ref = required_str(&claims, "ref")?;
    let workflow =
        optional_str(&claims, "workflow").or_else(|| optional_str(&claims, "job_workflow_ref"));
    let environment = optional_str(&claims, "environment");
    let actor = optional_str(&claims, "actor");
    let run_id = optional_str(&claims, "run_id");
    let commit_sha = optional_str(&claims, "sha");

    Ok(WorkloadClaims {
        issuer,
        subject,
        audience,
        repository,
        git_ref,
        workflow,
        environment,
        actor,
        run_id,
        commit_sha,
        issued_at: iat,
        expires_at: exp,
    })
}

/// Evaluates verified [`WorkloadClaims`] against a provider's [`ClaimMappingRule`]s
/// and returns the matching authorised [`AuthenticatedCiIdentity`].
pub fn match_claim_mapping(
    provider: &OidcProviderConfig,
    rules: &[ClaimMappingRule],
    claims: &WorkloadClaims,
    requested_profile: Option<CertProfile>,
) -> Result<AuthenticatedCiIdentity, CiIdentityError> {
    let candidate_rules: Vec<&ClaimMappingRule> = rules
        .iter()
        .filter(|r| {
            r.provider_id == provider.id && requested_profile.is_none_or(|p| r.cert_profile == p)
        })
        .collect();

    if candidate_rules.is_empty() {
        return Err(CiIdentityError::RepositoryOrRefRejected {
            repository: claims.repository.clone(),
            git_ref: claims.git_ref.clone(),
            reason: "no claim mapping rules configured for provider/profile".to_owned(),
        });
    }

    let mut repo_matched_any = false;
    let mut ref_matched_any = false;
    let mut last_detail = String::new();

    for rule in candidate_rules {
        if !matches_any_pattern(&rule.allowed_repositories, &claims.repository) {
            continue;
        }
        repo_matched_any = true;

        if !matches_any_pattern(&rule.allowed_refs, &claims.git_ref) {
            continue;
        }
        ref_matched_any = true;

        if !rule.allowed_workflows.is_empty() {
            let wf = claims.workflow.as_deref().unwrap_or("");
            if !matches_any_pattern(&rule.allowed_workflows, wf) {
                last_detail = format!("workflow `{wf}` not permitted by rule `{}`", rule.id);
                continue;
            }
        }
        if !rule.allowed_environments.is_empty() {
            let env = claims.environment.as_deref().unwrap_or("");
            if !matches_any_pattern(&rule.allowed_environments, env) {
                last_detail = format!("environment `{env}` not permitted by rule `{}`", rule.id);
                continue;
            }
        }
        if !rule.allowed_actors.is_empty() {
            let actor = claims.actor.as_deref().unwrap_or("");
            if !matches_any_pattern(&rule.allowed_actors, actor) {
                last_detail = format!("actor `{actor}` not permitted by rule `{}`", rule.id);
                continue;
            }
        }
        if rule.require_run_id && claims.run_id.as_deref().is_none_or(|s| s.trim().is_empty()) {
            last_detail = format!("rule `{}` requires a non-empty `run_id` claim", rule.id);
            continue;
        }

        let workflow = claims
            .workflow
            .clone()
            .unwrap_or_else(|| "unspecified".to_owned());
        let builder_id = format!("{}#{}", claims.issuer.trim_end_matches('/'), workflow);

        return Ok(AuthenticatedCiIdentity {
            method: CiAuthMethod::OidcWorkloadIdentity,
            builder_id,
            repository: claims.repository.clone(),
            git_ref: claims.git_ref.clone(),
            workflow,
            environment: claims.environment.clone(),
            actor: claims.actor.clone(),
            run_id: claims.run_id.clone(),
            commit_sha: claims.commit_sha.clone(),
            cert_profile: rule.cert_profile,
            cert_id: rule.cert_id.clone(),
            target_ring: rule.target_ring.clone(),
            lint_warnings: Vec::new(),
        });
    }

    if !repo_matched_any {
        return Err(CiIdentityError::RepositoryOrRefRejected {
            repository: claims.repository.clone(),
            git_ref: claims.git_ref.clone(),
            reason: "repository is not in any allowed_repositories mapping".to_owned(),
        });
    }
    if !ref_matched_any {
        return Err(CiIdentityError::RepositoryOrRefRejected {
            repository: claims.repository.clone(),
            git_ref: claims.git_ref.clone(),
            reason: "branch/ref is not in any allowed_refs mapping".to_owned(),
        });
    }
    Err(CiIdentityError::MappingRejected(last_detail))
}

/// Validates a short-lived fallback API token (`<= 24h`, scope `signing:submit`)
/// for CI systems without OIDC federation, always attaching a lint warning.
pub fn validate_fallback_token(
    spec: &FallbackTokenSpec,
    now_secs: i64,
) -> Result<AuthenticatedCiIdentity, CiIdentityError> {
    if spec.token_id.trim().is_empty() {
        return Err(CiIdentityError::FallbackTokenRejected(
            "token_id must not be empty".to_owned(),
        ));
    }
    if !spec.scopes.iter().any(|s| s == REQUIRED_FALLBACK_SCOPE) {
        return Err(CiIdentityError::FallbackTokenRejected(format!(
            "fallback API token must carry `{REQUIRED_FALLBACK_SCOPE}` scope"
        )));
    }
    if spec.expires_at_secs <= spec.issued_at_secs {
        return Err(CiIdentityError::FallbackTokenRejected(
            "token expiry must be after issued_at".to_owned(),
        ));
    }
    let ttl = spec.expires_at_secs.saturating_sub(spec.issued_at_secs);
    if ttl > MAX_FALLBACK_TOKEN_TTL_SECS {
        return Err(CiIdentityError::FallbackTokenRejected(format!(
            "fallback CI API token TTL ({ttl}s) exceeds maximum 24 hours ({MAX_FALLBACK_TOKEN_TTL_SECS}s)"
        )));
    }
    if now_secs >= spec.expires_at_secs {
        return Err(CiIdentityError::FallbackTokenRejected(
            "fallback CI API token is expired".to_owned(),
        ));
    }
    if spec.issued_at_secs > now_secs.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CiIdentityError::FallbackTokenRejected(
            "fallback CI API token issued_at is in the future".to_owned(),
        ));
    }
    if spec.repository.trim().is_empty() || spec.git_ref.trim().is_empty() {
        return Err(CiIdentityError::FallbackTokenRejected(
            "fallback CI API token must specify repository and git_ref".to_owned(),
        ));
    }
    if spec.cert_id.trim().is_empty() || spec.target_ring.trim().is_empty() {
        return Err(CiIdentityError::FallbackTokenRejected(
            "fallback CI API token must specify cert_id and target_ring".to_owned(),
        ));
    }
    if spec.cert_profile.is_dev_only()
        && !palisade_policy::build_trust::is_dev_ring_name(&spec.target_ring)
    {
        return Err(CiIdentityError::FallbackTokenRejected(
            "ring-dev certificate profile may only target ring-dev".to_owned(),
        ));
    }

    let workflow = spec
        .workflow
        .clone()
        .unwrap_or_else(|| "fallback-api-token".to_owned());

    Ok(AuthenticatedCiIdentity {
        method: CiAuthMethod::FallbackApiToken,
        builder_id: format!("urn:palisade:ci-token:{}", spec.token_id),
        repository: spec.repository.clone(),
        git_ref: spec.git_ref.clone(),
        workflow,
        environment: None,
        actor: spec.actor.clone(),
        run_id: spec.run_id.clone(),
        commit_sha: spec.commit_sha.clone(),
        cert_profile: spec.cert_profile,
        cert_id: spec.cert_id.clone(),
        target_ring: spec.target_ring.clone(),
        lint_warnings: vec![LintWarning {
            code: "ci_fallback_api_token".to_owned(),
            message: "CI pipeline authenticated with a short-lived fallback API token instead of OIDC workload identity; migrate to OIDC federation".to_owned(),
        }],
    })
}

// ============================================================================
// Internal JOSE / pattern helpers
// ============================================================================

fn decode_b64url(input: &str) -> Result<Vec<u8>, CiIdentityError> {
    B64URL
        .decode(input.as_bytes())
        .map_err(|_| CiIdentityError::InvalidToken("invalid base64url segment".to_owned()))
}

fn is_allowed_alg(alg: &str) -> bool {
    matches!(
        alg,
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384"
    )
}

fn verify_against_jwks(
    alg: &str,
    kid: Option<&str>,
    jwks: &Jwks,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), CiIdentityError> {
    let candidates: Vec<&Jwk> = match kid {
        Some(id) => jwks
            .keys
            .iter()
            .filter(|k| k.kid.as_deref() == Some(id))
            .collect(),
        None => jwks.keys.iter().collect(),
    };

    if candidates.is_empty() {
        return Err(CiIdentityError::InvalidToken(
            "no matching signing key found in JWKS".to_owned(),
        ));
    }

    let mut last_err = CiIdentityError::InvalidToken("signature verification failed".to_owned());
    for jwk in candidates {
        match verify_jwk_signature(alg, jwk, msg, sig) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn verify_jwk_signature(
    alg: &str,
    jwk: &Jwk,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), CiIdentityError> {
    if jwk.use_.as_deref().is_some_and(|u| u != "sig") {
        return Err(CiIdentityError::InvalidToken(
            "JWK is not marked for signature use".to_owned(),
        ));
    }
    if let Some(a) = &jwk.alg
        && a != alg
    {
        return Err(CiIdentityError::InvalidToken(
            "token algorithm does not match JWK alg".to_owned(),
        ));
    }
    match (alg, jwk.kty.as_str()) {
        ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", "RSA") => {
            let n =
                decode_b64url(jwk.n.as_deref().ok_or_else(|| {
                    CiIdentityError::InvalidToken("RSA JWK missing n".to_owned())
                })?)?;
            let e =
                decode_b64url(jwk.e.as_deref().ok_or_else(|| {
                    CiIdentityError::InvalidToken("RSA JWK missing e".to_owned())
                })?)?;
            let n: Vec<u8> = n.into_iter().skip_while(|&b| b == 0).collect();
            if n.len().saturating_mul(8) < 2048 {
                return Err(CiIdentityError::InvalidToken(
                    "RSA keys shorter than 2048 bits are refused".to_owned(),
                ));
            }
            let params = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                _ => &signature::RSA_PSS_2048_8192_SHA512,
            };
            signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(params, msg, sig)
                .map_err(|_| CiIdentityError::InvalidToken("RSA JWS signature invalid".to_owned()))
        }
        ("ES256" | "ES384", "EC") => {
            let (crv, ring_alg, coord_len): (
                &str,
                &'static signature::EcdsaVerificationAlgorithm,
                usize,
            ) = if alg == "ES256" {
                ("P-256", &signature::ECDSA_P256_SHA256_FIXED, 32)
            } else {
                ("P-384", &signature::ECDSA_P384_SHA384_FIXED, 48)
            };
            if jwk.crv.as_deref() != Some(crv) {
                return Err(CiIdentityError::InvalidToken(
                    "EC key curve does not match JWS algorithm".to_owned(),
                ));
            }
            let x =
                decode_b64url(jwk.x.as_deref().ok_or_else(|| {
                    CiIdentityError::InvalidToken("EC JWK missing x".to_owned())
                })?)?;
            let y =
                decode_b64url(jwk.y.as_deref().ok_or_else(|| {
                    CiIdentityError::InvalidToken("EC JWK missing y".to_owned())
                })?)?;
            if x.len() != coord_len || y.len() != coord_len {
                return Err(CiIdentityError::InvalidToken(
                    "EC JWK coordinate length mismatch".to_owned(),
                ));
            }
            let mut point = Vec::with_capacity(1 + coord_len * 2);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(ring_alg, &point)
                .verify(msg, sig)
                .map_err(|_| {
                    CiIdentityError::InvalidToken("ECDSA JWS signature invalid".to_owned())
                })
        }
        _ => Err(CiIdentityError::InvalidToken(format!(
            "algorithm `{alg}` does not match key type `{}`",
            jwk.kty
        ))),
    }
}

fn required_str(
    claims: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<String, CiIdentityError> {
    optional_str(claims, key).ok_or_else(|| {
        CiIdentityError::ClaimValidation(format!("missing required string claim `{key}`"))
    })
}

fn optional_str(claims: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn extract_audience(
    claims: &serde_json::Map<String, Value>,
) -> Result<Vec<String>, CiIdentityError> {
    match claims.get("aud") {
        Some(Value::String(s)) if !s.is_empty() => Ok(vec![s.clone()]),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str().ok_or_else(|| {
                    CiIdentityError::ClaimValidation("`aud` array must contain strings".to_owned())
                })?;
                out.push(s.to_owned());
            }
            if out.is_empty() {
                Err(CiIdentityError::ClaimValidation(
                    "`aud` claim must not be empty".to_owned(),
                ))
            } else {
                Ok(out)
            }
        }
        _ => Err(CiIdentityError::ClaimValidation(
            "missing or invalid `aud` claim".to_owned(),
        )),
    }
}

fn required_num(
    claims: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<i64, CiIdentityError> {
    optional_num(claims, key)?.ok_or_else(|| {
        CiIdentityError::ClaimValidation(format!("missing required numeric claim `{key}`"))
    })
}

fn optional_num(
    claims: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<i64>, CiIdentityError> {
    let val = match claims.get(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
            CiIdentityError::ClaimValidation(format!("claim `{key}` must be an integer"))
        })?,
        Some(_) => {
            return Err(CiIdentityError::ClaimValidation(format!(
                "claim `{key}` must be a number"
            )));
        }
    };
    if !(0..=MAX_NUMERIC_DATE).contains(&val) {
        return Err(CiIdentityError::ClaimValidation(format!(
            "claim `{key}` out of timestamp range"
        )));
    }
    Ok(Some(val))
}

pub(crate) fn matches_any_pattern(patterns: &[String], value: &str) -> bool {
    let val_norm = value.trim().to_ascii_lowercase();
    patterns
        .iter()
        .any(|pat| glob_match(&pat.trim().to_ascii_lowercase(), &val_norm))
}

/// Simple iterative `*`-glob matcher (linear/bounded, no recursion or regex).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
