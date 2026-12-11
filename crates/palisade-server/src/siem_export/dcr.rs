//! Cloud SIEM data-collection API output (#199).
//!
//! - An OAuth2 client-credentials token is fetched from `token_url`, cached
//!   and refreshed shortly before it expires (or at once after a 401).
//! - Each event category is routed to a stream; each stream is posted as a
//!   JSON array to `ingestion_endpoint` + `stream_path_template`.
//! - Events can be flattened to a column-friendly shape: nested dot-paths
//!   become `snake_case` column names, and [`table_schema`] generates the
//!   matching table schema document per stream.
//! - 429 and 503 are retried after `Retry-After`; a 413 halves the batch
//!   until each half fits the payload limit.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use palisade_proto::pki::Clock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::destination::{
    DestinationKind, DestinationMetrics, EncodedBatch, ErrorClass, ExportDestination, ExportError,
    ExportEvent, HttpTarget, RetryPolicy, chunk_items, deliver, json_array,
};
use crate::notify::channels::HttpTransport;
use crate::notify::egress::{EgressPolicy, Resolver};
use crate::notify::{SecretRef, SecretResolver};
use crate::secret::Secret;

/// Default payload limit per request, in bytes (1 MiB).
pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;
/// Default largest number of records per request.
pub const DEFAULT_MAX_EVENTS: usize = 500;
/// A cached token is refreshed this many seconds before it expires.
pub const TOKEN_REFRESH_SKEW_SECS: i64 = 60;

/// How the client authenticates to the token endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCredential {
    /// A client secret, by reference, sent in the token request body.
    ClientSecret(SecretRef),
    /// A client certificate presented by the transport's TLS client
    /// configuration (mutual TLS); no secret is sent in the body.
    ClientCertificate,
}

/// OAuth2 client-credentials settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2Settings {
    /// Token endpoint URL.
    pub token_url: String,
    /// Client ID.
    pub client_id: String,
    /// Client credential.
    pub credential: ClientCredential,
    /// Requested scope.
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

struct CachedToken {
    token: Secret<String>,
    expires_at_secs: i64,
}

/// An OAuth2 client-credentials client with a token cache.
pub struct OAuth2Client {
    settings: OAuth2Settings,
    transport: Arc<dyn HttpTransport>,
    resolver: Arc<dyn Resolver>,
    egress: EgressPolicy,
    secrets: Arc<dyn SecretResolver>,
    clock: Arc<dyn Clock + Send + Sync>,
    cache: Mutex<Option<CachedToken>>,
}

impl std::fmt::Debug for OAuth2Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2Client")
            .field("client_id", &self.settings.client_id)
            .finish_non_exhaustive()
    }
}

impl OAuth2Client {
    /// A client for `settings`.
    #[must_use]
    pub fn new(
        settings: OAuth2Settings,
        transport: Arc<dyn HttpTransport>,
        resolver: Arc<dyn Resolver>,
        egress: EgressPolicy,
        secrets: Arc<dyn SecretResolver>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            settings,
            transport,
            resolver,
            egress,
            secrets,
            clock,
            cache: Mutex::new(None),
        }
    }

    fn now_secs(&self) -> i64 {
        self.clock.now().unix_micros().div_euclid(1_000_000)
    }

    /// Drops the cached token, so the next call fetches a new one.
    pub fn invalidate(&self) {
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// A valid access token, from the cache or the token endpoint.
    ///
    /// # Errors
    ///
    /// Secret, egress and token endpoint errors. None includes the token.
    pub async fn token(&self) -> Result<Secret<String>, ExportError> {
        let now = self.now_secs();
        {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(c) = guard.as_ref()
                && c.expires_at_secs - TOKEN_REFRESH_SKEW_SECS > now
            {
                return Ok(Secret::new(c.token.expose().clone()));
            }
        }
        let fetched = self.fetch().await?;
        let token = Secret::new(fetched.token.expose().clone());
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) = Some(fetched);
        Ok(token)
    }

    async fn fetch(&self) -> Result<CachedToken, ExportError> {
        let target = HttpTarget::resolve(
            &self.settings.token_url,
            &self.egress,
            self.resolver.as_ref(),
        )
        .await?;
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "client_credentials");
        form.append_pair("client_id", &self.settings.client_id);
        if let ClientCredential::ClientSecret(sref) = &self.settings.credential {
            let secret = self.secrets.resolve(sref)?;
            form.append_pair("client_secret", secret.expose());
        }
        if let Some(scope) = &self.settings.scope {
            form.append_pair("scope", scope);
        }
        let body = Secret::new(form.finish().into_bytes());
        let resp = self
            .transport
            .send(target.request(
                "application/x-www-form-urlencoded",
                vec![("Accept".into(), "application/json".into())],
                body.expose().clone(),
            ))
            .await?;
        if !(200..300).contains(&resp.status) {
            let class = match resp.status {
                429 | 500..=599 => ErrorClass::Retryable {
                    retry_after_secs: resp.retry_after_secs,
                },
                _ => ErrorClass::Permanent,
            };
            return Err(ExportError {
                message: format!("token endpoint answered {}", resp.status),
                class,
                status: Some(resp.status),
            });
        }
        let parsed: TokenResponse = serde_json::from_slice(&resp.body)
            .map_err(|_| ExportError::permanent("token endpoint returned no access token"))?;
        Ok(CachedToken {
            token: Secret::new(parsed.access_token),
            expires_at_secs: self.now_secs() + parsed.expires_in.unwrap_or(3600).max(0),
        })
    }
}

/// Encoded records bound for one stream.
type StreamChunk = (String, Vec<Vec<u8>>);

/// A cloud SIEM data-collection API destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcrConfig {
    /// Destination name.
    pub name: String,
    /// OAuth2 client-credentials settings.
    pub oauth2: OAuth2Settings,
    /// Base URL of the ingestion endpoint.
    pub ingestion_endpoint: String,
    /// The collection rule or stream-set identifier.
    pub rule_or_stream_id: String,
    /// Default stream for categories without a route.
    pub stream_name: String,
    /// Per-category stream routing.
    #[serde(default)]
    pub stream_by_category: BTreeMap<String, String>,
    /// Path appended to the endpoint; `{rule}` and `{stream}` are replaced.
    #[serde(default = "default_path_template")]
    pub stream_path_template: String,
    /// Flatten events to `snake_case` columns.
    #[serde(default)]
    pub flatten: bool,
    /// Largest number of records per request.
    #[serde(default = "default_max_events")]
    pub batch_max_events: usize,
    /// Payload limit per request, in bytes.
    #[serde(default = "default_max_bytes")]
    pub batch_max_bytes: usize,
}

fn default_path_template() -> String {
    "/rules/{rule}/streams/{stream}".into()
}
const fn default_max_events() -> usize {
    DEFAULT_MAX_EVENTS
}
const fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

impl DcrConfig {
    /// The stream for `category`.
    #[must_use]
    pub fn stream_for(&self, category: &str) -> &str {
        self.stream_by_category
            .get(category)
            .map_or(self.stream_name.as_str(), String::as_str)
    }

    /// The request path for `stream`.
    #[must_use]
    pub fn path_for(&self, stream: &str) -> String {
        self.stream_path_template
            .replace("{rule}", &url_segment(&self.rule_or_stream_id))
            .replace("{stream}", &url_segment(stream))
    }
}

fn url_segment(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Converts a field name to `snake_case` (`processImage` and
/// `Process-Image` become `process_image`).
#[must_use]
pub fn snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in name.chars() {
        if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_lower_or_digit = true;
        } else {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            prev_lower_or_digit = false;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Flattens nested objects: `{"process": {"imagePath": "x"}}` becomes
/// `{"process_image_path": "x"}`. Arrays stay as dynamic values.
#[must_use]
pub fn flatten(value: &Value) -> Map<String, Value> {
    fn walk(prefix: &str, value: &Value, out: &mut Map<String, Value>) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    let key = snake_case(k);
                    let next = if prefix.is_empty() {
                        key
                    } else {
                        format!("{prefix}_{key}")
                    };
                    walk(&next, v, out);
                }
            }
            other => {
                let key = if prefix.is_empty() { "value" } else { prefix };
                out.insert(key.to_owned(), other.clone());
            }
        }
    }
    let mut out = Map::new();
    walk("", value, &mut out);
    out
}

/// The record posted for one event.
#[must_use]
pub fn record(cfg: &DcrConfig, ev: &ExportEvent) -> Value {
    let time = jiff::Timestamp::from_millisecond(ev.time_ms)
        .map(|t| t.to_string())
        .unwrap_or_default();
    if cfg.flatten {
        let mut row = flatten(&ev.body);
        row.insert("time_generated".into(), Value::String(time));
        row.insert("tenant_id".into(), Value::String(ev.tenant_id.clone()));
        row.insert("category".into(), Value::String(ev.category.clone()));
        row.insert("ingest_seq".into(), json!(ev.seq));
        if let Some(h) = &ev.host {
            row.entry("host")
                .or_insert_with(|| Value::String(h.clone()));
        }
        Value::Object(row)
    } else {
        json!({
            "time_generated": time,
            "tenant_id": ev.tenant_id,
            "category": ev.category,
            "ingest_seq": ev.seq,
            "host": ev.host,
            "event": ev.body,
        })
    }
}

/// The column type of `value` in the generated table schema.
#[must_use]
pub fn column_type(name: &str, value: &Value) -> &'static str {
    match value {
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "long",
        Value::Number(_) => "real",
        Value::String(_) if name == "time_generated" || name.ends_with("_at") => "datetime",
        Value::String(_) => "string",
        Value::Null | Value::Array(_) | Value::Object(_) => "dynamic",
    }
}

/// Generates the table schema document per stream from sample `events`:
/// `{"streams": {"<stream>": {"columns": [{"name", "type"}]}}}`. A column
/// seen with two types becomes `dynamic`.
#[must_use]
pub fn table_schema(cfg: &DcrConfig, events: &[ExportEvent]) -> Value {
    let mut streams: BTreeMap<String, BTreeMap<String, &'static str>> = BTreeMap::new();
    for ev in events {
        let cols = streams
            .entry(cfg.stream_for(&ev.category).to_owned())
            .or_default();
        if let Value::Object(row) = record(cfg, ev) {
            for (name, v) in &row {
                if v.is_null() {
                    cols.entry(name.clone()).or_insert("dynamic");
                    continue;
                }
                let ty = column_type(name, v);
                cols.entry(name.clone())
                    .and_modify(|t| {
                        if *t != ty {
                            *t = "dynamic";
                        }
                    })
                    .or_insert(ty);
            }
        }
    }
    let streams: Map<String, Value> = streams
        .into_iter()
        .map(|(s, cols)| {
            let columns: Vec<Value> = cols
                .into_iter()
                .map(|(name, ty)| json!({ "name": name, "type": ty }))
                .collect();
            (s, json!({ "columns": columns }))
        })
        .collect();
    json!({ "streams": streams })
}

/// Sends events to a cloud SIEM data-collection API.
pub struct DcrSink {
    /// The configuration.
    pub config: DcrConfig,
    /// Token client.
    pub oauth: OAuth2Client,
    /// HTTP transport.
    pub transport: Arc<dyn HttpTransport>,
    /// Resolver for egress checks.
    pub resolver: Arc<dyn Resolver>,
    /// Egress policy.
    pub egress: EgressPolicy,
    /// Retry schedule.
    pub retry: RetryPolicy,
    /// Delivery counters.
    pub metrics: Arc<DestinationMetrics>,
}

impl std::fmt::Debug for DcrSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DcrSink")
            .field("name", &self.config.name)
            .finish_non_exhaustive()
    }
}

impl ExportDestination for DcrSink {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> DestinationKind {
        DestinationKind::DataCollectionApi
    }

    fn encode_batch(&self, events: &[ExportEvent]) -> Result<Vec<EncodedBatch>, ExportError> {
        Ok(self
            .stream_chunks(events)?
            .into_iter()
            .map(|(stream, chunk)| EncodedBatch {
                route: stream,
                content_type: "application/json".into(),
                headers: Vec::new(),
                body: json_array(&chunk),
                event_count: chunk.len(),
            })
            .collect())
    }
}

impl DcrSink {
    /// A sink with the default retry schedule.
    #[must_use]
    pub fn new(
        config: DcrConfig,
        transport: Arc<dyn HttpTransport>,
        resolver: Arc<dyn Resolver>,
        egress: EgressPolicy,
        secrets: Arc<dyn SecretResolver>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let oauth = OAuth2Client::new(
            config.oauth2.clone(),
            transport.clone(),
            resolver.clone(),
            egress.clone(),
            secrets,
            clock,
        );
        Self {
            config,
            oauth,
            transport,
            resolver,
            egress,
            retry: RetryPolicy::default(),
            metrics: Arc::new(DestinationMetrics::default()),
        }
    }

    /// Encodes `events` and groups them by stream into chunks within the
    /// batch limits.
    fn stream_chunks(&self, events: &[ExportEvent]) -> Result<Vec<StreamChunk>, ExportError> {
        let mut by_stream: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
        for ev in events {
            let item = serde_json::to_vec(&record(&self.config, ev))
                .map_err(|e| ExportError::permanent(format!("cannot encode event: {e}")))?;
            by_stream
                .entry(self.config.stream_for(&ev.category).to_owned())
                .or_default()
                .push(item);
        }
        let mut out = Vec::new();
        for (stream, items) in by_stream {
            for chunk in chunk_items(
                items,
                self.config.batch_max_events,
                self.config.batch_max_bytes,
                1,
                2,
            ) {
                out.push((stream.clone(), chunk));
            }
        }
        Ok(out)
    }

    /// Sends `events`, routed by stream. Returns how many were delivered.
    ///
    /// # Errors
    ///
    /// The first batch that failed permanently or exhausted its retries.
    pub async fn send(&self, events: &[ExportEvent]) -> Result<usize, ExportError> {
        let base = HttpTarget::resolve(
            &self.config.ingestion_endpoint,
            &self.egress,
            self.resolver.as_ref(),
        )
        .await?;
        let base_path = base.url.path_and_query.trim_end_matches('/').to_owned();
        self.metrics.set_backlog(events.len());
        let mut sent = 0;
        // A stack, so order is kept; a 413 pushes the two halves back.
        let mut queue = self.stream_chunks(events)?;
        queue.reverse();
        while let Some((stream, items)) = queue.pop() {
            let target = base.with_path(format!("{base_path}{}", self.config.path_for(&stream)));
            match self.post_items(&target, &items).await {
                Ok(()) => {
                    sent += items.len();
                    self.metrics.add_sent(items.len());
                    self.metrics.set_backlog(events.len() - sent);
                }
                Err(e) if e.class == ErrorClass::SplitAndRetry && items.len() > 1 => {
                    let mut left = items;
                    let right = left.split_off(left.len() / 2);
                    queue.push((stream.clone(), right));
                    queue.push((stream, left));
                }
                Err(e) => {
                    self.metrics.record_failed(events.len() - sent);
                    return Err(e);
                }
            }
        }
        Ok(sent)
    }

    async fn post_items(&self, target: &HttpTarget, items: &[Vec<u8>]) -> Result<(), ExportError> {
        let body = json_array(items);
        // A 401 drops the cached token and tries once more with a new one.
        let mut refreshed = false;
        loop {
            let token = self.oauth.token().await?;
            let headers = vec![(
                "Authorization".to_owned(),
                format!("Bearer {}", token.expose()),
            )];
            drop(token);
            match deliver(
                self.transport.as_ref(),
                self,
                target.request("application/json", headers, body.clone()),
                &self.metrics,
                &self.retry,
            )
            .await
            {
                Ok(_) => return Ok(()),
                Err(e) if e.status == Some(401) && !refreshed => {
                    refreshed = true;
                    self.oauth.invalidate();
                }
                Err(e) => return Err(e),
            }
        }
    }
}
