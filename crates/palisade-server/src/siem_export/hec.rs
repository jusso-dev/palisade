//! HTTP event collector output (#199).
//!
//! Each event is wrapped in the collector envelope
//! `{"time": <epoch.ms>, "host", "source", "sourcetype", "index", "event"}`
//! and batches are sent as concatenated JSON objects, optionally gzip
//! compressed. With `ack_mode = indexer_ack` every request carries a
//! channel GUID header and the returned acknowledgement IDs are polled
//! until the collector confirms they were indexed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::destination::{
    DestinationKind, DestinationMetrics, EncodedBatch, ExportDestination, ExportError, ExportEvent,
    HttpTarget, RetryPolicy, chunk_items, deliver, gzip, join,
};
use crate::notify::channels::HttpTransport;
use crate::notify::egress::{EgressPolicy, Resolver};
use crate::notify::{SecretRef, SecretResolver};

/// Default largest number of events per request.
pub const DEFAULT_BATCH_MAX_EVENTS: usize = 500;
/// Default largest uncompressed request body, in bytes (1 MiB).
pub const DEFAULT_BATCH_MAX_BYTES: usize = 1024 * 1024;
/// Default flush interval, in seconds.
pub const DEFAULT_FLUSH_INTERVAL_SECS: u64 = 5;

/// Whether the collector confirms indexing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckMode {
    /// Fire and forget: a 2xx response is success.
    #[default]
    None,
    /// Poll the acknowledgement endpoint until every ID is confirmed.
    IndexerAck,
}

/// Where the envelope `host` comes from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostField {
    /// The event's reporting host.
    #[default]
    EventHost,
    /// A dot-path into the canonical event.
    Path(String),
    /// A fixed value.
    Fixed(String),
}

/// An HTTP event collector destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HecConfig {
    /// Destination name.
    pub name: String,
    /// Collector event endpoint URL, for example
    /// `https://collector.example.com:8088/services/collector/event`.
    pub url: String,
    /// The collector token, by reference.
    pub token: SecretRef,
    /// The scheme word placed before the token in `Authorization`.
    #[serde(default = "default_auth_scheme")]
    pub auth_scheme: String,
    /// Envelope `index`.
    #[serde(default)]
    pub index: Option<String>,
    /// Envelope `source`.
    #[serde(default)]
    pub source: Option<String>,
    /// Default envelope `sourcetype`.
    #[serde(default)]
    pub sourcetype: Option<String>,
    /// Per-category `sourcetype` overrides.
    #[serde(default)]
    pub sourcetype_by_category: BTreeMap<String, String>,
    /// Where the envelope `host` comes from.
    #[serde(default)]
    pub host_field: HostField,
    /// Largest number of events per request.
    #[serde(default = "default_max_events")]
    pub batch_max_events: usize,
    /// Largest uncompressed request body, in bytes.
    #[serde(default = "default_max_bytes")]
    pub batch_max_bytes: usize,
    /// Flush interval, in seconds.
    #[serde(default = "default_flush")]
    pub flush_interval_secs: u64,
    /// Gzip the request body.
    #[serde(default)]
    pub gzip: bool,
    /// Indexer acknowledgement mode.
    #[serde(default)]
    pub ack_mode: AckMode,
    /// Channel GUID sent with every request when acknowledgement is on.
    #[serde(default)]
    pub ack_channel: Option<String>,
    /// The request header carrying the channel GUID.
    #[serde(default = "default_channel_header")]
    pub ack_channel_header: String,
    /// The acknowledgement endpoint path.
    #[serde(default = "default_ack_path")]
    pub ack_path: String,
}

fn default_auth_scheme() -> String {
    "Bearer".into()
}
const fn default_max_events() -> usize {
    DEFAULT_BATCH_MAX_EVENTS
}
const fn default_max_bytes() -> usize {
    DEFAULT_BATCH_MAX_BYTES
}
const fn default_flush() -> u64 {
    DEFAULT_FLUSH_INTERVAL_SECS
}
fn default_channel_header() -> String {
    "X-Request-Channel".into()
}
fn default_ack_path() -> String {
    "/services/collector/ack".into()
}

impl HecConfig {
    /// A configuration with the defaults from the issue.
    #[must_use]
    pub fn new(name: &str, url: &str, token: SecretRef) -> Self {
        Self {
            name: name.to_owned(),
            url: url.to_owned(),
            token,
            auth_scheme: default_auth_scheme(),
            index: None,
            source: None,
            sourcetype: None,
            sourcetype_by_category: BTreeMap::new(),
            host_field: HostField::default(),
            batch_max_events: DEFAULT_BATCH_MAX_EVENTS,
            batch_max_bytes: DEFAULT_BATCH_MAX_BYTES,
            flush_interval_secs: DEFAULT_FLUSH_INTERVAL_SECS,
            gzip: false,
            ack_mode: AckMode::None,
            ack_channel: None,
            ack_channel_header: default_channel_header(),
            ack_path: default_ack_path(),
        }
    }

    /// The `sourcetype` for `category`.
    #[must_use]
    pub fn sourcetype_for(&self, category: &str) -> Option<&str> {
        self.sourcetype_by_category
            .get(category)
            .map(String::as_str)
            .or(self.sourcetype.as_deref())
    }
}

/// Formats milliseconds as the collector's `<seconds>.<millis>` time.
#[must_use]
pub fn epoch_ms_time(time_ms: i64) -> Value {
    let secs = time_ms.div_euclid(1000);
    let ms = time_ms.rem_euclid(1000);
    // Emit a JSON number with exactly three decimals.
    serde_json::from_str(&format!("{secs}.{ms:03}")).unwrap_or(Value::Null)
}

/// Looks up a dot-path in `value`.
#[must_use]
pub fn lookup_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(value, |v, seg| v.as_object().and_then(|o| o.get(seg)))
}

/// Builds the collector envelope for one event.
#[must_use]
pub fn envelope(cfg: &HecConfig, ev: &ExportEvent) -> Value {
    let mut env = Map::new();
    env.insert("time".into(), epoch_ms_time(ev.time_ms));
    let host = match &cfg.host_field {
        HostField::EventHost => ev.host.clone(),
        HostField::Path(p) => lookup_path(&ev.body, p).map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }),
        HostField::Fixed(h) => Some(h.clone()),
    };
    if let Some(h) = host {
        env.insert("host".into(), Value::String(h));
    }
    if let Some(s) = &cfg.source {
        env.insert("source".into(), Value::String(s.clone()));
    }
    if let Some(st) = cfg.sourcetype_for(&ev.category) {
        env.insert("sourcetype".into(), Value::String(st.to_owned()));
    }
    if let Some(i) = &cfg.index {
        env.insert("index".into(), Value::String(i.clone()));
    }
    env.insert("event".into(), ev.body.clone());
    Value::Object(env)
}

/// The collector's response to an event POST.
#[derive(Clone, Debug, Default, Deserialize)]
struct HecResponse {
    #[serde(rename = "ackId")]
    ack_id: Option<u64>,
}

/// The collector's response to an acknowledgement poll.
#[derive(Clone, Debug, Default, Deserialize)]
struct AckResponse {
    #[serde(default)]
    acks: BTreeMap<String, bool>,
}

/// Sends events to an HTTP event collector.
pub struct HecSink {
    /// The configuration.
    pub config: HecConfig,
    /// HTTP transport.
    pub transport: Arc<dyn HttpTransport>,
    /// Resolver for egress checks.
    pub resolver: Arc<dyn Resolver>,
    /// Egress policy.
    pub egress: EgressPolicy,
    /// Secret store.
    pub secrets: Arc<dyn SecretResolver>,
    /// Retry schedule.
    pub retry: RetryPolicy,
    /// Delivery counters.
    pub metrics: Arc<DestinationMetrics>,
    /// Acknowledgement polling: attempts and delay between them.
    pub ack_poll: (u32, Duration),
}

impl std::fmt::Debug for HecSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HecSink")
            .field("name", &self.config.name)
            .finish_non_exhaustive()
    }
}

impl ExportDestination for HecSink {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> DestinationKind {
        DestinationKind::HttpEventCollector
    }

    fn encode_batch(&self, events: &[ExportEvent]) -> Result<Vec<EncodedBatch>, ExportError> {
        let items = events
            .iter()
            .map(|e| serde_json::to_vec(&envelope(&self.config, e)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ExportError::permanent(format!("cannot encode event: {e}")))?;
        let chunks = chunk_items(
            items,
            self.config.batch_max_events,
            self.config.batch_max_bytes,
            1,
            0,
        );
        Ok(chunks
            .into_iter()
            .map(|chunk| {
                let raw = join(&chunk, b"\n");
                let mut headers = Vec::new();
                let body = if self.config.gzip {
                    headers.push(("Content-Encoding".to_owned(), "gzip".to_owned()));
                    gzip(&raw)
                } else {
                    raw
                };
                if self.config.ack_mode == AckMode::IndexerAck
                    && let Some(ch) = &self.config.ack_channel
                {
                    headers.push((self.config.ack_channel_header.clone(), ch.clone()));
                }
                EncodedBatch {
                    route: "event".into(),
                    content_type: "application/json".into(),
                    headers,
                    body,
                    event_count: chunk.len(),
                }
            })
            .collect())
    }
}

impl HecSink {
    /// A sink with the default retry schedule.
    #[must_use]
    pub fn new(
        config: HecConfig,
        transport: Arc<dyn HttpTransport>,
        resolver: Arc<dyn Resolver>,
        egress: EgressPolicy,
        secrets: Arc<dyn SecretResolver>,
    ) -> Self {
        Self {
            config,
            transport,
            resolver,
            egress,
            secrets,
            retry: RetryPolicy::default(),
            metrics: Arc::new(DestinationMetrics::default()),
            ack_poll: (10, Duration::from_secs(1)),
        }
    }

    /// Sends `events`, returning how many were delivered.
    ///
    /// # Errors
    ///
    /// The first batch that failed permanently or exhausted its retries.
    /// Earlier batches stay delivered; the caller re-queues the rest.
    pub async fn send(&self, events: &[ExportEvent]) -> Result<usize, ExportError> {
        if self.config.ack_mode == AckMode::IndexerAck && self.config.ack_channel.is_none() {
            return Err(ExportError::permanent(
                "indexer acknowledgement needs a channel GUID",
            ));
        }
        let target =
            HttpTarget::resolve(&self.config.url, &self.egress, self.resolver.as_ref()).await?;
        let batches = self.encode_batch(events)?;
        self.metrics.set_backlog(events.len());
        let mut sent = 0;
        for batch in batches {
            let token = self.secrets.resolve(&self.config.token)?;
            let mut headers = batch.headers.clone();
            headers.push((
                "Authorization".into(),
                format!("{} {}", self.config.auth_scheme, token.expose()),
            ));
            drop(token);
            let resp = match deliver(
                self.transport.as_ref(),
                self,
                target.request(&batch.content_type, headers.clone(), batch.body.clone()),
                &self.metrics,
                &self.retry,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.metrics.record_failed(events.len() - sent);
                    return Err(e);
                }
            };
            if self.config.ack_mode == AckMode::IndexerAck {
                let acked = match serde_json::from_slice::<HecResponse>(&resp.body)
                    .ok()
                    .and_then(|r| r.ack_id)
                {
                    Some(id) => self.wait_for_ack(&target, &headers, id).await,
                    None => Err(ExportError::retryable(
                        "collector returned no acknowledgement ID",
                        None,
                    )),
                };
                if let Err(e) = acked {
                    self.metrics.record_failed(events.len() - sent);
                    return Err(e);
                }
            }
            self.metrics.add_sent(batch.event_count);
            sent += batch.event_count;
            self.metrics.set_backlog(events.len() - sent);
        }
        Ok(sent)
    }

    /// Polls the acknowledgement endpoint until `ack_id` is confirmed.
    async fn wait_for_ack(
        &self,
        target: &HttpTarget,
        headers: &[(String, String)],
        ack_id: u64,
    ) -> Result<(), ExportError> {
        let ack_target = target.with_path(self.config.ack_path.clone());
        let body = serde_json::to_vec(&json!({ "acks": [ack_id] }))
            .map_err(|e| ExportError::permanent(e.to_string()))?;
        let headers: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("Content-Encoding"))
            .cloned()
            .collect();
        let (attempts, delay) = self.ack_poll;
        for i in 0..attempts.max(1) {
            if i > 0 {
                tokio::time::sleep(delay).await;
            }
            let resp = deliver(
                self.transport.as_ref(),
                self,
                ack_target.request("application/json", headers.clone(), body.clone()),
                &self.metrics,
                &self.retry,
            )
            .await?;
            let parsed: AckResponse = serde_json::from_slice(&resp.body).unwrap_or_default();
            if parsed.acks.get(&ack_id.to_string()).copied() == Some(true) {
                return Ok(());
            }
        }
        Err(ExportError::retryable(
            format!("acknowledgement {ack_id} was not confirmed"),
            None,
        ))
    }
}
