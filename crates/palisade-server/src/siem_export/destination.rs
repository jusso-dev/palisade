//! The shared push-destination contract (#199): batch encoding, error
//! classification, retrying delivery, per-destination metrics, batching
//! limits and gzip framing.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::notify::NotifyError;
use crate::notify::channels::{HttpRequest, HttpResponse, HttpTransport};
use crate::notify::egress::{CheckedTarget, EgressPolicy, ParsedUrl, Resolver};

/// One event handed to a push destination.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ExportEvent {
    /// Owning tenant.
    pub tenant_id: String,
    /// Server ingest sequence within the tenant.
    pub seq: u64,
    /// Event time, milliseconds since the Unix epoch.
    pub time_ms: i64,
    /// Event category (`execution`, `admin_audit`, `policy_change`, ...).
    pub category: String,
    /// The reporting host, when known.
    pub host: Option<String>,
    /// The canonical JSON event.
    pub body: Value,
}

/// The kind of a push destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationKind {
    /// Token-authenticated HTTP event collector.
    HttpEventCollector,
    /// Cloud SIEM data-collection API (OAuth2 client credentials).
    DataCollectionApi,
    /// Generic HTTPS JSON or NDJSON POST.
    Https,
    /// Object storage batches.
    ObjectStorage,
}

/// How a failed delivery should be treated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    /// A later attempt may succeed, optionally after a server-requested delay.
    Retryable {
        /// The server's `Retry-After`, in seconds.
        retry_after_secs: Option<u64>,
    },
    /// The payload was too large; split the batch and retry the halves.
    SplitAndRetry,
    /// Retrying will not help (bad credentials, rejected payload).
    Permanent,
}

/// The raw outcome of a failed attempt, before classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The destination answered with a non-2xx status.
    Status {
        /// HTTP status.
        status: u16,
        /// The `Retry-After` header, in seconds.
        retry_after_secs: Option<u64>,
    },
    /// The request never completed.
    Transport(NotifyError),
}

/// A classified delivery error. The message never contains a secret or URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportError {
    /// What went wrong.
    pub message: String,
    /// How to treat it.
    pub class: ErrorClass,
    /// The HTTP status of the last attempt, when there was a response.
    pub status: Option<u16>,
}

impl ExportError {
    /// A permanent error.
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            class: ErrorClass::Permanent,
            status: None,
        }
    }

    /// A retryable error.
    pub fn retryable(message: impl Into<String>, retry_after_secs: Option<u64>) -> Self {
        Self {
            message: message.into(),
            class: ErrorClass::Retryable { retry_after_secs },
            status: None,
        }
    }

    /// Whether a later attempt may succeed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self.class, ErrorClass::Retryable { .. })
    }
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExportError {}

impl From<NotifyError> for ExportError {
    fn from(e: NotifyError) -> Self {
        let class = classify_status_or_transport(&Failure::Transport(e.clone()));
        Self {
            message: e.to_string(),
            class,
            status: None,
        }
    }
}

/// One encoded request body ready to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBatch {
    /// Routing key within the destination (stream name, sourcetype, object key).
    pub route: String,
    /// `Content-Type`.
    pub content_type: String,
    /// Non-secret extra headers (`Content-Encoding`, channel, ...).
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// How many events the body holds.
    pub event_count: usize,
}

/// The shared contract every push destination implements.
pub trait ExportDestination: Send + Sync {
    /// The configured destination name.
    fn name(&self) -> &str;

    /// The destination kind.
    fn kind(&self) -> DestinationKind;

    /// Encodes `events` into one or more request bodies, honouring the
    /// destination's batch limits.
    ///
    /// # Errors
    ///
    /// A permanent [`ExportError`] when an event cannot be encoded.
    fn encode_batch(&self, events: &[ExportEvent]) -> Result<Vec<EncodedBatch>, ExportError>;

    /// Classifies a failed attempt as retryable, split-and-retry or permanent.
    fn classify_error(&self, failure: &Failure) -> ErrorClass {
        classify_status_or_transport(failure)
    }
}

/// The default classification: 408, 425, 429 and 5xx are retryable (with
/// `Retry-After`), 413 splits the batch, transport failures are retryable
/// unless they are configuration, secret or egress refusals.
#[must_use]
pub fn classify_status_or_transport(failure: &Failure) -> ErrorClass {
    match failure {
        Failure::Status {
            status,
            retry_after_secs,
        } => match status {
            408 | 425 | 429 | 500..=599 => ErrorClass::Retryable {
                retry_after_secs: *retry_after_secs,
            },
            413 => ErrorClass::SplitAndRetry,
            _ => ErrorClass::Permanent,
        },
        Failure::Transport(NotifyError::Delivery {
            retryable: true,
            retry_after_secs,
            ..
        }) => ErrorClass::Retryable {
            retry_after_secs: *retry_after_secs,
        },
        Failure::Transport(_) => ErrorClass::Permanent,
    }
}

/// Per-destination delivery counters.
#[derive(Debug, Default)]
pub struct DestinationMetrics {
    sent: AtomicU64,
    failed: AtomicU64,
    retried: AtomicU64,
    requests: AtomicU64,
    last_latency_ms: AtomicU64,
    total_latency_ms: AtomicU64,
    backlog: AtomicU64,
}

/// A point-in-time copy of [`DestinationMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    /// Events delivered.
    pub sent: u64,
    /// Events that failed permanently or exhausted their retries.
    pub failed: u64,
    /// Attempts that were retried.
    pub retried: u64,
    /// Latency of the most recent request, in milliseconds.
    pub latency_ms: u64,
    /// Mean request latency, in milliseconds.
    pub latency_ms_avg: u64,
    /// Events waiting to be sent.
    pub backlog: u64,
}

impl DestinationMetrics {
    /// Records `events` delivered. Request latency is recorded by
    /// [`deliver`] separately.
    pub fn add_sent(&self, events: usize) {
        self.sent.fetch_add(to_u64(events), Ordering::Relaxed);
    }

    /// Records one request's latency.
    pub fn record_latency(&self, latency_ms: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.last_latency_ms.store(latency_ms, Ordering::Relaxed);
        self.total_latency_ms
            .fetch_add(latency_ms, Ordering::Relaxed);
    }

    /// Records `events` that were not delivered.
    pub fn record_failed(&self, events: usize) {
        self.failed.fetch_add(to_u64(events), Ordering::Relaxed);
    }

    /// Records one retried attempt.
    pub fn record_retry(&self) {
        self.retried.fetch_add(1, Ordering::Relaxed);
    }

    /// Sets the number of events waiting to be sent.
    pub fn set_backlog(&self, backlog: usize) {
        self.backlog.store(to_u64(backlog), Ordering::Relaxed);
    }

    /// A snapshot of the counters.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let requests = self.requests.load(Ordering::Relaxed);
        let total = self.total_latency_ms.load(Ordering::Relaxed);
        MetricsSnapshot {
            sent: self.sent.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            retried: self.retried.load(Ordering::Relaxed),
            latency_ms: self.last_latency_ms.load(Ordering::Relaxed),
            latency_ms_avg: total.checked_div(requests).unwrap_or(0),
            backlog: self.backlog.load(Ordering::Relaxed),
        }
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Retry schedule for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts, including the first.
    pub max_attempts: u32,
    /// Delay before the first retry.
    pub base_delay: Duration,
    /// Upper bound for any delay, including a server's `Retry-After`.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(300),
        }
    }
}

impl RetryPolicy {
    /// The delay before retry number `attempt` (1-based).
    #[must_use]
    pub fn delay(&self, attempt: u32, retry_after_secs: Option<u64>) -> Duration {
        let delay = retry_after_secs.map_or_else(
            || {
                let shift = attempt.saturating_sub(1).min(20);
                self.base_delay.saturating_mul(1_u32 << shift)
            },
            Duration::from_secs,
        );
        delay.min(self.max_delay)
    }
}

/// A destination URL that passed the egress check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpTarget {
    /// The parsed URL.
    pub url: ParsedUrl,
    /// The checked addresses.
    pub target: CheckedTarget,
}

impl HttpTarget {
    /// Parses `raw` and checks it against `egress`.
    ///
    /// # Errors
    ///
    /// The egress refusal, which never echoes the URL.
    pub async fn resolve(
        raw: &str,
        egress: &EgressPolicy,
        resolver: &dyn Resolver,
    ) -> Result<Self, ExportError> {
        let (url, target) = egress.check_url(raw, resolver).await?;
        Ok(Self { url, target })
    }

    /// The same host with a different path and query.
    #[must_use]
    pub fn with_path(&self, path_and_query: impl Into<String>) -> Self {
        let mut url = self.url.clone();
        url.path_and_query = path_and_query.into();
        Self {
            url,
            target: self.target.clone(),
        }
    }

    /// A request for this target.
    #[must_use]
    pub fn request(
        &self,
        content_type: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> HttpRequest {
        HttpRequest {
            method: hyper::Method::POST,
            url: self.url.clone(),
            target: self.target.clone(),
            headers,
            content_type: content_type.to_owned(),
            body,
        }
    }
}

/// Sends `req`, retrying retryable failures under `policy`. Split-and-retry
/// and permanent failures are returned at once.
///
/// # Errors
///
/// The classified error of the last attempt.
pub async fn deliver(
    transport: &dyn HttpTransport,
    dest: &dyn ExportDestination,
    req: HttpRequest,
    metrics: &DestinationMetrics,
    policy: &RetryPolicy,
) -> Result<HttpResponse, ExportError> {
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        let started = tokio::time::Instant::now();
        let result = transport.send(req.clone()).await;
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let failure = match result {
            Ok(resp) if (200..300).contains(&resp.status) => {
                metrics.record_latency(elapsed);
                return Ok(resp);
            }
            Ok(resp) => {
                metrics.record_latency(elapsed);
                Failure::Status {
                    status: resp.status,
                    retry_after_secs: resp.retry_after_secs,
                }
            }
            Err(e) => Failure::Transport(e),
        };
        let class = dest.classify_error(&failure);
        let (message, status) = match &failure {
            Failure::Status { status, .. } => (
                format!("destination `{}` answered {status}", dest.name()),
                Some(*status),
            ),
            Failure::Transport(e) => (format!("destination `{}`: {e}", dest.name()), None),
        };
        match class {
            ErrorClass::Retryable { retry_after_secs } if attempt < policy.max_attempts => {
                metrics.record_retry();
                tokio::time::sleep(policy.delay(attempt, retry_after_secs)).await;
            }
            class => {
                return Err(ExportError {
                    message,
                    class,
                    status,
                });
            }
        }
    }
}

/// Groups serialized items into batches of at most `max_events` items and
/// `max_bytes` bytes, counting `separator` bytes between items and
/// `overhead` bytes per batch. An item larger than the byte limit travels
/// alone.
#[must_use]
pub fn chunk_items(
    items: Vec<Vec<u8>>,
    max_events: usize,
    max_bytes: usize,
    separator: usize,
    overhead: usize,
) -> Vec<Vec<Vec<u8>>> {
    let max_events = max_events.max(1);
    let mut out = Vec::new();
    let mut current: Vec<Vec<u8>> = Vec::new();
    let mut size = overhead;
    for item in items {
        let extra = item.len() + if current.is_empty() { 0 } else { separator };
        if !current.is_empty() && (current.len() >= max_events || size + extra > max_bytes) {
            out.push(std::mem::take(&mut current));
            size = overhead;
        }
        size += item.len() + if current.is_empty() { 0 } else { separator };
        current.push(item);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Joins items with `sep`.
#[must_use]
pub fn join(items: &[Vec<u8>], sep: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(items.iter().map(|i| i.len() + sep.len()).sum());
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(sep);
        }
        out.extend_from_slice(item);
    }
    out
}

/// Wraps `items` in a JSON array.
#[must_use]
pub fn json_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![b'['];
    out.extend_from_slice(&join(items, b","));
    out.push(b']');
    out
}

/// Compresses `data` as a single-member gzip stream (RFC 1952).
#[must_use]
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let mut out = Vec::with_capacity(deflated.len() + 18);
    // ID1 ID2 CM=deflate FLG=0 MTIME=0 XFL=0 OS=unknown.
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    // ISIZE is the input length modulo 2^32 (RFC 1952).
    let isize = u32::try_from(data.len() % (1_usize << 32)).unwrap_or(0);
    out.extend_from_slice(&isize.to_le_bytes());
    out
}

/// Decompresses a single-member gzip stream without optional header fields,
/// as written by [`gzip`]. Used by tests and the relay.
///
/// # Errors
///
/// A description of the malformed input.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 18 || data[..3] != [0x1f, 0x8b, 8] || data[3] != 0 {
        return Err("not a plain gzip member".into());
    }
    let body = &data[10..data.len() - 8];
    let out = miniz_oxide::inflate::decompress_to_vec(body).map_err(|e| format!("{e:?}"))?;
    let mut crc = [0_u8; 4];
    crc.copy_from_slice(&data[data.len() - 8..data.len() - 4]);
    if u32::from_le_bytes(crc) != crc32(&out) {
        return Err("gzip CRC mismatch".into());
    }
    Ok(out)
}

/// IEEE CRC-32.
#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
