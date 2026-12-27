//! Envelopes, the delivery queue and the dispatcher (#188).
//!
//! An event is matched against every enabled subscription (event type,
//! tenant scope, computer and group scope, filter), rendered once per
//! subscription into a [`Delivery`] and queued. The dispatcher
//! ([`WebhookService::run_due`]) claims due deliveries under a lease, sends
//! them through the SSRF guard and the per-webhook rate limiter, and then:
//!
//! - **2xx**: succeeded.
//! - **network error, 408, 425, 429 or 5xx**: retried on
//!   [`RETRY_SCHEDULE_SECS`] with ±10 % jitter (`Retry-After` honoured), up
//!   to [`MAX_ATTEMPTS`] attempts within [`MAX_RETRY_WINDOW_SECS`], then
//!   dead-lettered.
//! - **any other status, or a refused destination**: failed permanently.
//!
//! Dead-lettered and failed deliveries can be replayed. Every terminal
//! failure counts towards the circuit breaker
//! ([`super::model::WebhookStore::record_failure`]), which pauses a webhook
//! after too many consecutive failures or too long failing.
//!
//! Each attempt is recorded with its request headers (credentials
//! redacted), the request body (first [`MAX_LOGGED_REQUEST_BYTES`]), the
//! response status and body (first [`MAX_LOGGED_RESPONSE_BYTES`]), the
//! latency and the error. Deliveries are kept for [`RETENTION_SECS`].
//!
//! With a database the queue is a table that every server claims from
//! (`super::stored`). Without one it is a [`DeliveryStore`] in this
//! process, [`MemoryDeliveryStore`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::Duration;

use base64::Engine as _;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ring::rand::SecureRandom as _;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::{Webhook, WebhookAuth, WebhookFormat, WebhookSettings, WebhookStore};
use super::signer::{ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER};
use super::ssrf::{MAX_REDIRECTS, SsrfError};
use super::stored;
use super::template::MAX_RENDERED_BYTES;
use crate::db::DbError;
use crate::mgmt::tenants::TenantStore;
use crate::mgmt::vault::Vault;
use crate::mgmt::{MgmtState, persist};
use crate::notify::BoxFuture;
use crate::notify::channels::{Connector, tls_connect};
use crate::notify::egress::{CheckedTarget, ParsedUrl, Resolver};
use crate::secret::{REDACTED, Secret};

/// The envelope `spec_version`.
pub const SPEC_VERSION: &str = "1.0";
/// Delays between attempts, in seconds: 10 s, 30 s, 2 m, 10 m, 30 m, 1 h,
/// 3 h, then 6 h.
pub const RETRY_SCHEDULE_SECS: [i64; 11] = [
    10, 30, 120, 600, 1_800, 3_600, 10_800, 21_600, 21_600, 21_600, 21_600,
];
/// The most attempts per delivery.
pub const MAX_ATTEMPTS: u32 = 12;
/// Retries stop this long after the first attempt.
pub const MAX_RETRY_WINDOW_SECS: i64 = 24 * 60 * 60;
/// The longest `Retry-After` honoured, in seconds.
pub const MAX_RETRY_AFTER_SECS: u64 = 6 * 60 * 60;
/// How long a claimed delivery is leased before another worker may retry it.
pub const LEASE_SECS: i32 = 120;
/// Deliveries are kept this long.
pub const RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
/// Request body bytes kept in the attempt log.
pub const MAX_LOGGED_REQUEST_BYTES: usize = 8 * 1024;
/// Response body bytes kept in the attempt log.
pub const MAX_LOGGED_RESPONSE_BYTES: usize = 2 * 1024;
/// Response body bytes read.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Attempts kept per delivery.
pub const MAX_HISTORY: usize = 20;
/// Deliveries kept in memory; the oldest finished ones go first.
pub const MAX_STORED_DELIVERIES: usize = 50_000;
/// The `User-Agent` of webhook requests.
pub const USER_AGENT: &str = concat!("palisade-webhooks/", env!("CARGO_PKG_VERSION"));
/// Refresh OAuth2 tokens this long before they expire.
const TOKEN_REFRESH_MARGIN_SECS: i64 = 60;
/// Maximum number of cached OAuth2 access tokens retained in memory.
pub const MAX_CACHED_TOKENS: usize = 4_096;

/// HTTP/1.1 transport and framing headers owned by [`HyperWebhookTransport`].
const RESERVED_WEBHOOK_TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "proxy-authorization",
    "keep-alive",
];

fn is_reserved_webhook_transport_header(name: &str) -> bool {
    let trimmed = name.trim();
    RESERVED_WEBHOOK_TRANSPORT_HEADERS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
}

/// An event offered to the subscriptions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookEvent {
    /// The catalogue type, for example `approval.approved`.
    pub event_type: String,
    /// The tenant the event belongs to.
    pub tenant_id: String,
    /// When it happened, in unix seconds.
    pub occurred_at: i64,
    /// The computer it concerns, for computer scope.
    #[serde(default)]
    pub computer_id: Option<String>,
    /// The computer's groups, for group scope.
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// The event data.
    pub data: Value,
    /// `console`, `api` and, when enabled, `approve` and `deny` links.
    #[serde(default)]
    pub links: BTreeMap<String, String>,
}

fn rfc3339(secs: i64) -> String {
    jiff::Timestamp::from_second(secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// The `palisade.v1` envelope.
#[must_use]
pub fn envelope(event_id: &str, event: &WebhookEvent, sequence: u64) -> Value {
    json!({
        "id": event_id,
        "type": event.event_type,
        "spec_version": SPEC_VERSION,
        "tenant_id": event.tenant_id,
        "occurred_at": rfc3339(event.occurred_at),
        "sequence": sequence,
        "data": event.data,
        "links": event.links,
    })
}

/// The CloudEvents 1.0 structured-mode event for `envelope`.
#[must_use]
pub fn cloudevent(envelope: &Value) -> Value {
    json!({
        "specversion": "1.0",
        "id": envelope["id"],
        "type": format!("dev.palisade.{}", envelope["type"].as_str().unwrap_or_default()),
        "source": format!("/tenants/{}", envelope["tenant_id"].as_str().unwrap_or_default()),
        "time": envelope["occurred_at"],
        "datacontenttype": "application/json",
        "palisadesequence": envelope["sequence"],
        "data": envelope["data"],
    })
}

/// Renders the body `hook` sends for `envelope`.
///
/// # Errors
///
/// A message when the template fails or the body exceeds
/// [`MAX_RENDERED_BYTES`].
pub fn render_body(hook: &Webhook, envelope: &Value) -> Result<Vec<u8>, String> {
    let body = match hook.format {
        WebhookFormat::PalisadeV1 => serde_json::to_vec(envelope).map_err(|e| e.to_string())?,
        WebhookFormat::CloudEventsV1 => {
            serde_json::to_vec(&cloudevent(envelope)).map_err(|e| e.to_string())?
        }
        WebhookFormat::Template => hook
            .compiled
            .as_ref()
            .ok_or_else(|| "webhook has no compiled template".to_owned())?
            .render(envelope)
            .map_err(|e| e.to_string())?
            .into_bytes(),
    };
    if body.len() > MAX_RENDERED_BYTES {
        return Err(format!(
            "rendered body of {} bytes exceeds {MAX_RENDERED_BYTES} bytes",
            body.len()
        ));
    }
    Ok(body)
}

/// The next attempt time after `attempts` failed attempts, or `None` when
/// the delivery should be dead-lettered. `jitter` is any random number.
#[must_use]
pub fn next_attempt_at(
    attempts: u32,
    first_attempt_at: i64,
    now: i64,
    retry_after_secs: Option<u64>,
    jitter: u32,
) -> Option<i64> {
    if attempts == 0 || attempts >= MAX_ATTEMPTS {
        return None;
    }
    let deadline = first_attempt_at + MAX_RETRY_WINDOW_SECS;
    if now >= deadline {
        return None;
    }
    let idx = usize::try_from(attempts - 1).unwrap_or(usize::MAX);
    let base = RETRY_SCHEDULE_SECS
        .get(idx)
        .copied()
        .unwrap_or(RETRY_SCHEDULE_SECS[RETRY_SCHEDULE_SECS.len() - 1]);
    let delay = match retry_after_secs {
        Some(r) => i64::try_from(r.clamp(1, MAX_RETRY_AFTER_SECS)).unwrap_or(base),
        None => {
            let span = base / 10;
            base + (i64::from(jitter % 2001) - 1000) * span / 1000
        }
    };
    Some((now + delay.max(1)).min(deadline))
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    if ring::rand::SystemRandom::new().fill(&mut b).is_err() {
        return 1000;
    }
    u32::from_le_bytes(b)
}

/// A per-key token bucket, in milli-tokens so it needs no floats.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: Mutex<BTreeMap<String, (i64, i64)>>,
}

impl RateLimiter {
    /// Takes one token from `key`'s bucket (capacity and refill `rps` per
    /// second) at `now_ms`, or returns how many milliseconds to wait.
    ///
    /// # Errors
    ///
    /// The wait, in milliseconds, when the bucket is empty.
    pub fn try_acquire(&self, key: &str, rps: u32, now_ms: i64) -> Result<(), i64> {
        let rps = i64::from(rps.max(1));
        let capacity = rps * 1000;
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (tokens, last) = guard.entry(key.to_owned()).or_insert((capacity, now_ms));
        let elapsed = (now_ms - *last).max(0);
        *tokens = (*tokens + elapsed.saturating_mul(rps)).min(capacity);
        *last = now_ms;
        if *tokens >= 1000 {
            *tokens -= 1000;
            Ok(())
        } else {
            Err(((1000 - *tokens) + rps - 1) / rps)
        }
    }
}

/// A delivery's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Waiting for its next attempt.
    Pending,
    /// Claimed by a worker.
    InFlight,
    /// Delivered.
    Succeeded,
    /// Failed permanently.
    Failed,
    /// Retries exhausted.
    DeadLettered,
}

impl DeliveryStatus {
    /// Whether no more attempts will be made.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::DeadLettered)
    }
}

/// One attempt, as logged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    /// The attempt number, from 1.
    pub attempt: u32,
    /// When it started, in unix seconds.
    pub at: i64,
    /// Request headers, credentials redacted.
    pub request_headers: BTreeMap<String, String>,
    /// The start of the request body.
    pub request_body: String,
    /// The response status, if a response arrived.
    pub response_status: Option<u16>,
    /// The start of the response body. Never rendered as HTML.
    pub response_body: Option<String>,
    /// How long the attempt took.
    pub latency_ms: u64,
    /// What went wrong, if anything.
    pub error: Option<String>,
}

mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map_err(|_| D::Error::custom("invalid base64"))
    }
}

/// A queued or finished delivery of one event to one webhook. API responses
/// use [`Delivery::view`], which leaves the body out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// The delivery id.
    pub id: String,
    /// The tenant of the webhook.
    pub tenant_id: String,
    /// The webhook.
    pub webhook_id: String,
    /// The envelope id, which receivers deduplicate on.
    pub event_id: String,
    /// The event type.
    pub event_type: String,
    /// The envelope sequence.
    pub sequence: u64,
    /// The rendered body.
    #[serde(with = "base64_bytes")]
    pub body: Vec<u8>,
    /// The state.
    pub status: DeliveryStatus,
    /// Attempts made.
    pub attempts: u32,
    /// When queued, in unix seconds.
    pub created_at: i64,
    /// The next attempt (or lease expiry), in unix seconds.
    pub next_attempt_at: i64,
    /// The first attempt, in unix seconds.
    pub first_attempt_at: Option<i64>,
    /// When it reached a terminal state.
    pub completed_at: Option<i64>,
    /// The delivery this one replays.
    pub replay_of: Option<String>,
    /// A test send.
    pub test: bool,
    /// The attempt log, newest last.
    pub history: Vec<AttemptRecord>,
}

fn truncate_lossy(bytes: &[u8], max: usize) -> String {
    let cut = bytes.len().min(max);
    let mut s = String::from_utf8_lossy(&bytes[..cut]).into_owned();
    if bytes.len() > max {
        s.push_str("…[truncated]");
    }
    s
}

impl Delivery {
    /// The API view.
    #[must_use]
    pub fn view(&self) -> Value {
        json!({
            "id": self.id,
            "webhook_id": self.webhook_id,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "sequence": self.sequence,
            "status": self.status,
            "attempts": self.attempts,
            "created_at": self.created_at,
            "next_attempt_at": (!self.status.is_terminal()).then_some(self.next_attempt_at),
            "first_attempt_at": self.first_attempt_at,
            "completed_at": self.completed_at,
            "replay_of": self.replay_of,
            "test": self.test,
            "history": self.history,
        })
    }
}

/// The pluggable delivery queue and log.
pub trait DeliveryStore: Send + Sync {
    /// Adds a delivery.
    fn insert(&self, delivery: Delivery);
    /// Replaces a delivery.
    fn put(&self, delivery: Delivery);
    /// One delivery.
    fn get(&self, tenant: &str, id: &str) -> Option<Delivery>;
    /// Claims up to `limit` due deliveries: marks them in flight and leases
    /// them until `now + lease_secs`. For webhooks in `ordered`, only the
    /// oldest unfinished delivery is eligible.
    fn claim_due(
        &self,
        now: i64,
        limit: usize,
        ordered: &BTreeSet<String>,
        lease_secs: i64,
    ) -> Vec<Delivery>;
    /// A webhook's deliveries, newest first.
    fn list_for_webhook(&self, tenant: &str, webhook_id: &str, limit: usize) -> Vec<Delivery>;
    /// Drops deliveries created before `cutoff`. Returns how many.
    fn purge_before(&self, cutoff: i64) -> usize;
}

/// The in-memory [`DeliveryStore`]. Deliveries are kept in insertion
/// order (ids minted in the same millisecond are not ordered), which is the
/// order they are claimed in.
#[derive(Debug, Default)]
pub struct MemoryDeliveryStore {
    inner: Mutex<MemoryQueue>,
}

#[derive(Debug, Default)]
struct MemoryQueue {
    next: u64,
    by_seq: BTreeMap<u64, Delivery>,
    index: BTreeMap<String, u64>,
}

impl MemoryQueue {
    fn remove_seq(&mut self, seq: u64) {
        if let Some(d) = self.by_seq.remove(&seq) {
            self.index.remove(&d.id);
        }
    }
}

impl MemoryDeliveryStore {
    fn lock(&self) -> MutexGuard<'_, MemoryQueue> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl DeliveryStore for MemoryDeliveryStore {
    fn insert(&self, delivery: Delivery) {
        let mut g = self.lock();
        if let Some(seq) = g.index.get(&delivery.id).copied() {
            g.by_seq.insert(seq, delivery);
            return;
        }
        // Hard cap with tenant isolation: prefer evicting the caller tenant's
        // oldest terminal delivery, then global terminal, then the caller
        // tenant's oldest pending delivery, falling back to global oldest only
        // when the caller tenant holds no entries.
        while g.by_seq.len() >= MAX_STORED_DELIVERIES {
            let victim = g
                .by_seq
                .iter()
                .find(|(_, d)| d.tenant_id == delivery.tenant_id && d.status.is_terminal())
                .or_else(|| g.by_seq.iter().find(|(_, d)| d.status.is_terminal()))
                .or_else(|| {
                    g.by_seq
                        .iter()
                        .find(|(_, d)| d.tenant_id == delivery.tenant_id)
                })
                .or_else(|| g.by_seq.iter().next())
                .map(|(k, _)| *k);
            let Some(oldest) = victim else {
                break;
            };
            g.remove_seq(oldest);
        }
        let seq = g.next;
        g.next += 1;
        g.index.insert(delivery.id.clone(), seq);
        g.by_seq.insert(seq, delivery);
    }

    fn put(&self, delivery: Delivery) {
        let mut g = self.lock();
        match g.index.get(&delivery.id).copied() {
            Some(seq) => {
                g.by_seq.insert(seq, delivery);
            }
            None => {
                drop(g);
                self.insert(delivery);
            }
        }
    }

    fn get(&self, tenant: &str, id: &str) -> Option<Delivery> {
        let g = self.lock();
        let seq = g.index.get(id)?;
        g.by_seq.get(seq).filter(|d| d.tenant_id == tenant).cloned()
    }

    fn claim_due(
        &self,
        now: i64,
        limit: usize,
        ordered: &BTreeSet<String>,
        lease_secs: i64,
    ) -> Vec<Delivery> {
        let mut g = self.lock();
        let mut blocked: BTreeSet<String> = BTreeSet::new();
        let mut picked = Vec::new();
        for (seq, d) in &g.by_seq {
            if picked.len() >= limit {
                break;
            }
            if d.status.is_terminal() {
                continue;
            }
            let is_ordered = ordered.contains(&d.webhook_id) && !d.test;
            if is_ordered && !blocked.insert(d.webhook_id.clone()) {
                continue;
            }
            if d.next_attempt_at <= now {
                picked.push(*seq);
            }
        }
        picked
            .into_iter()
            .filter_map(|seq| {
                let d = g.by_seq.get_mut(&seq)?;
                d.status = DeliveryStatus::InFlight;
                d.next_attempt_at = now + lease_secs;
                Some(d.clone())
            })
            .collect()
    }

    fn list_for_webhook(&self, tenant: &str, webhook_id: &str, limit: usize) -> Vec<Delivery> {
        self.lock()
            .by_seq
            .values()
            .rev()
            .filter(|d| d.tenant_id == tenant && d.webhook_id == webhook_id)
            .take(limit)
            .cloned()
            .collect()
    }

    fn purge_before(&self, cutoff: i64) -> usize {
        let mut g = self.lock();
        let old: Vec<u64> = g
            .by_seq
            .iter()
            .filter(|(_, d)| d.created_at < cutoff)
            .map(|(k, _)| *k)
            .collect();
        for seq in &old {
            g.remove_seq(*seq);
        }
        old.len()
    }
}

/// An outbound POST.
#[derive(Clone, Debug)]
pub struct OutboundRequest {
    /// The parsed URL.
    pub url: ParsedUrl,
    /// The checked addresses to connect to.
    pub target: CheckedTarget,
    /// Headers, including `Content-Type`.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// The total timeout.
    pub timeout: Duration,
}

/// A response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboundResponse {
    /// The status code.
    pub status: u16,
    /// `Retry-After`, in seconds, when it is an integer.
    pub retry_after_secs: Option<u64>,
    /// The `Location` header of a redirect.
    pub location: Option<String>,
    /// The body, up to [`MAX_RESPONSE_BYTES`].
    pub body: Vec<u8>,
}

/// A transport failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportError {
    /// What failed, without the URL.
    pub message: String,
    /// Whether a later attempt may succeed.
    pub retryable: bool,
}

/// Sends one request. It never follows redirects itself; the dispatcher
/// revalidates each hop.
pub trait WebhookTransport: Send + Sync {
    /// Sends `req`.
    fn post(&self, req: OutboundRequest)
    -> BoxFuture<'_, Result<OutboundResponse, TransportError>>;
}

/// HTTP/1.1 over a [`Connector`] (which connects only to the checked
/// addresses), with TLS for `https`. Certificate validation cannot be
/// turned off.
#[derive(Clone)]
pub struct HyperWebhookTransport {
    connector: Arc<dyn Connector>,
    tls: Arc<ClientConfig>,
}

impl std::fmt::Debug for HyperWebhookTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperWebhookTransport")
            .finish_non_exhaustive()
    }
}

impl HyperWebhookTransport {
    /// A transport over `connector` with `tls`.
    #[must_use]
    pub fn new(connector: Arc<dyn Connector>, tls: Arc<ClientConfig>) -> Self {
        Self { connector, tls }
    }

    async fn exchange(&self, req: OutboundRequest) -> Result<OutboundResponse, TransportError> {
        for (k, _) in &req.headers {
            if is_reserved_webhook_transport_header(k) {
                return Err(TransportError {
                    message: format!(
                        "reserved HTTP transport header `{}` is not allowed",
                        k.trim()
                    ),
                    retryable: false,
                });
            }
        }
        let retry = |m: String| TransportError {
            message: m,
            retryable: true,
        };
        let io = self
            .connector
            .connect(&req.target)
            .await
            .map_err(|e| retry(format!("cannot connect to `{}`: {e}", req.target.host)))?;
        let io = if req.url.https {
            tls_connect(&self.tls, &req.target.host, io)
                .await
                .map_err(|e| TransportError {
                    retryable: e.is_retryable(),
                    message: e.to_string(),
                })?
        } else {
            io
        };
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| retry(format!("HTTP handshake failed: {e}")))?;
        let mut builder = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(req.url.path_and_query.as_str())
            .header(hyper::header::HOST, req.url.authority())
            .header(hyper::header::USER_AGENT, USER_AGENT);
        for (k, v) in &req.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|_| TransportError {
                message: "invalid HTTP request header".to_owned(),
                retryable: false,
            })?;
        let exchange = async move {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| retry(format!("HTTP request failed: {e}")))?;
            drop(sender);
            let status = response.status().as_u16();
            let header = |name: hyper::header::HeaderName| {
                response
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let retry_after_secs =
                header(hyper::header::RETRY_AFTER).and_then(|v| v.trim().parse::<u64>().ok());
            let location = header(hyper::header::LOCATION);
            let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map(|b| b.to_bytes().to_vec())
                .unwrap_or_default();
            Ok(OutboundResponse {
                status,
                retry_after_secs,
                location,
                body,
            })
        };
        let (result, _) = tokio::join!(exchange, conn);
        result
    }
}

impl WebhookTransport for HyperWebhookTransport {
    fn post(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, TransportError>> {
        Box::pin(async move {
            let timeout = req.timeout;
            tokio::time::timeout(timeout, self.exchange(req))
                .await
                .map_err(|_| TransportError {
                    message: "request timed out".to_owned(),
                    retryable: true,
                })?
        })
    }
}

/// Service-level errors for the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// No such webhook or delivery.
    NotFound,
    /// The delivery cannot be replayed in its current state.
    NotReplayable,
    /// No transport is attached, so nothing can be sent.
    Unavailable,
    /// Generating an id failed.
    Internal(String),
}

struct Network {
    transport: Arc<dyn WebhookTransport>,
    resolver: Arc<dyn Resolver>,
}

/// What a processed delivery means for its webhook's health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    /// Nothing: it was put off, or will be retried.
    Same,
    Delivered,
    GaveUp,
}

/// The outcome of one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Success,
    Retry(Option<u64>),
    Permanent,
}

/// Webhook subscriptions, the delivery queue and the dispatcher.
pub struct WebhookService {
    /// The subscriptions.
    pub store: WebhookStore,
    /// The delivery queue and log while there is no database.
    pub deliveries: Arc<dyn DeliveryStore>,
    /// The database that holds the queue, once attached.
    vault: OnceLock<Vault>,
    /// Deliveries queued outside a change, until the next save.
    unsaved: Mutex<Vec<Delivery>>,
    settings: RwLock<WebhookSettings>,
    net: OnceLock<Network>,
    limiter: RateLimiter,
    tokens: Mutex<BTreeMap<String, (Secret<String>, i64)>>,
    tenants: Arc<TenantStore>,
}

/// Deliveries on their way into the database.
pub(crate) struct Unsaved<'a> {
    pub deliveries: Vec<Delivery>,
    service: &'a WebhookService,
}

impl Unsaved<'_> {
    pub(crate) fn saved(mut self) {
        self.deliveries.clear();
    }
}

impl Drop for Unsaved<'_> {
    fn drop(&mut self) {
        if !self.deliveries.is_empty() {
            let mut unsaved = self.service.unsaved();
            self.deliveries.append(&mut unsaved);
            *unsaved = std::mem::take(&mut self.deliveries);
        }
    }
}

impl std::fmt::Debug for WebhookService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookService")
            .field("has_transport", &self.net.get().is_some())
            .finish_non_exhaustive()
    }
}

fn new_id(now_ms: i64) -> Result<String, ServiceError> {
    crate::mgmt::api::try_new_uuid7(u64::try_from(now_ms).unwrap_or(0))
        .map(|u| u.to_string())
        .map_err(|e| ServiceError::Internal(e.to_owned()))
}

/// Maps a management live event to a catalogue type, or `None` when it has
/// no webhook equivalent.
#[must_use]
pub fn catalogue_type(live_type: &str, payload: &Value) -> Option<&'static str> {
    Some(match live_type {
        "approval.created" => "approval.requested",
        "approval.escalated" => "approval.escalated",
        "approval.updated" => match payload.get("status").and_then(Value::as_u64) {
            Some(4 | 7) => "approval.approved",
            Some(8) => "approval.self_approved",
            Some(10) => "approval.denied",
            Some(12) => "approval.expired",
            _ => "approval.updated",
        },
        "exception.created" => "exception.created",
        "exception.expired" => "exception.expired",
        "override_code.issued" => "override.issued",
        "policy.published" => "policy.version_published",
        "policy.rolled_back" => "policy.rolled_back",
        _ => return None,
    })
}

impl WebhookService {
    /// A service with the in-memory queue and default settings.
    #[must_use]
    pub fn new(tenants: Arc<TenantStore>) -> Self {
        Self::with_store(tenants, Arc::new(MemoryDeliveryStore::default()))
    }

    /// A service over `deliveries`.
    #[must_use]
    pub fn with_store(tenants: Arc<TenantStore>, deliveries: Arc<dyn DeliveryStore>) -> Self {
        Self {
            store: WebhookStore::default(),
            deliveries,
            vault: OnceLock::new(),
            unsaved: Mutex::new(Vec::new()),
            settings: RwLock::new(WebhookSettings::default()),
            net: OnceLock::new(),
            limiter: RateLimiter::default(),
            tokens: Mutex::new(BTreeMap::new()),
            tenants,
        }
    }

    /// The current settings.
    #[must_use]
    pub fn settings(&self) -> WebhookSettings {
        self.settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the settings.
    pub fn set_settings(&self, settings: WebhookSettings) {
        *self
            .settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
    }

    /// Attaches the network. Returns `false` if one was attached already.
    pub fn attach_network(
        &self,
        transport: Arc<dyn WebhookTransport>,
        resolver: Arc<dyn Resolver>,
    ) -> bool {
        self.net
            .set(Network {
                transport,
                resolver,
            })
            .is_ok()
    }

    /// Whether a transport is attached.
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.net.get().is_some()
    }

    /// Moves the queue into the database.
    pub(crate) fn attach_storage(&self, vault: Vault) {
        let _ = self.vault.set(vault);
    }

    fn unsaved(&self) -> MutexGuard<'_, Vec<Delivery>> {
        self.unsaved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn has_unsaved(&self) -> bool {
        !self.unsaved().is_empty()
    }

    /// Takes the deliveries to save. They go back unless told that they were
    /// saved, also when the save is cancelled half way.
    pub(crate) fn take_unsaved(&self) -> Unsaved<'_> {
        Unsaved {
            deliveries: std::mem::take(&mut *self.unsaved()),
            service: self,
        }
    }

    fn insert(&self, d: Delivery) {
        if self.vault.get().is_none() {
            self.deliveries.insert(d);
        } else if let Some(d) = persist::defer_delivery(d) {
            self.unsaved().push(d);
        }
    }

    /// One delivery.
    ///
    /// # Errors
    ///
    /// When the database cannot be read.
    pub async fn delivery(
        &self,
        state: &MgmtState,
        tenant: &str,
        id: &str,
    ) -> Result<Option<Delivery>, DbError> {
        match self.vault.get() {
            Some(v) => stored::get(state, v, tenant, id).await,
            None => Ok(self.deliveries.get(tenant, id)),
        }
    }

    /// A webhook's deliveries, newest first.
    ///
    /// # Errors
    ///
    /// When the database cannot be read.
    pub async fn delivery_log(
        &self,
        state: &MgmtState,
        tenant: &str,
        webhook_id: &str,
        limit: usize,
    ) -> Result<Vec<Delivery>, DbError> {
        match self.vault.get() {
            Some(v) => stored::list_for_webhook(state, v, tenant, webhook_id, limit).await,
            None => Ok(self.deliveries.list_for_webhook(tenant, webhook_id, limit)),
        }
    }

    fn tenant_matches(&self, hook: &Webhook, tenant: &str) -> bool {
        hook.tenant_id == tenant
            || (hook.scope.include_child_tenants
                && self.tenants.is_descendant(&hook.tenant_id, tenant))
    }

    /// Queues `event` for every matching subscription. Returns the queued
    /// delivery ids.
    pub fn publish(&self, event: &WebhookEvent, now_ms: i64) -> Vec<String> {
        let mut out = Vec::new();
        let hooks: Vec<Webhook> = self
            .store
            .enabled()
            .into_iter()
            .filter(|h| {
                h.wants_type(&event.event_type)
                    && self.tenant_matches(h, &event.tenant_id)
                    && h.in_scope(event.computer_id.as_deref(), &event.group_ids)
                    && h.filter_accepts(
                        &event.event_type,
                        &event.tenant_id,
                        &event.data,
                        now_ms / 1000,
                    )
            })
            .collect();
        if hooks.is_empty() {
            return out;
        }
        let Ok(event_id) = new_id(now_ms) else {
            return out;
        };
        for hook in hooks {
            if let Ok(d) = self.enqueue(&hook, &event_id, event, now_ms, None, false) {
                out.push(d.id);
            }
        }
        out
    }

    /// Maps a management live event and publishes it.
    pub fn publish_live(&self, tenant: &str, live_type: &str, payload: &Value, now_ms: i64) {
        if let Some(t) = catalogue_type(live_type, payload) {
            let mut links = BTreeMap::new();
            if let Some(id) = payload.get("id").and_then(Value::as_str)
                && t.starts_with("approval.")
            {
                links.insert("api".to_owned(), format!("/api/v1/approvals/{id}"));
                links.insert("console".to_owned(), format!("/console/approvals/{id}"));
            }
            self.publish(
                &WebhookEvent {
                    event_type: t.to_owned(),
                    tenant_id: tenant.to_owned(),
                    occurred_at: now_ms / 1000,
                    computer_id: None,
                    group_ids: Vec::new(),
                    data: payload.clone(),
                    links,
                },
                now_ms,
            );
        }
    }

    fn enqueue(
        &self,
        hook: &Webhook,
        event_id: &str,
        event: &WebhookEvent,
        now_ms: i64,
        replay_of: Option<String>,
        test: bool,
    ) -> Result<Delivery, ServiceError> {
        let now = now_ms / 1000;
        let sequence = self
            .store
            .next_sequence(&hook.tenant_id, &hook.id)
            .ok_or(ServiceError::NotFound)?;
        let env = envelope(event_id, event, sequence);
        let mut d = Delivery {
            id: new_id(now_ms)?,
            tenant_id: hook.tenant_id.clone(),
            webhook_id: hook.id.clone(),
            event_id: event_id.to_owned(),
            event_type: event.event_type.clone(),
            sequence,
            body: Vec::new(),
            status: DeliveryStatus::Pending,
            attempts: 0,
            created_at: now,
            next_attempt_at: now,
            first_attempt_at: None,
            completed_at: None,
            replay_of,
            test,
            history: Vec::new(),
        };
        match render_body(hook, &env) {
            Ok(body) => d.body = body,
            Err(e) => {
                d.status = DeliveryStatus::Failed;
                d.completed_at = Some(now);
                d.history.push(AttemptRecord {
                    attempt: 0,
                    at: now,
                    request_headers: BTreeMap::new(),
                    request_body: String::new(),
                    response_status: None,
                    response_body: None,
                    latency_ms: 0,
                    error: Some(format!("render: {e}")),
                });
            }
        }
        if !test {
            self.insert(d.clone());
        }
        Ok(d)
    }

    /// Claims and sends due deliveries concurrently. Returns how many were
    /// processed.
    pub async fn run_due(self: &Arc<Self>, now_ms: i64, limit: usize) -> usize {
        let batch =
            self.deliveries
                .claim_due(now_ms / 1000, limit, &self.ordered(), i64::from(LEASE_SECS));
        let n = batch.len();
        let mut set = tokio::task::JoinSet::new();
        for d in batch {
            let me = Arc::clone(self);
            set.spawn(async move { me.process(d, now_ms).await });
        }
        while set.join_next().await.is_some() {}
        n
    }

    fn ordered(&self) -> BTreeSet<String> {
        self.store
            .enabled()
            .into_iter()
            .filter(|h| h.ordered)
            .map(|h| h.id)
            .collect()
    }

    /// Claims due deliveries from the database, sends them concurrently and
    /// records the results. Returns how many were claimed.
    ///
    /// # Errors
    ///
    /// When the database fails. What was sent but not recorded is sent again
    /// once its lease runs out.
    pub(crate) async fn run_stored(
        self: &Arc<Self>,
        state: &MgmtState,
        now_ms: i64,
        limit: usize,
    ) -> Result<usize, DbError> {
        let Some(vault) = self.vault.get() else {
            return Ok(0);
        };
        state.catch_up().await?;
        let scope = state.every_tenant()?;
        let batch = stored::claim_due(vault, &scope, now_ms / 1000, limit, &self.ordered()).await?;
        if batch.is_empty() {
            return Ok(0);
        }
        // Another server may have made the webhook of a delivery just now.
        // It was saved no later than the delivery, so this finds it.
        state.catch_up().await?;
        let n = batch.len();
        let mut set = tokio::task::JoinSet::new();
        for mut claimed in batch {
            let me = Arc::clone(self);
            set.spawn(async move {
                let health = me.send(&mut claimed.delivery, now_ms).await;
                (claimed, health)
            });
        }
        let mut sent = Vec::with_capacity(n);
        while let Some(done) = set.join_next().await {
            sent.extend(done.ok());
        }
        state
            .change(async {
                for (claimed, health) in &sent {
                    if stored::finish(state, vault, claimed).await? {
                        self.record_health(&claimed.delivery, *health, now_ms / 1000);
                    }
                }
                Ok(())
            })
            .await?;
        Ok(n)
    }

    /// Sends one claimed delivery and stores the result.
    pub async fn process(&self, mut d: Delivery, now_ms: i64) {
        let health = self.send(&mut d, now_ms).await;
        self.record_health(&d, health, now_ms / 1000);
        self.deliveries.put(d);
    }

    /// Sends a claimed delivery, or puts it off, and updates it.
    async fn send(&self, d: &mut Delivery, now_ms: i64) -> Health {
        let now = now_ms / 1000;
        let Some(hook) = self.store.get(&d.tenant_id, &d.webhook_id) else {
            d.status = DeliveryStatus::Failed;
            d.completed_at = Some(now);
            return Health::Same;
        };
        if !hook.enabled {
            d.status = DeliveryStatus::Pending;
            d.next_attempt_at = now + 60;
            return Health::Same;
        }
        if let Err(wait_ms) = self.limiter.try_acquire(&hook.id, hook.max_rps, now_ms) {
            d.status = DeliveryStatus::Pending;
            d.next_attempt_at = now + ((wait_ms + 999) / 1000).max(1);
            return Health::Same;
        }
        let outcome = self.attempt(&hook, d, now_ms).await;
        let first = *d.first_attempt_at.get_or_insert(now);
        match outcome {
            Outcome::Success => {
                d.status = DeliveryStatus::Succeeded;
                d.completed_at = Some(now);
                Health::Delivered
            }
            Outcome::Retry(retry_after) => {
                match next_attempt_at(d.attempts, first, now, retry_after, random_u32()) {
                    Some(t) => {
                        d.status = DeliveryStatus::Pending;
                        d.next_attempt_at = t;
                        Health::Same
                    }
                    None => {
                        d.status = DeliveryStatus::DeadLettered;
                        d.completed_at = Some(now);
                        Health::GaveUp
                    }
                }
            }
            Outcome::Permanent => {
                d.status = DeliveryStatus::Failed;
                d.completed_at = Some(now);
                Health::GaveUp
            }
        }
    }

    fn record_health(&self, d: &Delivery, health: Health, now: i64) {
        match health {
            Health::Same => {}
            Health::Delivered => self.store.record_success(&d.tenant_id, &d.webhook_id, now),
            Health::GaveUp => self.record_failure(d, &self.settings(), now),
        }
    }

    fn record_failure(&self, d: &Delivery, settings: &WebhookSettings, now: i64) {
        let err = d
            .history
            .last()
            .and_then(|a| a.error.clone())
            .unwrap_or_else(|| "delivery failed".to_owned());
        if self
            .store
            .record_failure(&d.tenant_id, &d.webhook_id, &err, now, settings)
        {
            tracing::warn!(
                tenant = %d.tenant_id,
                webhook = %d.webhook_id,
                "webhook paused by the circuit breaker"
            );
        }
    }

    async fn oauth_token(
        &self,
        hook: &Webhook,
        net: &Network,
        settings: &WebhookSettings,
        now: i64,
    ) -> Result<Secret<String>, TransportError> {
        let WebhookAuth::Oauth2Cc {
            token_url,
            client_id,
            client_secret,
            scope,
            audience,
        } = &hook.auth
        else {
            return Err(TransportError {
                message: "not an OAuth2 webhook".to_owned(),
                retryable: false,
            });
        };
        let key = format!("{}#{}", hook.id, hook.revision);
        {
            let mut g = self
                .tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((tok, exp)) = g.get(&key) {
                if *exp > now {
                    return Ok(Secret::new(tok.expose().clone()));
                }
                g.remove(&key);
            }
        }
        let ssrf = |e: SsrfError| TransportError {
            message: format!("OAuth2 token endpoint: {}", e.message),
            retryable: e.retryable,
        };
        let url = settings.ssrf.validate_url(token_url, false).map_err(ssrf)?;
        let target = settings
            .ssrf
            .resolve(&url, net.resolver.as_ref())
            .await
            .map_err(ssrf)?;
        let body = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "client_credentials");
            form.append_pair("client_id", client_id);
            form.append_pair("client_secret", client_secret.expose());
            if let Some(s) = scope {
                form.append_pair("scope", s);
            }
            if let Some(a) = audience {
                form.append_pair("audience", a);
            }
            Secret::new(form.finish().into_bytes())
        };
        let resp = net
            .transport
            .post(OutboundRequest {
                url,
                target,
                headers: vec![
                    (
                        "Content-Type".to_owned(),
                        "application/x-www-form-urlencoded".to_owned(),
                    ),
                    ("Accept".to_owned(), "application/json".to_owned()),
                ],
                body: body.expose().clone(),
                timeout: Duration::from_millis(hook.timeout_ms),
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(TransportError {
                message: format!("OAuth2 token endpoint answered {}", resp.status),
                retryable: resp.status == 429 || resp.status >= 500,
            });
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            expires_in: Option<i64>,
        }
        let parsed: TokenResponse =
            serde_json::from_slice(&resp.body).map_err(|_| TransportError {
                message: "OAuth2 token endpoint returned no access_token".to_owned(),
                retryable: false,
            })?;
        if parsed.access_token.is_empty() || parsed.access_token.chars().any(char::is_control) {
            return Err(TransportError {
                message: "OAuth2 token endpoint returned an invalid token".to_owned(),
                retryable: false,
            });
        }
        let lifetime = parsed.expires_in.unwrap_or(300).clamp(0, 86_400);
        let token = Secret::new(parsed.access_token);
        let expires_at = now.saturating_add(lifetime - TOKEN_REFRESH_MARGIN_SECS);
        self.cache_oauth_token(&hook.id, key, &token, now, expires_at);
        Ok(token)
    }

    /// Removes expired entries from the in-memory OAuth2 token cache.
    pub(crate) fn prune_expired_tokens(&self, now: i64) {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, (_, exp)| *exp > now);
    }

    pub(super) fn cache_oauth_token(
        &self,
        hook_id: &str,
        key: String,
        token: &Secret<String>,
        now: i64,
        expires_at: i64,
    ) {
        let mut g = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = format!("{hook_id}#");
        // Drop stale revisions for this webhook and any expired entries across all webhooks.
        g.retain(|k, (_, exp)| *exp > now && !k.starts_with(&prefix));
        if expires_at <= now {
            return;
        }
        // Enforce a hard capacity cap by evicting the soonest-to-expire entries.
        while g.len() >= MAX_CACHED_TOKENS {
            let Some(victim) = g
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            g.remove(&victim);
        }
        g.insert(key, (Secret::new(token.expose().clone()), expires_at));
    }

    #[cfg(test)]
    pub(super) fn cached_token_count(&self) -> usize {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    pub(super) fn has_cached_token(&self, key: &str) -> bool {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(key)
    }

    async fn auth_header(
        &self,
        hook: &Webhook,
        net: &Network,
        settings: &WebhookSettings,
        now: i64,
    ) -> Result<Option<(String, Secret<String>)>, TransportError> {
        Ok(match &hook.auth {
            WebhookAuth::None => None,
            WebhookAuth::Bearer { token } => Some((
                "Authorization".to_owned(),
                Secret::new(format!("Bearer {}", token.expose())),
            )),
            WebhookAuth::Basic { username, password } => {
                let raw = Secret::new(format!("{username}:{}", password.expose()));
                Some((
                    "Authorization".to_owned(),
                    Secret::new(format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD.encode(raw.expose())
                    )),
                ))
            }
            WebhookAuth::Header { name, value } => {
                Some((name.clone(), Secret::new(value.expose().to_owned())))
            }
            WebhookAuth::Oauth2Cc { .. } => {
                let tok = self.oauth_token(hook, net, settings, now).await?;
                Some((
                    "Authorization".to_owned(),
                    Secret::new(format!("Bearer {}", tok.expose())),
                ))
            }
        })
    }

    /// Makes one attempt, following redirects through the SSRF guard, and
    /// appends it to `d.history`.
    async fn attempt(&self, hook: &Webhook, d: &mut Delivery, now_ms: i64) -> Outcome {
        let now = now_ms / 1000;
        d.attempts += 1;
        let started = std::time::Instant::now();
        let mut record = AttemptRecord {
            attempt: d.attempts,
            at: now,
            request_headers: BTreeMap::new(),
            request_body: truncate_lossy(&d.body, MAX_LOGGED_REQUEST_BYTES),
            response_status: None,
            response_body: None,
            latency_ms: 0,
            error: None,
        };
        let outcome = self.attempt_inner(hook, d, now, &mut record).await;
        record.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        d.history.push(record);
        if d.history.len() > MAX_HISTORY {
            let excess = d.history.len() - MAX_HISTORY;
            d.history.drain(..excess);
        }
        outcome
    }

    async fn attempt_inner(
        &self,
        hook: &Webhook,
        d: &Delivery,
        now: i64,
        record: &mut AttemptRecord,
    ) -> Outcome {
        let fail = |record: &mut AttemptRecord, message: String, retryable: bool| {
            record.error = Some(message);
            if retryable {
                Outcome::Retry(None)
            } else {
                Outcome::Permanent
            }
        };
        let Some(net) = self.net.get() else {
            return fail(record, "no delivery transport is attached".to_owned(), true);
        };
        let settings = self.settings();
        let allow_http = settings.allows_http(&hook.tenant_id);
        let signature = self
            .store
            .sign(&hook.tenant_id, &hook.id, &d.event_id, now, &d.body)
            .unwrap_or_default();
        let base_headers: Vec<(String, String)> = vec![
            ("Content-Type".to_owned(), hook.content_type.clone()),
            (ID_HEADER.to_owned(), d.event_id.clone()),
            (TIMESTAMP_HEADER.to_owned(), now.to_string()),
            (SIGNATURE_HEADER.to_owned(), signature),
        ];
        let custom_headers: Vec<(String, String)> = hook
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let auth = match self.auth_header(hook, net, &settings, now).await {
            Ok(a) => a,
            Err(e) => return fail(record, e.message, e.retryable),
        };
        record.request_headers = base_headers
            .iter()
            .chain(&custom_headers)
            .map(|(k, v)| {
                let v = if crate::redact::is_sensitive_name(k) {
                    REDACTED.to_owned()
                } else {
                    v.clone()
                };
                (k.clone(), v)
            })
            .collect();
        if let Some((name, _)) = &auth {
            record
                .request_headers
                .insert(name.clone(), REDACTED.to_owned());
        }
        let mut url = match settings.ssrf.validate_url(&hook.url, allow_http) {
            Ok(u) => u,
            Err(e) => return fail(record, e.message, false),
        };
        let mut same_origin = true;
        let mut hop = 0usize;
        let resp = loop {
            let target = match settings.ssrf.resolve(&url, net.resolver.as_ref()).await {
                Ok(t) => t,
                Err(e) => return fail(record, e.message, e.retryable),
            };
            let mut hs = base_headers.clone();
            if same_origin {
                hs.extend(custom_headers.iter().cloned());
                if let Some((name, value)) = &auth {
                    hs.push((name.clone(), value.expose().clone()));
                }
            }
            let resp = match net
                .transport
                .post(OutboundRequest {
                    url: url.clone(),
                    target,
                    headers: hs,
                    body: d.body.clone(),
                    timeout: Duration::from_millis(hook.timeout_ms),
                })
                .await
            {
                Ok(r) => r,
                Err(e) => return fail(record, e.message, e.retryable),
            };
            if matches!(resp.status, 307 | 308)
                && let Some(loc) = resp.location.as_deref()
            {
                hop += 1;
                if hop > MAX_REDIRECTS {
                    record.response_status = Some(resp.status);
                    return fail(
                        record,
                        format!("more than {MAX_REDIRECTS} redirects"),
                        false,
                    );
                }
                let next = match settings.ssrf.check_redirect(&url, loc, hop) {
                    Ok(n) => n,
                    Err(e) => {
                        record.response_status = Some(resp.status);
                        return fail(record, format!("redirect refused: {}", e.message), false);
                    }
                };
                // Credentials and custom headers are never forwarded to another origin.
                if next.https != url.https
                    || !next.host.eq_ignore_ascii_case(&url.host)
                    || next.port != url.port
                {
                    same_origin = false;
                }
                url = next;
                continue;
            }
            break resp;
        };
        record.response_status = Some(resp.status);
        record.response_body = Some(truncate_lossy(&resp.body, MAX_LOGGED_RESPONSE_BYTES));
        match resp.status {
            200..=299 => Outcome::Success,
            408 | 425 | 429 | 500..=599 => {
                record.error = Some(format!("receiver answered {}", resp.status));
                Outcome::Retry(resp.retry_after_secs)
            }
            300..=399 => {
                record.error = Some(format!(
                    "receiver answered redirect {}; only 307 and 308 are followed",
                    resp.status
                ));
                Outcome::Permanent
            }
            s => {
                record.error = Some(format!("receiver answered {s}"));
                Outcome::Permanent
            }
        }
    }

    /// Sends a `ping` synchronously, outside the queue and rate limiter, and
    /// records it in the delivery log.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotFound`] for an unknown webhook and
    /// [`ServiceError::Unavailable`] when no transport is attached.
    pub async fn test_send(
        &self,
        tenant: &str,
        id: &str,
        now_ms: i64,
    ) -> Result<Delivery, ServiceError> {
        let hook = self.store.get(tenant, id).ok_or(ServiceError::NotFound)?;
        if !self.can_send() {
            return Err(ServiceError::Unavailable);
        }
        let event = WebhookEvent {
            event_type: "ping".to_owned(),
            tenant_id: tenant.to_owned(),
            occurred_at: now_ms / 1000,
            computer_id: None,
            group_ids: Vec::new(),
            data: json!({ "webhook_id": hook.id, "message": "Palisade webhook test" }),
            links: BTreeMap::new(),
        };
        let event_id = new_id(now_ms)?;
        let mut d = self.enqueue(&hook, &event_id, &event, now_ms, None, true)?;
        if d.status == DeliveryStatus::Pending {
            let outcome = self.attempt(&hook, &mut d, now_ms).await;
            d.first_attempt_at = Some(now_ms / 1000);
            d.completed_at = Some(now_ms / 1000);
            d.status = if outcome == Outcome::Success {
                DeliveryStatus::Succeeded
            } else {
                DeliveryStatus::Failed
            };
        }
        self.insert(d.clone());
        Ok(d)
    }

    /// Queues a fresh delivery of a finished delivery's body, with the same
    /// event id so receivers can deduplicate.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotFound`] and [`ServiceError::NotReplayable`] for a
    /// delivery that is still pending or was a test.
    pub fn replay(
        &self,
        tenant: &str,
        webhook_id: &str,
        finished: Option<Delivery>,
        now_ms: i64,
    ) -> Result<Delivery, ServiceError> {
        self.store
            .get(tenant, webhook_id)
            .ok_or(ServiceError::NotFound)?;
        let old = finished
            .filter(|d| d.webhook_id == webhook_id)
            .ok_or(ServiceError::NotFound)?;
        if !old.status.is_terminal() || old.test || old.body.is_empty() {
            return Err(ServiceError::NotReplayable);
        }
        let now = now_ms / 1000;
        let d = Delivery {
            id: new_id(now_ms)?,
            status: DeliveryStatus::Pending,
            attempts: 0,
            created_at: now,
            next_attempt_at: now,
            first_attempt_at: None,
            completed_at: None,
            replay_of: Some(old.id.clone()),
            history: Vec::new(),
            ..old
        };
        self.insert(d.clone());
        Ok(d)
    }

    /// Drops deliveries past [`RETENTION_SECS`] and expired OAuth2 tokens.
    pub fn purge(&self, now: i64) -> usize {
        self.prune_expired_tokens(now);
        self.deliveries.purge_before(now - RETENTION_SECS)
    }
}

/// Runs the dispatcher every `interval` until aborted. With a database,
/// every server runs one, and each delivery is claimed by one of them.
pub async fn run_worker(state: MgmtState, interval: Duration) {
    const BATCH: usize = 64;
    let service = Arc::clone(&state.webhooks);
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_purge = 0i64;
    let mut failing = false;
    loop {
        timer.tick().await;
        let now_ms = state.clock.now().unix_micros() / 1000;
        let result = async {
            let stored = service.vault.get();
            loop {
                let n = match stored {
                    Some(_) => service.run_stored(&state, now_ms, BATCH).await?,
                    None => service.run_due(now_ms, BATCH).await,
                };
                if n < BATCH {
                    break;
                }
            }
            if now_ms / 1000 - last_purge >= 3600 {
                let now_secs = now_ms / 1000;
                match stored {
                    Some(vault) => {
                        service.prune_expired_tokens(now_secs);
                        let cutoff = now_secs - RETENTION_SECS;
                        stored::purge_before(vault, &state.every_tenant()?, cutoff).await?;
                    }
                    None => {
                        service.purge(now_secs);
                    }
                }
                last_purge = now_secs;
            }
            Ok::<_, DbError>(())
        }
        .await;
        if let Err(e) = &result
            && !failing
        {
            tracing::warn!(error = %e, "webhook deliveries are waiting for the database");
        }
        failing = result.is_err();
    }
}
