//! REST API conventions, HMAC-signed cursor pagination, ETag/If-Match
//! concurrency, Idempotency-Key store, 207 batching, async job queue, rate
//! limiting, strict security headers, SSRF guard, privacy export/delete with
//! legal hold, server health indicators, and tamper-evident event search
//! (#126, #138, #185, #202, #228, #229).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use palisade_proto::events::Uuid7;
use ring::hmac;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::audit::ChainVerification;
use super::auth::{random_bytes, sha256_hex};
use super::pql::{
    PqlDomain, PqlError, PqlExecResult, StatsBucket, execute_in_memory, parse_and_validate,
};
use super::rbac::{PermSet, redact_record_fields};
use crate::health::{ClockHealth, DatabaseHealth, Health};

/// Default TTL for `Idempotency-Key` records (24 hours, #185).
pub const IDEMPOTENCY_TTL_SECS: i64 = 24 * 3600;
/// Maximum batch operations per `POST /.../batch` request (#185).
pub const MAX_BATCH_OPS: usize = 500;
/// Maximum detailed per-item entries returned in a batch response (#185).
pub const MAX_BATCH_DETAILS: usize = 100;
/// Maximum queued or running background jobs permitted per tenant.
pub const MAX_ACTIVE_JOBS_PER_TENANT: usize = 32;

/// Generates a fresh RFC 9562 UUIDv7 using `now_ms` and the OS CSPRNG,
/// returning an error if the OS CSPRNG fails (never falling back to a fixed
/// deterministic seed).
pub fn try_new_uuid7(now_ms: u64) -> Result<Uuid7, &'static str> {
    let mut bytes = random_bytes::<16>()?;
    let ts = now_ms.to_be_bytes();
    bytes[0] = ts[2];
    bytes[1] = ts[3];
    bytes[2] = ts[4];
    bytes[3] = ts[5];
    bytes[4] = ts[6];
    bytes[5] = ts[7];
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(bytes).ok_or("invalid UUIDv7 bytes")
}

/// Generates a fresh RFC 9562 UUIDv7 using `now_ms` and the OS CSPRNG.
///
/// # Panics
/// Panics only if the operating system CSPRNG fails. Request handlers should
/// prefer [`try_new_uuid7`] / `MgmtState::try_next_id` to propagate errors.
#[must_use]
#[allow(clippy::expect_used)]
pub fn new_uuid7(now_ms: u64) -> Uuid7 {
    try_new_uuid7(now_ms).expect("OS CSPRNG unavailable for UUIDv7 generation")
}

/// Validates a human-readable display name (1..=100 chars, no ASCII control
/// characters, #185).
pub fn validate_display_name(name: &str) -> Result<String, &'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 100 {
        return Err("name must be 1..=100 characters");
    }
    if trimmed.chars().any(char::is_control) {
        return Err("name must not contain control characters");
    }
    Ok(trimmed.to_owned())
}

// ============================================================================
// HMAC-Signed Cursor Pagination (#185)
// ============================================================================

/// HMAC-SHA256 signer for opaque pagination cursors.
#[derive(Clone)]
pub struct CursorSigner {
    key: hmac::Key,
}

impl std::fmt::Debug for CursorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CursorSigner(<redacted>)")
    }
}

impl CursorSigner {
    /// Creates a signer from a 32-byte secret key.
    #[must_use]
    pub fn new(secret: &[u8; 32]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }

    /// Creates a fresh random signer for in-memory / ephemeral runs.
    #[must_use]
    pub fn random() -> Self {
        let secret = random_bytes::<32>().unwrap_or([0x5a; 32]);
        Self::new(&secret)
    }

    /// Encodes and signs a cursor payload as `<b64_payload>.<b64_mac>`.
    #[must_use]
    pub fn encode(&self, payload: &CursorPayload) -> String {
        let json = serde_json::to_vec(payload).unwrap_or_default();
        let data = URL_SAFE_NO_PAD.encode(&json);
        let tag = hmac::sign(&self.key, data.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(tag.as_ref());
        format!("{data}.{sig}")
    }

    /// Verifies the HMAC tag in constant time and decodes the cursor payload.
    pub fn decode(&self, token: &str) -> Result<CursorPayload, &'static str> {
        let (data, sig) = token.split_once('.').ok_or("malformed cursor")?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| "malformed cursor")?;
        hmac::verify(&self.key, data.as_bytes(), &sig_bytes)
            .map_err(|_| "invalid cursor signature")?;
        let raw = URL_SAFE_NO_PAD
            .decode(data)
            .map_err(|_| "malformed cursor")?;
        serde_json::from_slice(&raw).map_err(|_| "malformed cursor payload")
    }
}

/// Stable `(sort_key, id)` pagination cursor payload (#185).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorPayload {
    /// Sort value of the last item returned on the previous page.
    pub sort_key: String,
    /// Tie-breaker ID of the last item returned.
    pub id: String,
}

/// Standard paginated list response envelope (#185).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PageEnvelope<T> {
    /// Items on this page.
    pub items: Vec<T>,
    /// Opaque HMAC-signed cursor to fetch the next page, if `has_more` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Whether more records exist past this page.
    pub has_more: bool,
    /// Optional total count when `?count=exact|estimate` was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}

/// Paginates an already-sorted slice of items using stable `(sort_key, id)`
/// ordering and HMAC-signed cursors. Supports `limit == 0` count-only queries.
pub fn paginate_sorted<T: Clone>(
    items: &[T],
    key_fn: impl Fn(&T) -> (String, String),
    cursor: Option<&str>,
    limit: usize,
    include_count: bool,
    signer: &CursorSigner,
) -> Result<PageEnvelope<T>, &'static str> {
    let total = include_count.then_some(u64::try_from(items.len()).unwrap_or(u64::MAX));
    if limit == 0 {
        return Ok(PageEnvelope {
            items: Vec::new(),
            next_cursor: None,
            has_more: false,
            total,
        });
    }
    let after = match cursor {
        Some(raw) if !raw.is_empty() => Some(signer.decode(raw)?),
        _ => None,
    };

    let mut filtered: Vec<&T> = items
        .iter()
        .filter(|item| match &after {
            None => true,
            Some(c) => {
                let (sk, id) = key_fn(item);
                (sk.as_str(), id.as_str()) > (c.sort_key.as_str(), c.id.as_str())
            }
        })
        .collect();

    let has_more = filtered.len() > limit;
    if has_more {
        filtered.truncate(limit);
    }
    let next_cursor = if has_more {
        filtered.last().map(|last| {
            let (sort_key, id) = key_fn(last);
            signer.encode(&CursorPayload { sort_key, id })
        })
    } else {
        None
    };
    Ok(PageEnvelope {
        items: filtered.into_iter().cloned().collect(),
        next_cursor,
        has_more,
        total,
    })
}

// ============================================================================
// Strong ETag & If-Match Concurrency (#185)
// ============================================================================

/// Formats a strong ETag from a resource `revision`.
#[must_use]
pub fn format_etag(revision: i64) -> String {
    format!("\"{revision}\"")
}

/// Parses an `If-Match` header into an expected integer revision. Returns
/// `Ok(None)` when absent or `*`, `Ok(Some(rev))` when valid, and `Err` when
/// malformed.
pub fn parse_if_match(headers: &HeaderMap) -> Result<Option<i64>, &'static str> {
    let Some(val) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let s = val.to_str().map_err(|_| "invalid If-Match header")?.trim();
    if s == "*" {
        return Ok(None);
    }
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or("If-Match must be a quoted strong ETag such as \"1\"")?;
    let rev = inner
        .parse::<i64>()
        .map_err(|_| "If-Match ETag must contain a numeric revision")?;
    Ok(Some(rev))
}

// ============================================================================
// Idempotency-Key Store (#185)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIdempotency {
    request_hash: String,
    status: u16,
    body: Value,
    expires_at_secs: i64,
}

/// Outcome of checking an `Idempotency-Key` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyCheck {
    /// Fresh key; execute handler and record result.
    Fresh,
    /// Exact replay with identical body hash; return stored `(status, body)`.
    Replay {
        /// Original HTTP status code.
        status: u16,
        /// Original JSON response body.
        body: Value,
    },
    /// Same key reused with a different request body -> return `422`.
    BodyMismatch,
    /// Same key is currently in flight in another concurrent request -> return `409`.
    InFlight,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum StoredIdempotencyState {
    InFlight {
        request_hash: String,
        expires_at_secs: i64,
    },
    Completed(StoredIdempotency),
}

/// Thread-safe 24-hour `Idempotency-Key` store scoped by `(tenant, principal, key)`.
#[derive(Debug, Default)]
pub struct IdempotencyStore {
    entries: Tracked<BTreeMap<(String, String, String), StoredIdempotencyState>>,
}

impl IdempotencyStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(
            self.entries,
            "idempotency",
            self,
            |(tenant, _, _), _| Some(tenant.clone())
        )]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<(String, String, String), StoredIdempotencyState>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Atomically checks whether `(tenant_id, principal_id, key)` was already
    /// executed or is in flight, claiming a fresh key under the same lock so
    /// concurrent duplicates cannot both execute.
    #[must_use]
    pub fn check_and_claim(
        &self,
        tenant_id: &str,
        principal_id: &str,
        key: &str,
        request_body_hash: &str,
        now_secs: i64,
    ) -> IdempotencyCheck {
        let mut guard = self.lock();
        guard.retain(|_, v| match v {
            StoredIdempotencyState::InFlight {
                expires_at_secs, ..
            } => *expires_at_secs > now_secs,
            StoredIdempotencyState::Completed(c) => c.expires_at_secs > now_secs,
        });
        let k = (
            tenant_id.to_owned(),
            principal_id.to_owned(),
            key.to_owned(),
        );
        match guard.get(&k) {
            None => {
                guard.insert(
                    k,
                    StoredIdempotencyState::InFlight {
                        request_hash: request_body_hash.to_owned(),
                        expires_at_secs: now_secs.saturating_add(300),
                    },
                );
                IdempotencyCheck::Fresh
            }
            Some(StoredIdempotencyState::InFlight { request_hash, .. }) => {
                if request_hash == request_body_hash {
                    IdempotencyCheck::InFlight
                } else {
                    IdempotencyCheck::BodyMismatch
                }
            }
            Some(StoredIdempotencyState::Completed(entry))
                if entry.request_hash == request_body_hash =>
            {
                IdempotencyCheck::Replay {
                    status: entry.status,
                    body: entry.body.clone(),
                }
            }
            Some(StoredIdempotencyState::Completed(_)) => IdempotencyCheck::BodyMismatch,
        }
    }

    /// Checks whether `(tenant_id, principal_id, key)` was already executed
    /// without mutating state.
    #[must_use]
    pub fn check(
        &self,
        tenant_id: &str,
        principal_id: &str,
        key: &str,
        request_body_hash: &str,
        now_secs: i64,
    ) -> IdempotencyCheck {
        let mut guard = self.lock();
        guard.retain(|_, v| match v {
            StoredIdempotencyState::InFlight {
                expires_at_secs, ..
            } => *expires_at_secs > now_secs,
            StoredIdempotencyState::Completed(c) => c.expires_at_secs > now_secs,
        });
        let k = (
            tenant_id.to_owned(),
            principal_id.to_owned(),
            key.to_owned(),
        );
        match guard.get(&k) {
            None => IdempotencyCheck::Fresh,
            Some(StoredIdempotencyState::InFlight { request_hash, .. }) => {
                if request_hash == request_body_hash {
                    IdempotencyCheck::InFlight
                } else {
                    IdempotencyCheck::BodyMismatch
                }
            }
            Some(StoredIdempotencyState::Completed(entry))
                if entry.request_hash == request_body_hash =>
            {
                IdempotencyCheck::Replay {
                    status: entry.status,
                    body: entry.body.clone(),
                }
            }
            Some(StoredIdempotencyState::Completed(_)) => IdempotencyCheck::BodyMismatch,
        }
    }

    /// Releases an in-flight claim when the operation fails before completing,
    /// allowing a safe retry with the same key.
    pub fn release(&self, tenant_id: &str, principal_id: &str, key: &str) {
        let mut guard = self.lock();
        let k = (
            tenant_id.to_owned(),
            principal_id.to_owned(),
            key.to_owned(),
        );
        if matches!(guard.get(&k), Some(StoredIdempotencyState::InFlight { .. })) {
            guard.remove(&k);
        }
    }

    /// Records the completed response for `(tenant_id, principal_id, key)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        tenant_id: &str,
        principal_id: &str,
        key: &str,
        request_body_hash: String,
        status: u16,
        body: Value,
        now_secs: i64,
    ) {
        let mut guard = self.lock();
        guard.insert(
            (
                tenant_id.to_owned(),
                principal_id.to_owned(),
                key.to_owned(),
            ),
            StoredIdempotencyState::Completed(StoredIdempotency {
                request_hash: request_body_hash,
                status,
                body,
                expires_at_secs: now_secs.saturating_add(IDEMPOTENCY_TTL_SECS),
            }),
        );
    }
}

// ============================================================================
// Batch 207 Multi-Status (#185)
// ============================================================================

/// Per-item outcome in a `207 Multi-Status` batch response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BatchItemResult {
    /// 0-based index of the operation in the request array.
    pub index: usize,
    /// Per-item HTTP status code (e.g. 200, 201, 400, 409).
    pub status: u16,
    /// Resulting resource ID on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Error summary on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Response body for `207 Multi-Status` batch endpoints (#185).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BatchResponse {
    /// Whether the batch ran atomically.
    pub atomic: bool,
    /// Total operations submitted.
    pub total: usize,
    /// Number of operations that succeeded.
    pub succeeded: usize,
    /// Number of operations that failed.
    pub failed: usize,
    /// Per-item details (capped at 100 entries per #185).
    pub results: Vec<BatchItemResult>,
    /// Number of additional entries omitted beyond the 100-entry cap.
    pub omitted: usize,
}

impl BatchResponse {
    /// Builds a capped `BatchResponse` from all per-item results.
    #[must_use]
    pub fn from_results(atomic: bool, all: Vec<BatchItemResult>) -> Self {
        let total = all.len();
        let succeeded = all
            .iter()
            .filter(|r| (200..300).contains(&r.status))
            .count();
        let failed = total.saturating_sub(succeeded);
        let omitted = total.saturating_sub(MAX_BATCH_DETAILS);
        let results = all.into_iter().take(MAX_BATCH_DETAILS).collect();
        Self {
            atomic,
            total,
            succeeded,
            failed,
            results,
            omitted,
        }
    }
}

// ============================================================================
// Async Background Job Queue (#126, #185)
// ============================================================================

/// Lifecycle state of an asynchronous background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Waiting in queue.
    Queued,
    /// Actively executing.
    Running,
    /// Completed successfully.
    Succeeded,
    /// Failed with an error.
    Failed,
    /// Cancelled by operator.
    Cancelled,
    /// Exhausted retries and moved to dead-letter queue.
    DeadLetter,
}

/// A background job resource returned by `202 Accepted` and `/api/v1/jobs/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackgroundJob {
    /// Job UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Job type (e.g. `export`, `privacy_export`, `deploy_fanout`, `simulation`).
    pub job_type: String,
    /// Current status.
    pub status: JobStatus,
    /// Progress percentage (`0..=100`).
    pub progress: u8,
    /// Optional result payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Optional error message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Principal who enqueued the job.
    pub created_by: String,
    /// Creation timestamp (epoch seconds).
    pub created_at_secs: i64,
    /// Optional completion timestamp (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at_secs: Option<i64>,
}

/// Thread-safe background job queue.
#[derive(Debug, Default)]
pub struct JobStore {
    jobs: Tracked<BTreeMap<String, BackgroundJob>>,
}

impl JobStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.jobs, "job", self, |_, v| Some(
            v.tenant_id.clone()
        ))]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, BackgroundJob>> {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enqueues a new background job.
    pub fn enqueue(
        &self,
        id: Uuid7,
        tenant_id: String,
        job_type: String,
        created_by: String,
        now_secs: i64,
    ) -> BackgroundJob {
        let job = BackgroundJob {
            id: id.to_string(),
            tenant_id,
            job_type,
            status: JobStatus::Queued,
            progress: 0,
            result: None,
            problem: None,
            created_by,
            created_at_secs: now_secs,
            finished_at_secs: None,
        };
        self.lock().insert(job.id.clone(), job.clone());
        job
    }

    /// Atomically enqueues a new background job only if `tenant_id` currently
    /// has fewer than `max_active_per_tenant` `Queued` or `Running` jobs.
    /// Returns `None` when the tenant is at capacity.
    pub fn try_enqueue(
        &self,
        id: Uuid7,
        tenant_id: String,
        job_type: String,
        created_by: String,
        now_secs: i64,
        max_active_per_tenant: usize,
    ) -> Option<BackgroundJob> {
        let mut guard = self.lock();
        let active = guard
            .values()
            .filter(|j| {
                j.tenant_id == tenant_id
                    && matches!(j.status, JobStatus::Queued | JobStatus::Running)
            })
            .count();
        if active >= max_active_per_tenant {
            return None;
        }
        let job = BackgroundJob {
            id: id.to_string(),
            tenant_id,
            job_type,
            status: JobStatus::Queued,
            progress: 0,
            result: None,
            problem: None,
            created_by,
            created_at_secs: now_secs,
            finished_at_secs: None,
        };
        guard.insert(job.id.clone(), job.clone());
        Some(job)
    }

    /// Marks a queued job as running. Returns `None` if the job was already
    /// cancelled or finalized.
    pub fn mark_running(&self, job_id: &str, progress: u8) -> Option<BackgroundJob> {
        let mut guard = self.lock();
        let job = guard.get_mut(job_id)?;
        if job.status != JobStatus::Queued {
            return None;
        }
        job.status = JobStatus::Running;
        job.progress = progress.min(99);
        Some(job.clone())
    }

    /// Marks an active (`Queued` or `Running`) job succeeded with its result
    /// payload. Never overwrites a `Cancelled` or already-finalized job.
    pub fn complete(&self, job_id: &str, result: Value, now_secs: i64) -> Option<BackgroundJob> {
        let mut guard = self.lock();
        let job = guard.get_mut(job_id)?;
        if !matches!(job.status, JobStatus::Queued | JobStatus::Running) {
            return None;
        }
        job.status = JobStatus::Succeeded;
        job.progress = 100;
        job.result = Some(result);
        job.finished_at_secs = Some(now_secs);
        Some(job.clone())
    }

    /// Marks an active (`Queued` or `Running`) job failed with a problem detail.
    /// Never overwrites a `Cancelled` or already-finalized job.
    pub fn fail(&self, job_id: &str, problem: String, now_secs: i64) -> Option<BackgroundJob> {
        let mut guard = self.lock();
        let job = guard.get_mut(job_id)?;
        if !matches!(job.status, JobStatus::Queued | JobStatus::Running) {
            return None;
        }
        job.status = JobStatus::Failed;
        job.problem = Some(problem);
        job.finished_at_secs = Some(now_secs);
        Some(job.clone())
    }

    /// Gets one job in `tenant_id`.
    #[must_use]
    pub fn get(&self, tenant_id: &str, job_id: &str) -> Option<BackgroundJob> {
        self.lock()
            .get(job_id)
            .filter(|j| j.tenant_id == tenant_id)
            .cloned()
    }

    /// Lists all jobs in `tenant_id`.
    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<BackgroundJob> {
        self.lock()
            .values()
            .filter(|j| j.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Cancels a queued or running job.
    pub fn cancel(&self, tenant_id: &str, job_id: &str, now_secs: i64) -> Option<BackgroundJob> {
        let mut guard = self.lock();
        let job = guard.get_mut(job_id).filter(|j| j.tenant_id == tenant_id)?;
        if matches!(job.status, JobStatus::Queued | JobStatus::Running) {
            job.status = JobStatus::Cancelled;
            job.finished_at_secs = Some(now_secs);
        }
        Some(job.clone())
    }

    /// Counts queued/running and dead-letter jobs across all tenants for health indicators.
    #[must_use]
    pub fn queue_stats(&self) -> (usize, usize) {
        let guard = self.lock();
        let active = guard
            .values()
            .filter(|j| matches!(j.status, JobStatus::Queued | JobStatus::Running))
            .count();
        let dead = guard
            .values()
            .filter(|j| j.status == JobStatus::DeadLetter)
            .count();
        (active, dead)
    }
}

// ============================================================================
// Security Response Headers & Per-IP/Route Rate Limiter (#229)
// ============================================================================

/// Tower/axum middleware that attaches OWASP ASVS L2 security headers to every
/// management response (#229).
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
        ),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    res
}

/// Sliding-window per-(IP, route-class) rate limiter returning `Retry-After`
/// seconds on overflow (#229).
#[derive(Debug)]
pub struct RateLimiter {
    window_secs: i64,
    buckets: Mutex<RateBuckets>,
}

#[derive(Debug, Default)]
struct RateBuckets {
    by_client: BTreeMap<(String, String), VecDeque<i64>>,
    /// Second of the last full sweep, so many clients at once do not make
    /// every request scan every bucket.
    swept_at: i64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(60)
    }
}

impl RateLimiter {
    /// Creates a rate limiter with a sliding window of `window_secs`.
    #[must_use]
    pub fn new(window_secs: i64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            buckets: Mutex::new(RateBuckets::default()),
        }
    }

    /// Records a request for `(client_ip, route_class)` against `max_requests`.
    /// Returns `Ok(())` if permitted or `Err(retry_after_secs)` when limited.
    /// Reclaims inactive expired buckets in bounded passes so one-off clients
    /// cannot leak memory across the lifetime of the process.
    pub fn check_and_record(
        &self,
        client_ip: &str,
        route_class: &str,
        max_requests: usize,
        now_secs: i64,
    ) -> Result<(), i64> {
        const CLEANUP_THRESHOLD: usize = 256;
        const MAX_BUCKETS: usize = 10_000;
        const SAME_SECOND_BURST_HEADROOM: usize = 1_024;

        let mut state = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let cutoff = now_secs - self.window_secs;
        let sweep = state.swept_at != now_secs;
        if sweep {
            state.swept_at = now_secs;
        }
        let guard = &mut state.by_client;
        if sweep && guard.len() >= CLEANUP_THRESHOLD {
            guard.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts <= cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if guard.len() > MAX_BUCKETS {
                evict_oldest_buckets(guard, MAX_BUCKETS);
            }
        } else if guard.len() >= MAX_BUCKETS + SAME_SECOND_BURST_HEADROOM {
            evict_oldest_buckets(guard, MAX_BUCKETS);
        }
        let q = guard
            .entry((client_ip.to_owned(), route_class.to_owned()))
            .or_default();
        while q.front().is_some_and(|&ts| ts <= cutoff) {
            q.pop_front();
        }
        if q.len() >= max_requests {
            let oldest = q.front().copied().unwrap_or(now_secs);
            let retry = (oldest + self.window_secs - now_secs).max(1);
            return Err(retry);
        }
        q.push_back(now_secs);
        Ok(())
    }
}

fn evict_oldest_buckets(guard: &mut BTreeMap<(String, String), VecDeque<i64>>, max_buckets: usize) {
    if guard.len() <= max_buckets {
        return;
    }
    let excess = guard.len() - max_buckets;
    let mut by_age: Vec<(i64, (String, String))> = guard
        .iter()
        .map(|(k, q)| (q.back().copied().unwrap_or(i64::MIN), k.clone()))
        .collect();
    if excess < by_age.len() {
        by_age.select_nth_unstable_by(excess, |a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }
    for (_, k) in by_age.into_iter().take(excess) {
        guard.remove(&k);
    }
}

// ============================================================================
// Outbound SSRF Guard (#229)
// ============================================================================

/// Error returned when an outbound integration URL fails SSRF validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfError(pub String);

impl std::fmt::Display for SsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Returns `true` if `ip` is not publicly routable (loopback, private,
/// link-local / cloud metadata, CGNAT, IPv6 ULA, reserved and so on), or is an
/// IPv6 form that reaches such an IPv4 address: mapped, compatible, NAT64 or
/// 6to4 (#229). One rule for every outbound client.
#[must_use]
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    crate::webhooks::ssrf::is_blocked_ip(ip)
}

/// Returns `true` if `ip` is a link-local or cloud metadata address (including
/// IPv6 forms embedding a link-local IPv4 address). These addresses are never
/// permitted by [`validate_outbound_url`], even when an explicit allowlist is
/// configured.
fn is_link_local_or_metadata_ip(ip: IpAddr) -> bool {
    let is_v4_link_local_or_meta =
        |v4: Ipv4Addr| v4.is_link_local() || v4 == Ipv4Addr::new(100, 100, 100, 200);
    match ip {
        IpAddr::V4(v4) => is_v4_link_local_or_meta(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let o = v6.octets();
            let siit_v4 = (s[..4].iter().all(|&x| x == 0) && s[4] == 0xFFFF && s[5] == 0)
                .then(|| Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            // fe80::/10 link-local or IPv6 cloud IMDS fd00:ec2::254
            (s[0] & 0xffc0) == 0xfe80
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || crate::webhooks::ssrf::embedded_ipv4(v6).is_some_and(is_v4_link_local_or_meta)
                || siit_v4.is_some_and(is_v4_link_local_or_meta)
        }
    }
}

fn validate_optional_port(port_part: &str) -> Result<(), SsrfError> {
    if port_part.is_empty() {
        return Ok(());
    }
    let digits = port_part
        .strip_prefix(':')
        .filter(|d| !d.is_empty() && d.len() <= 5 && d.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| SsrfError("outbound URL has an invalid port".to_owned()))?;
    match digits.parse::<u16>() {
        Ok(0) | Err(_) => Err(SsrfError("outbound URL has an invalid port".to_owned())),
        Ok(_) => Ok(()),
    }
}

/// Validates an outbound webhook or integration URL against SSRF rules (#229).
/// Rejects non-HTTPS (or non-HTTP) schemes, userinfo credentials, `localhost`,
/// `.local`/`.internal` hostnames, non-canonical IPv4 spellings, and
/// private/loopback/link-local IPs. Link-local and cloud metadata IPs are
/// denied unconditionally even when `explicit_allowlist` is configured.
pub fn validate_outbound_url(
    raw_url: &str,
    explicit_allowlist: &[String],
) -> Result<String, SsrfError> {
    let trimmed = raw_url.trim();
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(SsrfError(
            "outbound URL must not contain whitespace or control characters".to_owned(),
        ));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| SsrfError("outbound URL must use https:// or http:// scheme".to_owned()))?;
    let pre_path = rest.split(['/', '?', '#']).next().unwrap_or("");
    if pre_path.contains('\\') {
        return Err(SsrfError(
            "outbound URL authority must not contain backslashes".to_owned(),
        ));
    }
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(SsrfError("outbound URL is missing a host".to_owned()));
    }
    if authority.contains('@') {
        return Err(SsrfError(
            "outbound URL must not contain embedded userinfo credentials".to_owned(),
        ));
    }
    let host_lower = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inside, after)) = bracketed.split_once(']') else {
            return Err(SsrfError("malformed IPv6 literal in URL".to_owned()));
        };
        validate_optional_port(after)?;
        let Ok(IpAddr::V6(_)) = inside.parse::<IpAddr>() else {
            return Err(SsrfError("malformed IPv6 literal in URL".to_owned()));
        };
        inside.to_ascii_lowercase()
    } else {
        if authority.contains(['[', ']', '%']) {
            return Err(SsrfError(
                "outbound URL host contains invalid characters".to_owned(),
            ));
        }
        let raw_host = match authority.split_once(':') {
            Some((h, port)) => {
                validate_optional_port(&format!(":{port}"))?;
                h
            }
            None => authority,
        };
        crate::notify::egress::validate_host_name(raw_host)
            .map_err(|_| SsrfError(format!("outbound host '{raw_host}' is invalid")))?
    };
    if host_lower.is_empty() {
        return Err(SsrfError("outbound URL has empty host".to_owned()));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>()
        && is_link_local_or_metadata_ip(ip)
    {
        return Err(SsrfError(format!(
            "outbound IP '{ip}' is in a link-local or metadata range unconditionally blocked by SSRF policy"
        )));
    }
    if explicit_allowlist.iter().any(|allowed| {
        allowed
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&host_lower)
    }) {
        return Ok(trimmed.to_owned());
    }
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(SsrfError(format!(
            "outbound host '{host_lower}' is blocked by SSRF policy"
        )));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>()
        && is_blocked_ssrf_ip(ip)
    {
        return Err(SsrfError(format!(
            "outbound IP '{ip}' is in a private, loopback, or link-local range blocked by SSRF policy"
        )));
    }
    Ok(trimmed.to_owned())
}

// ============================================================================
// Privacy Data-Subject Export, Delete & Legal Holds (#228)
// ============================================================================

/// Kind of entity placed under legal hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LegalHoldTargetKind {
    /// Whole tenant.
    Tenant,
    /// Computer group.
    Group,
    /// Specific device ID.
    Device,
    /// Specific user SID/username.
    User,
}

/// Active or released legal hold exempting records from retention purge or
/// privacy deletion (#202, #228).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LegalHold {
    /// Hold UUIDv7.
    pub id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Target kind.
    pub target_kind: LegalHoldTargetKind,
    /// Target identifier.
    pub target_id: String,
    /// Justification reason.
    pub reason: String,
    /// Actor who placed the hold.
    pub created_by: String,
    /// Whether currently active.
    pub active: bool,
    /// Actor who released the hold, if released.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released_by: Option<String>,
    /// Creation timestamp (epoch seconds).
    pub created_at_secs: i64,
}

/// Certificate returned by `POST /api/v1/privacy/delete` (#228).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeletionCertificate {
    /// Certificate UUIDv7.
    pub certificate_id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Subject kind (`user` or `device`).
    pub subject_kind: String,
    /// Subject identifier.
    pub subject_id: String,
    /// Execution event rows deleted/pseudonymised.
    pub events_removed: u64,
    /// Admin audit rows preserved intact (immutable per ISM-1815 / #228).
    pub admin_audit_preserved: bool,
    /// Completion timestamp (epoch seconds).
    pub completed_at_secs: i64,
}

/// Thread-safe store for legal holds.
#[derive(Debug, Default)]
pub struct LegalHoldStore {
    holds: Tracked<BTreeMap<String, LegalHold>>,
}

impl LegalHoldStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.holds, "legal_hold", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, LegalHold>> {
        self.holds.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Places a new legal hold.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        id: Uuid7,
        tenant_id: String,
        target_kind: LegalHoldTargetKind,
        target_id: String,
        reason: String,
        created_by: String,
        now_secs: i64,
    ) -> LegalHold {
        let hold = LegalHold {
            id: id.to_string(),
            tenant_id,
            target_kind,
            target_id,
            reason,
            created_by,
            active: true,
            released_by: None,
            created_at_secs: now_secs,
        };
        self.lock().insert(hold.id.clone(), hold.clone());
        hold
    }

    /// Releases an active legal hold.
    pub fn release(&self, tenant_id: &str, hold_id: &str, actor: &str) -> Option<LegalHold> {
        let mut guard = self.lock();
        let hold = guard
            .get_mut(hold_id)
            .filter(|h| h.tenant_id == tenant_id)?;
        hold.active = false;
        hold.released_by = Some(actor.to_owned());
        Some(hold.clone())
    }

    /// Lists all legal holds in `tenant_id`.
    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<LegalHold> {
        self.lock()
            .values()
            .filter(|h| h.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Returns an active legal hold blocking deletion of `(kind, target_id)` or
    /// the entire tenant, using the same ASCII case-insensitive comparison as
    /// privacy deletion.
    #[must_use]
    pub fn active_hold_for(
        &self,
        tenant_id: &str,
        kind: LegalHoldTargetKind,
        target_id: &str,
    ) -> Option<LegalHold> {
        self.lock()
            .values()
            .find(|h| {
                h.tenant_id == tenant_id
                    && h.active
                    && (h.target_kind == LegalHoldTargetKind::Tenant
                        || (h.target_kind == kind && h.target_id.eq_ignore_ascii_case(target_id)))
            })
            .cloned()
    }

    /// Returns an active legal hold blocking deletion of `(kind, target_id)`
    /// across the tenant, equivalent subject identifiers found on matching
    /// event rows, and any groups those rows or the subject belong to.
    #[must_use]
    pub fn active_hold_for_subject_and_rows(
        &self,
        tenant_id: &str,
        kind: LegalHoldTargetKind,
        target_id: &str,
        equivalent_subject_ids: &[String],
        group_ids: &[String],
    ) -> Option<LegalHold> {
        self.lock()
            .values()
            .find(|h| {
                if h.tenant_id != tenant_id || !h.active {
                    return false;
                }
                match h.target_kind {
                    LegalHoldTargetKind::Tenant => true,
                    LegalHoldTargetKind::Group => group_ids
                        .iter()
                        .any(|gid| h.target_id.eq_ignore_ascii_case(gid)),
                    other if other == kind => {
                        h.target_id.eq_ignore_ascii_case(target_id)
                            || equivalent_subject_ids
                                .iter()
                                .any(|alt| h.target_id.eq_ignore_ascii_case(alt))
                    }
                    _ => false,
                }
            })
            .cloned()
    }
}

// ============================================================================
// Tamper-Evident Event Store & Saved Searches (#202)
// ============================================================================

/// Saved PQL search definition (#132, #202).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SavedSearch {
    /// Search UUIDv7.
    pub id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// PQL domain.
    pub domain: PqlDomain,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// PQL query text.
    pub query_text: String,
    /// Owner principal ID.
    pub owner_id: String,
    /// Whether visible to other users in the tenant.
    pub shared: bool,
    /// Whether pinned to the console dashboard.
    pub pinned: bool,
}

/// Search response returned by `POST /api/v1/events/search` (#202).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventSearchResponse {
    /// Matching redacted event records (when not a `| stats` query).
    pub items: Vec<Value>,
    /// Aggregation buckets (when `| stats count by` or `| top` was used).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<Vec<StatsBucket>>,
    /// Grouped field name for `stats`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats_field: Option<String>,
    /// Whether the mandatory default 7-day time bound was automatically injected.
    pub default_time_bound_applied: bool,
    /// Total matched items.
    pub total: usize,
    /// More events matched than a search returns. Narrow the query to see them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Thread-safe in-memory execution event store and saved-search repository.
#[derive(Debug, Default)]
pub struct EventSearchStore {
    events: Mutex<BTreeMap<String, Vec<Map<String, Value>>>>,
    saved_searches: Tracked<BTreeMap<String, SavedSearch>>,
}

impl EventSearchStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.saved_searches, "saved_search", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    /// Appends an execution event record for `tenant_id`.
    pub fn ingest(&self, tenant_id: &str, event: Map<String, Value>) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(tenant_id.to_owned())
            .or_default()
            .push(event);
    }

    /// Adds events read from the enrolment tables, and keeps the newest `cap`
    /// by the time they happened.
    pub(crate) fn extend_window(
        &self,
        tenant_id: &str,
        fresh: Vec<Map<String, Value>>,
        cap: usize,
    ) {
        if fresh.is_empty() {
            return;
        }
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let rows = events.entry(tenant_id.to_owned()).or_default();
        rows.extend(fresh);
        // Events can arrive long after they happened. The times are all in the
        // same RFC 3339 form, whose text sorts by time.
        let at = |r: &Map<String, Value>| r.get("occurred_at").map(ToString::to_string);
        rows.sort_by_cached_key(at);
        let excess = rows.len().saturating_sub(cap);
        rows.drain(..excess);
    }

    /// Every stored event record for `tenant_id`, unredacted, for server-side
    /// evidence assembly (#216). Callers apply their own redaction.
    #[must_use]
    pub fn records_for_tenant(&self, tenant_id: &str) -> Vec<Map<String, Value>> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// One stored event by its `id`, redacted for `caller_perms`.
    #[must_use]
    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
        caller_perms: &PermSet,
    ) -> Option<Map<String, Value>> {
        let mut row = self
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)?
            .iter()
            .find(|r| r.get("id").and_then(Value::as_str) == Some(id))
            .cloned()?;
        redact_record_fields(&mut row, caller_perms);
        Some(row)
    }

    /// Executes a PQL event search with mandatory time bound, permission checks,
    /// and field-level redaction (#131, #132, #202).
    pub fn search(
        &self,
        tenant_id: &str,
        pql_query: &str,
        caller_perms: &PermSet,
        now_secs: i64,
    ) -> Result<EventSearchResponse, PqlError> {
        let parsed = parse_and_validate(pql_query, PqlDomain::Event, caller_perms)?;
        let records = self
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)
            .cloned()
            .unwrap_or_default();

        match execute_in_memory(&parsed, &records, now_secs) {
            PqlExecResult::Records(mut rows) => {
                for row in &mut rows {
                    redact_record_fields(row, caller_perms);
                }
                let total = rows.len();
                Ok(EventSearchResponse {
                    items: rows.into_iter().map(Value::Object).collect(),
                    stats: None,
                    stats_field: None,
                    default_time_bound_applied: parsed.default_time_bound_applied,
                    total,
                    truncated: false,
                })
            }
            PqlExecResult::Stats { field, buckets } => {
                let total = buckets.len();
                Ok(EventSearchResponse {
                    items: Vec::new(),
                    stats: Some(buckets),
                    stats_field: Some(field),
                    default_time_bound_applied: parsed.default_time_bound_applied,
                    total,
                    truncated: false,
                })
            }
        }
    }

    /// Exports all stored events matching a user or device identifier (#228).
    #[must_use]
    pub fn export_subject(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject_id: &str,
    ) -> Vec<Value> {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(rows) = guard.get(tenant_id) else {
            return Vec::new();
        };
        rows.iter()
            .filter(|r| match_subject(r, subject_kind, subject_id))
            .cloned()
            .map(Value::Object)
            .collect()
    }

    /// Collects equivalent subject identifiers and group IDs from stored rows
    /// matching `(subject_kind, subject_id)` so legal-hold checks evaluate
    /// every identifier and group covered by the rows about to be deleted.
    #[must_use]
    pub fn subject_hold_identifiers(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject_id: &str,
    ) -> (Vec<String>, Vec<String>) {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(rows) = guard.get(tenant_id) else {
            return (Vec::new(), Vec::new());
        };
        let mut alt_ids = Vec::new();
        let mut group_ids = Vec::new();
        let subject_keys: &[&str] = match subject_kind {
            "user" => &["user_name", "user_sid", "user", "email"],
            "device" => &["computer_id", "device_id", "computer", "hostname"],
            _ => &[],
        };
        for row in rows {
            if !match_subject(row, subject_kind, subject_id) {
                continue;
            }
            for k in subject_keys {
                if let Some(s) = row.get(*k).and_then(Value::as_str)
                    && !alt_ids.iter().any(|x: &String| x.eq_ignore_ascii_case(s))
                {
                    alt_ids.push(s.to_owned());
                }
            }
            for gk in ["group", "group_id", "primary_group_id"] {
                if let Some(g) = row.get(gk).and_then(Value::as_str)
                    && !group_ids.iter().any(|x: &String| x.eq_ignore_ascii_case(g))
                {
                    group_ids.push(g.to_owned());
                }
            }
        }
        (alt_ids, group_ids)
    }

    /// Deletes stored events matching a user or device identifier and returns
    /// the count removed (#228).
    pub fn delete_subject(&self, tenant_id: &str, subject_kind: &str, subject_id: &str) -> u64 {
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(rows) = guard.get_mut(tenant_id) else {
            return 0;
        };
        let before = rows.len();
        rows.retain(|r| !match_subject(r, subject_kind, subject_id));
        u64::try_from(before.saturating_sub(rows.len())).unwrap_or(0)
    }

    /// Saves a validated PQL search.
    pub fn save_search(&self, search: SavedSearch) -> SavedSearch {
        self.saved_searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(search.id.clone(), search.clone());
        search
    }

    /// Lists saved searches visible to `principal_id` in `tenant_id`.
    #[must_use]
    pub fn list_saved_searches(&self, tenant_id: &str, principal_id: &str) -> Vec<SavedSearch> {
        self.saved_searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|s| s.tenant_id == tenant_id && (s.shared || s.owner_id == principal_id))
            .cloned()
            .collect()
    }

    /// Deletes a saved search by ID, requiring ownership for private searches
    /// so non-owners cannot delete another principal's private search.
    pub fn delete_saved_search_for_principal(
        &self,
        tenant_id: &str,
        principal_id: &str,
        id: &str,
    ) -> bool {
        let mut guard = self
            .saved_searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard
            .get(id)
            .is_some_and(|s| s.tenant_id == tenant_id && (s.shared || s.owner_id == principal_id))
        {
            guard.remove(id);
            true
        } else {
            false
        }
    }

    /// Deletes a saved search by ID.
    pub fn delete_saved_search(&self, tenant_id: &str, id: &str) -> bool {
        let mut guard = self
            .saved_searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.get(id).is_some_and(|s| s.tenant_id == tenant_id) {
            guard.remove(id);
            true
        } else {
            false
        }
    }
}

pub(crate) fn match_subject(row: &Map<String, Value>, kind: &str, subject_id: &str) -> bool {
    match kind {
        "user" => ["user_name", "user_sid", "user", "email"].iter().any(|k| {
            row.get(*k)
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case(subject_id))
        }),
        "device" => ["computer_id", "device_id", "computer", "hostname"]
            .iter()
            .any(|k| {
                row.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case(subject_id))
            }),
        _ => false,
    }
}

// ============================================================================
// Server Health Indicators (#138)
// ============================================================================

/// Health indicator severity level (#138).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorState {
    /// Operating normally.
    Ok,
    /// Attention recommended.
    Warning,
    /// Action required.
    Critical,
    /// Not yet measured.
    Unknown,
}

/// One structured server health indicator returned by `/api/v1/health/server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerHealthIndicator {
    /// Stable indicator identifier (e.g. `database`, `job_queue`, `audit_chain`).
    pub id: String,
    /// Current state.
    pub state: IndicatorState,
    /// Human-readable description.
    pub description: String,
    /// Remediation hint when not `ok`.
    pub remediation: String,
    /// Whether muted by an operator (audited).
    pub muted: bool,
    /// Mute justification if muted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mute_reason: Option<String>,
}

/// Snapshot returned by `GET /api/v1/health/server` (#138).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServerHealthSnapshot {
    /// Overall aggregate status (`ok`, `warning`, `critical`).
    pub overall: IndicatorState,
    /// Individual health indicators.
    pub indicators: Vec<ServerHealthIndicator>,
}

/// Builds the `/api/v1/health/server` snapshot combining process health,
/// job queue backlog, dead-letter count, audit chain verification, and any
/// operator mutes.
#[must_use]
pub fn evaluate_server_health(
    process_health: Option<&Health>,
    jobs: &JobStore,
    audit_chain: &ChainVerification,
    muted: &BTreeMap<String, String>,
) -> ServerHealthSnapshot {
    let mut indicators = Vec::new();

    // 1. Database reachability & schema state.
    let (db_state, db_desc, db_rem) = match process_health.and_then(Health::database) {
        None => (
            IndicatorState::Ok,
            "Running with in-memory development store".to_owned(),
            String::new(),
        ),
        Some(DatabaseHealth::Up) => (
            IndicatorState::Ok,
            "Database reachable, schema current, runtime role safe".to_owned(),
            String::new(),
        ),
        Some(DatabaseHealth::Down) => (
            IndicatorState::Critical,
            "Database is unreachable".to_owned(),
            "Verify Postgres connectivity and runtime credentials.".to_owned(),
        ),
        Some(DatabaseHealth::Schema(v)) => (
            IndicatorState::Critical,
            format!("Database schema verdict is {}", v.as_str()),
            "Run `palisade-server migrate verify` or `migrate up`.".to_owned(),
        ),
        Some(DatabaseHealth::RoleUnsafe) => (
            IndicatorState::Critical,
            "Runtime database role can bypass RLS".to_owned(),
            "Revoke superuser/BYPASSRLS/ownership from the runtime login.".to_owned(),
        ),
    };
    indicators.push(make_indicator("database", db_state, db_desc, db_rem, muted));

    // 2. Clock skew (ISM-0988).
    let (clk_state, clk_desc, clk_rem) = match process_health.and_then(Health::clock) {
        None => (
            IndicatorState::Unknown,
            "NTP clock monitoring not configured".to_owned(),
            "Configure [clock].ntp_servers for ISM-0988 skew monitoring.".to_owned(),
        ),
        Some(ClockHealth::Unknown) => (
            IndicatorState::Warning,
            "No NTP server answered the latest check".to_owned(),
            "Check UDP/123 egress to configured NTP servers.".to_owned(),
        ),
        Some(ClockHealth::Synced { offset_micros }) => (
            IndicatorState::Ok,
            format!("Clock synced (offset {offset_micros} us)"),
            String::new(),
        ),
        Some(ClockHealth::Skewed { offset_micros }) => (
            IndicatorState::Critical,
            format!("Clock skew exceeds threshold ({offset_micros} us)"),
            "Synchronise host system clock immediately.".to_owned(),
        ),
    };
    indicators.push(make_indicator(
        "clock_skew",
        clk_state,
        clk_desc,
        clk_rem,
        muted,
    ));

    // 3. Job queue depth & dead-letter count.
    let (active_jobs, dead_jobs) = jobs.queue_stats();
    let jq_state = if active_jobs > 1000 {
        IndicatorState::Critical
    } else if active_jobs > 100 {
        IndicatorState::Warning
    } else {
        IndicatorState::Ok
    };
    indicators.push(make_indicator(
        "job_queue",
        jq_state,
        format!("{active_jobs} active background job(s)"),
        if jq_state == IndicatorState::Ok {
            String::new()
        } else {
            "Inspect background job workers and database throughput.".to_owned()
        },
        muted,
    ));

    let dl_state = if dead_jobs > 0 {
        IndicatorState::Warning
    } else {
        IndicatorState::Ok
    };
    indicators.push(make_indicator(
        "dead_letter_jobs",
        dl_state,
        format!("{dead_jobs} dead-letter job(s)"),
        if dead_jobs > 0 {
            "Review failed jobs via /api/v1/jobs and retry or purge.".to_owned()
        } else {
            String::new()
        },
        muted,
    ));

    // 4. Audit hash-chain integrity (ISM-1815).
    let (ac_state, ac_desc, ac_rem) = if audit_chain.valid {
        (
            IndicatorState::Ok,
            format!(
                "Admin audit hash chain verified ({} record(s), latest seq {})",
                audit_chain.checked_count, audit_chain.latest_seq
            ),
            String::new(),
        )
    } else {
        (
            IndicatorState::Critical,
            audit_chain
                .error
                .clone()
                .unwrap_or_else(|| "Admin audit hash chain broken".to_owned()),
            "Investigate potential log tampering immediately with `palisade-server audit verify`."
                .to_owned(),
        )
    };
    indicators.push(make_indicator(
        "audit_chain",
        ac_state,
        ac_desc,
        ac_rem,
        muted,
    ));

    let mut overall = IndicatorState::Ok;
    for ind in &indicators {
        if ind.muted {
            continue;
        }
        match ind.state {
            IndicatorState::Critical => overall = IndicatorState::Critical,
            IndicatorState::Warning if overall != IndicatorState::Critical => {
                overall = IndicatorState::Warning;
            }
            _ => {}
        }
    }

    ServerHealthSnapshot {
        overall,
        indicators,
    }
}

fn make_indicator(
    id: &str,
    state: IndicatorState,
    description: String,
    remediation: String,
    muted: &BTreeMap<String, String>,
) -> ServerHealthIndicator {
    let mute_reason = muted.get(id).cloned();
    ServerHealthIndicator {
        id: id.to_owned(),
        state,
        description,
        remediation,
        muted: mute_reason.is_some(),
        mute_reason,
    }
}

/// Computes SHA-256 hex digest of raw request bytes for idempotency checks.
#[must_use]
pub fn hash_request_bytes(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    sha256_hex(&text)
}

/// Builds a `StatusCode::MULTI_STATUS` (207) HTTP response for batch operations.
pub fn multi_status_response(batch: &BatchResponse) -> (StatusCode, axum::Json<BatchResponse>) {
    (StatusCode::MULTI_STATUS, axum::Json(batch.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hmac_signed_cursor_rejects_tampering_and_paginates_stably() {
        let signer = CursorSigner::new(&[7u8; 32]);
        let items: Vec<(String, String)> = (1..=5)
            .map(|i| (format!("2026-01-0{i}"), format!("id-{i}")))
            .collect();

        let p1 = paginate_sorted(&items, Clone::clone, None, 2, true, &signer).unwrap();
        assert_eq!(p1.items.len(), 2);
        assert!(p1.has_more);
        assert_eq!(p1.total, Some(5));

        let c1 = p1.next_cursor.as_deref().unwrap();
        let p2 = paginate_sorted(&items, Clone::clone, Some(c1), 2, false, &signer).unwrap();
        assert_eq!(p2.items.len(), 2);
        assert_eq!(p2.items[0].1, "id-3");
        assert!(p2.has_more);

        // Tampering with cursor fails signature check.
        let tampered = format!("{c1}x");
        assert!(paginate_sorted(&items, Clone::clone, Some(&tampered), 2, false, &signer).is_err());

        // Count-only request (`limit = 0`).
        let count_only = paginate_sorted(&items, Clone::clone, None, 0, true, &signer).unwrap();
        assert!(count_only.items.is_empty());
        assert_eq!(count_only.total, Some(5));
    }

    #[test]
    fn idempotency_store_replays_identical_and_rejects_mismatch() {
        let store = IdempotencyStore::default();
        assert_eq!(
            store.check("t1", "u1", "k1", "hash-a", 1000),
            IdempotencyCheck::Fresh
        );
        store.record(
            "t1",
            "u1",
            "k1",
            "hash-a".to_owned(),
            201,
            json!({"id": "1"}),
            1000,
        );
        assert_eq!(
            store.check("t1", "u1", "k1", "hash-a", 1005),
            IdempotencyCheck::Replay {
                status: 201,
                body: json!({"id": "1"}),
            }
        );
        assert_eq!(
            store.check("t1", "u1", "k1", "hash-b", 1005),
            IdempotencyCheck::BodyMismatch
        );
    }

    #[test]
    fn ssrf_guard_blocks_private_loopback_metadata_and_allows_public_or_allowlisted() {
        for bad in [
            "http://127.0.0.1:8080/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://192.168.1.5/admin",
            "https://172.16.0.10/x",
            "https://[::1]/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://[fd00::1]/x",
            "https://localhost/api",
            "file:///etc/passwd",
            "https://user:pass@example.com/hook",
        ] {
            assert!(
                validate_outbound_url(bad, &[]).is_err(),
                "expected SSRF block for {bad}"
            );
        }
        assert!(validate_outbound_url("https://hooks.example.com/palisade", &[]).is_ok());
        assert!(
            validate_outbound_url("https://10.20.30.40/hook", &["10.20.30.40".to_owned()]).is_ok()
        );

        // Hardened authority delimiters, trailing dots, non-standard IPv4 forms,
        // and unconditional link-local/metadata IP denial.
        for bad in [
            "https://127.0.0.1?q=1",
            "https://127.0.0.1#frag",
            "https://127.0.0.1\\path",
            "https://hooks.example.com\\@127.0.0.1/",
            "https://localhost./api",
            "https://sub.localhost./api",
            "https://service.local./api",
            "https://meta.internal./api",
            "https://127.1/hook",
            "https://0177.0.0.1/hook",
            "https://0x7f.0.0.1/hook",
            "https://2130706433/hook",
            "https://0x7f000001/hook",
            "https://[::1/bad",
        ] {
            assert!(
                validate_outbound_url(bad, &[]).is_err(),
                "expected hardened SSRF block for {bad}"
            );
        }
        // Link-local and metadata IPs are denied even when explicitly allowlisted.
        for (url, allow) in [
            (
                "https://169.254.169.254/latest/meta-data/",
                "169.254.169.254",
            ),
            (
                "https://[::ffff:169.254.169.254]/latest/",
                "::ffff:169.254.169.254",
            ),
            ("https://[fe80::1]/hook", "fe80::1"),
            ("https://[fd00:ec2::254]/latest/", "fd00:ec2::254"),
        ] {
            assert!(
                validate_outbound_url(url, &[allow.to_owned()]).is_err(),
                "link-local/metadata {url} must not be bypassable via allowlist"
            );
        }
    }

    #[test]
    fn rate_limiter_evicts_oldest_activity_buckets_beyond_cap() {
        let rl = RateLimiter::new(60);
        // Fill 9,000 buckets at t=1000 and 2,000 newer buckets at t=1010.
        for i in 0..9_000_u32 {
            assert!(
                rl.check_and_record(&format!("old-{i:05}"), "mgmt_api", 2, 1_000)
                    .is_ok()
            );
        }
        for i in 0..2_000_u32 {
            assert!(
                rl.check_and_record(&format!("new-{i:05}"), "mgmt_api", 2, 1_010)
                    .is_ok()
            );
        }
        // Trigger a new-second sweep at t=1011 (well within the 60s window so
        // no entries are expired yet). MAX_BUCKETS (10_000) must still hold.
        assert!(rl.check_and_record("probe", "mgmt_api", 2, 1_011).is_ok());
        let map = &rl.buckets.lock().unwrap().by_client;
        assert!(
            map.len() <= 10_001,
            "bucket count must stay bounded near MAX_BUCKETS, got {}",
            map.len()
        );
        // Newer buckets (t=1010) must be retained while oldest (t=1000) were evicted.
        assert!(map.contains_key(&("new-00000".to_owned(), "mgmt_api".to_owned())));
        assert!(map.contains_key(&("new-01999".to_owned(), "mgmt_api".to_owned())));
        assert!(!map.contains_key(&("old-00000".to_owned(), "mgmt_api".to_owned())));
    }

    #[test]
    fn job_store_try_enqueue_caps_active_jobs_per_tenant() {
        let jobs = JobStore::default();
        let j1 = jobs
            .try_enqueue(
                new_uuid7(1_700_000_000_000),
                "t1".to_owned(),
                "export".to_owned(),
                "u1".to_owned(),
                1000,
                2,
            )
            .expect("first job fits");
        assert!(
            jobs.try_enqueue(
                new_uuid7(1_700_000_000_001),
                "t1".to_owned(),
                "export".to_owned(),
                "u1".to_owned(),
                1001,
                2,
            )
            .is_some()
        );
        // Third active job for t1 is rejected, while another tenant t2 succeeds.
        assert!(
            jobs.try_enqueue(
                new_uuid7(1_700_000_000_002),
                "t1".to_owned(),
                "export".to_owned(),
                "u1".to_owned(),
                1002,
                2,
            )
            .is_none()
        );
        assert!(
            jobs.try_enqueue(
                new_uuid7(1_700_000_000_003),
                "t2".to_owned(),
                "export".to_owned(),
                "u2".to_owned(),
                1003,
                2,
            )
            .is_some()
        );
        // Completing one active job frees a slot for t1.
        assert!(jobs.complete(&j1.id, json!({"ok": true}), 1004).is_some());
        assert!(
            jobs.try_enqueue(
                new_uuid7(1_700_000_000_004),
                "t1".to_owned(),
                "export".to_owned(),
                "u1".to_owned(),
                1005,
                2,
            )
            .is_some()
        );
    }

    #[test]
    fn rate_limiter_stays_fast_with_many_clients() {
        let rl = RateLimiter::new(60);
        let started = std::time::Instant::now();
        for i in 0..20_000_u32 {
            assert!(
                rl.check_and_record(&i.to_string(), "mgmt_api", 1, 1_000)
                    .is_ok()
            );
        }
        // One sweep per request took minutes here; one per second takes none.
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert!(rl.check_and_record("7", "mgmt_api", 1, 1_001).is_err());
        assert!(rl.check_and_record("7", "mgmt_api", 1, 1_061).is_ok());
        assert_eq!(rl.buckets.lock().unwrap().by_client.len(), 1);
    }

    #[test]
    fn rate_limiter_enforces_window_and_returns_retry_after() {
        let rl = RateLimiter::new(60);
        assert!(rl.check_and_record("198.51.100.1", "auth", 2, 1000).is_ok());
        assert!(rl.check_and_record("198.51.100.1", "auth", 2, 1001).is_ok());
        let retry = rl
            .check_and_record("198.51.100.1", "auth", 2, 1002)
            .unwrap_err();
        assert_eq!(retry, 58);
        assert!(rl.check_and_record("198.51.100.1", "auth", 2, 1061).is_ok());
    }

    #[test]
    fn idempotency_in_flight_job_cancel_race_and_case_insensitive_legal_holds() {
        // 1. Atomic check_and_claim detects concurrent in-flight key and release frees it.
        let idem = IdempotencyStore::default();
        assert_eq!(
            idem.check_and_claim("t1", "u1", "k-fly", "h1", 1000),
            IdempotencyCheck::Fresh
        );
        assert_eq!(
            idem.check_and_claim("t1", "u1", "k-fly", "h1", 1001),
            IdempotencyCheck::InFlight
        );
        assert_eq!(
            idem.check_and_claim("t1", "u1", "k-fly", "h2", 1001),
            IdempotencyCheck::BodyMismatch
        );
        idem.release("t1", "u1", "k-fly");
        assert_eq!(
            idem.check_and_claim("t1", "u1", "k-fly", "h1", 1002),
            IdempotencyCheck::Fresh
        );

        // 2. Cancelled job is never overwritten by a late complete() call.
        let jobs = JobStore::default();
        let job = jobs.enqueue(
            new_uuid7(1_700_000_000_000),
            "t1".to_owned(),
            "export".to_owned(),
            "u1".to_owned(),
            1000,
        );
        assert!(jobs.cancel("t1", &job.id, 1005).is_some());
        assert!(jobs.complete(&job.id, json!({"ok": true}), 1010).is_none());
        assert_eq!(
            jobs.get("t1", &job.id).unwrap().status,
            JobStatus::Cancelled
        );

        // 3. Legal holds match case-insensitively and across group membership.
        let holds = LegalHoldStore::default();
        holds.create(
            new_uuid7(1_700_000_000_000),
            "t1".to_owned(),
            LegalHoldTargetKind::User,
            "Alice@Example.com".to_owned(),
            "litigation".to_owned(),
            "admin".to_owned(),
            1000,
        );
        assert!(
            holds
                .active_hold_for("t1", LegalHoldTargetKind::User, "alice@example.com")
                .is_some()
        );
        holds.create(
            new_uuid7(1_700_000_000_000),
            "t1".to_owned(),
            LegalHoldTargetKind::Group,
            "grp-finance".to_owned(),
            "audit".to_owned(),
            "admin".to_owned(),
            1000,
        );
        assert!(
            holds
                .active_hold_for_subject_and_rows(
                    "t1",
                    LegalHoldTargetKind::Device,
                    "dev-1",
                    &["dev-1".to_owned()],
                    &["GRP-FINANCE".to_owned()],
                )
                .is_some()
        );
    }
}
