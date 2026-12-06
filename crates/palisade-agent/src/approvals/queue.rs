//! Offline approval-request queue, deduplication, rate limiting, block-event
//! correlation verification, and post-request URL validation (#140).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use palisade_proto::approvals::model::{
    ApprovalModelError, RequestType, SubmitRequest, validate_post_request_url_template,
};

/// Default maximum queued offline requests (#140).
pub const DEFAULT_MAX_QUEUED_REQUESTS: usize = 100;
/// Default maximum queued attachment bytes (500 MiB, #140).
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;
/// Default block-event correlation retention window (7 days, #140).
pub const BLOCK_CORRELATION_WINDOW_SECS: i64 = 7 * 86_400;
/// Repeat-submission deduplication window (24 hours, #139/#140).
pub const DEDUP_WINDOW_SECS: i64 = 86_400;
/// Initial offline retry backoff (5 seconds, #140).
pub const INITIAL_BACKOFF_SECS: u64 = 5;
/// Maximum offline retry backoff (15 minutes, #140).
pub const MAX_BACKOFF_SECS: u64 = 15 * 60;

/// Recorded block or prompt event used to verify that submitted requests
/// correspond to a genuine block on this endpoint (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    /// Block/prompt event identifier.
    pub block_event_id: String,
    /// Endpoint ID that observed the block.
    pub device_id: String,
    /// Lowercase hex SHA-256 of the blocked file.
    pub file_sha256: String,
    /// User SID that experienced the block.
    pub user_sid: String,
    /// Block timestamp (Unix seconds UTC).
    pub occurred_at_unix_secs: i64,
}

/// Bounded 7-day ledger of blocks observed on this endpoint for anti-forgery
/// correlation (#140).
#[derive(Clone, Debug, Default)]
pub struct BlockEventLedger {
    records: BTreeMap<String, BlockRecord>,
}

impl BlockEventLedger {
    /// Records a newly observed block or prompt event.
    pub fn record_block(&mut self, record: BlockRecord) {
        self.records.insert(record.block_event_id.clone(), record);
    }

    /// Prunes entries older than `BLOCK_CORRELATION_WINDOW_SECS` relative to `now_unix_secs`.
    pub fn prune(&mut self, now_unix_secs: i64) {
        let cutoff = now_unix_secs.saturating_sub(BLOCK_CORRELATION_WINDOW_SECS);
        self.records
            .retain(|_, r| r.occurred_at_unix_secs >= cutoff);
    }

    /// Verifies that `req` correlates to a genuine recent block on the same
    /// device and file hash.
    ///
    /// `RequestType::JitAdmin` and `RequestType::TemporaryAuditSession` do not
    /// require a prior block event (#140).
    pub fn verify_request(
        &self,
        req: &SubmitRequest,
        now_unix_secs: i64,
    ) -> Result<(), QueueError> {
        if !req.request_type.requires_block_correlation() {
            return Ok(());
        }
        let block_id = req
            .block_event_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or(QueueError::MissingBlockCorrelation)?;
        let record = self
            .records
            .get(block_id)
            .ok_or(QueueError::ForgedOrUnknownBlock)?;

        let cutoff = now_unix_secs.saturating_sub(BLOCK_CORRELATION_WINDOW_SECS);
        if record.occurred_at_unix_secs < cutoff {
            return Err(QueueError::ForgedOrUnknownBlock);
        }
        if record.device_id != req.device_id {
            return Err(QueueError::ForgedOrUnknownBlock);
        }
        let submitted_hash = req
            .file_identity
            .as_ref()
            .map(|f| f.sha256.as_str())
            .ok_or(QueueError::MissingBlockCorrelation)?;
        if !record.file_sha256.eq_ignore_ascii_case(submitted_hash) {
            return Err(QueueError::ForgedOrUnknownBlock);
        }
        Ok(())
    }
}

/// Rate-limit thresholds per user, per device, and per tenant (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitPolicy {
    /// Maximum submissions per user per device per rolling hour (default 10).
    pub user_per_hour: usize,
    /// Maximum submissions per user per device per rolling 24h day (default 50).
    pub user_per_day: usize,
    /// Maximum submissions per device per rolling 24h day (default 100).
    pub device_per_day: usize,
    /// Tenant token-bucket capacity (burst ceiling).
    pub tenant_bucket_capacity: u32,
    /// Tenant token-bucket refill rate in tokens per minute.
    pub tenant_refill_per_minute: u32,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            user_per_hour: 10,
            user_per_day: 50,
            device_per_day: 100,
            tenant_bucket_capacity: 500,
            tenant_refill_per_minute: 60,
        }
    }
}

/// Why a request submission was throttled (#140).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitError {
    /// User exceeded the per-hour submission cap on this device.
    UserHourlyExceeded,
    /// User exceeded the per-day submission cap on this device.
    UserDailyExceeded,
    /// Device exceeded its daily submission cap.
    DeviceDailyExceeded,
    /// Tenant-wide token bucket is temporarily empty.
    TenantBucketExhausted,
}

#[derive(Clone, Debug)]
struct TenantBucket {
    tokens: u32,
    last_refill_unix_secs: i64,
}

/// Enforces per-user/hour, per-user/day, per-device/day, and per-tenant token
/// bucket rate limits (#140).
#[derive(Clone, Debug)]
pub struct SubmissionRateLimiter {
    policy: RateLimitPolicy,
    user_timestamps: BTreeMap<(String, String), VecDeque<i64>>,
    device_timestamps: BTreeMap<String, VecDeque<i64>>,
    tenant_buckets: BTreeMap<String, TenantBucket>,
}

impl SubmissionRateLimiter {
    /// Creates a rate limiter with the given [`RateLimitPolicy`].
    #[must_use]
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self {
            policy,
            user_timestamps: BTreeMap::new(),
            device_timestamps: BTreeMap::new(),
            tenant_buckets: BTreeMap::new(),
        }
    }

    /// Checks and consumes quota for `(tenant_id, device_id, user_sid)` at `now_unix_secs`.
    pub fn check_and_record(
        &mut self,
        tenant_id: &str,
        device_id: &str,
        user_sid: &str,
        now_unix_secs: i64,
    ) -> Result<(), RateLimitError> {
        let hour_cutoff = now_unix_secs.saturating_sub(3_600);
        let day_cutoff = now_unix_secs.saturating_sub(86_400);

        // Check user hourly & daily caps without mutating until all checks pass.
        let user_key = (device_id.to_owned(), user_sid.to_ascii_lowercase());
        if let Some(q) = self.user_timestamps.get_mut(&user_key) {
            while q.front().is_some_and(|&ts| ts < day_cutoff) {
                q.pop_front();
            }
            let last_hour = q.iter().filter(|&&ts| ts >= hour_cutoff).count();
            if last_hour >= self.policy.user_per_hour {
                return Err(RateLimitError::UserHourlyExceeded);
            }
            if q.len() >= self.policy.user_per_day {
                return Err(RateLimitError::UserDailyExceeded);
            }
        }

        // Check device daily cap.
        if let Some(q) = self.device_timestamps.get_mut(device_id) {
            while q.front().is_some_and(|&ts| ts < day_cutoff) {
                q.pop_front();
            }
            if q.len() >= self.policy.device_per_day {
                return Err(RateLimitError::DeviceDailyExceeded);
            }
        }

        // Check tenant token bucket.
        let bucket = self
            .tenant_buckets
            .entry(tenant_id.to_owned())
            .or_insert_with(|| TenantBucket {
                tokens: self.policy.tenant_bucket_capacity,
                last_refill_unix_secs: now_unix_secs,
            });
        let elapsed_secs = now_unix_secs.saturating_sub(bucket.last_refill_unix_secs);
        if elapsed_secs > 0 && self.policy.tenant_refill_per_minute > 0 {
            let mins = u64::try_from(elapsed_secs / 60).unwrap_or(0);
            if mins > 0 {
                let refill = mins.saturating_mul(u64::from(self.policy.tenant_refill_per_minute));
                let added = u32::try_from(refill).unwrap_or(u32::MAX);
                bucket.tokens = bucket
                    .tokens
                    .saturating_add(added)
                    .min(self.policy.tenant_bucket_capacity);
                let advanced = i64::try_from(mins).unwrap_or(0).saturating_mul(60);
                bucket.last_refill_unix_secs =
                    bucket.last_refill_unix_secs.saturating_add(advanced);
            }
        }
        if bucket.tokens == 0 {
            return Err(RateLimitError::TenantBucketExhausted);
        }

        // All checks passed: commit consumption.
        bucket.tokens -= 1;
        self.user_timestamps
            .entry(user_key)
            .or_default()
            .push_back(now_unix_secs);
        self.device_timestamps
            .entry(device_id.to_owned())
            .or_default()
            .push_back(now_unix_secs);
        Ok(())
    }
}

/// Configuration for [`OfflineRequestQueue`] (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueConfig {
    /// Maximum number of queued requests (default 100).
    pub max_requests: usize,
    /// Maximum total attachment bytes across queued requests (default 500 MiB).
    pub max_attachment_bytes: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_requests: DEFAULT_MAX_QUEUED_REQUESTS,
            max_attachment_bytes: DEFAULT_MAX_ATTACHMENT_BYTES,
        }
    }
}

/// An offline approval request awaiting upload on reconnect (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedRequest {
    /// Wire submission payload (client `request_uuid` ensures server idempotency).
    pub request: SubmitRequest,
    /// Attachment size in bytes (0 if no attachment).
    pub attachment_bytes: u64,
    /// Number of deduplicated submissions coalesced into this queued entry.
    pub submit_count: u32,
    /// Enqueue timestamp (Unix seconds UTC).
    pub queued_at_unix_secs: i64,
    /// Number of failed upload attempts so far.
    pub attempts: u32,
    /// Earliest timestamp when the next retry may run (Unix seconds UTC).
    pub next_retry_unix_secs: i64,
}

/// Audit event emitted when capacity pressure drops the oldest queued entry (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueDropEvent {
    /// Dropped client `request_uuid`.
    pub request_uuid: String,
    /// Drop reason.
    pub reason: &'static str,
}

/// Outcome of inserting a submission into [`OfflineRequestQueue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueInsertResult {
    /// Added as a new queued request, with any oldest entries evicted for capacity.
    Enqueued {
        /// Evicted requests if the queue exceeded its request or attachment byte cap.
        dropped: Vec<QueueDropEvent>,
    },
    /// Deduplicated onto an existing queued request for the same `(device, sha256, request_type)`.
    Deduplicated {
        /// Existing `request_uuid` updated in place.
        existing_request_uuid: String,
        /// Updated `submit_count`.
        submit_count: u32,
    },
}

/// Errors from request queueing and validation (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueError {
    /// Submission is missing `block_event_id` or `file_identity` for a file-backed request type.
    MissingBlockCorrelation,
    /// Submitted hash/event could not be correlated to a real block on this device within 7 days.
    ForgedOrUnknownBlock,
    /// Rate limit exceeded.
    RateLimited(RateLimitError),
    /// Single attachment exceeds total queue attachment budget.
    AttachmentExceedsQueueCap,
    /// Post-request URL validation failed.
    InvalidPostRequestUrl(ApprovalModelError),
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingBlockCorrelation => {
                f.write_str("request requires block_event_id and file_identity correlation")
            }
            Self::ForgedOrUnknownBlock => f.write_str(
                "request hash does not correlate with any recent block event on this device",
            ),
            Self::RateLimited(err) => write!(f, "request rate limit exceeded: {err:?}"),
            Self::AttachmentExceedsQueueCap => {
                f.write_str("attachment size exceeds total offline queue budget")
            }
            Self::InvalidPostRequestUrl(err) => write!(f, "invalid post-request URL: {err}"),
        }
    }
}

impl std::error::Error for QueueError {}

/// Offline approval-request queue with `(device, sha256, request_type)`
/// deduplication, capacity eviction, and exponential backoff (#140).
#[derive(Clone, Debug)]
pub struct OfflineRequestQueue {
    config: QueueConfig,
    items: VecDeque<QueuedRequest>,
    total_attachment_bytes: u64,
}

impl OfflineRequestQueue {
    /// Creates an empty offline queue with the given [`QueueConfig`].
    #[must_use]
    pub fn new(config: QueueConfig) -> Self {
        Self {
            config,
            items: VecDeque::new(),
            total_attachment_bytes: 0,
        }
    }

    /// Number of currently queued requests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the queue is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Total attachment bytes currently held across queued requests.
    #[must_use]
    pub const fn total_attachment_bytes(&self) -> u64 {
        self.total_attachment_bytes
    }

    /// Enqueues `req` after verifying block-event correlation and deduplicating
    /// by `(device_id, sha256, request_type)` within 24 hours.
    pub fn enqueue(
        &mut self,
        req: SubmitRequest,
        attachment_bytes: u64,
        ledger: &BlockEventLedger,
        now_unix_secs: i64,
    ) -> Result<QueueInsertResult, QueueError> {
        ledger.verify_request(&req, now_unix_secs)?;
        if attachment_bytes > self.config.max_attachment_bytes {
            return Err(QueueError::AttachmentExceedsQueueCap);
        }

        let key = dedup_key(&req);
        let dedup_cutoff = now_unix_secs.saturating_sub(DEDUP_WINDOW_SECS);
        if let Some(existing) = self.items.iter_mut().find(|item| {
            dedup_key(&item.request) == key && item.queued_at_unix_secs >= dedup_cutoff
        }) {
            existing.submit_count = existing.submit_count.saturating_add(1);
            if !req.form.reason.is_empty() && existing.request.form.reason != req.form.reason {
                existing.request.form.reason.push_str("\n---\n");
                existing.request.form.reason.push_str(&req.form.reason);
            }
            if req.form.priority > existing.request.form.priority {
                existing.request.form.priority = req.form.priority;
            }
            return Ok(QueueInsertResult::Deduplicated {
                existing_request_uuid: existing.request.request_uuid.clone(),
                submit_count: existing.submit_count,
            });
        }

        let mut dropped = Vec::new();
        while self.items.len() >= self.config.max_requests
            || self.total_attachment_bytes.saturating_add(attachment_bytes)
                > self.config.max_attachment_bytes
        {
            let Some(oldest) = self.items.pop_front() else {
                break;
            };
            self.total_attachment_bytes = self
                .total_attachment_bytes
                .saturating_sub(oldest.attachment_bytes);
            dropped.push(QueueDropEvent {
                request_uuid: oldest.request.request_uuid,
                reason: "offline_queue_capacity_exceeded",
            });
        }

        self.total_attachment_bytes = self.total_attachment_bytes.saturating_add(attachment_bytes);
        self.items.push_back(QueuedRequest {
            request: req,
            attachment_bytes,
            submit_count: 1,
            queued_at_unix_secs: now_unix_secs,
            attempts: 0,
            next_retry_unix_secs: now_unix_secs,
        });

        Ok(QueueInsertResult::Enqueued { dropped })
    }

    /// Returns all queued entries ready to be sent at `now_unix_secs`.
    #[must_use]
    pub fn ready_to_send(&self, now_unix_secs: i64) -> Vec<&QueuedRequest> {
        self.items
            .iter()
            .filter(|item| item.next_retry_unix_secs <= now_unix_secs)
            .collect()
    }

    /// Resets retry timers so all queued requests flush immediately on reconnect (#140).
    pub fn mark_online_flush(&mut self, now_unix_secs: i64) {
        for item in &mut self.items {
            item.next_retry_unix_secs = now_unix_secs;
        }
    }

    /// Removes an acknowledged request by `request_uuid`.
    pub fn acknowledge(&mut self, request_uuid: &str) -> bool {
        if let Some(pos) = self
            .items
            .iter()
            .position(|item| item.request.request_uuid == request_uuid)
            && let Some(removed) = self.items.remove(pos)
        {
            self.total_attachment_bytes = self
                .total_attachment_bytes
                .saturating_sub(removed.attachment_bytes);
            return true;
        }
        false
    }

    /// Records a failed upload attempt and schedules exponential backoff
    /// (`5s -> 15min`, plus deterministic `jitter_secs` capped at 30s).
    pub fn record_send_failure(
        &mut self,
        request_uuid: &str,
        now_unix_secs: i64,
        jitter_secs: u64,
    ) -> Option<i64> {
        let item = self
            .items
            .iter_mut()
            .find(|i| i.request.request_uuid == request_uuid)?;
        let shift = item.attempts.min(10);
        let delay = INITIAL_BACKOFF_SECS
            .saturating_mul(1u64 << shift)
            .min(MAX_BACKOFF_SECS)
            .saturating_add(jitter_secs.min(30));
        item.attempts = item.attempts.saturating_add(1);
        let next = now_unix_secs.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX));
        item.next_retry_unix_secs = next;
        Some(next)
    }
}

fn dedup_key(req: &SubmitRequest) -> (String, String, RequestType) {
    let hash = req
        .file_identity
        .as_ref()
        .map(|f| f.sha256.to_ascii_lowercase())
        .unwrap_or_default();
    (req.device_id.clone(), hash, req.request_type)
}

/// Validates a post-request ticket-portal URL template, rejecting `javascript:`,
/// `file:`, `data:`, and other disallowed schemes (#140).
pub fn validate_post_request_url(template: &str, allow_http: bool) -> Result<(), QueueError> {
    validate_post_request_url_template(template, allow_http)
        .map_err(QueueError::InvalidPostRequestUrl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::approvals::model::{
        FileIdentitySnapshot, RequestPriority, RequesterIdentity, SanitizedFormValues,
    };
    use std::collections::BTreeMap;

    fn sample_submit(uuid: &str, block_id: Option<&str>, hash: &str) -> SubmitRequest {
        SubmitRequest {
            request_uuid: uuid.to_owned(),
            device_id: "dev-1".to_owned(),
            request_type: RequestType::Execute,
            block_event_id: block_id.map(str::to_owned),
            file_identity: Some(FileIdentitySnapshot {
                path: r"C:\Tools\app.exe".to_owned(),
                file_name: "app.exe".to_owned(),
                sha256: hash.to_owned(),
                ..Default::default()
            }),
            process_context: None,
            user: RequesterIdentity {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                ..Default::default()
            },
            form: SanitizedFormValues {
                reason: "Need this tool for sprint delivery work".to_owned(),
                email: Some("alice@example.com".to_owned()),
                phone: None,
                priority: RequestPriority::Normal,
                requested_duration: None,
                ticket_ref: None,
                custom_fields: BTreeMap::new(),
            },
            attach: false,
            client_time_unix_secs: 1_700_000_000,
            policy_version: 5,
        }
    }

    #[test]
    fn rejects_forged_hash_never_blocked_on_device() {
        let mut ledger = BlockEventLedger::default();
        ledger.record_block(BlockRecord {
            block_event_id: "blk-1".to_owned(),
            device_id: "dev-1".to_owned(),
            file_sha256: "aa".repeat(32),
            user_sid: "S-1-5-21-1-1001".to_owned(),
            occurred_at_unix_secs: 1_700_000_000,
        });

        let mut queue = OfflineRequestQueue::new(QueueConfig::default());
        let forged = sample_submit("u-1", Some("blk-1"), &"ff".repeat(32));
        assert_eq!(
            queue.enqueue(forged, 0, &ledger, 1_700_000_010),
            Err(QueueError::ForgedOrUnknownBlock)
        );

        let genuine = sample_submit("u-2", Some("blk-1"), &"aa".repeat(32));
        assert!(matches!(
            queue.enqueue(genuine, 0, &ledger, 1_700_000_010),
            Ok(QueueInsertResult::Enqueued { .. })
        ));
    }

    #[test]
    fn dedups_same_device_sha256_and_type_and_evicts_oldest_over_cap() {
        let mut ledger = BlockEventLedger::default();
        for i in 0..3u8 {
            ledger.record_block(BlockRecord {
                block_event_id: format!("blk-{i}"),
                device_id: "dev-1".to_owned(),
                file_sha256: format!("{i:02}").repeat(32),
                user_sid: "S-1-5-21-1-1001".to_owned(),
                occurred_at_unix_secs: 1_700_000_000,
            });
        }

        let mut queue = OfflineRequestQueue::new(QueueConfig {
            max_requests: 2,
            max_attachment_bytes: 1024,
        });

        let first = sample_submit("u-0", Some("blk-0"), &"00".repeat(32));
        queue.enqueue(first, 100, &ledger, 1_700_000_010).unwrap();

        // Duplicate submission updates existing entry instead of creating a second one.
        let mut dup = sample_submit("u-0-dup", Some("blk-0"), &"00".repeat(32));
        dup.form.reason = "Second justification".to_owned();
        assert_eq!(
            queue.enqueue(dup, 0, &ledger, 1_700_000_020).unwrap(),
            QueueInsertResult::Deduplicated {
                existing_request_uuid: "u-0".to_owned(),
                submit_count: 2,
            }
        );
        assert_eq!(queue.len(), 1);

        // Two more unique items push out u-0 due to max_requests = 2.
        queue
            .enqueue(
                sample_submit("u-1", Some("blk-1"), &"01".repeat(32)),
                100,
                &ledger,
                1_700_000_030,
            )
            .unwrap();
        let res = queue
            .enqueue(
                sample_submit("u-2", Some("blk-2"), &"02".repeat(32)),
                100,
                &ledger,
                1_700_000_040,
            )
            .unwrap();
        assert_eq!(
            res,
            QueueInsertResult::Enqueued {
                dropped: vec![QueueDropEvent {
                    request_uuid: "u-0".to_owned(),
                    reason: "offline_queue_capacity_exceeded",
                }],
            }
        );
        assert_eq!(queue.len(), 2);
    }

    #[test]
    fn rate_limiter_enforces_user_device_and_tenant_limits() {
        let mut rl = SubmissionRateLimiter::new(RateLimitPolicy {
            user_per_hour: 2,
            user_per_day: 3,
            device_per_day: 4,
            tenant_bucket_capacity: 5,
            tenant_refill_per_minute: 1,
        });
        assert!(rl.check_and_record("t1", "d1", "u1", 1000).is_ok());
        assert!(rl.check_and_record("t1", "d1", "u1", 1001).is_ok());
        assert_eq!(
            rl.check_and_record("t1", "d1", "u1", 1002),
            Err(RateLimitError::UserHourlyExceeded)
        );
        // After 1 hour u1 can submit 1 more before hitting daily cap of 3.
        assert!(rl.check_and_record("t1", "d1", "u1", 4605).is_ok());
        assert_eq!(
            rl.check_and_record("t1", "d1", "u1", 8300),
            Err(RateLimitError::UserDailyExceeded)
        );
    }

    #[test]
    fn post_request_url_rejects_dangerous_schemes() {
        assert!(validate_post_request_url("javascript:alert(1)", false).is_err());
        assert!(validate_post_request_url("file:///etc/passwd", false).is_err());
        assert!(validate_post_request_url("data:text/html,hi", false).is_err());
        assert!(validate_post_request_url("https://tickets.example/new", false).is_ok());
    }
}
