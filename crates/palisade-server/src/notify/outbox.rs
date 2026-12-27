//! The notification outbox (#205): every routed message gets a row with a
//! status (`queued | sent | failed | suppressed`), and failed sends are
//! retried with bounded exponential backoff.
//!
//! [`OutboxStore`] is the storage seam. [`MemoryOutbox`] is the in-process
//! implementation; a Postgres implementation keeps the same contract (one
//! row per message keyed by
//! `(tenant_id, event_id, rule_id, channel_id, recipient)`, so re-routing the
//! same event never sends twice and distinct tenants never collide).
//!
//! Rows hold the rendered message and the recipient address, never a
//! secret: channel credentials are resolved at send time.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::NotifyError;
use super::router::ChannelKind;
use super::template::RenderedMessage;

/// Delivery status shown to admins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Waiting to be sent (first attempt, retry, or digest window).
    Queued,
    /// Delivered.
    Sent,
    /// Gave up: a permanent error or the attempt limit.
    Failed,
    /// Dropped by policy (preferences, folded into a digest).
    Suppressed,
}

/// Retry policy: exponential backoff from `base_secs`, doubling, capped at
/// `max_delay_secs`, for at most `max_attempts` attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Total attempts, including the first.
    pub max_attempts: u32,
    /// Delay after the first failure, seconds.
    pub base_secs: u64,
    /// Longest delay, seconds.
    pub max_delay_secs: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 6,
            base_secs: 30,
            max_delay_secs: 3600,
        }
    }
}

impl RetryPolicy {
    /// The delay before attempt `attempts + 1`, after `attempts` failures,
    /// honouring a server's `Retry-After` up to the cap.
    #[must_use]
    pub fn delay_secs(&self, attempts: u32, retry_after: Option<u64>) -> u64 {
        let exp = attempts.saturating_sub(1).min(30);
        let backoff = self.base_secs.saturating_mul(1u64 << exp);
        backoff
            .max(retry_after.unwrap_or(0))
            .min(self.max_delay_secs)
    }
}

/// One outbox row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    /// Row id.
    pub id: u64,
    /// Tenant id.
    pub tenant_id: String,
    /// The event id.
    pub event_id: String,
    /// The event type name.
    pub event_type: String,
    /// The rule id.
    pub rule_id: String,
    /// The channel id.
    pub channel_id: String,
    /// The channel kind.
    pub kind: ChannelKind,
    /// The recipient key (user id, `addr:<email>` or `channel:<id>`).
    pub recipient: String,
    /// The recipient email address, for email channels.
    pub address: Option<String>,
    /// The rendered message.
    pub message: RenderedMessage,
    /// Status.
    pub status: Status,
    /// Attempts made.
    pub attempts: u32,
    /// Earliest next attempt, epoch seconds.
    pub next_attempt_at: i64,
    /// The last error, redacted, for the admin view.
    pub last_error: Option<String>,
    /// Digest window `(start, length)` if the row waits for a digest.
    pub digest_window: Option<(i64, i64)>,
    /// When the row was created, epoch seconds.
    pub created_at: i64,
    /// When the row was sent, epoch seconds.
    pub sent_at: Option<i64>,
    /// The id of the digest row this one was folded into.
    pub folded_into: Option<u64>,
}

/// The uniqueness key of a row:
/// `(tenant_id, event_id, rule_id, channel_id, recipient)`.
pub type DedupKey = (String, String, String, String, String);

impl OutboxEntry {
    /// The deduplication key.
    #[must_use]
    pub fn dedup_key(&self) -> DedupKey {
        (
            self.tenant_id.clone(),
            self.event_id.clone(),
            self.rule_id.clone(),
            self.channel_id.clone(),
            self.recipient.clone(),
        )
    }
}

/// Outbox storage.
pub trait OutboxStore: Send + Sync {
    /// Inserts `entry` (its `id` is assigned). Returns the id, or `None`
    /// if a row with the same dedup key already exists.
    fn insert(&self, entry: OutboxEntry) -> Option<u64>;
    /// Queued, non-digest rows due at `now_secs`, oldest first, at most
    /// `limit`.
    fn due(&self, now_secs: i64, limit: usize) -> Vec<OutboxEntry>;
    /// Queued digest rows whose window ended by `now_secs`.
    fn digest_ready(&self, now_secs: i64) -> Vec<OutboxEntry>;
    /// Replaces the row with the same id.
    fn update(&self, entry: &OutboxEntry);
    /// Rows for `tenant_id`, newest first, optionally filtered by status.
    fn list(&self, tenant_id: &str, status: Option<Status>) -> Vec<OutboxEntry>;
}

/// An in-memory [`OutboxStore`].
#[derive(Debug, Default)]
pub struct MemoryOutbox {
    inner: Mutex<(u64, BTreeMap<u64, OutboxEntry>)>,
}

impl OutboxStore for MemoryOutbox {
    fn insert(&self, mut entry: OutboxEntry) -> Option<u64> {
        let mut g = self.inner.lock().ok()?;
        let key = entry.dedup_key();
        if g.1.values().any(|e| e.dedup_key() == key) {
            return None;
        }
        g.0 += 1;
        entry.id = g.0;
        let id = entry.id;
        g.1.insert(id, entry);
        Some(id)
    }

    fn due(&self, now_secs: i64, limit: usize) -> Vec<OutboxEntry> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        let mut v: Vec<OutboxEntry> =
            g.1.values()
                .filter(|e| {
                    e.status == Status::Queued
                        && e.digest_window.is_none()
                        && e.next_attempt_at <= now_secs
                })
                .cloned()
                .collect();
        v.sort_by_key(|e| (e.next_attempt_at, e.id));
        v.truncate(limit);
        v
    }

    fn digest_ready(&self, now_secs: i64) -> Vec<OutboxEntry> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        g.1.values()
            .filter(|e| {
                e.status == Status::Queued
                    && e.digest_window
                        .is_some_and(|(start, len)| start.saturating_add(len) <= now_secs)
            })
            .cloned()
            .collect()
    }

    fn update(&self, entry: &OutboxEntry) {
        if let Ok(mut g) = self.inner.lock()
            && let Some(slot) = g.1.get_mut(&entry.id)
        {
            *slot = entry.clone();
        }
    }

    fn list(&self, tenant_id: &str, status: Option<Status>) -> Vec<OutboxEntry> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        g.1.values()
            .rev()
            .filter(|e| e.tenant_id == tenant_id && status.is_none_or(|s| e.status == s))
            .cloned()
            .collect()
    }
}

/// Applies the result of one send attempt to `entry`.
pub fn record_attempt(
    entry: &mut OutboxEntry,
    result: Result<(), NotifyError>,
    policy: &RetryPolicy,
    now_secs: i64,
) {
    entry.attempts = entry.attempts.saturating_add(1);
    match result {
        Ok(()) => {
            entry.status = Status::Sent;
            entry.sent_at = Some(now_secs);
            entry.last_error = None;
        }
        Err(e) => {
            entry.last_error = Some(crate::redact::redact_text(&e.to_string()));
            let retry_after = match &e {
                NotifyError::Delivery {
                    retry_after_secs, ..
                } => *retry_after_secs,
                _ => None,
            };
            if e.is_retryable() && entry.attempts < policy.max_attempts {
                let delay = policy.delay_secs(entry.attempts, retry_after);
                entry.next_attempt_at =
                    now_secs.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX));
            } else {
                entry.status = Status::Failed;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::template::Card;

    pub fn entry(event: &str, recipient: &str) -> OutboxEntry {
        OutboxEntry {
            id: 0,
            tenant_id: "t1".into(),
            event_id: event.into(),
            event_type: "alert".into(),
            rule_id: "r".into(),
            channel_id: "mail".into(),
            kind: ChannelKind::Email,
            recipient: recipient.into(),
            address: Some(format!("{recipient}@example.com")),
            message: RenderedMessage {
                subject: "s".into(),
                text: "t".into(),
                html: "h".into(),
                card: Card {
                    title: "s".into(),
                    summary: "t".into(),
                    colour: "#000000".into(),
                    facts: vec![],
                    buttons: vec![],
                },
                custom_json: None,
            },
            status: Status::Queued,
            attempts: 0,
            next_attempt_at: 0,
            last_error: None,
            digest_window: None,
            created_at: 0,
            sent_at: None,
            folded_into: None,
        }
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        let p = RetryPolicy::default();
        assert_eq!(p.delay_secs(1, None), 30);
        assert_eq!(p.delay_secs(2, None), 60);
        assert_eq!(p.delay_secs(3, None), 120);
        assert_eq!(p.delay_secs(20, None), 3600);
        assert_eq!(p.delay_secs(u32::MAX, None), 3600);
        assert_eq!(p.delay_secs(1, Some(500)), 500);
        assert_eq!(p.delay_secs(1, Some(999_999)), 3600);
    }

    #[test]
    fn retryable_failures_are_rescheduled_until_the_attempt_limit() {
        let p = RetryPolicy {
            max_attempts: 3,
            base_secs: 10,
            max_delay_secs: 100,
        };
        let mut e = entry("e", "a");
        record_attempt(&mut e, Err(NotifyError::retryable("503")), &p, 1000);
        assert_eq!(
            (e.status, e.attempts, e.next_attempt_at),
            (Status::Queued, 1, 1010)
        );
        record_attempt(&mut e, Err(NotifyError::retryable("503")), &p, 1010);
        assert_eq!((e.status, e.next_attempt_at), (Status::Queued, 1030));
        record_attempt(&mut e, Err(NotifyError::retryable("503")), &p, 1030);
        assert_eq!(e.status, Status::Failed);
        assert_eq!(e.attempts, 3);
    }

    #[test]
    fn permanent_failures_fail_at_once() {
        let mut e = entry("e", "a");
        record_attempt(
            &mut e,
            Err(NotifyError::permanent("400 bad request")),
            &RetryPolicy::default(),
            0,
        );
        assert_eq!(e.status, Status::Failed);
        assert!(e.last_error.as_deref().unwrap().contains("400"));
    }

    #[test]
    fn success_marks_sent_and_clears_the_error() {
        let mut e = entry("e", "a");
        e.last_error = Some("x".into());
        record_attempt(&mut e, Ok(()), &RetryPolicy::default(), 77);
        assert_eq!(
            (e.status, e.sent_at, e.last_error),
            (Status::Sent, Some(77), None)
        );
    }

    #[test]
    fn errors_stored_in_the_outbox_are_redacted() {
        let mut e = entry("e", "a");
        record_attempt(
            &mut e,
            Err(NotifyError::retryable(
                "server said Authorization: Bearer abc.def.ghi",
            )),
            &RetryPolicy::default(),
            0,
        );
        assert!(!e.last_error.unwrap().contains("abc.def.ghi"));
    }

    #[test]
    fn the_same_event_rule_channel_and_recipient_is_stored_once() {
        let o = MemoryOutbox::default();
        assert_eq!(o.insert(entry("e1", "a")), Some(1));
        assert_eq!(o.insert(entry("e1", "a")), None);
        assert_eq!(o.insert(entry("e1", "b")), Some(2));
        // A different tenant with the same event/rule/channel/recipient must not collide.
        let mut tenant2 = entry("e1", "a");
        tenant2.tenant_id = "t2".into();
        assert_eq!(o.insert(tenant2), Some(3));
    }

    #[test]
    fn due_returns_only_queued_rows_whose_time_has_come() {
        let o = MemoryOutbox::default();
        let mut later = entry("e2", "a");
        later.next_attempt_at = 100;
        let mut digest = entry("e3", "a");
        digest.digest_window = Some((0, 3600));
        let mut sent = entry("e4", "a");
        sent.status = Status::Sent;
        for e in [entry("e1", "a"), later, digest, sent] {
            o.insert(e);
        }
        let ids: Vec<String> = o.due(50, 10).into_iter().map(|e| e.event_id).collect();
        assert_eq!(ids, ["e1"]);
        assert_eq!(o.due(100, 10).len(), 2);
        assert_eq!(o.due(100, 1).len(), 1);
        assert!(o.digest_ready(3599).is_empty());
        assert_eq!(o.digest_ready(3600).len(), 1);
    }

    #[test]
    fn list_filters_by_tenant_and_status() {
        let o = MemoryOutbox::default();
        let mut other = entry("e2", "a");
        other.tenant_id = "t2".into();
        o.insert(entry("e1", "a"));
        o.insert(other);
        assert_eq!(o.list("t1", None).len(), 1);
        assert_eq!(o.list("t1", Some(Status::Queued)).len(), 1);
        assert!(o.list("t1", Some(Status::Sent)).is_empty());
    }
}
