//! Generic inbound approval webhook (#144).
//!
//! `POST /api/v1/approvals/channels/inbound/{integration_id}` accepts a
//! configured JSON shape from automation (orchestration tools, ticketing
//! systems, scripts). It is verified with
//! `X-Palisade-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`
//! inside a five-minute window; one integration may hold several `v1`
//! values during secret rotation.
//!
//! The request id, the outcome and optional metadata are extracted with a
//! JSON Pointer mapping (RFC 6901, for example `/approval/request_id`), and
//! the outcome value goes through a mapping table
//! (`{"approved": "approve", "rejected": "reject", ...}`); unmapped values
//! and `pending` are acknowledged without action.
//!
//! The decision is recorded as the integration's **service approver**, a
//! Palisade user whose RBAC bindings cap what the integration can decide.
//! A required `Idempotency-Key` header makes retries safe: the first
//! response for a key is replayed for 24 hours. Each integration is rate
//! limited.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::gateway::ChannelOutcome;
use super::{hmac_hex, hmac_verify_hex};
use crate::mgmt::tracked::{Part, TouchMap, Tracked, lock_tracked};

/// Signature header name.
pub const SIGNATURE_HEADER: &str = "x-palisade-signature";
/// Idempotency header name.
pub const IDEMPOTENCY_HEADER: &str = "idempotency-key";
/// Accepted clock skew: 5 minutes.
pub const REPLAY_WINDOW_SECS: i64 = 300;
/// How long an idempotency key is remembered: 24 hours.
pub const IDEMPOTENCY_TTL_SECS: i64 = 86_400;
/// Longest idempotency key.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
/// Requests per integration per minute.
pub const RATE_LIMIT_PER_MIN: usize = 60;
/// Largest accepted body.
pub const MAX_BODY_LEN: usize = 64 * 1024;
/// How long an in-flight claim is held before being treated as abandoned: 2 minutes.
pub const INFLIGHT_TTL_SECS: i64 = 120;
/// Most remembered idempotency keys kept per integration.
pub const MAX_IDEMPOTENCY_KEYS_PER_INTEGRATION: usize = 512;
/// Most remembered idempotency keys kept across all integrations.
pub const MAX_IDEMPOTENCY_KEYS: usize = 4096;
/// Most remembered signed-request replay entries kept per integration.
pub const MAX_REPLAY_ENTRIES_PER_INTEGRATION: usize = 512;
/// Most remembered signed-request replay entries kept across all integrations.
pub const MAX_REPLAY_ENTRIES: usize = 4096;

/// What a mapped external value means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappedOutcome {
    /// Quick approve.
    Approve,
    /// Quick reject.
    Reject,
    /// Still pending: acknowledge, no action.
    Pending,
}

/// Where the fields are in the posted JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundMapping {
    /// JSON Pointer to the request id.
    pub request_id_pointer: String,
    /// JSON Pointer to the outcome value.
    pub outcome_pointer: String,
    /// Optional JSON Pointer to the revision.
    #[serde(default)]
    pub revision_pointer: Option<String>,
    /// Optional JSON Pointer to an external ticket id.
    #[serde(default)]
    pub ticket_id_pointer: Option<String>,
    /// Optional JSON Pointer to a comment.
    #[serde(default)]
    pub comment_pointer: Option<String>,
    /// External value (case-insensitive) to outcome.
    pub outcome_values: BTreeMap<String, MappedOutcome>,
}

impl InboundMapping {
    /// Validates pointers and the value table.
    ///
    /// # Errors
    ///
    /// A message naming the invalid field.
    pub fn validate(&self) -> Result<(), &'static str> {
        let ok = |p: &str| p.starts_with('/') && p.len() <= 256;
        if !ok(&self.request_id_pointer) || !ok(&self.outcome_pointer) {
            return Err("pointers must be JSON Pointers starting with '/'");
        }
        for p in [
            &self.revision_pointer,
            &self.ticket_id_pointer,
            &self.comment_pointer,
        ]
        .into_iter()
        .flatten()
        {
            if !ok(p) {
                return Err("pointers must be JSON Pointers starting with '/'");
            }
        }
        if self.outcome_values.is_empty() || self.outcome_values.len() > 32 {
            return Err("outcome_values must have 1..=32 entries");
        }
        if !self
            .outcome_values
            .values()
            .any(|v| matches!(v, MappedOutcome::Approve | MappedOutcome::Reject))
        {
            return Err("outcome_values must map at least one value to approve or reject");
        }
        Ok(())
    }

    /// Extracts the decision from `body`.
    ///
    /// # Errors
    ///
    /// A message when a required field is missing or the outcome is unmapped.
    pub fn extract(&self, body: &Value) -> Result<InboundDecision, String> {
        let text = |ptr: &str| -> Option<String> {
            match body.pointer(ptr)? {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            }
        };
        let request_id = text(&self.request_id_pointer)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .ok_or("request id not found at request_id_pointer")?;
        let raw = text(&self.outcome_pointer).ok_or("outcome not found at outcome_pointer")?;
        let outcome = self
            .outcome_values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(raw.trim()))
            .map(|(_, v)| *v)
            .ok_or_else(|| "outcome value is not in outcome_values".to_owned())?;
        let revision = match &self.revision_pointer {
            Some(p) => match body.pointer(p) {
                Some(Value::Number(n)) => Some(n.as_u64().ok_or("revision must be an integer")?),
                Some(Value::String(s)) => {
                    Some(s.parse().map_err(|_| "revision must be an integer")?)
                }
                None | Some(Value::Null) => None,
                Some(_) => return Err("revision must be an integer".to_owned()),
            },
            None => None,
        };
        let short = |p: &Option<String>, max: usize| {
            p.as_deref()
                .and_then(text)
                .map(|s| s.chars().take(max).collect::<String>())
        };
        Ok(InboundDecision {
            request_id,
            outcome,
            revision,
            ticket_id: short(&self.ticket_id_pointer, 128),
            comment: short(&self.comment_pointer, 1024),
        })
    }
}

/// A decision extracted from an inbound body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundDecision {
    /// Request id.
    pub request_id: String,
    /// Mapped outcome.
    pub outcome: MappedOutcome,
    /// Revision, if mapped.
    pub revision: Option<u64>,
    /// External ticket id, if mapped.
    pub ticket_id: Option<String>,
    /// Comment, if mapped.
    pub comment: Option<String>,
}

impl InboundDecision {
    /// The gateway outcome, or `None` for pending.
    #[must_use]
    pub const fn channel_outcome(&self) -> Option<ChannelOutcome> {
        match self.outcome {
            MappedOutcome::Approve => Some(ChannelOutcome::Approve),
            MappedOutcome::Reject => Some(ChannelOutcome::Reject),
            MappedOutcome::Pending => None,
        }
    }
}

/// Why a signature was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureError {
    /// Missing or malformed header.
    Malformed,
    /// Timestamp outside the window.
    Stale,
    /// No `v1` value matched.
    Mismatch,
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "missing or malformed X-Palisade-Signature header",
            Self::Stale => "signature timestamp outside the replay window",
            Self::Mismatch => "signature mismatch",
        })
    }
}

impl std::error::Error for SignatureError {}

/// The header value for `body` at `timestamp`.
#[must_use]
pub fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    format!("t={timestamp},v1={}", hmac_hex(secret, timestamp, body))
}

/// Verifies `X-Palisade-Signature` and returns the signed timestamp.
///
/// # Errors
///
/// [`SignatureError`].
pub fn verify(
    secret: &[u8],
    header: Option<&str>,
    body: &[u8],
    now_secs: i64,
) -> Result<i64, SignatureError> {
    let header = header.ok_or(SignatureError::Malformed)?;
    if header.len() > 1024 {
        return Err(SignatureError::Malformed);
    }
    let mut ts = None;
    let mut tags = Vec::new();
    for part in header.split(',') {
        let (k, v) = part
            .trim()
            .split_once('=')
            .ok_or(SignatureError::Malformed)?;
        match k {
            "t" => {
                if ts.is_some() {
                    return Err(SignatureError::Malformed);
                }
                ts = Some(v.parse::<i64>().map_err(|_| SignatureError::Malformed)?);
            }
            "v1" => tags.push(v),
            _ => {}
        }
    }
    let ts = ts.ok_or(SignatureError::Malformed)?;
    if tags.is_empty() || tags.len() > 4 {
        return Err(SignatureError::Malformed);
    }
    if now_secs.abs_diff(ts) > REPLAY_WINDOW_SECS.unsigned_abs() {
        return Err(SignatureError::Stale);
    }
    if tags
        .iter()
        .any(|tag| hmac_verify_hex(secret, ts, body, tag))
    {
        Ok(ts)
    } else {
        Err(SignatureError::Mismatch)
    }
}

/// A remembered response for an idempotency key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredResponse {
    /// HTTP status.
    pub status: u16,
    /// JSON body.
    pub body: Value,
    /// SHA-256 of the request body, to refuse a reused key with a different
    /// body.
    pub body_digest: String,
    /// Expiry, epoch seconds.
    pub exp: i64,
}

/// Result of claiming an idempotency key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyClaim {
    /// First use: proceed.
    Fresh,
    /// Seen with the same body: replay this response.
    Replay(StoredResponse),
    /// Seen with a different body.
    Conflict,
    /// Still being processed.
    InFlight,
    /// Signed `(integration_id, ts, sha256(body))` request was already seen
    /// under a different `Idempotency-Key` within the replay window.
    SignatureReplay,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct InboundReplayRecord {
    idempotency_key: String,
    exp: i64,
}

/// Stored value for an idempotency key (`Option<EntryValue>` in storage so
/// legacy `null` in-flight rows deserialize cleanly and self-heal as expired).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum EntryValue {
    Completed(StoredResponse),
    InFlight { in_flight_exp: i64 },
}

fn entry_is_live(entry: &Option<EntryValue>, now_secs: i64) -> bool {
    match entry {
        Some(EntryValue::Completed(r)) => r.exp > now_secs,
        Some(EntryValue::InFlight { in_flight_exp }) => *in_flight_exp > now_secs,
        None => false,
    }
}

/// Idempotency keys and signed-request replay state per integration.
#[derive(Debug, Default)]
pub struct InboundRegistry {
    /// `(integration, key) -> response` (or bounded in-flight lease).
    keys: Tracked<TouchMap<(String, String), Option<EntryValue>>>,
    /// `(integration, body_digest, timestamp) -> replay record` preventing
    /// replays with fresh `Idempotency-Key` headers from bypassing replay
    /// protection or evicting the idempotency cache.
    replays: Tracked<TouchMap<(String, String, i64), InboundReplayRecord>>,
}

impl InboundRegistry {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            Part::touched("approval_callback", &self.keys, |s| s, |s| s, |_, _| None),
            Part::touched(
                "approval_inbound_replay",
                &self.replays,
                |s| s,
                |s| s,
                |_, _| None,
            ),
        ]
    }

    fn count_for(
        keys: &TouchMap<(String, String), Option<EntryValue>>,
        integration_id: &str,
    ) -> usize {
        keys.range((integration_id.to_owned(), String::new())..)
            .take_while(|((i, _), _)| i == integration_id)
            .count()
    }

    fn soonest_completed_for(
        keys: &TouchMap<(String, String), Option<EntryValue>>,
        integration_id: &str,
    ) -> Option<(String, String)> {
        keys.range((integration_id.to_owned(), String::new())..)
            .take_while(|((i, _), _)| i == integration_id)
            .filter_map(|(k, v)| match v {
                Some(EntryValue::Completed(r)) => Some((r.exp, k.clone())),
                _ => None,
            })
            .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
            .map(|(_, k)| k)
    }

    /// Evicts expired keys (both completed and abandoned in-flight), then
    /// completed keys fairly (caller's own first, then the largest integration)
    /// until there is room under both per-integration and global caps. Returns
    /// `false` if no completed key can be evicted to make room.
    fn make_room(
        keys: &mut TouchMap<(String, String), Option<EntryValue>>,
        integration_id: &str,
        now_secs: i64,
    ) -> bool {
        if Self::count_for(keys, integration_id) < MAX_IDEMPOTENCY_KEYS_PER_INTEGRATION
            && keys.len() < MAX_IDEMPOTENCY_KEYS
        {
            return true;
        }
        keys.retain(|_, v| entry_is_live(v, now_secs));
        while Self::count_for(keys, integration_id) >= MAX_IDEMPOTENCY_KEYS_PER_INTEGRATION {
            let Some(victim) = Self::soonest_completed_for(keys, integration_id) else {
                return false;
            };
            keys.remove(&victim);
        }
        while keys.len() >= MAX_IDEMPOTENCY_KEYS {
            let victim = Self::soonest_completed_for(keys, integration_id).or_else(|| {
                let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
                for (i, _) in keys.keys() {
                    *counts.entry(i.as_str()).or_default() += 1;
                }
                let mut by_size: Vec<(&str, usize)> = counts.into_iter().collect();
                by_size.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
                by_size
                    .into_iter()
                    .find_map(|(id, _)| Self::soonest_completed_for(keys, id))
            });
            let Some(victim) = victim else {
                return false;
            };
            keys.remove(&victim);
        }
        true
    }

    fn make_replay_room(
        replays: &mut TouchMap<(String, String, i64), InboundReplayRecord>,
        integration_id: &str,
        now_secs: i64,
    ) {
        let count_for = |map: &TouchMap<(String, String, i64), InboundReplayRecord>| {
            map.keys().filter(|(i, _, _)| i == integration_id).count()
        };
        if count_for(replays) < MAX_REPLAY_ENTRIES_PER_INTEGRATION
            && replays.len() < MAX_REPLAY_ENTRIES
        {
            return;
        }
        replays.retain(|_, v| v.exp > now_secs);
        while count_for(replays) >= MAX_REPLAY_ENTRIES_PER_INTEGRATION {
            let Some(victim) = replays
                .iter()
                .filter(|((i, _, _), _)| i == integration_id)
                .min_by(|a, b| a.1.exp.cmp(&b.1.exp).then_with(|| a.0.cmp(b.0)))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            replays.remove(&victim);
        }
        while replays.len() >= MAX_REPLAY_ENTRIES {
            let Some(victim) = replays
                .iter()
                .min_by(|a, b| a.1.exp.cmp(&b.1.exp).then_with(|| a.0.cmp(b.0)))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            replays.remove(&victim);
        }
    }

    /// Claims `key` for a signed request `(integration_id, ts, digest)`.
    ///
    /// Replays carrying the same `key` and `digest` still return the cached
    /// idempotent response; replays carrying a fresh `key` for an already-seen
    /// `(integration_id, ts, digest)` are rejected with
    /// [`IdempotencyClaim::SignatureReplay`] without mutating or evicting the
    /// idempotency cache.
    pub fn claim_signed(
        &self,
        integration_id: &str,
        ts: i64,
        key: &str,
        digest: &str,
        now_secs: i64,
    ) -> IdempotencyClaim {
        let mut keys = lock_tracked(&self.keys);
        let mut replays = lock_tracked(&self.replays);
        let k = (integration_id.to_owned(), key.to_owned());
        let rk = (integration_id.to_owned(), digest.to_owned(), ts);
        let in_flight = Some(EntryValue::InFlight {
            in_flight_exp: now_secs.saturating_add(INFLIGHT_TTL_SECS),
        });
        match keys.get(&k) {
            Some(Some(EntryValue::Completed(r))) if r.exp > now_secs => {
                return if r.body_digest == digest {
                    IdempotencyClaim::Replay(r.clone())
                } else {
                    IdempotencyClaim::Conflict
                };
            }
            Some(Some(EntryValue::InFlight { in_flight_exp })) if *in_flight_exp > now_secs => {
                return IdempotencyClaim::InFlight;
            }
            _ => {}
        }
        if replays.get(&rk).is_some_and(|r| r.exp > now_secs) {
            return IdempotencyClaim::SignatureReplay;
        }
        if !keys.contains_key(&k) && !Self::make_room(&mut keys, integration_id, now_secs) {
            return IdempotencyClaim::InFlight;
        }
        keys.insert(k, in_flight);
        Self::make_replay_room(&mut replays, integration_id, now_secs);
        replays.insert(
            rk,
            InboundReplayRecord {
                idempotency_key: key.to_owned(),
                exp: now_secs.saturating_add(2 * REPLAY_WINDOW_SECS),
            },
        );
        IdempotencyClaim::Fresh
    }

    /// Claims `key` for a request with body digest `digest`.
    pub fn claim(
        &self,
        integration_id: &str,
        key: &str,
        digest: &str,
        now_secs: i64,
    ) -> IdempotencyClaim {
        let mut keys = lock_tracked(&self.keys);
        let k = (integration_id.to_owned(), key.to_owned());
        let in_flight = Some(EntryValue::InFlight {
            in_flight_exp: now_secs.saturating_add(INFLIGHT_TTL_SECS),
        });
        match keys.get(&k) {
            Some(Some(EntryValue::Completed(r))) if r.exp > now_secs => {
                if r.body_digest == digest {
                    IdempotencyClaim::Replay(r.clone())
                } else {
                    IdempotencyClaim::Conflict
                }
            }
            Some(Some(EntryValue::InFlight { in_flight_exp })) if *in_flight_exp > now_secs => {
                IdempotencyClaim::InFlight
            }
            Some(_) => {
                keys.insert(k, in_flight);
                IdempotencyClaim::Fresh
            }
            None => {
                if !Self::make_room(&mut keys, integration_id, now_secs) {
                    return IdempotencyClaim::InFlight;
                }
                keys.insert(k, in_flight);
                IdempotencyClaim::Fresh
            }
        }
    }

    /// Stores the final response for a claimed key.
    pub fn complete(
        &self,
        integration_id: &str,
        key: &str,
        digest: &str,
        status: u16,
        body: Value,
        now_secs: i64,
    ) {
        let mut keys = lock_tracked(&self.keys);
        let k = (integration_id.to_owned(), key.to_owned());
        if !keys.contains_key(&k) && !Self::make_room(&mut keys, integration_id, now_secs) {
            return;
        }
        keys.insert(
            k,
            Some(EntryValue::Completed(StoredResponse {
                status,
                body,
                body_digest: digest.to_owned(),
                exp: now_secs.saturating_add(IDEMPOTENCY_TTL_SECS),
            })),
        );
    }

    /// Releases a claimed key and its associated signed-request replay entry
    /// (for example after a transient 5xx failure so the caller may retry).
    pub fn release_signed(&self, integration_id: &str, ts: i64, key: &str, digest: &str) {
        let mut keys = lock_tracked(&self.keys);
        let mut replays = lock_tracked(&self.replays);
        let k = (integration_id.to_owned(), key.to_owned());
        if matches!(keys.get(&k), Some(None | Some(EntryValue::InFlight { .. }))) {
            keys.remove(&k);
            let rk = (integration_id.to_owned(), digest.to_owned(), ts);
            if replays.get(&rk).is_some_and(|r| r.idempotency_key == key) {
                replays.remove(&rk);
            }
        }
    }

    /// Releases a claimed key without storing a response (so the caller
    /// may retry, for example after a transient failure).
    pub fn release(&self, integration_id: &str, key: &str) {
        let mut keys = lock_tracked(&self.keys);
        let k = (integration_id.to_owned(), key.to_owned());
        if matches!(keys.get(&k), Some(None | Some(EntryValue::InFlight { .. }))) {
            keys.remove(&k);
        }
    }
}

/// Validates an idempotency key: 1..=128 visible ASCII characters.
#[must_use]
pub fn valid_idempotency_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_IDEMPOTENCY_KEY_LEN
        && key.bytes().all(|b| b.is_ascii_graphic())
}
