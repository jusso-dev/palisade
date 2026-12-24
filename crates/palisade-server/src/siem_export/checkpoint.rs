//! Checkpoint pull API core (#199).
//!
//! A SIEM that cannot accept inbound connections pulls records in server
//! ingest order. Each response carries an opaque `next_checkpoint`: an
//! AES-256-GCM sealed `(stream, sequence)` whose additional authenticated
//! data binds it to the tenant and stream. A client cannot read, forge or
//! replay a checkpoint against another tenant or stream, because opening it
//! under different associated data fails.
//!
//! Records are numbered by a gapless per-tenant, per-stream ingest
//! sequence, so paging from checkpoint to checkpoint returns every record
//! exactly once. A checkpoint that points before the retention horizon is
//! reported as expired together with the oldest valid checkpoint.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Largest `limit` a pull request may ask for.
pub const MAX_PULL_LIMIT: usize = 10_000;
/// `limit` when the request names none.
pub const DEFAULT_PULL_LIMIT: usize = 1_000;

const CHECKPOINT_VERSION: u8 = 1;
const PLAINTEXT_LEN: usize = 1 + 1 + 8;

/// A pullable stream; each has its own checkpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemStream {
    /// Execution and agent events.
    Events,
    /// The admin audit log.
    AdminAudit,
    /// Policy and rule changes, with typed diffs.
    PolicyChanges,
}

impl SiemStream {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::AdminAudit => "admin_audit",
            Self::PolicyChanges => "policy_changes",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Events => 1,
            Self::AdminAudit => 2,
            Self::PolicyChanges => 3,
        }
    }
}

/// One record in a pullable stream.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExportRecord {
    /// Ingest sequence, gapless and increasing within a tenant and stream.
    pub seq: u64,
    /// Ingest time, milliseconds since the Unix epoch.
    pub time_ms: i64,
    /// Event type (`execution.blocked`, an audit action, ...).
    #[serde(rename = "type")]
    pub event_type: String,
    /// Category.
    pub category: String,
    /// Outcome (`allow`, `block`, `success`, `denied`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Host group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_group: Option<String>,
    /// Reporting host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The canonical record.
    pub body: Value,
}

fn str_field(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(Value::as_str))
        .map(str::to_owned)
}

impl ExportRecord {
    /// Builds a record from a stored execution event.
    #[must_use]
    pub fn from_event(seq: u64, time_ms: i64, event: Map<String, Value>) -> Self {
        Self {
            seq,
            time_ms,
            event_type: str_field(&event, &["event_type", "type"])
                .unwrap_or_else(|| "execution".into()),
            category: str_field(&event, &["category"]).unwrap_or_else(|| "execution".into()),
            outcome: str_field(&event, &["outcome", "decision"]),
            host_group: str_field(&event, &["host_group", "group"]),
            host: str_field(&event, &["host", "hostname", "computer"]),
            body: Value::Object(event),
        }
    }
}

/// Filters applied while paging. Empty sets match everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PullFilter {
    /// Allowed types.
    pub types: BTreeSet<String>,
    /// Allowed categories.
    pub categories: BTreeSet<String>,
    /// Allowed outcome.
    pub outcome: Option<String>,
    /// Allowed host group.
    pub host_group: Option<String>,
}

impl PullFilter {
    /// Parses comma-separated query values.
    #[must_use]
    pub fn from_query(query: &BTreeMap<String, String>) -> Self {
        let set = |k: &str| -> BTreeSet<String> {
            query
                .get(k)
                .map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let one = |k: &str| {
            query
                .get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        Self {
            types: set("types"),
            categories: set("categories"),
            outcome: one("outcome"),
            host_group: one("host_group"),
        }
    }

    /// Whether `r` passes the filter.
    #[must_use]
    pub fn matches(&self, r: &ExportRecord) -> bool {
        (self.types.is_empty() || self.types.contains(&r.event_type))
            && (self.categories.is_empty() || self.categories.contains(&r.category))
            && self.outcome.as_ref().is_none_or(|o| {
                r.outcome
                    .as_ref()
                    .is_some_and(|ro| ro.eq_ignore_ascii_case(o))
            })
            && self
                .host_group
                .as_ref()
                .is_none_or(|g| r.host_group.as_deref() == Some(g.as_str()))
    }
}

/// Why a checkpoint was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointError {
    /// It is not a checkpoint issued for this tenant and stream.
    Invalid,
    /// It points before the retention horizon.
    Expired {
        /// The oldest checkpoint still valid.
        oldest_checkpoint: String,
    },
}

/// Seals and opens checkpoints.
pub struct CheckpointCodec {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl std::fmt::Debug for CheckpointCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CheckpointCodec(<redacted>)")
    }
}

fn aad(tenant: &str, stream: SiemStream) -> Vec<u8> {
    format!("palisade-siem-checkpoint\0{tenant}\0{}", stream.as_str()).into_bytes()
}

impl CheckpointCodec {
    /// A codec with a 256-bit key. Use a stable key so checkpoints survive
    /// restarts.
    ///
    /// # Errors
    ///
    /// When the AEAD implementation refuses the key.
    pub fn new(key: &[u8; 32]) -> Result<Self, &'static str> {
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "unusable checkpoint key")?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            rng: SystemRandom::new(),
        })
    }

    /// A codec with a fresh random key (checkpoints do not survive a
    /// restart).
    ///
    /// # Errors
    ///
    /// When the system random generator fails.
    pub fn random() -> Result<Self, &'static str> {
        let mut key = [0_u8; 32];
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| "random generator failed")?;
        Self::new(&key)
    }

    /// Seals `seq` (the last sequence delivered) for `tenant` and `stream`.
    #[must_use]
    pub fn seal(&self, tenant: &str, stream: SiemStream, seq: u64) -> String {
        let mut nonce = [0_u8; NONCE_LEN];
        if self.rng.fill(&mut nonce).is_err() {
            return String::new();
        }
        let mut buf = Vec::with_capacity(PLAINTEXT_LEN + 16);
        buf.push(CHECKPOINT_VERSION);
        buf.push(stream.tag());
        buf.extend_from_slice(&seq.to_be_bytes());
        if self
            .key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(tenant, stream)),
                &mut buf,
            )
            .is_err()
        {
            return String::new();
        }
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        URL_SAFE_NO_PAD.encode(out)
    }

    /// Opens a checkpoint for `tenant` and `stream`, returning its sequence.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::Invalid`] for anything not sealed by this codec
    /// for exactly this tenant and stream.
    pub fn open(
        &self,
        tenant: &str,
        stream: SiemStream,
        token: &str,
    ) -> Result<u64, CheckpointError> {
        if token.len() > 128 {
            return Err(CheckpointError::Invalid);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(token.trim())
            .map_err(|_| CheckpointError::Invalid)?;
        if raw.len() != NONCE_LEN + PLAINTEXT_LEN + AES_256_GCM.tag_len() {
            return Err(CheckpointError::Invalid);
        }
        let (n, rest) = raw.split_at(NONCE_LEN);
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(n);
        let mut buf = rest.to_vec();
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(tenant, stream)),
                &mut buf,
            )
            .map_err(|_| CheckpointError::Invalid)?;
        if plain.len() != PLAINTEXT_LEN
            || plain[0] != CHECKPOINT_VERSION
            || plain[1] != stream.tag()
        {
            return Err(CheckpointError::Invalid);
        }
        let mut seq = [0_u8; 8];
        seq.copy_from_slice(&plain[2..]);
        Ok(u64::from_be_bytes(seq))
    }
}

/// A per-tenant, per-stream append-only log with retention.
#[derive(Debug, Default)]
pub struct SequencedLog {
    records: VecDeque<ExportRecord>,
    next_seq: u64,
    /// Every sequence at or below this was pruned.
    pruned_through: u64,
}

impl SequencedLog {
    /// Appends a record built by `make(seq)`, returning its sequence.
    pub fn append(&mut self, make: impl FnOnce(u64) -> ExportRecord) -> u64 {
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let mut rec = make(seq);
        rec.seq = seq;
        self.records.push_back(rec);
        seq
    }

    /// Drops records ingested before `cutoff_ms`.
    pub fn prune_before(&mut self, cutoff_ms: i64) {
        while self.records.front().is_some_and(|r| r.time_ms < cutoff_ms) {
            if let Some(r) = self.records.pop_front() {
                self.pruned_through = r.seq;
            }
        }
    }

    /// Every sequence at or below this is gone.
    #[must_use]
    pub const fn pruned_through(&self) -> u64 {
        self.pruned_through
    }

    /// The highest sequence assigned.
    #[must_use]
    pub const fn high_water(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// Records with a sequence above `after`, in order.
    pub fn after(&self, after: u64) -> impl Iterator<Item = &ExportRecord> {
        let start = self.records.partition_point(|r| r.seq <= after);
        self.records.range(start..)
    }

    /// Removes retained records matching `pred` (privacy erasure). The
    /// sequence numbers of the others do not change.
    pub fn remove_where(&mut self, pred: impl Fn(&ExportRecord) -> bool) -> usize {
        let before = self.records.len();
        self.records.retain(|r| !pred(r));
        before - self.records.len()
    }

    /// Number of retained records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no records are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// One page of a pull.
#[derive(Clone, Debug, PartialEq)]
pub struct PullPage {
    /// Matching records, in sequence order.
    pub records: Vec<ExportRecord>,
    /// The last sequence examined (matching or not).
    pub next_seq: u64,
    /// Whether records beyond `next_seq` exist.
    pub has_more: bool,
}

/// Collects up to `limit` matching records from `iter` (sorted by sequence,
/// all above `after`).
#[must_use]
pub fn paginate<'a>(
    iter: impl Iterator<Item = &'a ExportRecord>,
    after: u64,
    limit: usize,
    filter: &PullFilter,
) -> PullPage {
    let limit = limit.clamp(1, MAX_PULL_LIMIT);
    let mut iter = iter.peekable();
    let mut records = Vec::new();
    let mut next_seq = after;
    for r in iter.by_ref() {
        next_seq = r.seq;
        if filter.matches(r) {
            records.push(r.clone());
            if records.len() >= limit {
                break;
            }
        }
    }
    PullPage {
        records,
        next_seq,
        has_more: iter.peek().is_some(),
    }
}

/// Resolves the `after` sequence for a pull: `None` starts at the oldest
/// retained record.
///
/// # Errors
///
/// [`CheckpointError`] for a foreign or expired checkpoint.
pub fn resolve_after(
    codec: &CheckpointCodec,
    tenant: &str,
    stream: SiemStream,
    checkpoint: Option<&str>,
    pruned_through: u64,
) -> Result<u64, CheckpointError> {
    let Some(token) = checkpoint.filter(|c| !c.is_empty()) else {
        return Ok(pruned_through);
    };
    let after = codec.open(tenant, stream, token)?;
    if after < pruned_through {
        return Err(CheckpointError::Expired {
            oldest_checkpoint: codec.seal(tenant, stream, pruned_through),
        });
    }
    Ok(after)
}
