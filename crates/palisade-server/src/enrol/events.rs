//! Event ingest (#334, #63): `POST /v1/events` on the agent listener.
//!
//! The authenticated HTTP and gRPC handlers share validation and prefix
//! acknowledgements. Development stores events in memory or a JSONL file.
//! PostgreSQL deployments commit the batch before replying.
//!
//! The wire contract is `palisade_proto::comms::ingest`: the handler walks
//! the batch in order and acknowledges the longest prefix whose sequence
//! numbers it could read and that rise strictly. Every item in that prefix
//! is stored, a duplicate, or rejected (invalid, or naming another device),
//! and a rejected item is acknowledged so it cannot block the queue behind
//! it.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::analytics::alerts::{AlertSources, PropagationAlert, TenantAlerts};

use palisade_proto::comms::ingest::{EventAck, Item, RejectReason, Rejected, read_batch};
use palisade_proto::events::{
    BoundedVec, Event, EventMode, EventType, HostId, Sha256Hex, TenantId, Uuid7,
};
use palisade_proto::pki::PublicKey;
use sha2::{Digest as _, Sha256};

/// A hash-chain continuity or `ChainReset` verification finding (#63, #197).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainAnomaly {
    /// `event.prev_hash` did not match the canonical SHA-256 of `seq - 1`.
    BrokenLink {
        /// Sequence number of the event whose `prev_hash` failed.
        seq: u64,
        /// Canonical SHA-256 of the preceding event (`seq - 1`).
        expected: Sha256Hex,
        /// `prev_hash` carried on `seq`, if any.
        actual: Option<Sha256Hex>,
    },
    /// One or more sequence numbers between stored events are missing.
    SequenceGap {
        /// First missing sequence number.
        expected_seq: u64,
        /// Next observed sequence number after the gap.
        actual_seq: u64,
        /// `true` when an `agent.dropped` event in the stream accounted for
        /// every missing sequence number in `expected_seq..actual_seq`.
        explained_by_drop: bool,
    },
    /// An `agent.chain_reset` event was missing its attestation or failed
    /// signature verification against the device's public key.
    InvalidChainResetSignature {
        /// Sequence number of the invalid reset event.
        seq: u64,
    },
    /// Sequence number 0 carried a non-empty `prev_hash`.
    UnexpectedChainRestart {
        /// Sequence number of the unexpected restart.
        seq: u64,
    },
}

/// Summary of verifying a device's event hash chain (#63, #197).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainReport {
    /// Total events checked in sequence order.
    pub verified_events: usize,
    /// Number of signed `agent.chain_reset` events whose signatures verified.
    pub resets_verified: usize,
    /// All continuity anomalies found.
    pub anomalies: Vec<ChainAnomaly>,
}

impl ChainReport {
    /// Returns `true` when no broken hash links, invalid reset signatures,
    /// unexpected restarts, or unexplained sequence gaps were found.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        self.anomalies.iter().all(|a| {
            matches!(
                a,
                ChainAnomaly::SequenceGap {
                    explained_by_drop: true,
                    ..
                }
            )
        })
    }
}

fn canonical_digest(event: &Event) -> Option<Sha256Hex> {
    let canonical = event.to_canonical_json().ok()?;
    let bytes: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    Some(Sha256Hex::from_bytes(bytes))
}

fn range_covered(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
    if start > end {
        return true;
    }
    let mut cursor = start;
    for &(from, to) in ranges {
        if to < cursor {
            continue;
        }
        if from > cursor {
            return false;
        }
        if to >= end {
            return true;
        }
        cursor = to.saturating_add(1);
    }
    false
}

/// Verifies `prev_hash` continuity, sequence gaps (cross-referenced against
/// `agent.dropped` loss ranges), and signed `agent.chain_reset` attestations
/// across a single device's events (#63, #197).
#[must_use]
pub fn verify_device_chain(events: &[Event], device_key: Option<&PublicKey>) -> ChainReport {
    let mut ordered: Vec<&Event> = events.iter().collect();
    ordered.sort_by_key(|e| e.seq);

    let mut loss_ranges: Vec<(u64, u64)> = Vec::new();
    for ev in &ordered {
        if ev.event_type == EventType::AgentDropped
            && let Some(agent) = &ev.agent
        {
            for loss in agent.losses.as_slice() {
                if let (Some(from), Some(to)) = (loss.from_seq, loss.to_seq)
                    && from <= to
                {
                    loss_ranges.push((from, to));
                }
            }
        }
    }
    loss_ranges.sort_unstable();

    let mut report = ChainReport::default();
    let mut prev: Option<(u64, Sha256Hex)> = None;
    for ev in ordered {
        if ev.event_type == EventType::AgentChainReset {
            match ev.agent.as_ref().and_then(|a| a.chain_reset.as_ref()) {
                Some(reset) => {
                    if let Some(key) = device_key {
                        if reset.verify(key, ev.tenant_id, ev.host.id, ev.seq, ev.ts) {
                            report.resets_verified = report.resets_verified.saturating_add(1);
                        } else {
                            report
                                .anomalies
                                .push(ChainAnomaly::InvalidChainResetSignature { seq: ev.seq });
                        }
                    }
                }
                None => {
                    report
                        .anomalies
                        .push(ChainAnomaly::InvalidChainResetSignature { seq: ev.seq });
                }
            }
        }

        if ev.seq == 0 {
            if ev.prev_hash.is_some() {
                report
                    .anomalies
                    .push(ChainAnomaly::UnexpectedChainRestart { seq: 0 });
            }
        } else if let Some((prev_seq, prev_digest)) = prev {
            if ev.seq == prev_seq.saturating_add(1) {
                if ev.prev_hash != Some(prev_digest) {
                    report.anomalies.push(ChainAnomaly::BrokenLink {
                        seq: ev.seq,
                        expected: prev_digest,
                        actual: ev.prev_hash,
                    });
                }
            } else if ev.seq > prev_seq.saturating_add(1) {
                let expected_seq = prev_seq.saturating_add(1);
                let gap_end = ev.seq.saturating_sub(1);
                let explained_by_drop = range_covered(&loss_ranges, expected_seq, gap_end);
                report.anomalies.push(ChainAnomaly::SequenceGap {
                    expected_seq,
                    actual_seq: ev.seq,
                    explained_by_drop,
                });
            }
        }

        if let Some(digest) = canonical_digest(ev) {
            prev = Some((ev.seq, digest));
        }
        report.verified_events = report.verified_events.saturating_add(1);
    }
    report
}

/// What storing one event did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// It is new and is now stored.
    New,
    /// An event with the same `(tenant, host, seq)` was stored before.
    Duplicate,
}

/// Where ingested events go. Implementations must make each call atomic.
pub trait EventStore: Send + Sync + std::fmt::Debug {
    /// Stores `event` for `device` of `tenant`, unless its sequence number
    /// is already stored for that device.
    ///
    /// # Errors
    ///
    /// A message if it could not be stored; the batch is acknowledged only
    /// up to the event before it.
    fn store(&self, tenant: TenantId, device: HostId, event: &Event) -> Result<Stored, String>;

    /// Returns the highest stored sequence number and canonical SHA-256 chain
    /// value for `(tenant, device)`, if any, so server-side producers can
    /// continue an existing chain across restarts (#207).
    fn latest_chain_head(&self, _tenant: TenantId, _device: HostId) -> Option<(u64, [u8; 32])> {
        None
    }
}

/// The development event store: in memory, and appended as canonical JSON
/// lines to a file when one is given.
#[derive(Debug, Default)]
pub struct MemoryEvents {
    inner: Mutex<Inner>,
    file: Option<PathBuf>,
    propagation: Option<AlertSources>,
}

#[derive(Debug)]
pub(crate) struct JournalEntry {
    pub event: Event,
    // Position in this append-only tenant journal, independent of device sequence.
    insertion: usize,
    // Future-dated, simulated or unverified evidence must stay ineligible on cache rebuild.
    pub propagation_observation: bool,
}

pub(crate) type TenantJournal = BTreeMap<(HostId, u64), JournalEntry>;

#[derive(Debug, Default)]
struct Inner {
    events: BTreeMap<TenantId, TenantJournal>,
    propagation: BTreeMap<TenantId, TenantAlerts>,
    /// Live hash-chain continuity anomalies observed during ingest, keyed by
    /// `(tenant, device)` (#63, #197).
    anomalies: BTreeMap<(TenantId, HostId), Vec<ChainAnomaly>>,
    /// Set when a failed append could not be rolled back: the file may end
    /// in a partial line, so nothing more is appended to it.
    broken: Option<String>,
}

/// Stable boundary of a tenant's append-only journal for a historical read.
#[derive(Clone, Copy)]
pub(crate) struct JournalCut {
    tenant: TenantId,
    count: usize,
    last: Option<(HostId, u64)>,
}

impl MemoryEvents {
    /// A store that also appends every new event to `file`.
    #[must_use]
    pub fn with_file(file: PathBuf) -> Self {
        Self {
            inner: Mutex::default(),
            file: Some(file),
            propagation: None,
        }
    }

    pub(crate) fn with_propagation(
        mut self,
        store: Arc<super::MemoryStore>,
        repo: Arc<super::MemoryRepository>,
        clock: Arc<dyn palisade_proto::pki::Clock + Send + Sync>,
    ) -> Self {
        self.propagation = Some(AlertSources { store, repo, clock });
        self
    }

    /// Called while the source inventory's commit lock is held, so consecutive
    /// commits and their alert history have the same order.
    pub(crate) fn inventory_committed(
        &self,
        tenant: TenantId,
        device: HostId,
        changes: crate::analytics::inventory_alerts::InventoryChanges,
        now: palisade_proto::events::Timestamp,
    ) {
        if let Some(source) = &self.propagation {
            self.lock()
                .propagation
                .entry(tenant)
                .or_default()
                .commit_inventory(source, tenant, device, changes, now);
        }
    }

    pub(crate) fn inventory_identity(
        &self,
        tenant: TenantId,
        sha256: palisade_proto::events::Sha256Hex,
        now: palisade_proto::events::Timestamp,
    ) {
        if let Some(source) = &self.propagation
            && let Some(alerts) = self.lock().propagation.get_mut(&tenant)
        {
            alerts.inventory_identity(source, tenant, sha256, now);
        }
    }

    /// Recent committed event-driven alerts for exactly one tenant and group.
    pub fn propagation_alerts(&self, tenant: TenantId, group: Uuid7) -> Vec<PropagationAlert> {
        self.lock()
            .propagation
            .get(&tenant)
            .map_or_else(Vec::new, |alerts| alerts.for_group(group))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every stored event, by tenant, device and sequence number.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        self.lock()
            .events
            .values()
            .flat_map(|rows| rows.values().map(|r| r.event.clone()))
            .collect()
    }

    pub(crate) fn journal_cut(&self, tenant: TenantId) -> JournalCut {
        let (count, last) = self.lock().events.get(&tenant).map_or((0, None), |rows| {
            (rows.len(), rows.last_key_value().map(|(key, _)| *key))
        });
        JournalCut {
            tenant,
            count,
            last,
        }
    }

    /// Pages the immutable prefix in `cut`. Each page scans
    /// at most `size` journal keys under the lock, including rows excluded by
    /// the predicate. Ingest can continue between pages, even at lower keys.
    pub(crate) fn pages<'a>(
        &'a self,
        cut: JournalCut,
        size: std::num::NonZeroUsize,
        keep: impl Fn(&Event) -> bool + 'a,
    ) -> impl Iterator<Item = Vec<Event>> + 'a {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let JournalCut {
            tenant,
            count,
            last,
        } = cut;
        let mut after = Unbounded;
        std::iter::from_fn(move || {
            let inner = self.lock();
            let rows = inner.events.get(&tenant)?;
            let mut scanned = false;
            let mut page = Vec::new();
            for (key, entry) in rows.range((after, Included(last?))).take(size.get()) {
                scanned = true;
                after = Excluded(*key);
                if entry.insertion < count && entry.event.tenant_id == tenant && keep(&entry.event)
                {
                    page.push(entry.event.clone());
                }
            }
            scanned.then_some(page)
        })
    }

    /// Every `policy.mode_changed` event stored for `device` of `tenant`, in
    /// sequence order (#447).
    #[must_use]
    pub fn mode_history(&self, tenant: TenantId, device: HostId) -> Vec<Event> {
        self.device_events(tenant, device, |e| {
            e.event_type == palisade_proto::events::EventType::PolicyModeChanged
        })
    }

    /// Live hash-chain continuity anomalies detected during ingest for
    /// `(tenant, device)` (#63, #197).
    #[must_use]
    pub fn chain_anomalies(&self, tenant: TenantId, device: HostId) -> Vec<ChainAnomaly> {
        self.lock()
            .anomalies
            .get(&(tenant, device))
            .cloned()
            .unwrap_or_default()
    }

    /// Runs full hash-chain continuity, drop-range, and signed `ChainReset`
    /// verification across all stored events for `(tenant, device)` (#63, #197).
    #[must_use]
    pub fn verify_chain(
        &self,
        tenant: TenantId,
        device: HostId,
        device_key: Option<&PublicKey>,
    ) -> ChainReport {
        let events = self.device_events(tenant, device, |_| true);
        verify_device_chain(&events, device_key)
    }

    pub(crate) fn device_events(
        &self,
        tenant: TenantId,
        device: HostId,
        keep: impl Fn(&Event) -> bool,
    ) -> Vec<Event> {
        let inner = self.lock();
        let Some(rows) = inner.events.get(&tenant) else {
            return Vec::new();
        };
        rows.range((device, 0)..=(device, u64::MAX))
            .map(|(_, entry)| &entry.event)
            .filter(|e| keep(e))
            .cloned()
            .collect()
    }
}

impl EventStore for MemoryEvents {
    fn store(&self, tenant: TenantId, device: HostId, event: &Event) -> Result<Stored, String> {
        let mut inner = self.lock();
        let key = (device, event.seq);
        if inner
            .events
            .get(&tenant)
            .is_some_and(|rows| rows.contains_key(&key))
        {
            return Ok(Stored::Duplicate);
        }
        if let Some(why) = &inner.broken {
            return Err(why.clone());
        }
        if let Some(path) = &self.file {
            let mut line = event.to_canonical_json().map_err(|e| e.to_string())?;
            line.push('\n');
            if let Err(e) = append_line(path, line.as_bytes()) {
                if let AppendError::Unrecoverable(why) = &e {
                    inner.broken = Some(why.clone());
                }
                return Err(e.to_string());
            }
        }
        let Inner {
            events,
            propagation,
            anomalies,
            ..
        } = &mut *inner;
        let rows = events.entry(tenant).or_default();
        // Verify immediate `prev_hash` continuity against stored predecessor
        // (and stored successor when priority-interleaved replay delivers a
        // higher sequence before an earlier one). Always store the event to
        // preserve tamper evidence, flagging any break cleanly (#63, #197).
        if let Some(prev_seq) = event.seq.checked_sub(1)
            && let Some(prev_entry) = rows.get(&(device, prev_seq))
            && let Some(expected) = canonical_digest(&prev_entry.event)
            && event.prev_hash != Some(expected)
        {
            tracing::warn!(
                event = "events.chain_break",
                tenant = %tenant.0,
                device = %device.0,
                seq = event.seq,
                "event prev_hash does not match predecessor canonical digest"
            );
            anomalies
                .entry((tenant, device))
                .or_default()
                .push(ChainAnomaly::BrokenLink {
                    seq: event.seq,
                    expected,
                    actual: event.prev_hash,
                });
        }
        if let Some(next_seq) = event.seq.checked_add(1)
            && let Some(next_entry) = rows.get(&(device, next_seq))
            && let Some(expected) = canonical_digest(event)
            && next_entry.event.prev_hash != Some(expected)
        {
            tracing::warn!(
                event = "events.chain_break",
                tenant = %tenant.0,
                device = %device.0,
                seq = next_seq,
                "successor prev_hash does not match stored event canonical digest"
            );
            anomalies
                .entry((tenant, device))
                .or_default()
                .push(ChainAnomaly::BrokenLink {
                    seq: next_seq,
                    expected,
                    actual: next_entry.event.prev_hash,
                });
        }
        let propagation_observation = if let Some(source) = &self.propagation
            && tenant == event.tenant_id
            && device == event.host.id
            && event.mode != Some(EventMode::Simulate)
            && let Some((exec, _)) = crate::apps::evidence::Execution::from_event(event)
        {
            propagation
                .entry(tenant)
                .or_default()
                .accept(source, rows, event, &exec)
        } else {
            false
        };
        rows.insert(
            key,
            JournalEntry {
                event: event.clone(),
                insertion: rows.len(),
                propagation_observation,
            },
        );
        Ok(Stored::New)
    }

    fn latest_chain_head(&self, tenant: TenantId, device: HostId) -> Option<(u64, [u8; 32])> {
        use sha2::{Digest as _, Sha256};

        let inner = self.lock();
        let ((_, seq), entry) = inner
            .events
            .get(&tenant)?
            .range((device, 0)..=(device, u64::MAX))
            .next_back()?;
        let canonical = entry.event.to_canonical_json().ok()?;
        let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        Some((*seq, digest))
    }
}

enum AppendError {
    /// Nothing was left behind; the event may be stored again.
    Clean(String),
    /// A partial line may remain; the file is not appended to again.
    Unrecoverable(String),
}

impl std::fmt::Display for AppendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clean(e) | Self::Unrecoverable(e) => f.write_str(e),
        }
    }
}

/// Appends `line` to `path`. If the write fails part-way, the file is cut
/// back to its length before, so a retry never follows a partial line.
fn append_line(path: &std::path::Path, line: &[u8]) -> Result<(), AppendError> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| AppendError::Clean(format!("cannot open {}: {e}", path.display())))?;
    let before = file
        .metadata()
        .map_err(|e| AppendError::Clean(format!("cannot read {}: {e}", path.display())))?
        .len();
    if let Err(e) = file.write_all(line) {
        let what = format!("cannot append to {}: {e}", path.display());
        return Err(match file.set_len(before) {
            Ok(()) => AppendError::Clean(what),
            Err(cut) => AppendError::Unrecoverable(format!(
                "{what}; the partial line could not be removed ({cut}), so no more events are written to it"
            )),
        });
    }
    Ok(())
}

/// Why a whole batch was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchRefusal {
    /// The body is over the limit.
    TooLarge,
    /// The body is not a batch.
    Malformed,
}

/// Ingests a batch body for `device` of `tenant`, and returns the
/// acknowledgement.
///
/// # Errors
///
/// [`BatchRefusal`] when the envelope itself is unusable; nothing is
/// stored then.
pub fn ingest(
    store: &dyn EventStore,
    tenant: TenantId,
    device: HostId,
    body: &[u8],
) -> Result<EventAck, BatchRefusal> {
    let batch = Batch::read(tenant, device, body)?;
    Ok(batch.acknowledge(device, |event| store.store(tenant, device, event)))
}

/// The longest valid sequence prefix. Rejections remain in their original positions.
pub(super) struct Batch(Vec<Result<Box<Event>, Rejected>>);

impl Batch {
    pub(super) fn read(
        tenant: TenantId,
        device: HostId,
        body: &[u8],
    ) -> Result<Self, BatchRefusal> {
        let items = read_batch(body).map_err(|e| match e {
            palisade_proto::comms::WireError::TooLarge => BatchRefusal::TooLarge,
            _ => BatchRefusal::Malformed,
        })?;
        let mut prefix = Vec::with_capacity(items.len());
        let mut previous = None;
        for item in items {
            let Some(seq) = item.seq() else { break };
            if previous.is_some_and(|last| seq <= last) {
                break;
            }
            previous = Some(seq);
            prefix.push(match item {
                Item::Event(event) if event.tenant_id == tenant && event.host.id == device => {
                    Ok(event)
                }
                Item::Event(_) => Err(Rejected {
                    seq,
                    reason: RejectReason::WrongDevice,
                }),
                Item::Invalid { .. } | Item::Unreadable => Err(Rejected {
                    seq,
                    reason: RejectReason::Invalid,
                }),
            });
        }
        Ok(Self(prefix))
    }

    pub(super) fn events(&self) -> impl Iterator<Item = &Event> {
        self.0.iter().filter_map(|item| item.as_deref().ok())
    }

    /// One storage result per accepted event, in input order. A failed write ends the prefix.
    pub(super) fn acknowledge(
        &self,
        device: HostId,
        mut store: impl FnMut(&Event) -> Result<Stored, String>,
    ) -> EventAck {
        let mut ack = EventAck {
            acked_seq: None,
            stored: 0,
            duplicates: 0,
            rejected: BoundedVec::default(),
        };
        let mut rejected = Vec::new();
        for item in &self.0 {
            match item {
                Ok(event) => {
                    match store(event) {
                        Ok(Stored::New) => {
                            ack.stored += 1;
                            tracing::info!(event = "events.ingested", device = %event.host.id.0, seq = event.seq, event_type = %event.event_type, outcome = ?event.outcome, "event");
                        }
                        Ok(Stored::Duplicate) => ack.duplicates += 1,
                        Err(e) => {
                            tracing::error!(error = %e, device = %event.host.id.0, seq = event.seq, "an event could not be stored");
                            break;
                        }
                    }
                    ack.acked_seq = Some(event.seq);
                }
                Err(r) => {
                    tracing::warn!(event = "events.rejected", device = %device.0, seq = r.seq, reason = ?r.reason, "event refused");
                    rejected.push(*r);
                    ack.acked_seq = Some(r.seq);
                }
            }
        }
        ack.rejected = BoundedVec::new(rejected).unwrap_or_default();
        ack
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::str::FromStr;

    use palisade_proto::comms::ingest::write_batch;
    use palisade_proto::events::Uuid7;

    use super::*;

    const ME: &str = "019a0000-0000-7000-8000-000000000001";
    const OTHER: &str = "019a0000-0000-7000-8000-000000000002";
    const TENANT: &str = "019a0000-0000-7000-8000-0000000000aa";

    fn ids() -> (TenantId, HostId) {
        (
            TenantId(Uuid7::from_str(TENANT).unwrap()),
            HostId(Uuid7::from_str(ME).unwrap()),
        )
    }

    fn event(seq: u64, host: &str) -> String {
        let prev = if seq == 0 {
            String::new()
        } else {
            format!(",\"prev_hash\":\"{}\"", "ab".repeat(32))
        };
        format!(
            "{{\"schema_version\":\"1.0.0\",\"event_id\":\"{ME}\",\"event_type\":\"agent.started\",\
             \"category\":\"agent\",\"action\":\"start\",\"outcome\":\"info\",\"severity\":2,\
             \"description\":\"Started.\",\"ts\":\"2026-11-24T03:15:22.123456Z\",\
             \"clock_synced\":true,\"tenant_id\":\"{TENANT}\",\"host\":{{\"id\":\"{host}\"}},\
             \"seq\":{seq}{prev}}}"
        )
    }

    fn batch(events: &[String]) -> Vec<u8> {
        write_batch(events.iter().map(String::as_bytes))
    }

    #[test]
    fn a_batch_is_stored_once_and_acknowledged_to_its_last_event() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let body = batch(&[event(0, ME), event(1, ME), event(2, ME)]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(2));
        assert_eq!((ack.stored, ack.duplicates), (3, 0));
        assert!(ack.rejected.is_empty());
        // Sent again after a lost reply: de-duplicated, still acknowledged.
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(2));
        assert_eq!((ack.stored, ack.duplicates), (0, 3));
        assert_eq!(store.events().len(), 3);
    }

    #[test]
    fn invalid_and_foreign_events_are_acknowledged_but_not_stored() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let broken = event(1, ME).replace("\"category\":\"agent\"", "\"category\":\"process\"");
        let body = batch(&[event(0, ME), broken, event(2, OTHER), event(3, ME)]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(3));
        assert_eq!(ack.stored, 2);
        assert_eq!(
            ack.rejected.as_slice(),
            &[
                Rejected {
                    seq: 1,
                    reason: RejectReason::Invalid
                },
                Rejected {
                    seq: 2,
                    reason: RejectReason::WrongDevice
                },
            ]
        );
        assert_eq!(store.events().len(), 2);
    }

    #[test]
    fn the_acknowledgement_stops_at_an_unreadable_or_out_of_order_item() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let body = write_batch([
            event(0, ME).as_bytes(),
            event(1, ME).as_bytes(),
            b"{\"nope\":true}",
            event(2, ME).as_bytes(),
        ]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(1));
        assert_eq!(store.events().len(), 2);

        let body = batch(&[event(5, ME), event(4, ME)]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(5));
        assert_eq!(ack.stored, 1);

        let ack = ingest(&store, tenant, device, b"{\"events\":[]}").unwrap();
        assert_eq!(ack.acked_seq, None);
        assert_eq!(
            ingest(&store, tenant, device, b"nope").unwrap_err(),
            BatchRefusal::Malformed
        );
        let big = vec![b' '; palisade_proto::comms::ingest::MAX_EVENTS_BODY + 1];
        assert_eq!(
            ingest(&store, tenant, device, &big).unwrap_err(),
            BatchRefusal::TooLarge
        );
    }

    #[derive(Debug)]
    struct Failing;

    impl EventStore for Failing {
        fn store(&self, _: TenantId, _: HostId, event: &Event) -> Result<Stored, String> {
            if event.seq >= 1 {
                Err("disk full".into())
            } else {
                Ok(Stored::New)
            }
        }
    }

    #[test]
    fn a_store_failure_ends_the_acknowledged_prefix() {
        let (tenant, device) = ids();
        let body = batch(&[event(0, ME), event(1, ME), event(2, ME)]);
        let ack = ingest(&Failing, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(0));
        assert_eq!(ack.stored, 1);
    }

    #[test]
    fn the_file_gets_one_canonical_line_per_new_event() {
        let dir = std::env::temp_dir().join(format!("palisade-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        let _ = std::fs::remove_file(&path);
        let store = MemoryEvents::with_file(path.clone());
        let (tenant, device) = ids();
        let body = batch(&[event(0, ME), event(1, ME)]);
        ingest(&store, tenant, device, &body).unwrap();
        ingest(&store, tenant, device, &body).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(Event::from_json(text.lines().next().unwrap()).is_ok());

        // A store that cannot write keeps nothing, so the event is sent
        // again; one whose file could not be repaired refuses everything.
        let broken = MemoryEvents::with_file(path.clone());
        broken.lock().broken = Some("repair the file".into());
        let ack = ingest(&broken, tenant, device, &batch(&[event(5, ME)])).unwrap();
        assert_eq!(ack.acked_seq, None);
        assert!(broken.events().is_empty());
        assert!(append_line(&dir.join("missing").join("x"), b"x\n").is_err());
        let unwritable = MemoryEvents::with_file(dir.join("missing").join("events.jsonl"));
        let ack = ingest(&unwritable, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mode_changed_events_appear_in_the_devices_mode_history() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let other = HostId(Uuid7::from_str(OTHER).unwrap());
        let mode_event = |seq: u64, host: &str, old: &str, new: &str, cause: &str| {
            let prev = if seq == 0 {
                String::new()
            } else {
                format!(",\"prev_hash\":\"{}\"", "ab".repeat(32))
            };
            format!(
                "{{\"schema_version\":\"1.6.0\",\"event_id\":\"{ME}\",\"event_type\":\"policy.mode_changed\",\
                 \"category\":\"policy\",\"action\":\"change_mode\",\"outcome\":\"info\",\"severity\":5,\
                 \"description\":\"Mode changed.\",\"ts\":\"2026-11-24T03:15:22.123456Z\",\
                 \"clock_synced\":true,\"tenant_id\":\"{TENANT}\",\"host\":{{\"id\":\"{host}\"}},\
                 \"policy\":{{\"version\":4}},\
                 \"mode_change\":{{\"old\":\"{old}\",\"new\":\"{new}\",\"cause\":\"{cause}\"}},\
                 \"seq\":{seq}{prev}}}"
            )
        };
        let body = batch(&[
            event(0, ME),
            mode_event(1, ME, "audit", "learning", "time_box_started"),
            mode_event(2, ME, "learning", "enforce", "time_box_ended"),
        ]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.stored, 3);
        assert!(ack.rejected.is_empty());

        let other_body = batch(&[mode_event(0, OTHER, "enforce", "audit", "policy_changed")]);
        let other_ack = ingest(&store, tenant, other, &other_body).unwrap();
        assert_eq!(other_ack.stored, 1);

        let history = store.mode_history(tenant, device);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].seq, 1);
        assert_eq!(
            history[0].mode_change.as_ref().unwrap().new,
            palisade_policy::model::Mode::Learning
        );
        assert_eq!(history[1].seq, 2);
        assert_eq!(
            history[1].mode_change.as_ref().unwrap().new,
            palisade_policy::model::Mode::Enforce
        );
        assert_eq!(store.mode_history(tenant, other).len(), 1);
    }

    fn chained_event(
        seq: u64,
        prev_hash: Option<Sha256Hex>,
        event_type: &str,
        extra: &str,
    ) -> Event {
        let prev = prev_hash.map_or_else(String::new, |h| format!(",\"prev_hash\":\"{h}\""));
        let json = format!(
            "{{\"schema_version\":\"1.9.0\",\"event_id\":\"{ME}\",\"event_type\":\"{event_type}\",\
             \"category\":\"agent\",\"action\":\"report\",\"outcome\":\"info\",\"severity\":2,\
             \"description\":\"Event {seq}.\",\"ts\":\"2026-11-24T03:15:22.123456Z\",\
             \"clock_synced\":true,\"tenant_id\":\"{TENANT}\",\"host\":{{\"id\":\"{ME}\"}},\
             \"seq\":{seq}{prev}{extra}}}"
        );
        Event::from_json(&json).unwrap()
    }

    #[test]
    fn intact_hash_chain_and_signed_chain_reset_verify_cleanly() {
        use palisade_proto::events::{ChainReset, Timestamp, Token};
        use palisade_proto::pki::leaf_key::LeafKey;

        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let (key, _) = LeafKey::generate().unwrap();
        let ts = Timestamp::from_str("2026-11-24T03:15:22.123456Z").unwrap();
        let reason: Token = "reinstall".parse().unwrap();
        let reset = ChainReset::sign(&key, tenant, device, 0, reason, Some(99), ts).unwrap();
        let reset_json = serde_json::to_string(&reset).unwrap();

        let e0 = chained_event(
            0,
            None,
            "agent.chain_reset",
            &format!(",\"agent\":{{\"chain_reset\":{reset_json}}}"),
        );
        let d0 = canonical_digest(&e0).unwrap();
        let e1 = chained_event(1, Some(d0), "agent.started", "");
        let d1 = canonical_digest(&e1).unwrap();
        let e2 = chained_event(2, Some(d1), "agent.started", "");

        let body = batch(&[
            e0.to_canonical_json().unwrap(),
            e1.to_canonical_json().unwrap(),
            e2.to_canonical_json().unwrap(),
        ]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.stored, 3);
        assert!(store.chain_anomalies(tenant, device).is_empty());

        let report = store.verify_chain(tenant, device, Some(key.public_key()));
        assert!(report.is_intact(), "{report:?}");
        assert_eq!(report.verified_events, 3);
        assert_eq!(report.resets_verified, 1);

        // Wrong device public key flags InvalidChainResetSignature.
        let (other_key, _) = LeafKey::generate().unwrap();
        let bad = store.verify_chain(tenant, device, Some(other_key.public_key()));
        assert!(!bad.is_intact());
        assert_eq!(
            bad.anomalies,
            vec![ChainAnomaly::InvalidChainResetSignature { seq: 0 }]
        );
    }

    #[test]
    fn broken_prev_hash_is_flagged_on_ingest_and_verify() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let e0 = chained_event(0, None, "agent.started", "");
        let d0 = canonical_digest(&e0).unwrap();
        let wrong_hash = Sha256Hex::from_bytes([0xee; 32]);
        let e1 = chained_event(1, Some(wrong_hash), "agent.started", "");

        let body = batch(&[
            e0.to_canonical_json().unwrap(),
            e1.to_canonical_json().unwrap(),
        ]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.stored, 2);

        let live = store.chain_anomalies(tenant, device);
        assert_eq!(
            live,
            vec![ChainAnomaly::BrokenLink {
                seq: 1,
                expected: d0,
                actual: Some(wrong_hash),
            }]
        );
        let report = store.verify_chain(tenant, device, None);
        assert!(!report.is_intact());
        assert_eq!(report.anomalies, live);
    }

    #[test]
    fn sequence_gaps_distinguish_explained_drops_from_unexplained_breaks() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let e0 = chained_event(0, None, "agent.started", "");
        let fake_prev = Sha256Hex::from_bytes([0x11; 32]);
        // Missing seq 1..=3, explained by agent.dropped at seq 4.
        let e4 = chained_event(
            4,
            Some(fake_prev),
            "agent.dropped",
            ",\"agent\":{\"dropped_count\":3,\"losses\":[{\"class\":\"allowed\",\"reason\":\"spool_full\",\"count\":3,\"from_seq\":1,\"to_seq\":3}]}",
        );
        let d4 = canonical_digest(&e4).unwrap();
        let e5 = chained_event(5, Some(d4), "agent.started", "");

        let body = batch(&[
            e0.to_canonical_json().unwrap(),
            e4.to_canonical_json().unwrap(),
            e5.to_canonical_json().unwrap(),
        ]);
        ingest(&store, tenant, device, &body).unwrap();

        let explained = store.verify_chain(tenant, device, None);
        assert!(explained.is_intact(), "{explained:?}");
        assert_eq!(
            explained.anomalies,
            vec![ChainAnomaly::SequenceGap {
                expected_seq: 1,
                actual_seq: 4,
                explained_by_drop: true,
            }]
        );

        // Now add an unexplained gap (missing seq 6..=7, jumping to seq 8).
        let e8 = chained_event(8, Some(fake_prev), "agent.started", "");
        ingest(
            &store,
            tenant,
            device,
            &batch(&[e8.to_canonical_json().unwrap()]),
        )
        .unwrap();

        let report = store.verify_chain(tenant, device, None);
        assert!(!report.is_intact());
        assert!(report.anomalies.contains(&ChainAnomaly::SequenceGap {
            expected_seq: 6,
            actual_seq: 8,
            explained_by_drop: false,
        }));
    }
}
