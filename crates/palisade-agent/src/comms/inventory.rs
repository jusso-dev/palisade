//! Full per-device file inventory upload (#480): resumable initial snapshot
//! and incremental deltas with removal tombstones, sent to `POST /v1/inventory`
//! within the #62 caps.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use palisade_proto::comms::inventory::{
    BatchKind, DeltaOp, InventoryBatch, InventoryDelta, InventoryReply, MAX_DEVICE_FILES,
    MAX_INVENTORY_BATCH, MAX_INVENTORY_BODY, MAX_INVENTORY_REPLY, PATH_INVENTORY,
    PATH_TEMPLATE_INVENTORY, TemplateInventory, template_fingerprint,
};
use palisade_proto::events::{BoundedVec, Sha256Hex, Text, Timestamp};

use super::transport::{Client, TransportError};

/// Maximum batches uploaded in a single check-in round so an initial snapshot
/// never monopolises the link; remaining batches resume next round.
pub const MAX_BATCHES_PER_ROUND: usize = 10;

/// Conservative JSON envelope overhead reserved when packing entries so every
/// serialized [`InventoryBatch`] stays strictly within [`MAX_INVENTORY_BODY`].
const BATCH_ENVELOPE_OVERHEAD: usize = 512;

/// One present, identified file read from the local inventory store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotItem {
    /// On-disk path on this device.
    pub path: String,
    /// Flat SHA-256 of the file's content.
    pub sha256: Sha256Hex,
    /// Conformant Authenticode SHA-256, when computed.
    pub authenticode_sha256: Option<Sha256Hex>,
    /// File size in bytes, when known.
    pub size: Option<u64>,
    /// Whether the file sits on a fixed local volume.
    pub fixed_volume: Option<bool>,
    /// Whether a non-administrator can write the file or a parent folder.
    pub user_writable: Option<bool>,
}

/// Complete reading of the device's local inventory store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryListing {
    /// Present files whose identity is currently available.
    pub identified: Vec<SnapshotItem>,
    /// Paths confirmed present on disk whose identity is currently unavailable
    /// (`Deferred`, `Unreadable`, or stale). Deltas must not emit `Removed`
    /// tombstones for these paths until absence is confirmed.
    pub present_unidentified: Vec<String>,
}

/// Reads the device's current full inventory snapshot without hitting disk.
pub trait InventorySource: Send + Sync + std::fmt::Debug {
    /// Whether the local inventory's initial scan has finished (so uploading
    /// a snapshot will represent the whole device).
    fn ready(&self) -> bool {
        true
    }

    /// Reads the complete listing of present files in the local inventory.
    ///
    /// # Errors
    ///
    /// Returns an error if any store page fails to read; callers must leave
    /// acknowledged inventory state unchanged and retry on a later round.
    fn snapshot(&self) -> Result<InventoryListing, String>;
}

/// Transport seam for `POST /v1/inventory`, mocked in unit tests.
pub trait InventoryTransport: Send + Sync {
    /// Offers the clone's on-image baseline to the server. Older servers and
    /// unmatched templates retain the ordinary snapshot protocol.
    fn seed_template<'a>(
        &'a self,
        _offer: &'a TemplateInventory,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }

    /// Posts one [`InventoryBatch`] and returns the server's [`InventoryReply`].
    fn post_batch<'a>(
        &'a self,
        batch: &'a InventoryBatch,
    ) -> Pin<Box<dyn Future<Output = Result<InventoryReply, String>> + Send + 'a>>;
}

/// Real mTLS transport over [`Client`].
#[derive(Clone, Debug)]
pub struct ClientInventoryTransport(pub Client);

impl InventoryTransport for ClientInventoryTransport {
    fn seed_template<'a>(
        &'a self,
        offer: &'a TemplateInventory,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::to_vec(offer).map_err(|e| e.to_string())?;
            let reply = self
                .0
                .request(
                    "POST",
                    PATH_TEMPLATE_INVENTORY,
                    Some(&body),
                    MAX_INVENTORY_REPLY,
                )
                .await
                .map_err(|e| e.to_string())?;
            match reply.status {
                204 => Ok(true),
                404 | 409 => Ok(false),
                status => Err(format!("template inventory returned HTTP {status}")),
            }
        })
    }

    fn post_batch<'a>(
        &'a self,
        batch: &'a InventoryBatch,
    ) -> Pin<Box<dyn Future<Output = Result<InventoryReply, String>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::to_vec(batch).map_err(|e| e.to_string())?;
            let resp = self
                .0
                .request("POST", PATH_INVENTORY, Some(&body), MAX_INVENTORY_REPLY)
                .await
                .map_err(|e: TransportError| e.to_string())?;
            if resp.status != 200 {
                return Err(format!("inventory upload returned HTTP {}", resp.status));
            }
            serde_json::from_slice::<InventoryReply>(&resp.body)
                .map_err(|_| "inventory reply is malformed".to_owned())
        })
    }
}

/// Summary of one [`InventorySync::sync`] round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Batches accepted by the server in this round.
    pub batches_sent: usize,
    /// Entries (present or removed tombstones) accepted in this round.
    pub entries_sent: usize,
    /// Whether the server now holds a complete inventory for this device.
    pub complete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SyncedEntry {
    path: String,
    sha256: Sha256Hex,
    authenticode_sha256: Option<Sha256Hex>,
    size: Option<u64>,
    fixed_volume: Option<bool>,
    user_writable: Option<bool>,
}

impl SyncedEntry {
    fn from_item(item: &SnapshotItem) -> Self {
        Self {
            path: item.path.clone(),
            sha256: item.sha256,
            authenticode_sha256: item.authenticode_sha256,
            size: item.size,
            fixed_volume: item.fixed_volume,
            user_writable: item.user_writable,
        }
    }

    fn to_present_delta(&self, observed_at: Timestamp) -> Option<InventoryDelta> {
        Some(InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(self.path.clone()).ok()?,
            sha256: Some(self.sha256),
            authenticode_sha256: self.authenticode_sha256,
            size: self.size,
            fixed_volume: self.fixed_volume,
            user_writable: self.user_writable,
            observed_at,
        })
    }
}

/// One pending delta update: `(normalised_key, next_synced_state, wire_delta)`.
type DeltaChange = (String, Option<SyncedEntry>, InventoryDelta);

/// An unacknowledged delta batch retained across a transport failure so the
/// next round resends the exact batch at the same `(generation, seq)` and
/// reconciles `synced` before computing any subsequent diff (even if a file
/// reverted to its previous content in the meantime).
#[derive(Clone, Debug)]
struct PendingDeltaBatch {
    batch: InventoryBatch,
    changes: Vec<(String, Option<SyncedEntry>)>,
}

fn path_key(path: &str) -> String {
    palisade_core::path::normalize(path.trim())
        .as_str()
        .to_lowercase()
}

/// Estimates the serialized JSON size of one [`InventoryDelta`], falling back
/// to a safe overestimate if serialisation ever fails.
fn serialized_delta_len(delta: &InventoryDelta) -> usize {
    serde_json::to_vec(delta).map_or(MAX_INVENTORY_BODY, |v| v.len() + 1)
}

/// Packs `items` into batches bounded by BOTH `max_entries` AND
/// `max_body_bytes` (including [`BATCH_ENVELOPE_OVERHEAD`]). Always places at
/// least one item per non-empty batch (an empty slice yields zero batches).
fn pack_by_limits<T>(
    items: Vec<(T, usize)>,
    max_entries: usize,
    max_body_bytes: usize,
) -> Vec<Vec<T>> {
    let limit = max_body_bytes
        .saturating_sub(BATCH_ENVELOPE_OVERHEAD)
        .max(1);
    let mut pages: Vec<Vec<T>> = Vec::new();
    let mut current: Vec<T> = Vec::new();
    let mut current_bytes: usize = 0;

    for (item, item_bytes) in items {
        let would_overflow_count = current.len() >= max_entries;
        let would_overflow_bytes =
            !current.is_empty() && current_bytes.saturating_add(item_bytes) > limit;
        if would_overflow_count || would_overflow_bytes {
            pages.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push(item);
        current_bytes = current_bytes.saturating_add(item_bytes);
    }
    if !current.is_empty() {
        pages.push(current);
    }
    pages
}

/// Stateful, resumable per-device inventory uploader (#480).
#[derive(Debug)]
pub struct InventorySync {
    source: Arc<dyn InventorySource>,
    batch_size: usize,
    max_body_bytes: usize,
    generation: u64,
    next_seq: u64,
    snapshot_complete: bool,
    /// Pre-chunked frozen snapshot pages while a multi-batch initial/resync
    /// snapshot is in flight, enabling clean resumption after transient errors
    /// or round caps while respecting both entry and serialized body limits.
    pending_snapshot: Option<Vec<Vec<(SyncedEntry, InventoryDelta)>>>,
    /// Number of snapshot batches already acknowledged for `pending_snapshot`.
    snapshot_acked_batches: usize,
    /// Unacknowledged delta batch waiting for retry reconciliation.
    in_flight_delta: Option<PendingDeltaBatch>,
    /// Last state acknowledged by the server, keyed by normalised path.
    synced: BTreeMap<String, SyncedEntry>,
    /// The pre-scan inventory inherited on a clone's first boot.
    template: Option<(TemplateInventory, BTreeMap<String, SyncedEntry>)>,
}

impl InventorySync {
    /// Creates a new uploader over `source`.
    #[must_use]
    pub fn new(source: Arc<dyn InventorySource>) -> Self {
        Self {
            source,
            batch_size: MAX_INVENTORY_BATCH,
            max_body_bytes: MAX_INVENTORY_BODY,
            generation: 1,
            next_seq: 1,
            snapshot_complete: false,
            pending_snapshot: None,
            snapshot_acked_batches: 0,
            in_flight_delta: None,
            synced: BTreeMap::new(),
            template: None,
        }
    }

    /// Sets the starting snapshot generation (clamped to `>= 1`), so a
    /// restarted process never collides with an earlier generation after
    /// losing in-memory upload state.
    #[must_use]
    pub fn with_initial_generation(mut self, generation: u64) -> Self {
        self.generation = generation.max(1);
        self
    }

    /// Captures the inherited files before the journal worker changes them.
    /// The server must confirm an identical complete template before this
    /// becomes an acknowledged baseline for computing additions and removals.
    pub(crate) fn with_template(mut self, listing: InventoryListing) -> Self {
        let entries: BTreeMap<_, _> = listing
            .identified
            .iter()
            .filter(|f| !f.path.trim().is_empty())
            .map(|f| (path_key(&f.path), SyncedEntry::from_item(f)))
            .collect();
        if !entries.is_empty() && entries.len() <= MAX_DEVICE_FILES {
            let fingerprint = template_fingerprint(entries.values().map(|f| {
                (
                    f.path.as_str(),
                    f.sha256,
                    f.authenticode_sha256,
                    f.size,
                    f.fixed_volume,
                    f.user_writable,
                )
            }));
            self.template = Some((
                TemplateInventory {
                    generation: self.generation,
                    fingerprint,
                },
                entries,
            ));
        }
        self
    }

    /// Overrides the per-batch entry count (clamped to `1..=MAX_INVENTORY_BATCH`).
    #[must_use]
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.clamp(1, MAX_INVENTORY_BATCH);
        self
    }

    /// Overrides the per-batch serialized body budget (clamped to
    /// `1024..=MAX_INVENTORY_BODY`), primarily for tests.
    #[cfg(test)]
    #[must_use]
    fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes.clamp(1024, MAX_INVENTORY_BODY);
        self
    }

    /// Whether a full snapshot has committed on the server.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.snapshot_complete
    }

    fn reset_for_resync(&mut self, server_generation: u64) {
        self.generation = self.generation.max(server_generation).saturating_add(1);
        self.next_seq = 1;
        self.snapshot_complete = false;
        self.pending_snapshot = None;
        self.snapshot_acked_batches = 0;
        self.in_flight_delta = None;
        self.synced.clear();
    }

    fn apply_acked_changes(&mut self, changes: &[(String, Option<SyncedEntry>)]) {
        for (key, next_state) in changes {
            match next_state {
                Some(entry) => {
                    self.synced.insert(key.clone(), entry.clone());
                }
                None => {
                    self.synced.remove(key);
                }
            }
        }
    }

    /// Runs one bounded upload round.
    ///
    /// On a metered connection, defers unsolicited inventory uploads (both
    /// snapshots and incremental deltas) to honour the #62 metered-link
    /// contract where only server-requested uploads run.
    ///
    /// # Errors
    ///
    /// Returns an error if reading the local inventory store fails or if a
    /// transport call fails; already-acked progress is preserved for
    /// resumption on the next round.
    pub async fn sync(
        &mut self,
        transport: &dyn InventoryTransport,
        now: Timestamp,
        metered: bool,
    ) -> Result<SyncOutcome, String> {
        let mut outcome = SyncOutcome {
            batches_sent: 0,
            entries_sent: 0,
            complete: self.snapshot_complete,
        };
        if metered || !self.source.ready() {
            return Ok(outcome);
        }

        if let Some((offer, _)) = self.template.as_ref() {
            let accepted = transport.seed_template(offer).await?;
            if let Some((_, baseline)) = self.template.take() {
                if accepted {
                    self.synced = baseline;
                    self.snapshot_complete = true;
                    self.next_seq = 2;
                    outcome.complete = true;
                } else {
                    // The server may have committed a seed whose reply was lost.
                    // A full snapshot must then use a distinct generation.
                    self.reset_for_resync(self.generation);
                }
            }
        }

        // 1. Initial or resync snapshot phase.
        if !self.snapshot_complete {
            if self.pending_snapshot.is_none() {
                let listing = self.source.snapshot()?;
                let mut dedup: BTreeMap<String, SyncedEntry> = BTreeMap::new();
                for item in listing.identified {
                    if !item.path.trim().is_empty() {
                        dedup.insert(path_key(&item.path), SyncedEntry::from_item(&item));
                    }
                }
                if dedup.len() > MAX_DEVICE_FILES {
                    // Fail fast without freezing an unaccepted snapshot that
                    // would stall every subsequent round. Do not truncate: an
                    // incomplete listing must never be committed as complete.
                    return Err(format!(
                        "device inventory has {} files, exceeding server cap of {MAX_DEVICE_FILES}",
                        dedup.len()
                    ));
                }
                let sized: Vec<((SyncedEntry, InventoryDelta), usize)> = dedup
                    .into_values()
                    .filter_map(|e| {
                        let d = e.to_present_delta(now)?;
                        let len = serialized_delta_len(&d);
                        Some(((e, d), len))
                    })
                    .collect();
                let mut pages = pack_by_limits(sized, self.batch_size, self.max_body_bytes);
                if pages.is_empty() {
                    pages.push(Vec::new());
                }
                self.pending_snapshot = Some(pages);
                self.snapshot_acked_batches = 0;
                self.next_seq = 1;
            }

            let total_batches = self.pending_snapshot.as_ref().map_or(1, Vec::len);

            while self.snapshot_acked_batches < total_batches
                && outcome.batches_sent < MAX_BATCHES_PER_ROUND
            {
                let batch_idx = self.snapshot_acked_batches;
                let final_batch = batch_idx + 1 == total_batches;
                let deltas: Vec<InventoryDelta> = self
                    .pending_snapshot
                    .as_ref()
                    .and_then(|pages| pages.get(batch_idx))
                    .map(|page| page.iter().map(|(_, d)| d.clone()).collect())
                    .unwrap_or_default();
                let count = deltas.len();
                let entries = BoundedVec::new(deltas)
                    .map_err(|_| "inventory snapshot batch exceeded limit".to_owned())?;
                let seq = u64::try_from(batch_idx + 1).unwrap_or(u64::MAX);
                let batch = InventoryBatch {
                    generation: self.generation,
                    seq,
                    kind: BatchKind::Snapshot { final_batch },
                    entries,
                };
                let reply = transport.post_batch(&batch).await?;
                if reply.resync_required || reply.generation != self.generation {
                    self.reset_for_resync(reply.generation);
                    outcome.complete = false;
                    return Ok(outcome);
                }
                if reply.acked_seq > seq {
                    // Server is ahead of our snapshot cursor for this
                    // generation (e.g. a collision with an older upload):
                    // bump generation and start a clean snapshot instead of
                    // skipping unsent pages or stalling.
                    self.reset_for_resync(reply.generation);
                    outcome.complete = false;
                    return Ok(outcome);
                }
                if reply.acked_seq == seq {
                    self.snapshot_acked_batches = batch_idx + 1;
                    self.next_seq = reply.acked_seq.saturating_add(1);
                    outcome.batches_sent += 1;
                    outcome.entries_sent += count;
                    if final_batch {
                        if reply.complete {
                            if let Some(pages) = self.pending_snapshot.take() {
                                self.synced.clear();
                                for page in pages {
                                    for (e, _) in page {
                                        self.synced.insert(path_key(&e.path), e);
                                    }
                                }
                            }
                            self.snapshot_complete = true;
                            outcome.complete = true;
                        } else {
                            // Server accepted the final batch but did not
                            // mark the snapshot complete: trigger a clean resync.
                            self.reset_for_resync(reply.generation);
                            outcome.complete = false;
                            return Ok(outcome);
                        }
                    }
                } else {
                    // Server is behind our cursor: rewind to resume from acked_seq + 1.
                    self.snapshot_acked_batches = usize::try_from(reply.acked_seq)
                        .unwrap_or(0)
                        .min(total_batches);
                    self.next_seq = reply.acked_seq.saturating_add(1);
                    break;
                }
            }
            return Ok(outcome);
        }

        // 2a. Reconcile any previously unacknowledged delta batch before
        // computing a new diff against `synced` (covers the case where the
        // server committed a batch before a transport error and the local
        // file later reverted to its earlier content).
        if let Some(pending) = self.in_flight_delta.clone() {
            let seq = pending.batch.seq;
            let count = pending.batch.entries.len();
            let reply = transport.post_batch(&pending.batch).await?;
            if reply.resync_required || reply.generation != self.generation {
                self.reset_for_resync(reply.generation);
                outcome.complete = false;
                return Ok(outcome);
            }
            if reply.acked_seq >= seq {
                self.in_flight_delta = None;
                self.next_seq = reply.acked_seq.saturating_add(1);
                self.apply_acked_changes(&pending.changes);
                outcome.batches_sent += 1;
                outcome.entries_sent += count;
                outcome.complete = reply.complete;
            } else {
                self.reset_for_resync(reply.generation);
                outcome.complete = false;
                return Ok(outcome);
            }
        }

        if outcome.batches_sent >= MAX_BATCHES_PER_ROUND {
            return Ok(outcome);
        }

        // 2b. Incremental delta phase (additions, modifications, and confirmed
        // removal tombstones).
        let listing = self.source.snapshot()?;
        let mut current: BTreeMap<String, SyncedEntry> = BTreeMap::new();
        for item in listing.identified {
            if !item.path.trim().is_empty() {
                current.insert(path_key(&item.path), SyncedEntry::from_item(&item));
            }
        }
        let present_unidentified: BTreeSet<String> = listing
            .present_unidentified
            .iter()
            .filter(|p| !p.trim().is_empty())
            .map(|p| path_key(p))
            .collect();

        let mut changes: Vec<(DeltaChange, usize)> = Vec::new();
        // Confirmed removals (tombstones) first: skip paths still confirmed
        // present on disk whose identity is temporarily unavailable.
        for (key, old) in &self.synced {
            if !current.contains_key(key)
                && !present_unidentified.contains(key)
                && let Ok(path) = Text::new(old.path.clone())
            {
                let delta = InventoryDelta {
                    op: DeltaOp::Removed,
                    path,
                    sha256: Some(old.sha256),
                    authenticode_sha256: None,
                    size: None,
                    fixed_volume: None,
                    user_writable: None,
                    observed_at: now,
                };
                let len = serialized_delta_len(&delta);
                changes.push(((key.clone(), None, delta), len));
            }
        }
        // Additions and modifications.
        for (key, entry) in &current {
            if self.synced.get(key) != Some(entry)
                && let Some(delta) = entry.to_present_delta(now)
            {
                let len = serialized_delta_len(&delta);
                changes.push(((key.clone(), Some(entry.clone()), delta), len));
            }
        }

        if changes.is_empty() {
            return Ok(outcome);
        }

        let chunks = pack_by_limits(changes, self.batch_size, self.max_body_bytes);
        for chunk in chunks {
            if outcome.batches_sent >= MAX_BATCHES_PER_ROUND {
                break;
            }
            let mut deltas = Vec::with_capacity(chunk.len());
            let mut state_updates = Vec::with_capacity(chunk.len());
            for (key, next_state, delta) in chunk {
                deltas.push(delta);
                state_updates.push((key, next_state));
            }
            let count = deltas.len();
            let entries = BoundedVec::new(deltas)
                .map_err(|_| "inventory delta batch exceeded limit".to_owned())?;
            let seq = self.next_seq;
            let batch = InventoryBatch {
                generation: self.generation,
                seq,
                kind: BatchKind::Delta,
                entries,
            };
            self.in_flight_delta = Some(PendingDeltaBatch {
                batch: batch.clone(),
                changes: state_updates,
            });
            let reply = transport.post_batch(&batch).await?;
            if reply.resync_required || reply.generation != self.generation {
                self.reset_for_resync(reply.generation);
                outcome.complete = false;
                return Ok(outcome);
            }
            if reply.acked_seq >= seq {
                let completed = self.in_flight_delta.take();
                self.next_seq = reply.acked_seq.saturating_add(1);
                if let Some(p) = completed {
                    self.apply_acked_changes(&p.changes);
                }
                outcome.batches_sent += 1;
                outcome.entries_sent += count;
                outcome.complete = reply.complete;
            } else {
                // Gap detected: ask for a fresh snapshot next round.
                self.reset_for_resync(reply.generation);
                outcome.complete = false;
                break;
            }
        }

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct FakeSource {
        ready: Mutex<bool>,
        fail_read: Mutex<bool>,
        items: Mutex<Vec<SnapshotItem>>,
        unidentified: Mutex<Vec<String>>,
    }

    impl FakeSource {
        fn with_items(items: Vec<SnapshotItem>) -> Self {
            Self {
                ready: Mutex::new(true),
                fail_read: Mutex::new(false),
                items: Mutex::new(items),
                unidentified: Mutex::new(Vec::new()),
            }
        }
    }

    impl InventorySource for FakeSource {
        fn ready(&self) -> bool {
            *self.ready.lock().unwrap()
        }

        fn snapshot(&self) -> Result<InventoryListing, String> {
            if *self.fail_read.lock().unwrap() {
                return Err("simulated inventory read error".to_owned());
            }
            Ok(InventoryListing {
                identified: self.items.lock().unwrap().clone(),
                present_unidentified: self.unidentified.lock().unwrap().clone(),
            })
        }
    }

    struct FakeTransport {
        fail_on: Mutex<Option<usize>>,
        /// Like `fail_on`, except the batch is committed before returning the
        /// transport error (simulating a dropped HTTP response after commit).
        fail_after_commit_on: Mutex<Option<usize>>,
        calls: Mutex<Vec<InventoryBatch>>,
        resync_next: Mutex<bool>,
        /// Simulates server state for idempotent retry tests: `(generation, seq)`.
        committed_seq: Mutex<Option<(u64, u64)>>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                fail_on: Mutex::new(None),
                fail_after_commit_on: Mutex::new(None),
                calls: Mutex::new(Vec::new()),
                resync_next: Mutex::new(false),
                committed_seq: Mutex::new(None),
            }
        }
    }

    impl InventoryTransport for FakeTransport {
        fn post_batch<'a>(
            &'a self,
            batch: &'a InventoryBatch,
        ) -> Pin<Box<dyn Future<Output = Result<InventoryReply, String>> + Send + 'a>> {
            let b = batch.clone();
            Box::pin(async move {
                let mut calls = self.calls.lock().unwrap();
                let idx = calls.len();
                if *self.fail_on.lock().unwrap() == Some(idx) {
                    *self.fail_on.lock().unwrap() = None;
                    return Err("simulated network drop".to_owned());
                }
                if std::mem::take(&mut *self.resync_next.lock().unwrap()) {
                    return Ok(InventoryReply {
                        generation: b.generation,
                        acked_seq: 0,
                        complete: false,
                        resync_required: true,
                    });
                }
                let mut committed = self.committed_seq.lock().unwrap();
                let is_dup = committed.is_some_and(|(g, s)| g == b.generation && b.seq <= s);
                if !is_dup {
                    calls.push(b.clone());
                    *committed = Some((b.generation, b.seq));
                }
                if *self.fail_after_commit_on.lock().unwrap() == Some(idx) {
                    *self.fail_after_commit_on.lock().unwrap() = None;
                    return Err("simulated drop after server commit".to_owned());
                }
                let complete = matches!(
                    b.kind,
                    BatchKind::Snapshot { final_batch: true } | BatchKind::Delta
                );
                Ok(InventoryReply {
                    generation: b.generation,
                    acked_seq: committed.map_or(b.seq, |(_, s)| s),
                    complete,
                    resync_required: false,
                })
            })
        }
    }

    fn item(path: &str, h: u8) -> SnapshotItem {
        SnapshotItem {
            path: path.to_owned(),
            sha256: Sha256Hex::from_bytes([h; 32]),
            authenticode_sha256: None,
            size: Some(512),
            fixed_volume: Some(true),
            user_writable: Some(false),
        }
    }

    fn ts() -> Timestamp {
        Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap()
    }

    #[tokio::test]
    async fn an_unrecognised_template_uses_a_fresh_full_snapshot() {
        let source = Arc::new(FakeSource::with_items(vec![item(r"C:\current.exe", 1)]));
        let baseline = InventoryListing {
            identified: vec![item(r"C:\old.exe", 2)],
            ..Default::default()
        };
        let transport = FakeTransport::new();
        let mut sync = InventorySync::new(source)
            .with_initial_generation(4)
            .with_template(baseline);
        let result = sync.sync(&transport, ts(), false).await.unwrap();
        assert!(result.complete);
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!((calls[0].generation, calls[0].seq), (5, 1));
        assert_eq!(calls[0].kind, BatchKind::Snapshot { final_batch: true });
        assert_eq!(
            calls[0].entries.as_slice()[0].path.as_str(),
            r"C:\current.exe"
        );
    }

    #[tokio::test]
    async fn snapshot_resumes_after_failure_then_sends_tombstone_deltas() {
        let source = Arc::new(FakeSource::with_items(vec![
            item(r"C:\Program Files\a.exe", 1),
            item(r"C:\Program Files\b.exe", 2),
            item(r"C:\Program Files\c.exe", 3),
        ]));
        let transport = FakeTransport::new();
        *transport.fail_on.lock().unwrap() = Some(1);

        let mut sync = InventorySync::new(source.clone()).with_batch_size(2);

        // Metered connection defers snapshot.
        let metered = sync.sync(&transport, ts(), true).await.unwrap();
        assert_eq!(metered.batches_sent, 0);
        assert!(!sync.is_complete());

        // First batch succeeds, second batch fails -> resumes at batch 2.
        assert!(sync.sync(&transport, ts(), false).await.is_err());
        assert!(!sync.is_complete());
        assert_eq!(transport.calls.lock().unwrap().len(), 1);

        // Resume finishes the snapshot cleanly.
        let resumed = sync.sync(&transport, ts(), false).await.unwrap();
        assert_eq!(resumed.batches_sent, 1);
        assert_eq!(resumed.entries_sent, 1);
        assert!(sync.is_complete());

        // No-op round sends nothing.
        let noop = sync.sync(&transport, ts(), false).await.unwrap();
        assert_eq!(noop.batches_sent, 0);

        // Remove a.exe, add d.exe -> deferred while metered, sent once unmetered.
        *source.items.lock().unwrap() = vec![
            item(r"C:\Program Files\b.exe", 2),
            item(r"C:\Program Files\c.exe", 3),
            item(r"C:\Program Files\d.exe", 4),
        ];
        let metered_delta = sync.sync(&transport, ts(), true).await.unwrap();
        assert_eq!(metered_delta.batches_sent, 0);

        let delta = sync.sync(&transport, ts(), false).await.unwrap();
        assert_eq!(delta.batches_sent, 1);
        assert_eq!(delta.entries_sent, 2);

        {
            let calls = transport.calls.lock().unwrap();
            let last = calls.last().unwrap();
            assert_eq!(last.kind, BatchKind::Delta);
            assert_eq!(last.seq, 3);
            assert_eq!(last.entries.as_slice()[0].op, DeltaOp::Removed);
            assert_eq!(last.entries.as_slice()[1].op, DeltaOp::Present);
        }

        // Server requesting resync bumps generation and sends a fresh snapshot.
        *source.items.lock().unwrap() = vec![item(r"C:\Program Files\b.exe", 2)];
        *transport.resync_next.lock().unwrap() = true;
        let _ = sync.sync(&transport, ts(), false).await.unwrap();
        assert!(!sync.is_complete());
        let resynced = sync.sync(&transport, ts(), false).await.unwrap();
        assert!(resynced.complete);
        let last = transport.calls.lock().unwrap().last().unwrap().clone();
        assert_eq!(last.generation, 2);
        assert_eq!(last.kind, BatchKind::Snapshot { final_batch: true });
    }

    #[tokio::test]
    async fn unacked_delta_followed_by_revert_reconciles_server() {
        let source = Arc::new(FakeSource::with_items(vec![item(r"C:\Apps\a.exe", 1)]));
        let transport = FakeTransport::new();
        let mut sync = InventorySync::new(source.clone());

        assert!(sync.sync(&transport, ts(), false).await.unwrap().complete);
        assert_eq!(transport.calls.lock().unwrap().len(), 1);

        // File mutates to hash 2; server commits seq 2, then transport drops reply.
        *source.items.lock().unwrap() = vec![item(r"C:\Apps\a.exe", 2)];
        *transport.fail_after_commit_on.lock().unwrap() = Some(1);
        assert!(sync.sync(&transport, ts(), false).await.is_err());

        // Before the next round, file reverts back to hash 1!
        *source.items.lock().unwrap() = vec![item(r"C:\Apps\a.exe", 1)];
        let reconciled = sync.sync(&transport, ts(), false).await.unwrap();
        // Resends seq 2 (idempotent ack) AND posts seq 3 restoring hash 1.
        assert_eq!(reconciled.batches_sent, 2);
        let calls = transport.calls.lock().unwrap();
        let last = calls.last().unwrap();
        assert_eq!(last.seq, 3);
        assert_eq!(
            last.entries.as_slice()[0].sha256,
            Some(Sha256Hex::from_bytes([1; 32]))
        );
    }

    #[tokio::test]
    async fn unidentified_present_file_and_read_errors_do_not_emit_tombstones() {
        let source = Arc::new(FakeSource::with_items(vec![
            item(r"C:\Apps\a.exe", 1),
            item(r"C:\Apps\b.exe", 2),
        ]));
        let transport = FakeTransport::new();
        let mut sync = InventorySync::new(source.clone());
        assert!(sync.sync(&transport, ts(), false).await.unwrap().complete);

        // Store read error leaves synced state unchanged and sends nothing.
        *source.fail_read.lock().unwrap() = true;
        assert!(sync.sync(&transport, ts(), false).await.is_err());
        *source.fail_read.lock().unwrap() = false;
        assert_eq!(transport.calls.lock().unwrap().len(), 1);

        // b.exe becomes temporarily unreadable/stale (still present on disk):
        // must NOT emit a Removed tombstone.
        *source.items.lock().unwrap() = vec![item(r"C:\Apps\a.exe", 1)];
        *source.unidentified.lock().unwrap() = vec![r"C:\Apps\b.exe".to_owned()];
        let out = sync.sync(&transport, ts(), false).await.unwrap();
        assert_eq!(out.batches_sent, 0);

        // Once b.exe is actually absent (neither identified nor present_unidentified),
        // a Removed tombstone is emitted.
        source.unidentified.lock().unwrap().clear();
        let out = sync.sync(&transport, ts(), false).await.unwrap();
        assert_eq!(out.batches_sent, 1);
        let calls = transport.calls.lock().unwrap();
        let last = calls.last().unwrap();
        assert_eq!(last.entries.as_slice()[0].op, DeltaOp::Removed);
    }

    #[tokio::test]
    async fn splits_batches_by_serialized_body_size_not_only_entry_count() {
        let long_dir = "a".repeat(350);
        let source = Arc::new(FakeSource::with_items(vec![
            item(&format!(r"C:\{long_dir}\1.exe"), 1),
            item(&format!(r"C:\{long_dir}\2.exe"), 2),
            item(&format!(r"C:\{long_dir}\3.exe"), 3),
        ]));
        let transport = FakeTransport::new();
        // Entry cap allows all 3 in one batch, but byte cap forces splitting.
        let mut sync = InventorySync::new(source)
            .with_batch_size(100)
            .with_max_body_bytes(1_400);
        let out = sync.sync(&transport, ts(), false).await.unwrap();
        assert!(out.complete);
        assert!(out.batches_sent >= 2, "expected multiple batches: {out:?}");
        for batch in transport.calls.lock().unwrap().iter() {
            let body = serde_json::to_vec(batch).unwrap();
            assert!(
                body.len() <= 1_400,
                "batch exceeded body budget: {}",
                body.len()
            );
        }
    }

    #[tokio::test]
    async fn waits_until_source_is_ready_and_recovers_from_generation_collision() {
        let source = Arc::new(FakeSource::with_items(vec![item(r"C:\Apps\a.exe", 1)]));
        *source.ready.lock().unwrap() = false;
        let transport = FakeTransport::new();
        let mut sync = InventorySync::new(source.clone());

        // Not ready -> uploads nothing.
        let out = sync.sync(&transport, ts(), false).await.unwrap();
        assert_eq!(out.batches_sent, 0);
        assert!(!sync.is_complete());

        // Simulate server already holding generation 1 at seq 5 (collision).
        *transport.committed_seq.lock().unwrap() = Some((1, 5));
        *source.ready.lock().unwrap() = true;
        // First round sees acked_seq (5) > seq (1) -> bumps generation to 2.
        let out = sync.sync(&transport, ts(), false).await.unwrap();
        assert!(!out.complete);
        // Second round commits fresh generation 2 cleanly.
        let out2 = sync.sync(&transport, ts(), false).await.unwrap();
        assert!(out2.complete);
        assert_eq!(
            transport.calls.lock().unwrap().last().unwrap().generation,
            2
        );
    }
}
