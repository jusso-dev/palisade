//! Full per-device file inventory upload (#480): resumable initial snapshot
//! and incremental deltas with removal tombstones, sent to `POST /v1/inventory`
//! within the #62 caps.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use palisade_proto::comms::inventory::{
    BatchKind, DeltaOp, InventoryBatch, InventoryDelta, InventoryReply, MAX_INVENTORY_BATCH,
    MAX_INVENTORY_REPLY, PATH_INVENTORY,
};
use palisade_proto::events::{BoundedVec, Sha256Hex, Text, Timestamp};

use super::transport::{Client, TransportError};

/// Maximum batches uploaded in a single check-in round so an initial snapshot
/// never monopolises the link; remaining batches resume next round.
pub const MAX_BATCHES_PER_ROUND: usize = 10;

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

/// Reads the device's current full inventory snapshot without hitting disk.
pub trait InventorySource: Send + Sync + std::fmt::Debug {
    /// Whether the local inventory's initial scan has finished (so uploading
    /// a snapshot will represent the whole device).
    fn ready(&self) -> bool {
        true
    }

    /// All currently present, identified files in the inventory.
    fn snapshot(&self) -> Vec<SnapshotItem>;
}

/// Transport seam for `POST /v1/inventory`, mocked in unit tests.
pub trait InventoryTransport: Send + Sync {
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

fn path_key(path: &str) -> String {
    palisade_core::path::normalize(path.trim())
        .as_str()
        .to_lowercase()
}

/// Stateful, resumable per-device inventory uploader (#480).
#[derive(Debug)]
pub struct InventorySync {
    source: Arc<dyn InventorySource>,
    batch_size: usize,
    generation: u64,
    next_seq: u64,
    snapshot_complete: bool,
    /// Frozen snapshot pages while a multi-batch initial/resync snapshot is
    /// in flight, enabling clean resumption after transient errors or round
    /// caps.
    pending_snapshot: Option<Vec<SyncedEntry>>,
    /// Number of snapshot batches already acknowledged for `pending_snapshot`.
    snapshot_acked_batches: usize,
    /// Last state acknowledged by the server, keyed by normalised path.
    synced: BTreeMap<String, SyncedEntry>,
}

impl InventorySync {
    /// Creates a new uploader over `source`.
    #[must_use]
    pub fn new(source: Arc<dyn InventorySource>) -> Self {
        Self {
            source,
            batch_size: MAX_INVENTORY_BATCH,
            generation: 1,
            next_seq: 1,
            snapshot_complete: false,
            pending_snapshot: None,
            snapshot_acked_batches: 0,
            synced: BTreeMap::new(),
        }
    }

    /// Overrides the per-batch entry count (clamped to `1..=MAX_INVENTORY_BATCH`).
    #[must_use]
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.clamp(1, MAX_INVENTORY_BATCH);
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
        self.synced.clear();
    }

    /// Runs one bounded upload round.
    ///
    /// On a metered connection, defers initial full snapshots to honour #62
    /// bandwidth caps while still allowing compact incremental deltas.
    ///
    /// # Errors
    ///
    /// Returns the transport error string if a batch fails; already-acked
    /// progress is preserved for resumption on the next round.
    pub async fn sync(
        &mut self,
        transport: &dyn InventoryTransport,
        now: Timestamp,
        metered: bool,
    ) -> Result<SyncOutcome, String> {
        if !self.source.ready() {
            return Ok(SyncOutcome {
                batches_sent: 0,
                entries_sent: 0,
                complete: self.snapshot_complete,
            });
        }

        let mut outcome = SyncOutcome {
            batches_sent: 0,
            entries_sent: 0,
            complete: self.snapshot_complete,
        };

        // 1. Initial or resync snapshot phase.
        if !self.snapshot_complete {
            if metered {
                return Ok(outcome);
            }
            if self.pending_snapshot.is_none() {
                let mut dedup: BTreeMap<String, SyncedEntry> = BTreeMap::new();
                for item in self.source.snapshot() {
                    if !item.path.trim().is_empty() {
                        dedup.insert(path_key(&item.path), SyncedEntry::from_item(&item));
                    }
                }
                self.pending_snapshot = Some(dedup.into_values().collect());
                self.snapshot_acked_batches = 0;
                self.next_seq = 1;
            }

            let total_entries = self.pending_snapshot.as_ref().map_or(0, Vec::len);
            let total_batches = total_entries.div_ceil(self.batch_size).max(1);

            while self.snapshot_acked_batches < total_batches
                && outcome.batches_sent < MAX_BATCHES_PER_ROUND
            {
                let batch_idx = self.snapshot_acked_batches;
                let final_batch = batch_idx + 1 == total_batches;
                let start = batch_idx.saturating_mul(self.batch_size);
                let end = start.saturating_add(self.batch_size).min(total_entries);
                let slice = self
                    .pending_snapshot
                    .as_ref()
                    .and_then(|v| v.get(start..end))
                    .unwrap_or(&[]);
                let deltas: Vec<InventoryDelta> = slice
                    .iter()
                    .filter_map(|e| e.to_present_delta(now))
                    .collect();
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
                if reply.resync_required {
                    self.reset_for_resync(reply.generation);
                    outcome.complete = false;
                    return Ok(outcome);
                }
                if reply.acked_seq >= seq {
                    self.snapshot_acked_batches = usize::try_from(reply.acked_seq)
                        .unwrap_or(total_batches)
                        .min(total_batches);
                    self.next_seq = reply.acked_seq.saturating_add(1);
                    outcome.batches_sent += 1;
                    outcome.entries_sent += count;
                    if final_batch && reply.complete {
                        if let Some(entries) = self.pending_snapshot.take() {
                            self.synced.clear();
                            for e in entries {
                                self.synced.insert(path_key(&e.path), e);
                            }
                        }
                        self.snapshot_complete = true;
                        outcome.complete = true;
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

        // 2. Incremental delta phase (additions, modifications, and removal tombstones).
        let mut current: BTreeMap<String, SyncedEntry> = BTreeMap::new();
        for item in self.source.snapshot() {
            if !item.path.trim().is_empty() {
                current.insert(path_key(&item.path), SyncedEntry::from_item(&item));
            }
        }

        let mut changes: Vec<(String, Option<SyncedEntry>, InventoryDelta)> = Vec::new();
        // Removals (tombstones) first.
        for (key, old) in &self.synced {
            if !current.contains_key(key)
                && let Ok(path) = Text::new(old.path.clone())
            {
                changes.push((
                    key.clone(),
                    None,
                    InventoryDelta {
                        op: DeltaOp::Removed,
                        path,
                        sha256: Some(old.sha256),
                        authenticode_sha256: None,
                        size: None,
                        fixed_volume: None,
                        user_writable: None,
                        observed_at: now,
                    },
                ));
            }
        }
        // Additions and modifications.
        for (key, entry) in &current {
            if self.synced.get(key) != Some(entry)
                && let Some(delta) = entry.to_present_delta(now)
            {
                changes.push((key.clone(), Some(entry.clone()), delta));
            }
        }

        if changes.is_empty() {
            return Ok(outcome);
        }

        for chunk in changes.chunks(self.batch_size) {
            if outcome.batches_sent >= MAX_BATCHES_PER_ROUND {
                break;
            }
            let deltas: Vec<InventoryDelta> = chunk.iter().map(|(_, _, d)| d.clone()).collect();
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
            let reply = transport.post_batch(&batch).await?;
            if reply.resync_required {
                self.reset_for_resync(reply.generation);
                outcome.complete = false;
                return Ok(outcome);
            }
            if reply.acked_seq >= seq {
                self.next_seq = reply.acked_seq.saturating_add(1);
                for (key, next_state, _) in chunk {
                    match next_state {
                        Some(entry) => {
                            self.synced.insert(key.clone(), entry.clone());
                        }
                        None => {
                            self.synced.remove(key);
                        }
                    }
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
        items: Mutex<Vec<SnapshotItem>>,
    }

    impl InventorySource for FakeSource {
        fn snapshot(&self) -> Vec<SnapshotItem> {
            self.items.lock().unwrap().clone()
        }
    }

    struct FakeTransport {
        fail_on: Mutex<Option<usize>>,
        calls: Mutex<Vec<InventoryBatch>>,
        resync_next: Mutex<bool>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                fail_on: Mutex::new(None),
                calls: Mutex::new(Vec::new()),
                resync_next: Mutex::new(false),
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
                calls.push(b.clone());
                let complete = matches!(
                    b.kind,
                    BatchKind::Snapshot { final_batch: true } | BatchKind::Delta
                );
                Ok(InventoryReply {
                    generation: b.generation,
                    acked_seq: b.seq,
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
    async fn snapshot_resumes_after_failure_then_sends_tombstone_deltas() {
        let source = Arc::new(FakeSource {
            items: Mutex::new(vec![
                item(r"C:\Program Files\a.exe", 1),
                item(r"C:\Program Files\b.exe", 2),
                item(r"C:\Program Files\c.exe", 3),
            ]),
        });
        let transport = FakeTransport::new();
        *transport.fail_on.lock().unwrap() = Some(1);

        let mut sync = InventorySync::new(source.clone()).with_batch_size(2);

        // Metered connection skips bulk snapshot.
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

        // Remove a.exe, add d.exe -> delta has tombstone + present.
        *source.items.lock().unwrap() = vec![
            item(r"C:\Program Files\b.exe", 2),
            item(r"C:\Program Files\c.exe", 3),
            item(r"C:\Program Files\d.exe", 4),
        ];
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
}
