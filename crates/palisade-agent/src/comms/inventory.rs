//! Full per-device file inventory upload (#480): resumable initial snapshot
//! and incremental deltas with removal tombstones, sent to `POST /v1/inventory`
//! within the #62 caps.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use palisade_proto::comms::inventory::{
    BatchKind, DEFAULT_FULL_SYNC_DAYS, DeltaOp, DirectoryMerkleSummary, InventoryBatch,
    InventoryDelta, InventoryReply, MAX_DEVICE_FILES, MAX_INVENTORY_BATCH, MAX_INVENTORY_BODY,
    MAX_INVENTORY_REPLY, MAX_RECONCILE_BODY, PATH_INVENTORY, PATH_INVENTORY_RECONCILE,
    PATH_TEMPLATE_INVENTORY, ReconcileReply, TemplateInventory, directory_merkle_summary,
    normalize_directory_key, template_fingerprint,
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
    /// OS-vendor-signed files in `\Windows` counted locally and omitted from
    /// individual uploads when `skip_os_vendor_signed_in_windir` is enabled (#60).
    pub suppressed_os_vendor_count: u64,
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

    /// Sends a Merkle-style [`DirectoryMerkleSummary`] to `POST /v1/inventory/reconcile`
    /// so the server can identify only differing subtrees (#60).
    fn reconcile_merkle<'a>(
        &'a self,
        summary: &'a DirectoryMerkleSummary,
    ) -> Pin<Box<dyn Future<Output = Result<ReconcileReply, String>> + Send + 'a>> {
        let generation = summary.generation;
        Box::pin(async move {
            Ok(ReconcileReply {
                generation,
                in_sync: true,
                resync_required: false,
                differing_directories: BoundedVec::default(),
                missing_on_agent: BoundedVec::default(),
                server_paths: BoundedVec::default(),
            })
        })
    }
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

    fn reconcile_merkle<'a>(
        &'a self,
        summary: &'a DirectoryMerkleSummary,
    ) -> Pin<Box<dyn Future<Output = Result<ReconcileReply, String>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::to_vec(summary).map_err(|e| e.to_string())?;
            let resp = self
                .0
                .request(
                    "POST",
                    PATH_INVENTORY_RECONCILE,
                    Some(&body),
                    MAX_RECONCILE_BODY,
                )
                .await
                .map_err(|e: TransportError| e.to_string())?;
            if resp.status == 404 {
                // Older server without Merkle reconciliation endpoint.
                return Ok(ReconcileReply {
                    generation: summary.generation,
                    in_sync: true,
                    resync_required: false,
                    differing_directories: BoundedVec::default(),
                    missing_on_agent: BoundedVec::default(),
                    server_paths: BoundedVec::default(),
                });
            }
            if resp.status != 200 {
                return Err(format!("inventory reconcile returned HTTP {}", resp.status));
            }
            serde_json::from_slice::<ReconcileReply>(&resp.body)
                .map_err(|_| "inventory reconcile reply is malformed".to_owned())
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

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

fn project_for_server(
    current: BTreeMap<String, SyncedEntry>,
    baseline: Option<&BTreeMap<String, SyncedEntry>>,
) -> BTreeMap<String, SyncedEntry> {
    match baseline {
        Some(base) => current
            .into_iter()
            .filter(|(k, v)| base.get(k) != Some(v))
            .collect(),
        None => current,
    }
}

fn load_delta_only_baseline(path: &std::path::Path) -> Option<BTreeMap<String, SyncedEntry>> {
    let bytes = std::fs::read(path).ok()?;
    match serde_json::from_slice::<BTreeMap<String, SyncedEntry>>(&bytes) {
        Ok(map) => Some(map),
        Err(err) => {
            tracing::warn!(%err, path = %path.display(), "ignoring unreadable delta-only baseline");
            None
        }
    }
}

fn save_delta_only_baseline(
    path: &std::path::Path,
    baseline: &BTreeMap<String, SyncedEntry>,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create delta-only baseline dir: {e}"))?;
    }
    let tmp = path.with_added_extension("tmp");
    let bytes = serde_json::to_vec(baseline)
        .map_err(|e| format!("cannot encode delta-only baseline: {e}"))?;
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write delta-only baseline: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot commit delta-only baseline: {e}"))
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

/// Pending server-requested `PullInventory` command (#60).
#[derive(Clone, Debug, PartialEq, Eq)]
enum PendingPull {
    /// Upload a fresh complete inventory snapshot.
    Full,
    /// Upload all entries matching a normalised path prefix as deltas.
    Prefix(String),
}

/// Summary of one [`InventorySync::reconcile_merkle`] check (#60).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// `true` when agent and server Merkle root hashes already matched.
    pub in_sync: bool,
    /// Number of directories that differed or were missing on the agent.
    pub differing_dirs: usize,
    /// Targeted repair delta batches sent to reconcile differing subtrees.
    pub repair_batches_sent: usize,
    /// Targeted repair entries sent to reconcile differing subtrees.
    pub repair_entries_sent: usize,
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
    /// `Offer` is `None` when the captured template listing was empty (valid
    /// for `DeltaOnly`, not offered to `seed_template` under `InheritTemplate`).
    template: Option<(Option<TemplateInventory>, BTreeMap<String, SyncedEntry>)>,
    template_marker: Option<std::path::PathBuf>,
    /// How a clone handles its inherited inventory baseline (#68).
    clone_mode: crate::config::CloneInventoryMode,
    /// Immutable template baseline adopted by a `DeltaOnly` clone (and persisted
    /// to `delta_only_baseline_path` across restarts) so unchanged template
    /// entries stay excluded from server uploads while post-boot entries remain
    /// reported across restarts and Merkle reconciliations (#68).
    /// `None` on non-clone devices so initial inventory still uploads in full.
    delta_only_baseline: Option<BTreeMap<String, SyncedEntry>>,
    /// Optional path to persist `delta_only_baseline` across agent restarts (#68).
    delta_only_baseline_path: Option<std::path::PathBuf>,
    /// Set when the server explicitly requests a full resync via `PullInventory`
    /// (`PendingPull::Full`), overriding `DeltaOnly` template exclusion.
    explicit_full_resync: bool,
    /// Days between periodic Merkle-style full reconciliations (#60).
    full_sync_days: u32,
    /// Timestamp of the last completed snapshot or Merkle reconciliation (#60).
    last_full_sync: Option<Timestamp>,
    /// Pending on-demand `PullInventory` request from the server (#60).
    pending_pull: Option<PendingPull>,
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
            template_marker: None,
            clone_mode: crate::config::CloneInventoryMode::InheritTemplate,
            delta_only_baseline: None,
            delta_only_baseline_path: None,
            explicit_full_resync: false,
            full_sync_days: DEFAULT_FULL_SYNC_DAYS,
            last_full_sync: None,
            pending_pull: None,
        }
    }

    /// Configures how a cloned golden-image host handles its inherited
    /// inventory baseline (#68).
    #[must_use]
    pub const fn with_clone_mode(mut self, mode: crate::config::CloneInventoryMode) -> Self {
        self.clone_mode = mode;
        self
    }

    /// Configures the persistence file for a `DeltaOnly` clone's immutable
    /// template baseline so restarts preserve reported post-boot files while
    /// keeping unchanged template files excluded (#68).
    ///
    /// If the file already exists and `clone_mode == DeltaOnly`, its baseline
    /// is loaded immediately; non-clone devices have no file and keep
    /// `delta_only_baseline = None`.
    #[must_use]
    pub fn with_delta_only_baseline_path(mut self, path: std::path::PathBuf) -> Self {
        if self.clone_mode == crate::config::CloneInventoryMode::DeltaOnly
            && let Some(loaded) = load_delta_only_baseline(&path)
        {
            self.delta_only_baseline = Some(loaded);
        }
        self.delta_only_baseline_path = Some(path);
        self
    }

    pub(super) fn with_captured_template(
        mut self,
        captured: Option<(std::path::PathBuf, InventoryListing)>,
    ) -> Self {
        if let Some((marker, listing)) = captured {
            self = self.with_template(listing);
            self.template_marker = Some(marker);
        }
        self
    }

    /// Sets the interval between Merkle full-reconciliation checks, in days (#60).
    #[must_use]
    pub fn with_full_sync_days(mut self, days: u32) -> Self {
        self.full_sync_days = days.max(1);
        self
    }

    /// Queues an on-demand `PullInventory` command from the server (#60).
    ///
    /// When `path_prefix` is `None`, the next [`Self::sync`] starts a fresh
    /// complete snapshot (even on a metered link). When `Some(prefix)`, the
    /// next [`Self::sync`] uploads all live entries under `prefix` plus any
    /// removals under `prefix`.
    pub fn request_pull(&mut self, path_prefix: Option<String>) {
        match path_prefix {
            None => {
                self.pending_pull = Some(PendingPull::Full);
            }
            Some(prefix) => {
                // Full pull subsumes a filtered pull if one is already pending.
                if self.pending_pull != Some(PendingPull::Full) {
                    self.pending_pull = Some(PendingPull::Prefix(prefix));
                }
            }
        }
    }

    /// Whether an on-demand `PullInventory` request is waiting to run.
    #[must_use]
    pub const fn has_pending_pull(&self) -> bool {
        self.pending_pull.is_some()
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
        if entries.len() <= MAX_DEVICE_FILES {
            let offer = (!entries.is_empty()).then(|| {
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
                TemplateInventory {
                    generation: self.generation,
                    fingerprint,
                }
            });
            if offer.is_some() || self.clone_mode == crate::config::CloneInventoryMode::DeltaOnly {
                self.template = Some((offer, entries));
            }
        }
        self
    }

    fn active_delta_only_baseline(&self) -> Option<&BTreeMap<String, SyncedEntry>> {
        if self.clone_mode == crate::config::CloneInventoryMode::DeltaOnly
            && !self.explicit_full_resync
        {
            self.delta_only_baseline.as_ref()
        } else {
            None
        }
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
        if !self.source.ready() {
            return Ok(outcome);
        }
        // Metered links defer unsolicited uploads, but honour explicit
        // server-requested `PullInventory` commands (#60, #62).
        if metered && self.pending_pull.is_none() {
            return Ok(outcome);
        }
        if matches!(self.pending_pull, Some(PendingPull::Full)) {
            self.pending_pull = None;
            self.explicit_full_resync = true;
            if self.snapshot_complete || self.pending_snapshot.is_some() {
                self.reset_for_resync(self.generation);
            }
        }

        if let Some((offer, _)) = self.template.as_ref() {
            match self.clone_mode {
                crate::config::CloneInventoryMode::InheritTemplate => {
                    if self.explicit_full_resync {
                        self.template = None;
                    } else if let Some(offer) = offer {
                        let accepted = transport.seed_template(offer).await?;
                        if let Some((_, baseline)) = self.template.take() {
                            if accepted {
                                self.synced = baseline;
                                self.snapshot_complete = true;
                                self.next_seq = 2;
                                self.last_full_sync = Some(now);
                                outcome.complete = true;
                            } else {
                                // The server may have committed a seed whose reply was lost.
                                // A full snapshot must then use a distinct generation.
                                self.reset_for_resync(self.generation);
                            }
                        }
                    } else {
                        self.template = None;
                    }
                }
                crate::config::CloneInventoryMode::DeltaOnly => {
                    // Adopt the immutable first-boot template baseline (even if
                    // empty) and persist it so subsequent restarts and Merkle
                    // reconciliations keep unchanged template entries excluded
                    // while preserving post-boot entries. If an explicit full
                    // pull is active, `active_delta_only_baseline()` returns
                    // `None` so the snapshot phase uploads the full listing (#68).
                    if let Some((_, baseline)) = self.template.as_ref()
                        && let Some(path) = &self.delta_only_baseline_path
                    {
                        save_delta_only_baseline(path, baseline)?;
                    }
                    if let Some((_, baseline)) = self.template.take() {
                        self.delta_only_baseline = Some(baseline);
                    }
                }
                crate::config::CloneInventoryMode::FullRescan => {
                    self.template = None;
                    self.reset_for_resync(self.generation);
                }
            }
        }

        if let Some(marker) = &self.template_marker {
            match std::fs::remove_file(marker) {
                Ok(()) => self.template_marker = None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.template_marker = None,
                Err(e) => tracing::warn!(%e, "cannot clear clone inventory handoff"),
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
                let dedup = project_for_server(dedup, self.active_delta_only_baseline());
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
                            self.last_full_sync = Some(now);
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

        // 2b. Server-requested filtered prefix pull, if any (#60).
        if let Some(PendingPull::Prefix(prefix)) = self.pending_pull.take() {
            let prefix_key = path_key(prefix.trim_end_matches(['\\', '/']));
            let listing = self.source.snapshot()?;
            let mut current: BTreeMap<String, SyncedEntry> = BTreeMap::new();
            for item in listing.identified {
                if !item.path.trim().is_empty() {
                    let key = path_key(&item.path);
                    if matches_path_prefix(&key, &prefix_key) {
                        current.insert(key, SyncedEntry::from_item(&item));
                    }
                }
            }
            let current = project_for_server(current, self.active_delta_only_baseline());
            let present_unidentified: BTreeSet<String> = listing
                .present_unidentified
                .iter()
                .filter(|p| !p.trim().is_empty())
                .map(|p| path_key(p))
                .collect();
            let mut changes: Vec<(DeltaChange, usize)> = Vec::new();
            for (key, old) in &self.synced {
                if matches_path_prefix(key, &prefix_key)
                    && !current.contains_key(key)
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
            for (key, entry) in &current {
                if let Some(delta) = entry.to_present_delta(now) {
                    let len = serialized_delta_len(&delta);
                    changes.push(((key.clone(), Some(entry.clone()), delta), len));
                }
            }
            self.send_delta_changes(transport, changes, &mut outcome)
                .await?;
            return Ok(outcome);
        }

        // 2c. Periodic `full_sync_days` Merkle reconciliation (#60).
        let full_sync_micros = i64::from(self.full_sync_days).saturating_mul(86_400_000_000);
        let merkle_due = self.last_full_sync.is_some_and(|last| {
            now.unix_micros().saturating_sub(last.unix_micros()) >= full_sync_micros
        });
        if merkle_due {
            let rec = self.reconcile_merkle(transport, now).await?;
            outcome.batches_sent += rec.repair_batches_sent;
            outcome.entries_sent += rec.repair_entries_sent;
            outcome.complete = self.snapshot_complete;
            if outcome.batches_sent >= MAX_BATCHES_PER_ROUND || !self.snapshot_complete {
                return Ok(outcome);
            }
        }

        // 2d. Incremental delta phase (additions, modifications, and confirmed
        // removal tombstones).
        let listing = self.source.snapshot()?;
        let mut current: BTreeMap<String, SyncedEntry> = BTreeMap::new();
        for item in listing.identified {
            if !item.path.trim().is_empty() {
                current.insert(path_key(&item.path), SyncedEntry::from_item(&item));
            }
        }
        let current = project_for_server(current, self.active_delta_only_baseline());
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

        self.send_delta_changes(transport, changes, &mut outcome)
            .await?;
        Ok(outcome)
    }

    /// Runs a Merkle-style directory summary reconciliation against the server,
    /// uploading targeted delta repairs ONLY for subtrees that differ (#60).
    ///
    /// # Errors
    ///
    /// Returns an error if reading the local inventory store fails, computing
    /// the summary fails, or a transport call fails.
    pub async fn reconcile_merkle(
        &mut self,
        transport: &dyn InventoryTransport,
        now: Timestamp,
    ) -> Result<ReconcileOutcome, String> {
        if !self.snapshot_complete {
            return Ok(ReconcileOutcome::default());
        }
        let listing = self.source.snapshot()?;
        let mut local_present: BTreeMap<String, SyncedEntry> = BTreeMap::new();
        for item in listing.identified {
            if !item.path.trim().is_empty() {
                local_present.insert(path_key(&item.path), SyncedEntry::from_item(&item));
            }
        }
        let current = project_for_server(local_present, self.active_delta_only_baseline());
        let present_unidentified: BTreeSet<String> = listing
            .present_unidentified
            .iter()
            .filter(|p| !p.trim().is_empty())
            .map(|p| path_key(p))
            .collect();

        let summary = directory_merkle_summary(
            self.generation,
            current.values().map(|e| {
                (
                    e.path.as_str(),
                    e.sha256,
                    e.authenticode_sha256,
                    e.size,
                    e.fixed_volume,
                    e.user_writable,
                )
            }),
        )
        .map_err(str::to_owned)?;

        let reply = transport.reconcile_merkle(&summary).await?;
        if reply.resync_required || reply.generation != self.generation {
            self.reset_for_resync(reply.generation);
            return Ok(ReconcileOutcome::default());
        }
        if reply.in_sync {
            self.last_full_sync = Some(now);
            return Ok(ReconcileOutcome {
                in_sync: true,
                differing_dirs: 0,
                repair_batches_sent: 0,
                repair_entries_sent: 0,
            });
        }

        let differing_set: BTreeSet<String> = reply
            .differing_directories
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect();
        let missing_set: BTreeSet<String> = reply
            .missing_on_agent
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect();
        let differing_dirs = differing_set.len() + missing_set.len();

        let mut changes: Vec<(DeltaChange, usize)> = Vec::new();
        let mut removed_keys: BTreeSet<String> = BTreeSet::new();

        // 1. Emit Removed tombstones for server-known paths in affected subtrees
        //    that are no longer present locally.
        for server_path in reply.server_paths.as_slice() {
            let key = path_key(server_path.as_str());
            if !current.contains_key(&key)
                && !present_unidentified.contains(&key)
                && removed_keys.insert(key.clone())
            {
                let delta = InventoryDelta {
                    op: DeltaOp::Removed,
                    path: server_path.clone(),
                    sha256: self.synced.get(&key).map(|e| e.sha256),
                    authenticode_sha256: None,
                    size: None,
                    fixed_volume: None,
                    user_writable: None,
                    observed_at: now,
                };
                let len = serialized_delta_len(&delta);
                changes.push(((key, None, delta), len));
            }
        }
        // Also cover any path remembered in `self.synced` under affected dirs.
        for (key, old) in &self.synced {
            let dir = normalize_directory_key(&old.path);
            if (differing_set.contains(&dir) || missing_set.contains(&dir))
                && !current.contains_key(key)
                && !present_unidentified.contains(key)
                && removed_keys.insert(key.clone())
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
        // 2. Emit Present entries ONLY for files inside differing directories.
        for (key, entry) in &current {
            let dir = normalize_directory_key(&entry.path);
            if differing_set.contains(&dir)
                && let Some(delta) = entry.to_present_delta(now)
            {
                let len = serialized_delta_len(&delta);
                changes.push(((key.clone(), Some(entry.clone()), delta), len));
            }
        }

        let mut outcome = SyncOutcome {
            batches_sent: 0,
            entries_sent: 0,
            complete: self.snapshot_complete,
        };
        if !changes.is_empty() {
            self.send_delta_changes(transport, changes, &mut outcome)
                .await?;
        }
        if self.snapshot_complete {
            self.last_full_sync = Some(now);
        }
        Ok(ReconcileOutcome {
            in_sync: false,
            differing_dirs,
            repair_batches_sent: outcome.batches_sent,
            repair_entries_sent: outcome.entries_sent,
        })
    }

    async fn send_delta_changes(
        &mut self,
        transport: &dyn InventoryTransport,
        changes: Vec<(DeltaChange, usize)>,
        outcome: &mut SyncOutcome,
    ) -> Result<(), String> {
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
                return Ok(());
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
        Ok(())
    }
}

fn matches_path_prefix(normalised_path: &str, normalised_prefix: &str) -> bool {
    if normalised_prefix.is_empty() {
        return true;
    }
    normalised_path
        .strip_prefix(normalised_prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['\\', '/']))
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
                suppressed_os_vendor_count: 0,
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

    #[tokio::test]
    async fn merkle_reconciliation_repairs_only_differing_subtrees_on_full_sync_schedule() {
        use palisade_proto::comms::inventory::diff_merkle_summaries;

        struct ServerSimTransport {
            batches: Mutex<Vec<InventoryBatch>>,
            reconcile_calls: Mutex<usize>,
            server_files: Mutex<BTreeMap<String, SnapshotItem>>,
            seq: Mutex<u64>,
        }
        impl InventoryTransport for ServerSimTransport {
            fn post_batch<'a>(
                &'a self,
                batch: &'a InventoryBatch,
            ) -> Pin<Box<dyn Future<Output = Result<InventoryReply, String>> + Send + 'a>>
            {
                let b = batch.clone();
                Box::pin(async move {
                    let mut files = self.server_files.lock().unwrap();
                    if matches!(b.kind, BatchKind::Snapshot { .. }) && b.seq == 1 {
                        files.clear();
                    }
                    for d in b.entries.as_slice() {
                        let k = path_key(d.path.as_str());
                        match d.op {
                            DeltaOp::Present => {
                                files.insert(
                                    k,
                                    SnapshotItem {
                                        path: d.path.as_str().to_owned(),
                                        sha256: d.sha256.unwrap(),
                                        authenticode_sha256: d.authenticode_sha256,
                                        size: d.size,
                                        fixed_volume: d.fixed_volume,
                                        user_writable: d.user_writable,
                                    },
                                );
                            }
                            DeltaOp::Removed => {
                                files.remove(&k);
                            }
                        }
                    }
                    let mut seq = self.seq.lock().unwrap();
                    *seq = b.seq;
                    self.batches.lock().unwrap().push(b.clone());
                    Ok(InventoryReply {
                        generation: b.generation,
                        acked_seq: *seq,
                        complete: true,
                        resync_required: false,
                    })
                })
            }

            fn reconcile_merkle<'a>(
                &'a self,
                summary: &'a DirectoryMerkleSummary,
            ) -> Pin<Box<dyn Future<Output = Result<ReconcileReply, String>> + Send + 'a>>
            {
                let s = summary.clone();
                Box::pin(async move {
                    *self.reconcile_calls.lock().unwrap() += 1;
                    let files = self.server_files.lock().unwrap();
                    let server = directory_merkle_summary(
                        s.generation,
                        files.values().map(|f| {
                            (
                                f.path.as_str(),
                                f.sha256,
                                f.authenticode_sha256,
                                f.size,
                                f.fixed_volume,
                                f.user_writable,
                            )
                        }),
                    )
                    .unwrap();
                    let diff = diff_merkle_summaries(&s, &server);
                    let affected: BTreeSet<&str> = diff
                        .differing_directories
                        .iter()
                        .chain(diff.missing_on_agent.iter())
                        .map(String::as_str)
                        .collect();
                    let server_paths: Vec<Text<32_767>> = files
                        .values()
                        .filter(|f| affected.contains(normalize_directory_key(&f.path).as_str()))
                        .map(|f| Text::new(f.path.clone()).unwrap())
                        .collect();
                    Ok(ReconcileReply {
                        generation: s.generation,
                        in_sync: diff.is_empty(),
                        resync_required: false,
                        differing_directories: BoundedVec::new(
                            diff.differing_directories
                                .into_iter()
                                .map(|d| Text::new(d).unwrap())
                                .collect(),
                        )
                        .unwrap(),
                        missing_on_agent: BoundedVec::new(
                            diff.missing_on_agent
                                .into_iter()
                                .map(|d| Text::new(d).unwrap())
                                .collect(),
                        )
                        .unwrap(),
                        server_paths: BoundedVec::new(server_paths).unwrap(),
                    })
                })
            }
        }

        let source = Arc::new(FakeSource::with_items(vec![
            item(r"C:\Stable\a.exe", 1),
            item(r"C:\Stable\b.exe", 2),
            item(r"C:\Drifted\c.exe", 3),
        ]));
        let transport = ServerSimTransport {
            batches: Mutex::new(Vec::new()),
            reconcile_calls: Mutex::new(0),
            server_files: Mutex::new(BTreeMap::new()),
            seq: Mutex::new(0),
        };
        let mut sync = InventorySync::new(source).with_full_sync_days(7);
        let t0 = ts();
        assert!(sync.sync(&transport, t0, false).await.unwrap().complete);
        assert_eq!(transport.batches.lock().unwrap().len(), 1);

        // Simulate silent server drift: server has old hash in C:\Drifted and a stale file in C:\Gone.
        {
            let mut sf = transport.server_files.lock().unwrap();
            sf.insert(path_key(r"C:\Drifted\c.exe"), item(r"C:\Drifted\c.exe", 99));
            sf.insert(path_key(r"C:\Gone\old.exe"), item(r"C:\Gone\old.exe", 77));
        }

        // Advance 7 days -> automatic Merkle reconciliation runs and repairs ONLY C:\Drifted + C:\Gone!
        let t7 = Timestamp::from_unix_micros(t0.unix_micros() + 7 * 86_400_000_000).unwrap();
        let outcome = sync.sync(&transport, t7, false).await.unwrap();
        assert_eq!(*transport.reconcile_calls.lock().unwrap(), 1);
        assert_eq!(outcome.batches_sent, 1);
        assert_eq!(outcome.entries_sent, 2); // 1 Present (c.exe) + 1 Removed (old.exe)
        {
            let batches = transport.batches.lock().unwrap();
            let repair = batches.last().unwrap();
            assert_eq!(
                repair.kind,
                BatchKind::Delta,
                "must not re-upload full snapshot"
            );
            assert!(
                !repair
                    .entries
                    .as_slice()
                    .iter()
                    .any(|e| e.path.as_str().contains("Stable")),
                "untouched directory must not be re-uploaded"
            );
        }
        // Server state now matches agent identically; next reconcile is in_sync with 0 deltas.
        let rec = sync.reconcile_merkle(&transport, t7).await.unwrap();
        assert!(rec.in_sync);
        assert_eq!(rec.repair_batches_sent, 0);
    }

    #[tokio::test]
    async fn pull_inventory_supports_filtered_prefix_and_full_pull_even_on_metered_link() {
        let source = Arc::new(FakeSource::with_items(vec![
            item(r"C:\Program Files\App\a.exe", 1),
            item(r"C:\Tools\t.exe", 2),
        ]));
        let transport = FakeTransport::new();
        let mut sync = InventorySync::new(source);
        assert!(sync.sync(&transport, ts(), false).await.unwrap().complete);
        assert_eq!(transport.calls.lock().unwrap().len(), 1);

        // Filtered pull on a metered link uploads ONLY C:\Tools\t.exe.
        sync.request_pull(Some(r"C:\Tools".into()));
        let filtered = sync.sync(&transport, ts(), true).await.unwrap();
        assert_eq!(filtered.batches_sent, 1);
        assert_eq!(filtered.entries_sent, 1);
        {
            let calls = transport.calls.lock().unwrap();
            let last = calls.last().unwrap();
            assert_eq!(last.kind, BatchKind::Delta);
            assert_eq!(last.entries.as_slice()[0].path.as_str(), r"C:\Tools\t.exe");
        }

        // Full pull on a metered link bumps generation and uploads a fresh complete snapshot.
        sync.request_pull(None);
        let full = sync.sync(&transport, ts(), true).await.unwrap();
        assert!(full.complete);
        assert_eq!(full.entries_sent, 2);
        let calls = transport.calls.lock().unwrap();
        let last = calls.last().unwrap();
        assert_eq!(last.generation, 2);
        assert_eq!(last.kind, BatchKind::Snapshot { final_batch: true });
    }

    #[tokio::test]
    async fn clone_inventory_modes_control_template_seeding_delta_only_and_full_rescan() {
        use crate::config::CloneInventoryMode;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Enforce the real server invariant: BatchKind::Delta is rejected with
        // resync_required unless a complete snapshot/seed committed for the
        // same generation (`palisade-server/src/enrol/inventory.rs`).
        struct StrictServerTransport {
            calls: Mutex<Vec<InventoryBatch>>,
            seed_calls: AtomicUsize,
            active_gen: Mutex<Option<(u64, u64)>>,
            server_files: Mutex<BTreeMap<String, SyncedEntry>>,
            reconcile_calls: AtomicUsize,
        }
        impl StrictServerTransport {
            fn new() -> Self {
                Self {
                    calls: Mutex::new(Vec::new()),
                    seed_calls: AtomicUsize::new(0),
                    active_gen: Mutex::new(None),
                    server_files: Mutex::new(BTreeMap::new()),
                    reconcile_calls: AtomicUsize::new(0),
                }
            }
        }
        impl InventoryTransport for StrictServerTransport {
            fn seed_template<'a>(
                &'a self,
                _offer: &'a TemplateInventory,
            ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
                self.seed_calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Ok(true) })
            }
            fn post_batch<'a>(
                &'a self,
                batch: &'a InventoryBatch,
            ) -> Pin<Box<dyn Future<Output = Result<InventoryReply, String>> + Send + 'a>>
            {
                self.calls.lock().unwrap().push(batch.clone());
                let mut active = self.active_gen.lock().unwrap();
                let mut files = self.server_files.lock().unwrap();
                let reply = match batch.kind {
                    BatchKind::Snapshot { final_batch } => {
                        if batch.seq == 1 {
                            files.clear();
                        }
                        for d in batch.entries.as_slice() {
                            if d.op == DeltaOp::Present {
                                files.insert(
                                    path_key(d.path.as_str()),
                                    SyncedEntry {
                                        path: d.path.as_str().to_owned(),
                                        sha256: d.sha256.unwrap(),
                                        authenticode_sha256: d.authenticode_sha256,
                                        size: d.size,
                                        fixed_volume: d.fixed_volume,
                                        user_writable: d.user_writable,
                                    },
                                );
                            }
                        }
                        if final_batch {
                            *active = Some((batch.generation, batch.seq));
                        }
                        InventoryReply {
                            generation: batch.generation,
                            acked_seq: batch.seq,
                            complete: final_batch,
                            resync_required: false,
                        }
                    }
                    BatchKind::Delta => match *active {
                        Some((g, _)) if g == batch.generation => {
                            for d in batch.entries.as_slice() {
                                let k = path_key(d.path.as_str());
                                match d.op {
                                    DeltaOp::Present => {
                                        files.insert(
                                            k,
                                            SyncedEntry {
                                                path: d.path.as_str().to_owned(),
                                                sha256: d.sha256.unwrap(),
                                                authenticode_sha256: d.authenticode_sha256,
                                                size: d.size,
                                                fixed_volume: d.fixed_volume,
                                                user_writable: d.user_writable,
                                            },
                                        );
                                    }
                                    DeltaOp::Removed => {
                                        files.remove(&k);
                                    }
                                }
                            }
                            *active = Some((g, batch.seq));
                            InventoryReply {
                                generation: g,
                                acked_seq: batch.seq,
                                complete: true,
                                resync_required: false,
                            }
                        }
                        other => InventoryReply {
                            generation: other.map_or(0, |(g, _)| g),
                            acked_seq: other.map_or(0, |(_, s)| s),
                            complete: other.is_some(),
                            resync_required: true,
                        },
                    },
                };
                Box::pin(async move { Ok(reply) })
            }
            fn reconcile_merkle<'a>(
                &'a self,
                summary: &'a DirectoryMerkleSummary,
            ) -> Pin<Box<dyn Future<Output = Result<ReconcileReply, String>> + Send + 'a>>
            {
                self.reconcile_calls.fetch_add(1, Ordering::Relaxed);
                let active = *self.active_gen.lock().unwrap();
                let files = self.server_files.lock().unwrap();
                let reply = match active {
                    Some((g, _)) if g == summary.generation => {
                        let server_summary = directory_merkle_summary(
                            g,
                            files.values().map(|e| {
                                (
                                    e.path.as_str(),
                                    e.sha256,
                                    e.authenticode_sha256,
                                    e.size,
                                    e.fixed_volume,
                                    e.user_writable,
                                )
                            }),
                        )
                        .unwrap();
                        let diff = palisade_proto::comms::inventory::diff_merkle_summaries(
                            summary,
                            &server_summary,
                        );
                        let in_sync = diff.differing_directories.is_empty()
                            && diff.missing_on_agent.is_empty();
                        ReconcileReply {
                            generation: g,
                            in_sync,
                            resync_required: false,
                            differing_directories: BoundedVec::new(
                                diff.differing_directories
                                    .into_iter()
                                    .map(|d| Text::new(d).unwrap())
                                    .collect(),
                            )
                            .unwrap(),
                            missing_on_agent: BoundedVec::new(
                                diff.missing_on_agent
                                    .into_iter()
                                    .map(|d| Text::new(d).unwrap())
                                    .collect(),
                            )
                            .unwrap(),
                            server_paths: BoundedVec::default(),
                        }
                    }
                    other => ReconcileReply {
                        generation: other.map_or(0, |(g, _)| g),
                        in_sync: false,
                        resync_required: true,
                        differing_directories: BoundedVec::default(),
                        missing_on_agent: BoundedVec::default(),
                        server_paths: BoundedVec::default(),
                    },
                };
                Box::pin(async move { Ok(reply) })
            }
        }

        let baseline = InventoryListing {
            identified: vec![
                item(r"C:\Windows\System32\base.exe", 1),
                item(r"C:\App\base.exe", 10),
            ],
            present_unidentified: Vec::new(),
            suppressed_os_vendor_count: 0,
        };
        let after_boot = vec![
            item(r"C:\Windows\System32\base.exe", 1),
            item(r"C:\App\base.exe", 10),
            item(r"C:\App\added.exe", 2),
        ];

        // DeltaOnly: persists the immutable template baseline and commits a
        // snapshot containing ONLY post-boot additions (never uploading
        // unchanged template files).
        let baseline_dir = std::env::temp_dir().join(format!(
            "palisade-delta-only-baseline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&baseline_dir);
        let baseline_path = baseline_dir.join("delta-only-baseline.json");

        let delta_source = Arc::new(FakeSource::with_items(after_boot.clone()));
        let delta_transport = StrictServerTransport::new();
        let mut delta_sync =
            InventorySync::new(Arc::clone(&delta_source) as Arc<dyn InventorySource>)
                .with_clone_mode(CloneInventoryMode::DeltaOnly)
                .with_delta_only_baseline_path(baseline_path.clone())
                .with_full_sync_days(1)
                .with_template(baseline.clone());
        let delta_out = delta_sync
            .sync(&delta_transport, ts(), false)
            .await
            .unwrap();
        assert!(delta_out.complete);
        assert_eq!(delta_transport.seed_calls.load(Ordering::Relaxed), 0);
        {
            let server = delta_transport.server_files.lock().unwrap();
            assert_eq!(server.len(), 1);
            assert!(server.contains_key(&path_key(r"C:\App\added.exe")));
            assert!(!server.contains_key(&path_key(r"C:\App\base.exe")));
        }

        // Periodic Merkle reconciliation when C:\App\new.exe appears beside
        // unchanged template file C:\App\base.exe: repairs differing directory
        // `c:\app` with projected files (`added.exe`, `new.exe`) and NEVER
        // emits a Removed tombstone or uploads `base.exe`.
        *delta_source.items.lock().unwrap() = vec![
            item(r"C:\Windows\System32\base.exe", 1),
            item(r"C:\App\base.exe", 10),
            item(r"C:\App\added.exe", 2),
            item(r"C:\App\new.exe", 11),
        ];
        let later = Timestamp::from_unix_micros(ts().unix_micros() + 2 * 86_400_000_000).unwrap();
        let merkle_out = delta_sync
            .sync(&delta_transport, later, false)
            .await
            .unwrap();
        assert!(merkle_out.complete);
        assert_eq!(delta_transport.reconcile_calls.load(Ordering::Relaxed), 1);
        assert_eq!(merkle_out.entries_sent, 2);
        {
            let calls = delta_transport.calls.lock().unwrap();
            for batch in calls.iter() {
                for entry in batch.entries.as_slice() {
                    assert_ne!(entry.op, DeltaOp::Removed);
                    assert_ne!(path_key(entry.path.as_str()), path_key(r"C:\App\base.exe"));
                }
            }
            let server = delta_transport.server_files.lock().unwrap();
            assert_eq!(server.len(), 2);
            assert!(server.contains_key(&path_key(r"C:\App\added.exe")));
            assert!(server.contains_key(&path_key(r"C:\App\new.exe")));
            assert!(!server.contains_key(&path_key(r"C:\App\base.exe")));
        }

        // Agent restart in DeltaOnly mode against the SAME server: reloads the
        // persisted template baseline so previously reported files (added.exe,
        // new.exe) stay on the server, unchanged template files stay excluded,
        // and post-restart files upload as deltas.
        let mut restarted =
            InventorySync::new(Arc::clone(&delta_source) as Arc<dyn InventorySource>)
                .with_initial_generation(2)
                .with_clone_mode(CloneInventoryMode::DeltaOnly)
                .with_delta_only_baseline_path(baseline_path);
        let first_after_restart = restarted.sync(&delta_transport, ts(), false).await.unwrap();
        assert!(first_after_restart.complete);
        assert_eq!(first_after_restart.entries_sent, 2);
        {
            let server = delta_transport.server_files.lock().unwrap();
            assert_eq!(server.len(), 2);
            assert!(server.contains_key(&path_key(r"C:\App\added.exe")));
            assert!(server.contains_key(&path_key(r"C:\App\new.exe")));
            assert!(!server.contains_key(&path_key(r"C:\App\base.exe")));
        }
        *delta_source.items.lock().unwrap() = vec![
            item(r"C:\Windows\System32\base.exe", 1),
            item(r"C:\App\base.exe", 10),
            item(r"C:\App\added.exe", 2),
            item(r"C:\App\new.exe", 11),
            item(r"C:\App\after-restart.exe", 3),
        ];
        let post_restart_delta = restarted.sync(&delta_transport, ts(), false).await.unwrap();
        assert!(post_restart_delta.complete);
        assert_eq!(post_restart_delta.entries_sent, 1);
        {
            let server = delta_transport.server_files.lock().unwrap();
            assert_eq!(server.len(), 3);
            assert!(server.contains_key(&path_key(r"C:\App\after-restart.exe")));
            assert!(!server.contains_key(&path_key(r"C:\App\base.exe")));
        }
        let _ = std::fs::remove_dir_all(&baseline_dir);

        // Non-clone device with clone_mode = DeltaOnly (no template and no
        // baseline file): uploads the full initial inventory.
        let non_clone_source = Arc::new(FakeSource::with_items(after_boot.clone()));
        let non_clone_transport = StrictServerTransport::new();
        let mut non_clone_sync =
            InventorySync::new(non_clone_source).with_clone_mode(CloneInventoryMode::DeltaOnly);
        let non_clone_out = non_clone_sync
            .sync(&non_clone_transport, ts(), false)
            .await
            .unwrap();
        assert!(non_clone_out.complete);
        assert_eq!(non_clone_out.entries_sent, 3);

        // Empty captured template in DeltaOnly mode: post-boot addition is
        // still uploaded rather than absorbed as baseline.
        let empty_tpl_source = Arc::new(FakeSource::with_items(vec![item(r"C:\App\new.exe", 4)]));
        let empty_tpl_transport = StrictServerTransport::new();
        let mut empty_tpl_sync = InventorySync::new(empty_tpl_source)
            .with_clone_mode(CloneInventoryMode::DeltaOnly)
            .with_template(InventoryListing::default());
        let empty_tpl_out = empty_tpl_sync
            .sync(&empty_tpl_transport, ts(), false)
            .await
            .unwrap();
        assert!(empty_tpl_out.complete);
        assert_eq!(empty_tpl_out.entries_sent, 1);

        // PullInventory(None) arriving before first DeltaOnly sync bypasses
        // template exclusion and uploads the full live listing.
        let pull_source = Arc::new(FakeSource::with_items(after_boot.clone()));
        let pull_transport = StrictServerTransport::new();
        let mut pull_sync = InventorySync::new(pull_source)
            .with_clone_mode(CloneInventoryMode::DeltaOnly)
            .with_template(baseline.clone());
        pull_sync.request_pull(None);
        let pull_out = pull_sync.sync(&pull_transport, ts(), true).await.unwrap();
        assert!(pull_out.complete);
        assert_eq!(pull_out.entries_sent, 3);

        // FullRescan: ignores template seeding and uploads a complete snapshot.
        let full_source = Arc::new(FakeSource::with_items(after_boot));
        let full_transport = StrictServerTransport::new();
        let mut full_sync = InventorySync::new(full_source)
            .with_clone_mode(CloneInventoryMode::FullRescan)
            .with_template(baseline);
        let full_out = full_sync.sync(&full_transport, ts(), false).await.unwrap();
        assert!(full_out.complete);
        assert_eq!(full_transport.seed_calls.load(Ordering::Relaxed), 0);
        let full_calls = full_transport.calls.lock().unwrap();
        assert_eq!(full_calls.len(), 1);
        assert_eq!(
            full_calls[0].kind,
            BatchKind::Snapshot { final_batch: true }
        );
        assert_eq!(full_calls[0].entries.as_slice().len(), 3);
    }
}
