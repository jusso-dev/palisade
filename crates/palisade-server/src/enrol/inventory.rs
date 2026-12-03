//! Full per-device file inventory upload and storage (#480).
//!
//! Stores each enrolled device's complete file inventory (initial multi-batch
//! snapshot + incremental deltas with removal tombstones), keyed by tenant,
//! device and normalised path. Both [`MemoryDeviceInventory`] (for dev server
//! and tests) and [`PgDeviceInventory`] (migration `0009_device_inventory.sql`,
//! FORCE RLS per ADR 0016) implement [`DeviceInventoryStore`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use palisade_proto::comms::ErrorCode;
use palisade_proto::comms::inventory::{
    BatchKind, DeltaOp, DirectoryMerkleSummary, InventoryBatch, InventoryReply,
    MAX_INVENTORY_BATCH, MAX_INVENTORY_BODY, MAX_RECONCILE_BODY, ReconcileReply, TemplateInventory,
    diff_merkle_summaries, directory_merkle_summary, normalize_directory_key, template_fingerprint,
};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
use sqlx::types::Uuid;

use super::{EnrolService, refuse};
use crate::analytics::{inventory_alerts::InventoryChanges, pg_propagation};
use crate::db::{Database, DbError, TenantScope};
use crate::discovery::store::BoxFuture;
use crate::http::ClientCert;

/// Maximum live files stored per device, matching `palisade_proto::comms::inventory::MAX_DEVICE_FILES`.
pub const MAX_DEVICE_FILES: usize = palisade_proto::comms::inventory::MAX_DEVICE_FILES;

/// Physical per-device path key preserving volume and user-profile identity
/// (unlike baseline cross-device template normalisation, `C:\Users\Alice\a.exe`
/// and `C:\Users\Bob\a.exe` stay distinct so removing one never tombstones
/// the other).
#[must_use]
pub fn device_path_key(path: &str) -> String {
    palisade_core::path::normalize(path.trim())
        .as_str()
        .to_lowercase()
}

/// One live file in a device's uploaded inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInventoryEntry {
    /// Original on-disk path reported by the agent.
    pub path: String,
    /// Normalised path key used for deduplication and tombstone matching.
    pub path_key: String,
    /// Flat SHA-256 of the file's contents.
    pub sha256: Sha256Hex,
    /// Conformant Authenticode SHA-256, when computed.
    pub authenticode_sha256: Option<Sha256Hex>,
    /// File size in bytes, when known.
    pub size: Option<u64>,
    /// Whether the file sits on a fixed local volume.
    pub fixed_volume: Option<bool>,
    /// Whether a non-administrator can write the file or a parent folder.
    pub user_writable: Option<bool>,
    /// When the agent last observed this file state.
    pub observed_at: Timestamp,
}

/// A device's complete (or in-progress) uploaded inventory as stored on the
/// server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInventorySnapshot {
    /// Active snapshot generation.
    pub generation: u64,
    /// Highest contiguous batch sequence applied in `generation`.
    pub acked_seq: u64,
    /// `true` once a full snapshot has committed (`partial == false` in drift).
    pub complete: bool,
    /// Live (non-tombstoned) files on the device.
    pub files: Vec<DeviceInventoryEntry>,
}

/// Changes to the active generation since a reader's previous complete snapshot.
#[derive(Debug)]
pub struct InventoryUpdate {
    /// Current committed sequence within the requested generation.
    pub seq: u64,
    /// Final live rows for touched paths only.
    pub present: Vec<DeviceInventoryEntry>,
    /// Physical keys of touched paths now absent.
    pub removed: Vec<String>,
    /// Total live files, including untouched paths.
    pub live_count: usize,
}

/// Tenant-scoped storage for full per-device file inventories (#480).
pub trait DeviceInventoryStore: Send + Sync + std::fmt::Debug {
    /// Rechecks inventory crossings that awaited the object's policy type.
    fn identity_stored(&self, _tenant: TenantId, _sha256: Sha256Hex, _now: Timestamp) {}

    /// Atomically copies the exact active template generation and sequence
    /// into a previously uninitialised clone. A concurrent template update or
    /// existing clone state declines the copy.
    fn seed_template(
        &self,
        tenant: TenantId,
        child: HostId,
        template: HostId,
        revisions: (u64, u64),
        generation: u64,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, DbError>>;

    /// Applies one resumable snapshot or delta batch for `device` under
    /// `tenant` at `now`.
    fn apply_batch<'a>(
        &'a self,
        tenant: TenantId,
        device: HostId,
        batch: &'a InventoryBatch,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<InventoryReply, DbError>>;

    /// Reads committed changes only if the entire interval is available.
    /// Otherwise the reader must fetch a new full snapshot.
    fn changes_since(
        &self,
        _tenant: TenantId,
        _device: HostId,
        _generation: u64,
        _seq: u64,
    ) -> Option<InventoryUpdate> {
        None
    }

    /// Reads the active inventory snapshot for `device` under `tenant`, or
    /// `None` if the device has never committed a snapshot.
    fn device_inventory(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> BoxFuture<'_, Result<Option<DeviceInventorySnapshot>, DbError>>;
}

/// Synchronous reader helper for contexts (like [`crate::baseline::routes::DevBaselines`])
/// backed directly by [`MemoryDeviceInventory`].
impl MemoryDeviceInventory {
    /// Synchronously reads the active inventory snapshot for `device` under
    /// `tenant`, if one has committed.
    #[must_use]
    pub fn snapshot(&self, tenant: TenantId, device: HostId) -> Option<DeviceInventorySnapshot> {
        #[cfg(test)]
        self.snapshot_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let state = self.lock();
        let dev = state.devices.get(&(tenant, device))?;
        if !dev.complete {
            return None;
        }
        Some(DeviceInventorySnapshot {
            generation: dev.active_generation,
            acked_seq: dev.active_seq,
            complete: true,
            files: dev.active.values().cloned().collect(),
        })
    }
}

#[derive(Debug, Default)]
struct DeviceState {
    active_generation: u64,
    active_seq: u64,
    complete: bool,
    active: BTreeMap<String, DeviceInventoryEntry>,
    staging_generation: u64,
    staging_seq: u64,
    staging: BTreeMap<String, DeviceInventoryEntry>,
}

#[derive(Debug, Default)]
struct MemoryState {
    devices: BTreeMap<(TenantId, HostId), DeviceState>,
    // Process-wide history bound, independent of the number of enrolled devices.
    recent: VecDeque<CommittedPaths>,
}

// Migration 0027 bounds the per-device array to the same number of SHA-256 keys.
const MAX_PG_DELTA_PATHS: usize = 128;
const MAX_JOURNAL_BATCHES: usize = 64;
const MAX_JOURNAL_KEY_BYTES: usize = 64 * 1024;

#[derive(Debug)]
struct CommittedPaths {
    tenant: TenantId,
    device: HostId,
    generation: u64,
    seq: u64,
    keys: Vec<String>,
}

/// In-memory [`DeviceInventoryStore`] for development and tests.
#[derive(Debug, Default)]
pub struct MemoryDeviceInventory {
    #[cfg(test)]
    pub(crate) snapshot_reads: std::sync::atomic::AtomicUsize,
    state: Mutex<MemoryState>,
    propagation: Option<std::sync::Arc<super::MemoryEvents>>,
    trial_directory: Option<String>,
}

impl MemoryDeviceInventory {
    pub(crate) fn with_propagation(
        events: std::sync::Arc<super::MemoryEvents>,
        trial_directory: Option<String>,
    ) -> Self {
        Self {
            #[cfg(test)]
            snapshot_reads: Default::default(),
            state: Mutex::default(),
            propagation: Some(events),
            trial_directory: trial_directory.map(|dir| device_path_key(&dir)),
        }
    }

    // The disposable dev server records only committed fixture deltas. The same
    // store receives uploads from the authenticated HTTPS and gRPC listeners.
    fn record_trial_commit(&self, device: HostId, batch: &InventoryBatch) {
        let Some(directory) = &self.trial_directory else {
            return;
        };
        let snapshot = matches!(batch.kind, BatchKind::Snapshot { final_batch: true });
        let mut entries = Vec::new();
        if !snapshot {
            for delta in batch.entries.as_slice() {
                let path = device_path_key(delta.path.as_str());
                if path
                    .rsplit_once('\\')
                    .is_some_and(|(parent, _)| parent == directory)
                {
                    entries.push(serde_json::json!({"path": delta.path, "op": delta.op, "sha256": delta.sha256}));
                }
            }
        }
        tracing::info!(event = "inventory.trial_commit", device = %device.0, seq = batch.seq,
            generation = batch.generation, snapshot, entries = %serde_json::Value::Array(entries));
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn entry_from_delta(
    d: &palisade_proto::comms::inventory::InventoryDelta,
) -> Option<DeviceInventoryEntry> {
    let sha256 = d.sha256?;
    let path = d.path.as_str().to_owned();
    let path_key = device_path_key(&path);
    Some(DeviceInventoryEntry {
        path,
        path_key,
        sha256,
        authenticode_sha256: d.authenticode_sha256,
        size: d.size,
        fixed_volume: d.fixed_volume,
        user_writable: d.user_writable,
        observed_at: d.observed_at,
    })
}

/// Applies `batch` entries to `target` in-place in `O(batch_len)` without
/// cloning `target`, validating `MAX_DEVICE_FILES` up front so an over-limit
/// batch leaves `target` untouched.
fn apply_entries_in_place(
    target: &mut BTreeMap<String, DeviceInventoryEntry>,
    batch: &InventoryBatch,
    mut changed: impl FnMut(&str, Option<&DeviceInventoryEntry>, Option<&DeviceInventoryEntry>),
) -> Result<(), DbError> {
    // Deduplicate final state per key within this batch first.
    let mut staged: BTreeMap<String, Option<DeviceInventoryEntry>> = BTreeMap::new();
    for delta in batch.entries.as_slice() {
        match delta.op {
            DeltaOp::Present => {
                if let Some(entry) = entry_from_delta(delta) {
                    staged.insert(entry.path_key.clone(), Some(entry));
                }
            }
            DeltaOp::Removed => {
                staged.insert(device_path_key(delta.path.as_str()), None);
            }
        }
    }
    let mut projected = target.len();
    for (key, next) in &staged {
        match (target.contains_key(key), next.is_some()) {
            (false, true) => projected = projected.saturating_add(1),
            (true, false) => projected = projected.saturating_sub(1),
            _ => {}
        }
    }
    if projected > MAX_DEVICE_FILES {
        return Err(DbError(format!(
            "device inventory exceeds limit of {MAX_DEVICE_FILES} files"
        )));
    }
    for (key, next) in staged {
        changed(&key, target.get(&key), next.as_ref());
        match next {
            Some(entry) => {
                target.insert(key, entry);
            }
            None => {
                target.remove(&key);
            }
        }
    }
    Ok(())
}

impl DeviceInventoryStore for MemoryDeviceInventory {
    fn identity_stored(&self, tenant: TenantId, sha256: Sha256Hex, now: Timestamp) {
        if let Some(events) = &self.propagation {
            events.inventory_identity(tenant, sha256, now);
        }
    }

    fn seed_template(
        &self,
        tenant: TenantId,
        child: HostId,
        template: HostId,
        revisions: (u64, u64),
        generation: u64,
        _now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, DbError>> {
        Box::pin(async move {
            let mut state = self.lock();
            let Some(parent) = state.devices.get(&(tenant, template)) else {
                return Ok(false);
            };
            if state.devices.contains_key(&(tenant, child))
                || !parent.complete
                || (parent.active_generation, parent.active_seq) != revisions
            {
                return Ok(false);
            }
            let fresh = DeviceState {
                active: parent.active.clone(),
                active_generation: generation,
                active_seq: 1,
                complete: true,
                ..DeviceState::default()
            };
            state.devices.insert((tenant, child), fresh);
            Ok(true)
        })
    }

    fn apply_batch<'a>(
        &'a self,
        tenant: TenantId,
        device: HostId,
        batch: &'a InventoryBatch,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<InventoryReply, DbError>> {
        Box::pin(async move {
            let mut guard = self.lock();
            let dev = guard.devices.entry((tenant, device)).or_default();

            match batch.kind {
                BatchKind::Snapshot { final_batch } => {
                    // Already superseded generation: ask the agent to resync at a higher one.
                    if batch.generation < dev.active_generation {
                        return Ok(InventoryReply {
                            generation: dev.active_generation,
                            acked_seq: dev.active_seq,
                            complete: dev.complete,
                            resync_required: true,
                        });
                    }
                    // Duplicate retry of the already-committed final snapshot batch.
                    // Any other snapshot batch for an already-committed generation
                    // (for example, a restarted uploader reusing the same generation
                    // for a new snapshot) triggers a resync at a higher generation.
                    if batch.generation == dev.active_generation && dev.complete {
                        if final_batch && batch.seq == dev.active_seq {
                            return Ok(InventoryReply {
                                generation: dev.active_generation,
                                acked_seq: dev.active_seq,
                                complete: true,
                                resync_required: false,
                            });
                        }
                        return Ok(InventoryReply {
                            generation: dev.active_generation,
                            acked_seq: dev.active_seq,
                            complete: true,
                            resync_required: true,
                        });
                    }
                    // Newer snapshot generation replaces any earlier incomplete
                    // staging ONLY when starting cleanly at seq == 1, so an
                    // out-of-order batch for a higher generation never discards
                    // the current staging state.
                    if batch.generation > dev.staging_generation {
                        if batch.seq != 1 {
                            return Ok(InventoryReply {
                                generation: dev.staging_generation,
                                acked_seq: dev.staging_seq,
                                complete: dev.complete,
                                resync_required: true,
                            });
                        }
                        dev.staging_generation = batch.generation;
                        dev.staging_seq = 0;
                        dev.staging.clear();
                    } else if batch.generation < dev.staging_generation {
                        return Ok(InventoryReply {
                            generation: dev.staging_generation,
                            acked_seq: dev.staging_seq,
                            complete: dev.complete,
                            resync_required: true,
                        });
                    }

                    // Idempotent retry of an already-applied staging batch.
                    if batch.seq <= dev.staging_seq {
                        return Ok(InventoryReply {
                            generation: dev.staging_generation,
                            acked_seq: dev.staging_seq,
                            complete: dev.complete,
                            resync_required: false,
                        });
                    }
                    // Gap in staging sequence: tell the agent where to resume.
                    if batch.seq > dev.staging_seq + 1 {
                        return Ok(InventoryReply {
                            generation: dev.staging_generation,
                            acked_seq: dev.staging_seq,
                            complete: dev.complete,
                            resync_required: false,
                        });
                    }

                    apply_entries_in_place(&mut dev.staging, batch, |_, _, _| {})?;
                    dev.staging_seq = batch.seq;

                    if final_batch {
                        let old =
                            std::mem::replace(&mut dev.active, std::mem::take(&mut dev.staging));
                        dev.active_generation = dev.staging_generation;
                        dev.active_seq = dev.staging_seq;
                        dev.complete = true;
                        self.record_trial_commit(device, batch);
                        dev.staging_generation = 0;
                        dev.staging_seq = 0;
                        if let Some(events) = &self.propagation {
                            let mut changes = InventoryChanges::default();
                            for file in old.values() {
                                changes.remove(file);
                            }
                            for file in dev.active.values() {
                                changes.present(device, file);
                            }
                            events.inventory_committed(tenant, device, changes, now);
                        }
                        return Ok(InventoryReply {
                            generation: dev.active_generation,
                            acked_seq: dev.active_seq,
                            complete: true,
                            resync_required: false,
                        });
                    }

                    Ok(InventoryReply {
                        generation: dev.staging_generation,
                        acked_seq: dev.staging_seq,
                        complete: dev.complete,
                        resync_required: false,
                    })
                }
                BatchKind::Delta => {
                    if !dev.complete || batch.generation != dev.active_generation {
                        return Ok(InventoryReply {
                            generation: dev.active_generation,
                            acked_seq: dev.active_seq,
                            complete: dev.complete,
                            resync_required: true,
                        });
                    }
                    if batch.seq <= dev.active_seq {
                        return Ok(InventoryReply {
                            generation: dev.active_generation,
                            acked_seq: dev.active_seq,
                            complete: true,
                            resync_required: false,
                        });
                    }
                    if batch.seq > dev.active_seq + 1 {
                        return Ok(InventoryReply {
                            generation: dev.active_generation,
                            acked_seq: dev.active_seq,
                            complete: true,
                            resync_required: false,
                        });
                    }

                    let mut changes = self
                        .propagation
                        .as_ref()
                        .map(|_| InventoryChanges::default());
                    let mut keys = Vec::new();
                    let mut key_bytes = 0;
                    apply_entries_in_place(&mut dev.active, batch, |key, old, new| {
                        key_bytes += key.len();
                        if key_bytes <= MAX_JOURNAL_KEY_BYTES {
                            keys.push(key.to_owned());
                        }
                        if let Some(changes) = &mut changes {
                            if let Some(file) = old {
                                changes.remove(file);
                            }
                            if let Some(file) = new {
                                changes.present(device, file);
                            }
                        }
                    })?;
                    dev.active_seq = batch.seq;
                    self.record_trial_commit(device, batch);
                    if let (Some(events), Some(changes)) = (&self.propagation, changes) {
                        events.inventory_committed(tenant, device, changes, now);
                    }
                    // A skipped batch leaves a sequence gap, forcing readers to reseed.
                    // Bound retained history across the whole store to 64 batches of 64 KiB.
                    if key_bytes <= MAX_JOURNAL_KEY_BYTES {
                        if guard.recent.len() == MAX_JOURNAL_BATCHES {
                            guard.recent.pop_front();
                        }
                        guard.recent.push_back(CommittedPaths {
                            tenant,
                            device,
                            generation: batch.generation,
                            seq: batch.seq,
                            keys,
                        });
                    }
                    Ok(InventoryReply {
                        generation: batch.generation,
                        acked_seq: batch.seq,
                        complete: true,
                        resync_required: false,
                    })
                }
            }
        })
    }

    fn changes_since(
        &self,
        tenant: TenantId,
        device: HostId,
        generation: u64,
        seq: u64,
    ) -> Option<InventoryUpdate> {
        let state = self.lock();
        let dev = state.devices.get(&(tenant, device))?;
        if !dev.complete || generation != dev.active_generation || seq > dev.active_seq {
            return None;
        }
        let mut last = seq;
        let mut keys = std::collections::BTreeSet::new();
        if seq < dev.active_seq {
            for batch in state.recent.iter().filter(|batch| {
                (batch.tenant, batch.device, batch.generation) == (tenant, device, generation)
                    && batch.seq > seq
            }) {
                if last.checked_add(1) != Some(batch.seq) {
                    return None;
                }
                keys.extend(&batch.keys);
                last = batch.seq;
            }
        }
        if last != dev.active_seq {
            return None;
        }
        let mut files = Vec::new();
        let mut removed = Vec::new();
        for key in keys {
            match dev.active.get(key) {
                Some(file) => files.push(file.clone()),
                None => removed.push(key.clone()),
            }
        }
        Some(InventoryUpdate {
            seq: last,
            present: files,
            removed,
            live_count: dev.active.len(),
        })
    }

    fn device_inventory(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> BoxFuture<'_, Result<Option<DeviceInventorySnapshot>, DbError>> {
        Box::pin(async move { Ok(self.snapshot(tenant, device)) })
    }
}

/// Postgres-backed [`DeviceInventoryStore`] (migration `0009_device_inventory.sql`,
/// FORCE RLS per ADR 0016).
#[derive(Clone, Debug)]
pub struct PgDeviceInventory {
    db: Database,
    authority: Option<Arc<super::Authority>>,
}

impl PgDeviceInventory {
    /// Wraps `db`.
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self {
            db,
            authority: None,
        }
    }

    pub(super) fn with_authority(db: Database, authority: Arc<super::Authority>) -> Self {
        Self {
            db,
            authority: Some(authority),
        }
    }
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn scope(tenant: TenantId) -> TenantScope {
    TenantScope::one(uuid(tenant.0))
}

fn to_i64(n: u64, what: &str) -> Result<i64, DbError> {
    i64::try_from(n).map_err(|_| DbError(format!("{what} overflows BIGINT")))
}

fn to_u64(n: i64, what: &str) -> Result<u64, DbError> {
    u64::try_from(n).map_err(|_| DbError(format!("{what} is negative in database")))
}

#[derive(sqlx::FromRow)]
struct StateRow {
    active_generation: i64,
    active_seq: i64,
    active_count: i64,
    staging_generation: i64,
    staging_seq: i64,
    staging_count: i64,
    complete: bool,
}

#[derive(sqlx::FromRow)]
struct FileRow {
    path: String,
    sha256: Vec<u8>,
    authenticode_sha256: Option<Vec<u8>>,
    size_bytes: Option<i64>,
    fixed_volume: Option<bool>,
    user_writable: Option<bool>,
    observed_at_micros: i64,
}

impl FileRow {
    fn entry(self) -> Result<DeviceInventoryEntry, DbError> {
        let sha: [u8; 32] = self
            .sha256
            .try_into()
            .map_err(|_| DbError("stored inventory sha256 is not 32 bytes".to_owned()))?;
        let auth = self
            .authenticode_sha256
            .map(|b| {
                let arr: [u8; 32] = b.try_into().map_err(|_| {
                    DbError("stored inventory authenticode_sha256 is not 32 bytes".to_owned())
                })?;
                Ok::<_, DbError>(Sha256Hex::from_bytes(arr))
            })
            .transpose()?;
        let size = self
            .size_bytes
            .map(|s| to_u64(s, "size_bytes"))
            .transpose()?;
        let observed_at = Timestamp::from_unix_micros(self.observed_at_micros)
            .ok_or_else(|| DbError("stored observed_at is out of range".to_owned()))?;
        let path_key = device_path_key(&self.path);
        Ok(DeviceInventoryEntry {
            path: self.path,
            path_key,
            sha256: Sha256Hex::from_bytes(sha),
            authenticode_sha256: auth,
            size,
            fixed_volume: self.fixed_volume,
            user_writable: self.user_writable,
            observed_at,
        })
    }
}

/// Record direct observations only when the generation is committed. For a delta,
/// inspect just its final touched paths, including repeated observations of the same hash.
async fn observe_committed_files(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    device: Uuid,
    generation: i64,
    paths: Option<&[Vec<u8>]>,
) -> Result<(), DbError> {
    sqlx::query(
        "WITH live AS NOT MATERIALIZED (
            SELECT path_hash,sha256,(extract(epoch FROM observed_at)*1000000)::bigint AS at
            FROM palisade.device_inventory_file WHERE tenant_id=$1 AND device_id=$2 AND generation=$3
              AND directly_reported AND removed_at IS NULL
        ), touched AS (
            SELECT sha256,at FROM live WHERE $4::bytea[] IS NULL
            UNION ALL
            SELECT f.sha256,f.at FROM unnest($4::bytea[]) p(path_hash)
            CROSS JOIN LATERAL (SELECT sha256,at FROM live WHERE path_hash=p.path_hash LIMIT 1) f
        ), dated AS (
            SELECT sha256,at,CASE WHEN counter_group_since>at THEN -1 ELSE coalesce(counter_group_since,0) END AS period
            FROM touched CROSS JOIN palisade.device WHERE tenant_id=$1 AND id=$2
        ) SELECT palisade.observe_file($1,$2,sha256,period,min(at),max(at))
          FROM dated GROUP BY sha256,period ORDER BY sha256,period",
    )
    .bind(tenant)
    .bind(device)
    .bind(generation)
    .bind(paths)
    .execute(conn)
    .await?;
    Ok(())
}

/// Applies `batch` entries in `O(batch_len)` and returns the updated live file
/// count (rejecting before commit if it would exceed [`MAX_DEVICE_FILES`]).
async fn apply_entries_pg(
    conn: &mut sqlx::PgConnection,
    t: Uuid,
    d: Uuid,
    generation: i64,
    mut live_count: u64,
    batch: &InventoryBatch,
    now: Timestamp,
) -> Result<i64, DbError> {
    for delta in batch.entries.as_slice() {
        let path = delta.path.as_str();
        let path_key = device_path_key(path);
        let path_hash = palisade_proto::comms::inventory::path_key_hash(&path_key);
        match delta.op {
            DeltaOp::Present => {
                let Some(sha256) = delta.sha256 else {
                    continue;
                };
                let size_bytes = delta.size.map(|s| to_i64(s, "size_bytes")).transpose()?;
                let was_live: Option<bool> = sqlx::query_scalar(
                    "SELECT (removed_at IS NULL)
                     FROM palisade.device_inventory_file
                     WHERE tenant_id = $1 AND device_id = $2
                       AND generation = $3 AND path_hash = $4",
                )
                .bind(t)
                .bind(d)
                .bind(generation)
                .bind(path_hash.as_slice())
                .fetch_optional(&mut *conn)
                .await?;
                sqlx::query(
                    "INSERT INTO palisade.device_inventory_file
                        (tenant_id, device_id, generation, path_hash, path, sha256,
                         authenticode_sha256, size_bytes, fixed_volume, user_writable,
                         observed_at, removed_at, directly_reported)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                         'epoch'::timestamptz + $11 * interval '1 microsecond', NULL, $12)
                     ON CONFLICT (tenant_id, device_id, generation, path_hash)
                     DO UPDATE SET
                         path = EXCLUDED.path,
                         sha256 = EXCLUDED.sha256,
                         authenticode_sha256 = EXCLUDED.authenticode_sha256,
                         size_bytes = EXCLUDED.size_bytes,
                         fixed_volume = EXCLUDED.fixed_volume,
                         user_writable = EXCLUDED.user_writable,
                         observed_at = EXCLUDED.observed_at,
                         directly_reported = EXCLUDED.directly_reported,
                         removed_at = NULL",
                )
                .bind(t)
                .bind(d)
                .bind(generation)
                .bind(path_hash.as_slice())
                .bind(path)
                .bind(sha256.as_bytes().to_vec())
                .bind(delta.authenticode_sha256.map(|h| h.as_bytes().to_vec()))
                .bind(size_bytes)
                .bind(delta.fixed_volume)
                .bind(delta.user_writable)
                .bind(delta.observed_at.unix_micros())
                .bind(matches!(batch.kind, BatchKind::Snapshot { .. }) || delta.observed_at <= now)
                .execute(&mut *conn)
                .await?;
                if was_live != Some(true) {
                    live_count = live_count.saturating_add(1);
                }
            }
            DeltaOp::Removed => {
                let res = sqlx::query(
                    "UPDATE palisade.device_inventory_file
                     SET removed_at = 'epoch'::timestamptz + $5 * interval '1 microsecond'
                     WHERE tenant_id = $1 AND device_id = $2
                       AND generation = $3 AND path_hash = $4
                       AND removed_at IS NULL",
                )
                .bind(t)
                .bind(d)
                .bind(generation)
                .bind(path_hash.as_slice())
                .bind(delta.observed_at.unix_micros())
                .execute(&mut *conn)
                .await?;
                if res.rows_affected() > 0 {
                    live_count = live_count.saturating_sub(res.rows_affected());
                }
            }
        }
    }
    if live_count > MAX_DEVICE_FILES as u64 {
        return Err(DbError(format!(
            "device inventory exceeds limit of {MAX_DEVICE_FILES} files"
        )));
    }
    to_i64(live_count, "live count")
}

impl DeviceInventoryStore for PgDeviceInventory {
    fn seed_template(
        &self,
        tenant: TenantId,
        child: HostId,
        template: HostId,
        revisions: (u64, u64),
        generation: u64,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, DbError>> {
        Box::pin(async move {
            let (t, child, parent) = (uuid(tenant.0), uuid(child.0), uuid(template.0));
            let generation = to_i64(generation, "clone generation")?;
            let parent_generation = to_i64(revisions.0, "template generation")?;
            let parent_seq = to_i64(revisions.1, "template sequence")?;
            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            let count: Option<i64> = sqlx::query_scalar(
                "SELECT active_count FROM palisade.device_inventory_state
                 WHERE tenant_id=$1 AND device_id=$2 AND complete
                   AND active_generation=$3 AND active_seq=$4 FOR SHARE",
            )
            .bind(t)
            .bind(parent)
            .bind(parent_generation)
            .bind(parent_seq)
            .fetch_optional(tx.conn())
            .await?;
            let Some(count) = count else { return Ok(false) };
            let inserted = sqlx::query(
                "INSERT INTO palisade.device_inventory_state
                 (tenant_id,device_id,active_generation,active_seq,active_count,complete,updated_at)
                 VALUES ($1,$2,$3,1,$4,true,'epoch'::timestamptz + $5 * interval '1 microsecond')
                 ON CONFLICT (tenant_id,device_id) DO NOTHING",
            )
            .bind(t)
            .bind(child)
            .bind(generation)
            .bind(count)
            .bind(now.unix_micros())
            .execute(tx.conn())
            .await?;
            if inserted.rows_affected() == 0 {
                return Ok(false);
            }
            sqlx::query(
                "INSERT INTO palisade.device_inventory_file
                 (tenant_id,device_id,generation,path_hash,path,sha256,authenticode_sha256,
                  size_bytes,fixed_volume,user_writable,observed_at)
                 SELECT tenant_id,$2,$3,path_hash,path,sha256,authenticode_sha256,
                        size_bytes,fixed_volume,user_writable,observed_at
                 FROM palisade.device_inventory_file
                 WHERE tenant_id=$1 AND device_id=$4 AND generation=$5 AND removed_at IS NULL",
            )
            .bind(t)
            .bind(child)
            .bind(generation)
            .bind(parent)
            .bind(parent_generation)
            .execute(tx.conn())
            .await?;
            tx.commit().await?;
            Ok(true)
        })
    }

    fn apply_batch<'a>(
        &'a self,
        tenant: TenantId,
        device: HostId,
        batch: &'a InventoryBatch,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<InventoryReply, DbError>> {
        Box::pin(async move {
            let t = uuid(tenant.0);
            let d = uuid(device.0);
            let batch_gen = to_i64(batch.generation, "generation")?;
            let batch_seq = to_i64(batch.seq, "seq")?;

            let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
            // Ensure the state row exists and lock it for this device.
            sqlx::query(
                "INSERT INTO palisade.device_inventory_state
                    (tenant_id, device_id, updated_at)
                 VALUES ($1, $2, 'epoch'::timestamptz + $3 * interval '1 microsecond')
                 ON CONFLICT (tenant_id, device_id) DO NOTHING",
            )
            .bind(t)
            .bind(d)
            .bind(now.unix_micros())
            .execute(tx.conn())
            .await?;

            let row: StateRow = sqlx::query_as(
                "SELECT active_generation, active_seq, active_count,
                        staging_generation, staging_seq, staging_count, complete
                 FROM palisade.device_inventory_state
                 WHERE tenant_id = $1 AND device_id = $2
                 FOR UPDATE",
            )
            .bind(t)
            .bind(d)
            .fetch_one(tx.conn())
            .await?;

            let active_gen = to_u64(row.active_generation, "active_generation")?;
            let active_seq = to_u64(row.active_seq, "active_seq")?;
            let active_count = to_u64(row.active_count, "active_count")?;
            let mut staging_gen = to_u64(row.staging_generation, "staging_generation")?;
            let mut staging_seq = to_u64(row.staging_seq, "staging_seq")?;
            let mut staging_count = to_u64(row.staging_count, "staging_count")?;

            let reply = match batch.kind {
                BatchKind::Snapshot { final_batch } => {
                    if batch.generation < active_gen {
                        InventoryReply {
                            generation: active_gen,
                            acked_seq: active_seq,
                            complete: row.complete,
                            resync_required: true,
                        }
                    } else if batch.generation == active_gen && row.complete {
                        InventoryReply {
                            generation: active_gen,
                            acked_seq: active_seq,
                            complete: true,
                            resync_required: !(final_batch && batch.seq == active_seq),
                        }
                    } else if batch.generation < staging_gen {
                        InventoryReply {
                            generation: staging_gen,
                            acked_seq: staging_seq,
                            complete: row.complete,
                            resync_required: true,
                        }
                    } else if batch.generation > staging_gen && batch.seq != 1 {
                        // Reject out-of-order new generation BEFORE discarding
                        // the existing staging rows and cursor.
                        InventoryReply {
                            generation: staging_gen,
                            acked_seq: staging_seq,
                            complete: row.complete,
                            resync_required: true,
                        }
                    } else {
                        if batch.generation > staging_gen {
                            if staging_gen > 0 && staging_gen != active_gen {
                                sqlx::query(
                                    "DELETE FROM palisade.device_inventory_file
                                     WHERE tenant_id = $1 AND device_id = $2 AND generation = $3",
                                )
                                .bind(t)
                                .bind(d)
                                .bind(row.staging_generation)
                                .execute(tx.conn())
                                .await?;
                            }
                            staging_gen = batch.generation;
                            staging_seq = 0;
                            staging_count = 0;
                        }
                        if batch.seq <= staging_seq || batch.seq > staging_seq + 1 {
                            InventoryReply {
                                generation: staging_gen,
                                acked_seq: staging_seq,
                                complete: row.complete,
                                resync_required: false,
                            }
                        } else {
                            let group = if final_batch {
                                pg_propagation::lock_group(&mut tx, t, d).await?
                            } else {
                                None
                            };
                            let new_count = apply_entries_pg(
                                tx.conn(),
                                t,
                                d,
                                batch_gen,
                                staging_count,
                                batch,
                                now,
                            )
                            .await?;
                            if final_batch {
                                // All staged observations become visible at this commit.
                                // Permanently exclude timestamps still in the future.
                                sqlx::query("UPDATE palisade.device_inventory_file SET directly_reported=false
                                    WHERE tenant_id=$1 AND device_id=$2 AND generation=$3 AND directly_reported
                                    AND observed_at > 'epoch'::timestamptz + $4::bigint * interval '1 microsecond'")
                                    .bind(t).bind(d).bind(batch_gen).bind(now.unix_micros()).execute(tx.conn()).await?;
                                sqlx::query(
                                    "UPDATE palisade.device_inventory_state
                                     SET active_generation = $3,
                                         active_seq = $4,
                                         active_count = $5,
                                         staging_generation = 0,
                                         staging_seq = 0,
                                         staging_count = 0,
                                         complete = true,
                                         updated_at = 'epoch'::timestamptz + $6 * interval '1 microsecond'
                                     WHERE tenant_id = $1 AND device_id = $2",
                                )
                                .bind(t)
                                .bind(d)
                                .bind(batch_gen)
                                .bind(batch_seq)
                                .bind(new_count)
                                .bind(now.unix_micros())
                                .execute(tx.conn())
                                .await?;
                                sqlx::query(
                                    "DELETE FROM palisade.device_inventory_file
                                     WHERE tenant_id = $1 AND device_id = $2 AND generation <> $3",
                                )
                                .bind(t)
                                .bind(d)
                                .bind(batch_gen)
                                .execute(tx.conn())
                                .await?;
                                if let Some(group) = group {
                                    observe_committed_files(tx.conn(), t, d, batch_gen, None)
                                        .await?;
                                    pg_propagation::committed(
                                        &mut tx,
                                        self.authority.as_deref(),
                                        tenant,
                                        group,
                                        d,
                                        None,
                                        now,
                                    )
                                    .await?;
                                }
                                InventoryReply {
                                    generation: batch.generation,
                                    acked_seq: batch.seq,
                                    complete: true,
                                    resync_required: false,
                                }
                            } else {
                                sqlx::query(
                                    "UPDATE palisade.device_inventory_state
                                     SET staging_generation = $3,
                                         staging_seq = $4,
                                         staging_count = $5,
                                         updated_at = 'epoch'::timestamptz + $6 * interval '1 microsecond'
                                     WHERE tenant_id = $1 AND device_id = $2",
                                )
                                .bind(t)
                                .bind(d)
                                .bind(batch_gen)
                                .bind(batch_seq)
                                .bind(new_count)
                                .bind(now.unix_micros())
                                .execute(tx.conn())
                                .await?;
                                InventoryReply {
                                    generation: batch.generation,
                                    acked_seq: batch.seq,
                                    complete: row.complete,
                                    resync_required: false,
                                }
                            }
                        }
                    }
                }
                BatchKind::Delta => {
                    if !row.complete || batch.generation != active_gen {
                        InventoryReply {
                            generation: active_gen,
                            acked_seq: active_seq,
                            complete: row.complete,
                            resync_required: true,
                        }
                    } else if batch.seq <= active_seq || batch.seq > active_seq + 1 {
                        InventoryReply {
                            generation: active_gen,
                            acked_seq: active_seq,
                            complete: true,
                            resync_required: false,
                        }
                    } else {
                        let group = pg_propagation::lock_group(&mut tx, t, d).await?;
                        let affected =
                            pg_propagation::delta_hashes(&mut tx, t, d, batch_gen, batch).await?;
                        let new_count =
                            apply_entries_pg(tx.conn(), t, d, batch_gen, active_count, batch, now)
                                .await?;
                        // One bounded set of physical hashes. Read their final state from
                        // PostgreSQL, so duplicate paths and conflicting retries stay idempotent.
                        let paths: Vec<_> = batch
                            .entries
                            .iter()
                            .map(|entry| {
                                let key = device_path_key(entry.path.as_str());
                                palisade_proto::comms::inventory::path_key_hash(&key).to_vec()
                            })
                            .collect();
                        sqlx::query(
                            "UPDATE palisade.device_inventory_state
                             SET active_seq = $3,
                                 active_count = $4,
                                 drift_generation = active_generation, drift_seq = $3, drift_path_hashes = $6,
                                 updated_at = 'epoch'::timestamptz + $5 * interval '1 microsecond'
                             WHERE tenant_id = $1 AND device_id = $2",
                        )
                        .bind(t)
                        .bind(d)
                        .bind(batch_seq)
                        .bind(new_count)
                        .bind(now.unix_micros())
                        .bind((paths.len() <= MAX_PG_DELTA_PATHS).then_some(paths.as_slice()))
                        .execute(tx.conn())
                        .await?;
                        if let Some(group) = group {
                            observe_committed_files(tx.conn(), t, d, batch_gen, Some(&paths))
                                .await?;
                            pg_propagation::committed(
                                &mut tx,
                                self.authority.as_deref(),
                                tenant,
                                group,
                                d,
                                Some(&affected),
                                now,
                            )
                            .await?;
                        }
                        InventoryReply {
                            generation: active_gen,
                            acked_seq: batch.seq,
                            complete: true,
                            resync_required: false,
                        }
                    }
                }
            };

            tx.commit().await?;
            Ok(reply)
        })
    }

    fn device_inventory(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> BoxFuture<'_, Result<Option<DeviceInventorySnapshot>, DbError>> {
        Box::pin(async move {
            let mut tx = self.db.tenant_snapshot(&scope(tenant)).await?;
            let snapshot = snapshot_in(&mut tx, tenant, device).await?;
            tx.commit().await?;
            Ok(snapshot)
        })
    }
}

/// Validate a warm cursor and read only the paths in the last committed delta,
/// on the same repeatable-read snapshot as the assignment and its evidence.
pub(crate) async fn changes_in(
    tx: &mut crate::db::TenantTx,
    tenant: TenantId,
    device: HostId,
    generation: u64,
    seq: u64,
) -> Result<Option<InventoryUpdate>, DbError> {
    #[derive(sqlx::FromRow)]
    struct Cursor {
        active_seq: i64,
        active_count: i64,
        hashes: Option<Vec<Vec<u8>>>,
    }
    let t = uuid(tenant.0);
    let d = uuid(device.0);
    let generation = to_i64(generation, "generation")?;
    let state: Option<Cursor> = sqlx::query_as(
        "SELECT active_seq, active_count,
                CASE WHEN (drift_generation,drift_seq) = (active_generation,active_seq)
                     THEN drift_path_hashes END AS hashes
         FROM palisade.device_inventory_state
         WHERE tenant_id=$1 AND device_id=$2 AND active_generation=$3 AND complete",
    )
    .bind(t)
    .bind(d)
    .bind(generation)
    .fetch_optional(tx.conn())
    .await?;
    let Some(state) = state else {
        return Ok(None);
    };
    let active_seq = to_u64(state.active_seq, "active_seq")?;
    let mut update = InventoryUpdate {
        seq: active_seq,
        present: Vec::new(),
        removed: Vec::new(),
        live_count: usize::try_from(state.active_count)
            .map_err(|_| DbError("invalid inventory count".into()))?,
    };
    if seq == active_seq {
        return Ok(Some(update));
    }
    let Some(hashes) = state
        .hashes
        .filter(|_| seq.checked_add(1) == Some(active_seq))
    else {
        return Ok(None);
    };
    // Removed live paths have tombstones. An absent row is a no-op removal
    // (or invalid Present) of a path that never existed in this generation.
    #[derive(sqlx::FromRow)]
    struct Touched {
        removed: bool,
        #[sqlx(flatten)]
        file: FileRow,
    }
    let rows: Vec<Touched> = sqlx::query_as(
        "SELECT removed_at IS NOT NULL AS removed, path, sha256, authenticode_sha256,
                size_bytes, fixed_volume, user_writable,
                FLOOR(EXTRACT(EPOCH FROM observed_at) * 1000000)::bigint AS observed_at_micros
         FROM palisade.device_inventory_file
         WHERE tenant_id=$1 AND device_id=$2 AND generation=$3 AND path_hash=ANY($4)",
    )
    .bind(t)
    .bind(d)
    .bind(generation)
    .bind(hashes)
    .fetch_all(tx.conn())
    .await?;
    for row in rows {
        if row.removed {
            update.removed.push(row.file.path);
        } else {
            update.present.push(row.file.entry()?);
        }
    }
    Ok(Some(update))
}

/// Reads the active generation on the caller's repeatable-read snapshot.
pub(crate) async fn snapshot_in(
    tx: &mut crate::db::TenantTx,
    tenant: TenantId,
    device: HostId,
) -> Result<Option<DeviceInventorySnapshot>, DbError> {
    let t = uuid(tenant.0);
    let d = uuid(device.0);
    let state: Option<StateRow> = sqlx::query_as(
        "SELECT active_generation, active_seq, active_count,
            staging_generation, staging_seq, staging_count, complete
     FROM palisade.device_inventory_state
     WHERE tenant_id = $1 AND device_id = $2",
    )
    .bind(t)
    .bind(d)
    .fetch_optional(tx.conn())
    .await?;
    let Some(state) = state.filter(|s| s.complete) else {
        return Ok(None);
    };
    let rows: Vec<FileRow> = sqlx::query_as(
        "SELECT path, sha256, authenticode_sha256, size_bytes,
            fixed_volume, user_writable,
            FLOOR(EXTRACT(EPOCH FROM observed_at) * 1000000)::bigint AS observed_at_micros
     FROM palisade.device_inventory_file
     WHERE tenant_id = $1 AND device_id = $2
       AND generation = $3 AND removed_at IS NULL
     ORDER BY path ASC",
    )
    .bind(t)
    .bind(d)
    .bind(state.active_generation)
    .fetch_all(tx.conn())
    .await?;

    let mut files = rows
        .into_iter()
        .map(FileRow::entry)
        .collect::<Result<Vec<_>, _>>()?;
    files.sort_by(|a, b| a.path_key.cmp(&b.path_key));
    Ok(Some(DeviceInventorySnapshot {
        generation: to_u64(state.active_generation, "active_generation")?,
        acked_seq: to_u64(state.active_seq, "active_seq")?,
        complete: true,
        files,
    }))
}

/// Seed only the authenticated device's inventory. Responses contain no file
/// names, hashes or other data from its claimed template.
pub(super) async fn seed(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let child = match svc.device(cert.as_ref().map(|Extension(c)| c)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let Some(store) = svc.inventory_store() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(id) = child.template_id else {
        return StatusCode::CONFLICT.into_response();
    };
    let Some(template) = store_result!(svc.scoped_device(child.tenant, id).await)
        .filter(|t| t.device != child.device && t.tenant == child.tenant && t.group == child.group)
    else {
        return StatusCode::CONFLICT.into_response();
    };
    if body.len() > 512 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<TemplateInventory>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if request.generation == 0 || request.generation > i64::MAX.unsigned_abs() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = seed_verified(
        store.as_ref(),
        child.tenant,
        child.device,
        template.device,
        &request,
        svc.clock.now(),
    )
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::CONFLICT.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "cannot initialise clone inventory");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn seed_verified(
    store: &dyn DeviceInventoryStore,
    tenant: TenantId,
    child: HostId,
    template: HostId,
    request: &TemplateInventory,
    now: Timestamp,
) -> Result<bool, DbError> {
    let Some(snapshot) = store.device_inventory(tenant, template).await? else {
        return Ok(false);
    };
    let fingerprint = template_fingerprint(snapshot.files.iter().map(|f| {
        (
            f.path.as_str(),
            f.sha256,
            f.authenticode_sha256,
            f.size,
            f.fixed_volume,
            f.user_writable,
        )
    }));
    if fingerprint != request.fingerprint {
        return Ok(false);
    }
    store
        .seed_template(
            tenant,
            child,
            template,
            (snapshot.generation, snapshot.acked_seq),
            request.generation,
            now,
        )
        .await
}

/// `POST /v1/inventory` on the mTLS agent listener (#480).
pub(super) async fn ingest(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|Extension(c)| c)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let Some(store) = svc.inventory_store() else {
        return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    };
    if body.len() > MAX_INVENTORY_BODY {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::BadRequest);
    }
    let Ok(batch) = serde_json::from_slice::<InventoryBatch>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    if batch.validate().is_err() {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    let now = svc.clock.now();
    match store
        .apply_batch(device.tenant, device.device, &batch, now)
        .await
    {
        Ok(reply) => (StatusCode::OK, axum::Json(reply)).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to store device inventory batch");
            crate::problem::Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
    }
}

/// Compares an agent's [`DirectoryMerkleSummary`] against the server's active
/// inventory for `device` and returns only the subtrees that differ (#60).
///
/// # Errors
///
/// Returns [`DbError`] if reading the device's stored inventory fails.
pub async fn reconcile_merkle(
    store: &dyn DeviceInventoryStore,
    tenant: TenantId,
    device: HostId,
    summary: &DirectoryMerkleSummary,
) -> Result<ReconcileReply, DbError> {
    use std::collections::BTreeSet;

    let Some(snapshot) = store.device_inventory(tenant, device).await? else {
        return Ok(ReconcileReply {
            generation: 0,
            in_sync: false,
            resync_required: true,
            differing_directories: BoundedVec::default(),
            missing_on_agent: BoundedVec::default(),
            server_paths: BoundedVec::default(),
        });
    };
    if !snapshot.complete || snapshot.generation != summary.generation {
        return Ok(ReconcileReply {
            generation: snapshot.generation,
            in_sync: false,
            resync_required: true,
            differing_directories: BoundedVec::default(),
            missing_on_agent: BoundedVec::default(),
            server_paths: BoundedVec::default(),
        });
    }
    let server_summary = directory_merkle_summary(
        snapshot.generation,
        snapshot.files.iter().map(|f| {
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
    .map_err(|e| DbError(e.to_owned()))?;

    let diff = diff_merkle_summaries(summary, &server_summary);
    if diff.is_empty() {
        return Ok(ReconcileReply {
            generation: snapshot.generation,
            in_sync: true,
            resync_required: false,
            differing_directories: BoundedVec::default(),
            missing_on_agent: BoundedVec::default(),
            server_paths: BoundedVec::default(),
        });
    }

    let affected_dirs: BTreeSet<&str> = diff
        .differing_directories
        .iter()
        .chain(diff.missing_on_agent.iter())
        .map(String::as_str)
        .collect();
    let mut paths = Vec::new();
    for file in &snapshot.files {
        if paths.len() >= MAX_INVENTORY_BATCH {
            break;
        }
        let dir_key = normalize_directory_key(&file.path);
        if affected_dirs.contains(dir_key.as_str())
            && let Ok(text) = Text::new(file.path.clone())
        {
            paths.push(text);
        }
    }

    let differing = BoundedVec::new(
        diff.differing_directories
            .into_iter()
            .filter_map(|d| Text::new(d).ok())
            .collect(),
    )
    .unwrap_or_default();
    let missing = BoundedVec::new(
        diff.missing_on_agent
            .into_iter()
            .filter_map(|d| Text::new(d).ok())
            .collect(),
    )
    .unwrap_or_default();
    let server_paths = BoundedVec::new(paths).unwrap_or_default();

    Ok(ReconcileReply {
        generation: snapshot.generation,
        in_sync: false,
        resync_required: false,
        differing_directories: differing,
        missing_on_agent: missing,
        server_paths,
    })
}

/// `POST /v1/inventory/reconcile` on the mTLS agent listener (#60).
pub(super) async fn reconcile(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|Extension(c)| c)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let Some(store) = svc.inventory_store() else {
        return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    };
    if body.len() > MAX_RECONCILE_BODY {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::BadRequest);
    }
    let Ok(summary) = serde_json::from_slice::<DirectoryMerkleSummary>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    match reconcile_merkle(store.as_ref(), device.tenant, device.device, &summary).await {
        Ok(reply) => (StatusCode::OK, axum::Json(reply)).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to reconcile device inventory merkle summary");
            crate::problem::Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::comms::inventory::InventoryDelta;
    use palisade_proto::events::{BoundedVec, Text};

    fn id(b: u8) -> Uuid7 {
        let mut raw = [b; 16];
        raw[6] = 0x70 | (b & 0x0f);
        raw[8] = 0x80 | (b & 0x3f);
        Uuid7::from_bytes(raw).unwrap()
    }

    fn ts(s: i64) -> Timestamp {
        Timestamp::from_unix_micros(s * 1_000_000).unwrap()
    }

    fn present(path: &str, h: u8, fixed: bool, writable: bool) -> InventoryDelta {
        InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(path).unwrap(),
            sha256: Some(Sha256Hex::from_bytes([h; 32])),
            authenticode_sha256: None,
            size: Some(1024),
            fixed_volume: Some(fixed),
            user_writable: Some(writable),
            observed_at: ts(100),
        }
    }

    fn removed(path: &str) -> InventoryDelta {
        InventoryDelta {
            op: DeltaOp::Removed,
            path: Text::new(path).unwrap(),
            sha256: None,
            authenticode_sha256: None,
            size: None,
            fixed_volume: None,
            user_writable: None,
            observed_at: ts(200),
        }
    }

    #[tokio::test]
    async fn a_clone_must_prove_every_template_fact_before_copying() {
        let store = MemoryDeviceInventory::default();
        let tenant = TenantId(id(1));
        let (parent, child) = (HostId(id(2)), HostId(id(3)));
        let file = present(r"C:\service.exe", 4, true, false);
        let batch = InventoryBatch {
            generation: 7,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![file.clone()]).unwrap(),
        };
        store
            .apply_batch(tenant, parent, &batch, ts(1))
            .await
            .unwrap();
        let offer = |writable| TemplateInventory {
            generation: 9,
            fingerprint: template_fingerprint(std::iter::once((
                file.path.as_str(),
                file.sha256.unwrap(),
                file.authenticode_sha256,
                file.size,
                file.fixed_volume,
                Some(writable),
            ))),
        };
        assert!(
            !seed_verified(&store, tenant, child, parent, &offer(true), ts(2))
                .await
                .unwrap()
        );
        assert!(store.snapshot(tenant, child).is_none());
        assert!(
            seed_verified(&store, tenant, child, parent, &offer(false), ts(3))
                .await
                .unwrap()
        );
        assert_eq!(
            store.snapshot(tenant, child).unwrap().files,
            store.snapshot(tenant, parent).unwrap().files
        );
        assert!(
            !seed_verified(&store, tenant, child, parent, &offer(false), ts(4))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn snapshot_commits_atomically_and_deltas_apply_tombstones() {
        let store = MemoryDeviceInventory::default();
        let tenant = TenantId(id(1));
        let device = HostId(id(2));

        // Delta before any snapshot asks for resync.
        let early = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Delta,
            entries: BoundedVec::new(vec![present(r"C:\Program Files\a.exe", 1, true, false)])
                .unwrap(),
        };
        let r = store
            .apply_batch(tenant, device, &early, ts(1))
            .await
            .unwrap();
        assert!(r.resync_required);
        assert!(!r.complete);
        assert!(store.snapshot(tenant, device).is_none());

        // Multi-batch snapshot: batch 1 staged, not complete yet.
        let b1 = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: false },
            entries: BoundedVec::new(vec![present(r"C:\Program Files\a.exe", 1, true, false)])
                .unwrap(),
        };
        let r1 = store.apply_batch(tenant, device, &b1, ts(2)).await.unwrap();
        assert_eq!(r1.acked_seq, 1);
        assert!(!r1.complete);
        assert!(store.snapshot(tenant, device).is_none());

        // Final batch commits atomically.
        let b2 = InventoryBatch {
            generation: 1,
            seq: 2,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![present(r"C:\Program Files\b.exe", 2, true, false)])
                .unwrap(),
        };
        let r2 = store.apply_batch(tenant, device, &b2, ts(3)).await.unwrap();
        assert_eq!(r2.acked_seq, 2);
        assert!(r2.complete);
        let snap = store.snapshot(tenant, device).unwrap();
        assert_eq!(snap.files.len(), 2);

        // Delta removes a.exe (tombstone) and updates b.exe.
        let d3 = InventoryBatch {
            generation: 1,
            seq: 3,
            kind: BatchKind::Delta,
            entries: BoundedVec::new(vec![
                removed(r"C:\Program Files\a.exe"),
                present(r"C:\Program Files\b.exe", 3, true, true),
            ])
            .unwrap(),
        };
        let r3 = store.apply_batch(tenant, device, &d3, ts(4)).await.unwrap();
        assert_eq!(r3.acked_seq, 3);
        assert!(r3.complete);

        let snap = store.snapshot(tenant, device).unwrap();
        assert_eq!(snap.files.len(), 1);
        assert_eq!(snap.files[0].sha256, Sha256Hex::from_bytes([3; 32]));
        assert_eq!(snap.files[0].fixed_volume, Some(true));
        assert_eq!(snap.files[0].user_writable, Some(true));
    }

    #[tokio::test]
    async fn drift_updates_require_contiguous_tenant_scoped_history() {
        let store = MemoryDeviceInventory::default();
        let device = HostId(id(3));
        let a = TenantId(id(1));
        let b = TenantId(id(2));
        let mut batch = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![present("one.exe", 1, true, false)]).unwrap(),
        };
        for tenant in [a, b] {
            store
                .apply_batch(tenant, device, &batch, ts(1))
                .await
                .unwrap();
        }
        batch.kind = BatchKind::Delta;
        for seq in 2..=66 {
            batch.seq = seq;
            batch.entries = BoundedVec::new(vec![present(
                "two.exe",
                u8::try_from(seq).unwrap(),
                true,
                false,
            )])
            .unwrap();
            store.apply_batch(a, device, &batch, ts(1)).await.unwrap();
        }
        assert!(store.changes_since(a, device, 1, 1).is_none());
        let update = store.changes_since(a, device, 1, 2).unwrap();
        assert_eq!(update.live_count, 2);
        assert_eq!(update.present.len(), 1);
        assert_eq!(update.present[0].sha256, Sha256Hex::from_bytes([66; 32]));
        let other = store.changes_since(b, device, 1, 1).unwrap();
        assert_eq!(other.live_count, 1);
        assert_eq!(other.seq, 1);
        assert!(other.present.is_empty() && other.removed.is_empty());
    }

    #[tokio::test]
    async fn distinct_user_profiles_keep_distinct_keys_and_gap_preserves_staging() {
        let store = MemoryDeviceInventory::default();
        let tenant = TenantId(id(1));
        let device = HostId(id(2));

        // Two users with the same relative path stay distinct entries.
        let snap = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![
                present(r"C:\Users\Alice\tool.exe", 1, true, true),
                present(r"C:\Users\Bob\tool.exe", 2, true, true),
            ])
            .unwrap(),
        };
        assert!(
            store
                .apply_batch(tenant, device, &snap, ts(1))
                .await
                .unwrap()
                .complete
        );
        assert_eq!(store.snapshot(tenant, device).unwrap().files.len(), 2);

        // Removing Alice's file leaves Bob's intact.
        let rm = InventoryBatch {
            generation: 1,
            seq: 2,
            kind: BatchKind::Delta,
            entries: BoundedVec::new(vec![removed(r"C:\Users\Alice\tool.exe")]).unwrap(),
        };
        store.apply_batch(tenant, device, &rm, ts(2)).await.unwrap();
        let after = store.snapshot(tenant, device).unwrap();
        assert_eq!(after.files.len(), 1);
        assert_eq!(after.files[0].path, r"C:\Users\Bob\tool.exe");

        // Stage generation 2 batch 1, then send an out-of-order generation 3 batch 2:
        // generation 2 staging must remain intact so generation 2 batch 2 commits both files.
        let g2_b1 = InventoryBatch {
            generation: 2,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: false },
            entries: BoundedVec::new(vec![present(r"C:\Apps\one.exe", 10, true, false)]).unwrap(),
        };
        assert_eq!(
            store
                .apply_batch(tenant, device, &g2_b1, ts(3))
                .await
                .unwrap()
                .acked_seq,
            1
        );
        let g3_b2 = InventoryBatch {
            generation: 3,
            seq: 2,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![present(r"C:\Apps\bad.exe", 99, true, false)]).unwrap(),
        };
        let gap = store
            .apply_batch(tenant, device, &g3_b2, ts(4))
            .await
            .unwrap();
        assert!(gap.resync_required);
        assert_eq!(gap.generation, 2);
        assert_eq!(gap.acked_seq, 1);

        let g2_b2 = InventoryBatch {
            generation: 2,
            seq: 2,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![present(r"C:\Apps\two.exe", 20, true, false)]).unwrap(),
        };
        let done = store
            .apply_batch(tenant, device, &g2_b2, ts(5))
            .await
            .unwrap();
        assert!(done.complete);
        assert_eq!(store.snapshot(tenant, device).unwrap().files.len(), 2);
    }

    #[tokio::test]
    async fn merkle_reconciliation_detects_and_scopes_subtree_differences() {
        let store = MemoryDeviceInventory::default();
        let tenant = TenantId(id(1));
        let device = HostId(id(2));
        let snap = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::new(vec![
                present(r"C:\Program Files\App\app.exe", 1, true, false),
                present(r"C:\Tools\tool.exe", 2, true, true),
                present(r"C:\Old\stale.exe", 3, true, true),
            ])
            .unwrap(),
        };
        store
            .apply_batch(tenant, device, &snap, ts(1))
            .await
            .unwrap();

        // Identical agent summary -> in_sync.
        let matching = directory_merkle_summary(
            1,
            [
                (
                    r"C:\Program Files\App\app.exe",
                    Sha256Hex::from_bytes([1; 32]),
                    None,
                    Some(1024),
                    Some(true),
                    Some(false),
                ),
                (
                    r"C:\Tools\tool.exe",
                    Sha256Hex::from_bytes([2; 32]),
                    None,
                    Some(1024),
                    Some(true),
                    Some(true),
                ),
                (
                    r"C:\Old\stale.exe",
                    Sha256Hex::from_bytes([3; 32]),
                    None,
                    Some(1024),
                    Some(true),
                    Some(true),
                ),
            ]
            .into_iter(),
        )
        .unwrap();
        let ok = reconcile_merkle(&store, tenant, device, &matching)
            .await
            .unwrap();
        assert!(ok.in_sync);
        assert!(ok.differing_directories.is_empty());
        assert!(ok.missing_on_agent.is_empty());

        // Agent modified C:\Tools\tool.exe and deleted C:\Old\stale.exe without syncing.
        let drifted = directory_merkle_summary(
            1,
            [
                (
                    r"C:\Program Files\App\app.exe",
                    Sha256Hex::from_bytes([1; 32]),
                    None,
                    Some(1024),
                    Some(true),
                    Some(false),
                ),
                (
                    r"C:\Tools\tool.exe",
                    Sha256Hex::from_bytes([99; 32]),
                    None,
                    Some(1024),
                    Some(true),
                    Some(true),
                ),
            ]
            .into_iter(),
        )
        .unwrap();
        let reply = reconcile_merkle(&store, tenant, device, &drifted)
            .await
            .unwrap();
        assert!(!reply.in_sync);
        assert!(!reply.resync_required);
        assert_eq!(
            reply
                .differing_directories
                .iter()
                .map(Text::as_str)
                .collect::<Vec<_>>(),
            vec![r"c:\tools"]
        );
        assert_eq!(
            reply
                .missing_on_agent
                .iter()
                .map(Text::as_str)
                .collect::<Vec<_>>(),
            vec![r"c:\old"]
        );
        assert!(
            reply
                .server_paths
                .iter()
                .any(|p| p.as_str() == r"C:\Old\stale.exe")
        );
    }
}
