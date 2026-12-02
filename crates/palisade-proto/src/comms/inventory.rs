//! Full per-device file inventory upload (#480): initial snapshot and
//! incremental deltas with removal tombstones, batched and resumable.
//!
//! ```text
//! agent                                              server
//!   | POST /v1/inventory  InventoryBatch {           stores snapshot batches
//!   |   generation, seq, kind: Snapshot{final_batch}, under `generation`;
//!   |   entries <= 1,000 }  ---------------------->   on `final_batch`, flips
//!   |   <------ InventoryReply { generation,          active snapshot and
//!   |                            acked_seq,           marks complete = true
//!   |                            complete,
//!   |                            resync_required }
//!   | POST /v1/inventory  InventoryBatch {           upserts Present entries
//!   |   generation, seq, kind: Delta,                 and tombstones Removed
//!   |   entries <= 1,000 }  ---------------------->   paths
//! ```
//!
//! Each entry carries the file's path, content SHA-256 (for present files),
//! optional Authenticode SHA-256 and size, and location trust facts
//! (`fixed_volume`, `user_writable`) so baseline drift (#77) can compute
//! complete `missing`/`added`/`changed` results (`partial: false`) and
//! baseline-derived path proposals can supply fixed-volume and writability
//! facts to guardrails (#75).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::repo::MAX_PATH;
use crate::events::{BoundedVec, Sha256Hex, Text, Timestamp};

/// Full per-device file inventory upload endpoint (POST, mTLS).
pub const PATH_INVENTORY: &str = "/v1/inventory";
/// An enrolled clone may use this mTLS endpoint to initialise its inventory
/// from the identical, complete inventory of its linked template.
pub const PATH_TEMPLATE_INVENTORY: &str = "/v1/inventory/template";
/// Periodic Merkle-style directory summary reconciliation endpoint (POST, mTLS, #60).
pub const PATH_INVENTORY_RECONCILE: &str = "/v1/inventory/reconcile";
/// Default interval between Merkle full-reconciliation checks, in days (#60).
pub const DEFAULT_FULL_SYNC_DAYS: u32 = 7;
/// Most directory digests carried in one [`DirectoryMerkleSummary`].
pub const MAX_MERKLE_DIRS: usize = 65_536;
/// Largest [`DirectoryMerkleSummary`] request or [`ReconcileReply`] response body, in bytes.
pub const MAX_RECONCILE_BODY: usize = 4 * 1024 * 1024;

/// Starts one inventory generation by proving possession of the exact
/// template file set. The device certificate and its recorded template link
/// select the inventories on the server.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateInventory {
    /// Fresh generation on the clone.
    pub generation: u64,
    /// Digest of all entries in the sealed image's baseline.
    pub fingerprint: Sha256Hex,
}

/// Computes a stable, order-independent digest of live inventory facts.
/// Each length-delimited path and all nullable fields contribute, including
/// writability and volume type. Observation timestamps belong to each device.
pub fn template_fingerprint<'a>(
    files: impl Iterator<
        Item = (
            &'a str,
            Sha256Hex,
            Option<Sha256Hex>,
            Option<u64>,
            Option<bool>,
            Option<bool>,
        ),
    >,
) -> Sha256Hex {
    let mut leaves = Vec::new();
    for (path, sha256, authenticode, size, fixed, writable) in files {
        let mut leaf = ring::digest::Context::new(&ring::digest::SHA256);
        leaf.update(&(path.len() as u64).to_be_bytes());
        leaf.update(path.as_bytes());
        leaf.update(sha256.as_bytes());
        leaf.update(&[
            u8::from(authenticode.is_some()),
            u8::from(size.is_some()),
            fixed.map_or(2, u8::from),
            writable.map_or(2, u8::from),
        ]);
        if let Some(hash) = authenticode {
            leaf.update(hash.as_bytes());
        }
        if let Some(bytes) = size {
            leaf.update(&bytes.to_be_bytes());
        }
        let mut bytes = [0; 32];
        bytes.copy_from_slice(leaf.finish().as_ref());
        leaves.push(bytes);
    }
    leaves.sort_unstable();
    let mut root = ring::digest::Context::new(&ring::digest::SHA256);
    root.update(b"palisade-template-inventory-v1\0");
    for leaf in leaves {
        root.update(&leaf);
    }
    let mut bytes = [0; 32];
    bytes.copy_from_slice(root.finish().as_ref());
    Sha256Hex::from_bytes(bytes)
}
/// Fixed-size 32-byte SHA-256 digest of a normalised inventory path key, used
/// by database indexes so paths up to `MAX_PATH` never exceed B-tree key size
/// limits (#480).
#[must_use]
pub fn path_key_hash(normalised_path_key: &str) -> [u8; 32] {
    crate::pki::crypto::sha256(normalised_path_key.as_bytes())
}
/// Most entries in one [`InventoryBatch`].
pub const MAX_INVENTORY_BATCH: usize = 1_000;
/// Most live files tracked per device on the server (#480).
pub const MAX_DEVICE_FILES: usize = 250_000;
/// Largest [`InventoryBatch`] request body accepted by the server, in bytes.
pub const MAX_INVENTORY_BODY: usize = 4 * 1024 * 1024;
/// Largest [`InventoryReply`] response body accepted by the agent, in bytes.
pub const MAX_INVENTORY_REPLY: usize = 4096;

/// Whether a batch is part of a full snapshot or an incremental delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BatchKind {
    /// One page of a full inventory snapshot for `generation`. When
    /// `final_batch` is `true`, the server commits `generation` atomically
    /// as the device's complete inventory (`complete = true`).
    Snapshot {
        /// Whether this is the final batch of the snapshot.
        final_batch: bool,
    },
    /// Incremental additions, modifications and removal tombstones applied
    /// on top of the active snapshot for `generation`.
    Delta,
}

/// Whether an entry is present on the device or removed (tombstone).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaOp {
    /// File is present at `path` with the given `sha256`.
    Present,
    /// File was removed from `path` (tombstone so drift reports `missing`).
    Removed,
}

/// One file record or removal tombstone in an [`InventoryBatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryDelta {
    /// Present or removed tombstone.
    pub op: DeltaOp,
    /// The file's on-disk path on the device.
    pub path: Text<MAX_PATH>,
    /// Flat SHA-256 of the file's content. Required for [`DeltaOp::Present`];
    /// optional for [`DeltaOp::Removed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// Conformant Authenticode SHA-256, when computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256: Option<Sha256Hex>,
    /// File size in bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Whether the file resides on a fixed local volume. `None` if unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_volume: Option<bool>,
    /// Whether a non-administrator can write the file or a parent folder.
    /// `None` if not assessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
    /// When the agent observed this state.
    pub observed_at: Timestamp,
}

/// One resumable batch of inventory entries for a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryBatch {
    /// Monotonically increasing snapshot generation (`>= 1`).
    pub generation: u64,
    /// 1-based batch sequence number within `generation`.
    pub seq: u64,
    /// Snapshot batch or incremental delta.
    pub kind: BatchKind,
    /// File records and/or removal tombstones.
    pub entries: BoundedVec<InventoryDelta, MAX_INVENTORY_BATCH>,
}

impl InventoryBatch {
    /// Checks invariants that serde alone cannot enforce.
    ///
    /// # Errors
    ///
    /// Returns a static error reason if `generation == 0`, `seq == 0`, an
    /// unexpected empty batch is sent, or a [`DeltaOp::Present`] entry omits
    /// `sha256`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.generation == 0 {
            return Err("inventory generation must be >= 1");
        }
        if self.seq == 0 {
            return Err("inventory sequence number must be >= 1");
        }
        if self.generation > i64::MAX.unsigned_abs() {
            return Err("inventory generation must fit in a signed 64-bit integer");
        }
        if self.seq > i64::MAX.unsigned_abs() {
            return Err("inventory sequence number must fit in a signed 64-bit integer");
        }
        match self.kind {
            BatchKind::Snapshot { final_batch: true } => {}
            BatchKind::Snapshot { final_batch: false } | BatchKind::Delta => {
                if self.entries.is_empty() {
                    return Err("non-final inventory batch must contain at least one entry");
                }
            }
        }
        for entry in self.entries.as_slice() {
            if entry.path.as_str().trim().is_empty() {
                return Err("inventory entry path must not be empty");
            }
            if entry.op == DeltaOp::Present && entry.sha256.is_none() {
                return Err("present inventory entry must carry sha256");
            }
            if entry.size.is_some_and(|s| s > i64::MAX.unsigned_abs()) {
                return Err("inventory entry size must fit in a signed 64-bit integer");
            }
        }
        Ok(())
    }
}

/// Server acknowledgement for an [`InventoryBatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryReply {
    /// The generation the server currently tracks for this device.
    pub generation: u64,
    /// Highest contiguous `seq` applied within `generation`. The agent
    /// resumes from `acked_seq + 1`.
    pub acked_seq: u64,
    /// Whether the server holds a complete inventory snapshot for this device
    /// (`partial == false` in baseline drift).
    pub complete: bool,
    /// `true` when the server needs the agent to start a fresh snapshot
    /// (for example, after a delta arrived for an unknown generation).
    pub resync_required: bool,
}

/// Deterministic digest of all inventoried files directly inside one directory (#60).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirDigest {
    /// Normalised, case-folded directory key (without trailing separator except
    /// volume root, e.g. `c:\windows\system32` or `c:\`).
    pub directory: Text<MAX_PATH>,
    /// Number of live files directly inside this directory.
    pub file_count: u64,
    /// Order-independent SHA-256 digest over all live file records in this directory.
    pub hash: Sha256Hex,
}

/// Merkle-style directory summary sent by the agent during `full_sync_days`
/// reconciliation so the server can detect and request only subtrees that differ (#60).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryMerkleSummary {
    /// Active inventory generation being reconciled.
    pub generation: u64,
    /// Top-level SHA-256 digest over all sorted directory digests.
    pub root_hash: Sha256Hex,
    /// Sorted per-directory digests.
    pub directories: BoundedVec<DirDigest, MAX_MERKLE_DIRS>,
}

/// Server reply to a [`DirectoryMerkleSummary`]: lists only the directories that
/// differ so the agent can repair missed deltas without a full re-upload (#60).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileReply {
    /// Active generation on the server.
    pub generation: u64,
    /// `true` when `root_hash` matches and no repair is needed.
    pub in_sync: bool,
    /// `true` when the server has no complete inventory or generation mismatched,
    /// requiring a fresh snapshot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resync_required: bool,
    /// Directories present on the agent whose digest differs from (or is absent
    /// on) the server; the agent should re-send `Present` entries for these.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub differing_directories: BoundedVec<Text<MAX_PATH>, MAX_MERKLE_DIRS>,
    /// Directories present on the server that the agent no longer reports.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub missing_on_agent: BoundedVec<Text<MAX_PATH>, MAX_MERKLE_DIRS>,
    /// Server-known paths inside differing or agent-missing directories so the
    /// agent can emit targeted [`DeltaOp::Removed`] tombstones for any path no
    /// longer present locally, without a full snapshot re-upload.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub server_paths: BoundedVec<Text<MAX_PATH>, MAX_INVENTORY_BATCH>,
}

/// Result of comparing an agent's [`DirectoryMerkleSummary`] against a server's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleDiff {
    /// Directories whose digest differs or that exist only on the agent.
    pub differing_directories: Vec<String>,
    /// Directories that exist on the server but not on the agent.
    pub missing_on_agent: Vec<String>,
}

impl MerkleDiff {
    /// Whether agent and server match completely.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.differing_directories.is_empty() && self.missing_on_agent.is_empty()
    }
}

/// Extracts the normalised, case-folded parent directory key of a file path.
///
/// Both agent and server use this function so Merkle directory keys match
/// byte for byte regardless of path case or separator style.
#[must_use]
pub fn normalize_directory_key(path: &str) -> String {
    let key = palisade_core::path::normalize(path.trim())
        .as_str()
        .to_lowercase();
    match key.rfind(['\\', '/']) {
        Some(pos) => {
            let prefix = &key[..pos];
            if prefix.len() == 2 && prefix.ends_with(':') {
                format!("{prefix}\\")
            } else if prefix.is_empty() {
                "\\".to_owned()
            } else {
                prefix.to_owned()
            }
        }
        None => String::new(),
    }
}

/// Computes a deterministic, order-independent [`DirectoryMerkleSummary`] over
/// a set of live inventory file facts.
///
/// # Errors
///
/// Returns an error if the directory count exceeds [`MAX_MERKLE_DIRS`] or a
/// directory path exceeds [`MAX_PATH`].
pub fn directory_merkle_summary<'a>(
    generation: u64,
    files: impl Iterator<
        Item = (
            &'a str,
            Sha256Hex,
            Option<Sha256Hex>,
            Option<u64>,
            Option<bool>,
            Option<bool>,
        ),
    >,
) -> Result<DirectoryMerkleSummary, &'static str> {
    use std::collections::BTreeMap;

    let mut by_dir: BTreeMap<String, Vec<[u8; 32]>> = BTreeMap::new();
    for (path, sha256, authenticode, size, fixed, writable) in files {
        let norm_path = palisade_core::path::normalize(path.trim())
            .as_str()
            .to_lowercase();
        let dir_key = normalize_directory_key(&norm_path);
        let mut leaf = ring::digest::Context::new(&ring::digest::SHA256);
        leaf.update(b"palisade-merkle-file-v1\0");
        leaf.update(&(norm_path.len() as u64).to_be_bytes());
        leaf.update(norm_path.as_bytes());
        leaf.update(sha256.as_bytes());
        leaf.update(&[
            u8::from(authenticode.is_some()),
            u8::from(size.is_some()),
            fixed.map_or(2, u8::from),
            writable.map_or(2, u8::from),
        ]);
        if let Some(hash) = authenticode {
            leaf.update(hash.as_bytes());
        }
        if let Some(bytes) = size {
            leaf.update(&bytes.to_be_bytes());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(leaf.finish().as_ref());
        by_dir.entry(dir_key).or_default().push(bytes);
    }

    if by_dir.len() > MAX_MERKLE_DIRS {
        return Err("inventory exceeds maximum Merkle directory count");
    }

    let mut root = ring::digest::Context::new(&ring::digest::SHA256);
    root.update(b"palisade-merkle-root-v1\0");
    let mut dirs = Vec::with_capacity(by_dir.len());
    for (dir_key, mut leaves) in by_dir {
        leaves.sort_unstable();
        let count = leaves.len() as u64;
        let mut dir_ctx = ring::digest::Context::new(&ring::digest::SHA256);
        dir_ctx.update(b"palisade-merkle-dir-v1\0");
        dir_ctx.update(&(dir_key.len() as u64).to_be_bytes());
        dir_ctx.update(dir_key.as_bytes());
        dir_ctx.update(&count.to_be_bytes());
        for leaf in &leaves {
            dir_ctx.update(leaf);
        }
        let mut dir_bytes = [0u8; 32];
        dir_bytes.copy_from_slice(dir_ctx.finish().as_ref());
        let dir_hash = Sha256Hex::from_bytes(dir_bytes);

        root.update(&(dir_key.len() as u64).to_be_bytes());
        root.update(dir_key.as_bytes());
        root.update(&count.to_be_bytes());
        root.update(dir_hash.as_bytes());

        let text = Text::new(dir_key).map_err(|_| "directory path exceeds maximum length")?;
        dirs.push(DirDigest {
            directory: text,
            file_count: count,
            hash: dir_hash,
        });
    }

    let mut root_bytes = [0u8; 32];
    root_bytes.copy_from_slice(root.finish().as_ref());
    let directories =
        BoundedVec::new(dirs).map_err(|_| "inventory exceeds maximum Merkle directory count")?;
    Ok(DirectoryMerkleSummary {
        generation,
        root_hash: Sha256Hex::from_bytes(root_bytes),
        directories,
    })
}

/// Computes which directories differ between `agent` and `server` summaries (#60).
#[must_use]
pub fn diff_merkle_summaries(
    agent: &DirectoryMerkleSummary,
    server: &DirectoryMerkleSummary,
) -> MerkleDiff {
    use std::collections::BTreeMap;

    if agent.root_hash == server.root_hash {
        return MerkleDiff::default();
    }
    let agent_map: BTreeMap<&str, &DirDigest> = agent
        .directories
        .as_slice()
        .iter()
        .map(|d| (d.directory.as_str(), d))
        .collect();
    let server_map: BTreeMap<&str, &DirDigest> = server
        .directories
        .as_slice()
        .iter()
        .map(|d| (d.directory.as_str(), d))
        .collect();

    let mut diff = MerkleDiff::default();
    for (dir, a) in &agent_map {
        match server_map.get(dir) {
            Some(s) if s.hash == a.hash && s.file_count == a.file_count => {}
            _ => diff.differing_directories.push((*dir).to_owned()),
        }
    }
    for dir in server_map.keys() {
        if !agent_map.contains_key(dir) {
            diff.missing_on_agent.push((*dir).to_owned());
        }
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts() -> Timestamp {
        Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap()
    }

    fn hash(b: u8) -> Sha256Hex {
        Sha256Hex::from_bytes([b; 32])
    }

    #[test]
    fn snapshot_and_delta_round_trip_and_validate() {
        let present = InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(r"C:\Program Files\App\app.exe").unwrap(),
            sha256: Some(hash(1)),
            authenticode_sha256: Some(hash(2)),
            size: Some(4096),
            fixed_volume: Some(true),
            user_writable: Some(false),
            observed_at: ts(),
        };
        let removed = InventoryDelta {
            op: DeltaOp::Removed,
            path: Text::new(r"C:\Program Files\App\old.dll").unwrap(),
            sha256: None,
            authenticode_sha256: None,
            size: None,
            fixed_volume: None,
            user_writable: None,
            observed_at: ts(),
        };
        let batch = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Delta,
            entries: BoundedVec::new(vec![present, removed]).unwrap(),
        };
        assert!(batch.validate().is_ok());

        let json = serde_json::to_vec(&batch).unwrap();
        let back: InventoryBatch = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, batch);

        let reply = InventoryReply {
            generation: 1,
            acked_seq: 1,
            complete: true,
            resync_required: false,
        };
        let rjson = serde_json::to_vec(&reply).unwrap();
        let rback: InventoryReply = serde_json::from_slice(&rjson).unwrap();
        assert_eq!(rback, reply);
    }

    #[test]
    fn validate_rejects_missing_hash_and_zero_counters() {
        let missing_hash = InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(r"C:\Windows\System32\app.exe").unwrap(),
            sha256: None,
            authenticode_sha256: None,
            size: None,
            fixed_volume: Some(true),
            user_writable: Some(false),
            observed_at: ts(),
        };
        let batch = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Delta,
            entries: BoundedVec::new(vec![missing_hash]).unwrap(),
        };
        assert!(batch.validate().is_err());

        let empty_final = InventoryBatch {
            generation: 1,
            seq: 1,
            kind: BatchKind::Snapshot { final_batch: true },
            entries: BoundedVec::default(),
        };
        assert!(empty_final.validate().is_ok());

        let zero_gen = InventoryBatch {
            generation: 0,
            ..empty_final.clone()
        };
        assert!(zero_gen.validate().is_err());

        let zero_seq = InventoryBatch {
            seq: 0,
            ..empty_final
        };
        assert!(zero_seq.validate().is_err());
    }

    #[test]
    fn merkle_summary_is_order_independent_and_pinpoints_differing_subtrees() {
        let a = vec![
            (
                r"C:\Program Files\App\app.exe",
                hash(1),
                None,
                Some(100),
                Some(true),
                Some(false),
            ),
            (
                r"C:\Program Files\App\lib.dll",
                hash(2),
                None,
                Some(200),
                Some(true),
                Some(false),
            ),
            (
                r"C:\Tools\tool.exe",
                hash(3),
                None,
                Some(300),
                Some(true),
                Some(true),
            ),
        ];
        let mut a_rev = a.clone();
        a_rev.reverse();
        let s1 = directory_merkle_summary(1, a.into_iter()).unwrap();
        let s2 = directory_merkle_summary(1, a_rev.into_iter()).unwrap();
        assert_eq!(s1, s2);
        assert!(diff_merkle_summaries(&s1, &s2).is_empty());

        // Change one file in C:\Tools and remove C:\Old on agent (still on server).
        let server_files = vec![
            (
                r"C:\Program Files\App\app.exe",
                hash(1),
                None,
                Some(100),
                Some(true),
                Some(false),
            ),
            (
                r"C:\Program Files\App\lib.dll",
                hash(2),
                None,
                Some(200),
                Some(true),
                Some(false),
            ),
            (
                r"C:\Tools\tool.exe",
                hash(99),
                None,
                Some(300),
                Some(true),
                Some(true),
            ),
            (
                r"C:\Old\gone.exe",
                hash(4),
                None,
                Some(400),
                Some(true),
                Some(true),
            ),
        ];
        let server = directory_merkle_summary(1, server_files.into_iter()).unwrap();
        let diff = diff_merkle_summaries(&s1, &server);
        assert_eq!(diff.differing_directories, vec![r"c:\tools"]);
        assert_eq!(diff.missing_on_agent, vec![r"c:\old"]);

        // Wire round-trip.
        let json = serde_json::to_vec(&s1).unwrap();
        let back: DirectoryMerkleSummary = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, s1);

        let reply = ReconcileReply {
            generation: 1,
            in_sync: false,
            resync_required: false,
            differing_directories: BoundedVec::new(vec![Text::new(r"c:\tools").unwrap()]).unwrap(),
            missing_on_agent: BoundedVec::new(vec![Text::new(r"c:\old").unwrap()]).unwrap(),
            server_paths: BoundedVec::new(vec![Text::new(r"C:\Old\gone.exe").unwrap()]).unwrap(),
        };
        let rjson = serde_json::to_vec(&reply).unwrap();
        let rback: ReconcileReply = serde_json::from_slice(&rjson).unwrap();
        assert_eq!(rback, reply);
    }
}
