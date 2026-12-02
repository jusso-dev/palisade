//! Pre-update store snapshot, restore, and single-previous-MSI rollback cache (#66).
//!
//! Before installing a new agent version, [`RollbackCache`] takes a verified
//! SHA-256 manifest snapshot of the agent's local data store (policy cache,
//! anti-rollback records, sealed identity, break-glass tamper state, and update
//! state) and ensures at most one previous MSI package is cached for rollback.
//!
//! If the new version fails health-verified commit or is interrupted mid-update,
//! [`RollbackCache::restore_snapshot`] verifies every backed-up file against its
//! recorded SHA-256 before writing it back atomically, and
//! [`RollbackCache::previous_msi`] returns the verified cached previous MSI.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use palisade_proto::events::{Sha256Hex, Timestamp};
use palisade_proto::update::{AgentVersion, Arch, PackageDigests, Sha512Hex, UpdateManifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Top-level subdirectories and files inside `data_dir` captured by a pre-update
/// store snapshot. The `update/` working directory itself is never snapshotted
/// to avoid recursive copies or clobbering the active rollback journal.
const SNAPSHOT_TARGETS: &[&str] = &[
    "policy",
    "record",
    "identity.sealed",
    "identity.pending",
    "tamper.state",
];

/// Metadata for a single file inside a [`StoreSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFile {
    /// Relative path inside `data_dir` using forward slashes.
    pub relative_path: String,
    /// Byte length of the file.
    pub size: u64,
    /// SHA-256 digest of the file bytes.
    pub sha256: Sha256Hex,
}

/// Verified pre-update snapshot of the agent's protected store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSnapshot {
    /// Agent version whose store was captured.
    pub from_version: AgentVersion,
    /// Timestamp when the snapshot was written.
    pub created_at: Timestamp,
    /// Every captured file with its size and SHA-256 digest.
    pub files: Vec<SnapshotFile>,
}

/// Metadata for the single cached previous MSI package kept for rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPackage {
    /// Agent version installed by this cached MSI.
    pub version: AgentVersion,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 digest of the cached MSI.
    pub sha256: Sha256Hex,
    /// SHA-512 digest of the cached MSI.
    pub sha512: Sha512Hex,
    /// Timestamp when the MSI was cached.
    pub cached_at: Timestamp,
    /// Path on disk to the cached MSI file.
    pub path: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct CachedPackageMeta {
    version: AgentVersion,
    size: u64,
    sha256: Sha256Hex,
    sha512: Sha512Hex,
    cached_at: Timestamp,
}

/// Manages `<data_dir>/update/{staging,previous,snapshot}` for rollback safety.
#[derive(Clone, Debug)]
pub struct RollbackCache {
    data_dir: PathBuf,
}

impl RollbackCache {
    /// Creates a rollback cache rooted under `data_dir`.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    /// Root data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Directory holding update working state (`<data_dir>/update`).
    #[must_use]
    pub fn update_dir(&self) -> PathBuf {
        self.data_dir.join("update")
    }

    /// Directory holding the single cached previous MSI (`<data_dir>/update/previous`).
    #[must_use]
    pub fn previous_dir(&self) -> PathBuf {
        self.update_dir().join("previous")
    }

    /// Directory holding the pre-update store snapshot (`<data_dir>/update/snapshot`).
    #[must_use]
    pub fn snapshot_dir(&self) -> PathBuf {
        self.update_dir().join("snapshot")
    }

    /// Directory holding the actively downloaded staging package (`<data_dir>/update/staging`).
    #[must_use]
    pub fn staging_dir(&self) -> PathBuf {
        self.update_dir().join("staging")
    }

    /// Path to the cached previous MSI file.
    #[must_use]
    pub fn previous_msi_path(&self) -> PathBuf {
        self.previous_dir().join("previous.msi")
    }

    fn previous_meta_path(&self) -> PathBuf {
        self.previous_dir().join("previous.json")
    }

    fn snapshot_manifest_path(&self) -> PathBuf {
        self.snapshot_dir().join("snapshot.json")
    }

    /// Copies all present store files under `data_dir` into a fresh verified
    /// pre-update snapshot, replacing any prior snapshot atomically.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if any target file cannot be read or written.
    pub fn take_snapshot(
        &self,
        from_version: AgentVersion,
        now: Timestamp,
    ) -> io::Result<StoreSnapshot> {
        let update_dir = self.update_dir();
        fs::create_dir_all(&update_dir)?;
        let tmp_dir = update_dir.join("snapshot.tmp");
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        let files_root = tmp_dir.join("files");
        fs::create_dir_all(&files_root)?;

        let mut collected = BTreeMap::<String, SnapshotFile>::new();
        for &target in SNAPSHOT_TARGETS {
            let src = self.data_dir.join(target);
            if !src.exists() {
                continue;
            }
            copy_into_snapshot(&self.data_dir, &src, &files_root, &mut collected)?;
        }

        let snapshot = StoreSnapshot {
            from_version,
            created_at: now,
            files: collected.into_values().collect(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic(&tmp_dir.join("snapshot.json"), &manifest_bytes)?;

        let final_dir = self.snapshot_dir();
        let old_dir = update_dir.join("snapshot.old");
        if old_dir.exists() {
            fs::remove_dir_all(&old_dir)?;
        }
        if final_dir.exists() {
            fs::rename(&final_dir, &old_dir)?;
        }
        if let Err(err) = fs::rename(&tmp_dir, &final_dir) {
            // Attempt to restore previous snapshot if final swap failed.
            if old_dir.exists() {
                let _ = fs::rename(&old_dir, &final_dir);
            }
            return Err(err);
        }
        if old_dir.exists() {
            let _ = fs::remove_dir_all(&old_dir);
        }
        Ok(snapshot)
    }

    /// Reads the stored snapshot manifest without modifying `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the manifest is missing or malformed.
    pub fn load_snapshot(&self) -> io::Result<Option<StoreSnapshot>> {
        let path = self.snapshot_manifest_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Verifies every file in the pre-update snapshot against its recorded
    /// SHA-256 digest and restores all snapshotted files back into `data_dir`.
    ///
    /// Files created inside snapshotted directories after the snapshot was
    /// taken are removed so the store returns cleanly to its pre-update state.
    ///
    /// # Errors
    ///
    /// Returns an error if no snapshot exists, any file digest mismatches, a
    /// path attempts traversal outside `data_dir`, or file restoration fails.
    pub fn restore_snapshot(&self) -> io::Result<StoreSnapshot> {
        let snapshot = self.load_snapshot()?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no pre-update store snapshot found",
            )
        })?;
        let files_root = self.snapshot_dir().join("files");

        // Verify every backed-up file before mutating anything in `data_dir`.
        let mut verified_blobs = Vec::with_capacity(snapshot.files.len());
        for entry in &snapshot.files {
            let rel = validate_relative_path(&entry.relative_path)?;
            let src = files_root.join(&rel);
            let bytes = fs::read(&src)?;
            let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let actual_hash = sha256_hex(&bytes);
            if actual_size != entry.size || actual_hash != entry.sha256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "snapshot file `{}` failed integrity verification",
                        entry.relative_path
                    ),
                ));
            }
            verified_blobs.push((rel, bytes));
        }

        // Remove any extra files written into snapshotted targets after the snapshot.
        let keep: BTreeMap<PathBuf, ()> = verified_blobs
            .iter()
            .map(|(rel, _)| (self.data_dir.join(rel), ()))
            .collect();
        for &target in SNAPSHOT_TARGETS {
            let dest = self.data_dir.join(target);
            if dest.is_dir() {
                prune_unlisted(&dest, &keep)?;
            } else if dest.is_file() && !keep.contains_key(&dest) {
                fs::remove_file(&dest)?;
            }
        }

        // Restore each verified file atomically.
        for (rel, bytes) in verified_blobs {
            let dest = self.data_dir.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            write_atomic(&dest, &bytes)?;
        }

        Ok(snapshot)
    }

    /// Removes the stored pre-update snapshot (called after a healthy commit).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if cleanup fails for a reason other than NotFound.
    pub fn clear_snapshot(&self) -> io::Result<()> {
        match fs::remove_dir_all(self.snapshot_dir()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Caches `msi_path` as the single previous MSI for rollback, overwriting
    /// any older cached package only when the copied bytes match the release digest.
    ///
    /// # Errors
    ///
    /// Returns an error on I/O failure or if the release digest no longer matches.
    pub fn cache_previous_msi(
        &self,
        version: AgentVersion,
        msi_path: &Path,
        expected_sha256: Sha256Hex,
        now: Timestamp,
    ) -> io::Result<CachedPackage> {
        let dir = self.previous_dir();
        fs::create_dir_all(&dir)?;

        let bytes = fs::read(msi_path)?;
        let digests = PackageDigests::of(&bytes);
        if digests.sha256 != expected_sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MSI changed before caching",
            ));
        }
        let dest = self.previous_msi_path();
        write_atomic(&dest, &bytes)?;

        let meta = CachedPackageMeta {
            version,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            cached_at: now,
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.previous_meta_path(), &meta_bytes)?;

        Ok(CachedPackage {
            version,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            cached_at: now,
            path: dest,
        })
    }

    /// Opens the rollback MSI only if its bytes match the release verified by the manager.
    ///
    /// # Errors
    ///
    /// Rejects a missing package or a mismatch in version, architecture, length or digest.
    pub(super) fn verified_previous(
        &self,
        manifest: &UpdateManifest,
        running: AgentVersion,
        arch: Option<Arch>,
    ) -> io::Result<PathBuf> {
        if manifest.version != running || Some(manifest.arch) != arch {
            return Err(io::Error::other(
                "rollback release version or architecture mismatch",
            ));
        }
        let cached = self
            .previous_msi()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no cached rollback MSI"))?;
        let digests = PackageDigests {
            size: cached.size,
            sha256: cached.sha256,
            sha512: cached.sha512,
        };
        if cached.version != running || manifest.check_package(&digests).is_err() {
            return Err(io::Error::other(
                "cached rollback MSI differs from signed release",
            ));
        }
        Ok(cached.path)
    }

    /// Returns the cached previous MSI after verifying its size, SHA-256, and
    /// SHA-512 digests. Returns `Ok(None)` if no previous MSI is cached.
    ///
    /// # Errors
    ///
    /// Returns `InvalidData` if the cached MSI or its metadata is corrupt or
    /// tampered with.
    pub fn previous_msi(&self) -> io::Result<Option<CachedPackage>> {
        let meta_path = self.previous_meta_path();
        let meta_bytes = match fs::read(&meta_path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta: CachedPackageMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let msi_path = self.previous_msi_path();
        let digests = file_digests(&msi_path)?;
        if digests.size != meta.size
            || digests.sha256 != meta.sha256
            || digests.sha512 != meta.sha512
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cached previous MSI failed integrity verification",
            ));
        }
        Ok(Some(CachedPackage {
            version: meta.version,
            size: meta.size,
            sha256: meta.sha256,
            sha512: meta.sha512,
            cached_at: meta.cached_at,
            path: msi_path,
        }))
    }
}

fn copy_into_snapshot(
    data_dir: &Path,
    src: &Path,
    files_root: &Path,
    out: &mut BTreeMap<String, SnapshotFile>,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing to snapshot symlink: {}", src.display()),
        ));
    }
    if meta.is_dir() {
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_into_snapshot(data_dir, &entry.path(), files_root, out)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    let rel = src
        .strip_prefix(data_dir)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let rel_str = path_to_forward_slash(rel)?;
    let bytes = fs::read(src)?;
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let sha256 = sha256_hex(&bytes);
    let dst = files_root.join(rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dst, &bytes)?;
    out.insert(
        rel_str.clone(),
        SnapshotFile {
            relative_path: rel_str,
            size,
            sha256,
        },
    );
    Ok(())
}

fn prune_unlisted(dir: &Path, keep: &BTreeMap<PathBuf, ()>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            prune_unlisted(&path, keep)?;
        } else if !keep.contains_key(&path) {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn validate_relative_path(raw: &str) -> io::Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe snapshot relative path `{raw}`"),
                ));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty snapshot relative path",
        ));
    }
    Ok(out)
}

fn path_to_forward_slash(rel: &Path) -> io::Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let text = s.to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 snapshot path")
                })?;
                parts.push(text);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-normal path component in snapshot",
                ));
            }
        }
    }
    Ok(parts.join("/"))
}

fn sha256_hex(bytes: &[u8]) -> Sha256Hex {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    Sha256Hex::from_bytes(digest)
}

/// Computes length, SHA-256, and SHA-512 of a file by streaming it in chunks.
///
/// # Errors
///
/// Returns an I/O error if the file cannot be opened or read.
pub fn file_digests(path: &Path) -> io::Result<PackageDigests> {
    let mut file = fs::File::open(path)?;
    let mut h256 = Sha256::new();
    let mut h512 = sha2::Sha512::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        h256.update(chunk);
        h512.update(chunk);
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    let d256: [u8; 32] = h256.finalize().into();
    let d512: [u8; 64] = h512.finalize().into();
    Ok(PackageDigests {
        size: total,
        sha256: Sha256Hex::from_bytes(d256),
        sha512: Sha512Hex::from_bytes(d512),
    })
}

/// Writes `bytes` to `path` atomically via a sibling `.tmp` file + fsync + rename.
///
/// # Errors
///
/// Returns an I/O error if creating, syncing, or renaming fails.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let mut file = fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}
