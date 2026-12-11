//! The content version store (#183).
//!
//! Versions live in the `content_versions` table:
//! `(id, tenant, host, path, version, sha256, size, encoding, blob_ref,
//! created_at, is_base)`. [`VersionStore`] is the in-memory model of that
//! table, with the rules the table must keep:
//!
//! - versions of one `(tenant, host, path)` are numbered from 1 and never
//!   reused;
//! - the first version is the base; when `max_versions` is exceeded the
//!   oldest is pruned and, if it was the base, the next oldest becomes the
//!   base;
//! - an administrator can set the base to any version, and delete versions
//!   (never the last one); both are permissioned and audited
//!   ([`AuditRecord`]);
//! - content is stored once per SHA-256 in a [`BlobStore`] (Postgres large
//!   objects, a file system or an S3-compatible store), compressed, and
//!   released when no version refers to it. Binary files have no blob.

use std::collections::BTreeMap;

use palisade_policy::change_control::content_tracking::DetectedEncoding;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use super::diff::{UnifiedDiff, unified};

/// The largest decompressed blob, in bytes (matches the agent's upper
/// bound on tracked content).
pub const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Where compressed content lives.
pub trait BlobStore {
    /// Stores `compressed` under `sha256` if it is not there yet, and
    /// returns the reference to it.
    fn put(&mut self, sha256: &str, compressed: &[u8]) -> String;
    /// The compressed bytes behind `blob_ref`.
    fn get(&self, blob_ref: &str) -> Option<Vec<u8>>;
    /// Releases `blob_ref`.
    fn delete(&mut self, blob_ref: &str);
}

/// A [`BlobStore`] in memory, keyed by hash (tests and single-node
/// development servers).
#[derive(Clone, Debug, Default)]
pub struct MemoryBlobs {
    blobs: BTreeMap<String, Vec<u8>>,
}

impl MemoryBlobs {
    /// The number of stored blobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    /// Whether no blob is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }
}

impl BlobStore for MemoryBlobs {
    fn put(&mut self, sha256: &str, compressed: &[u8]) -> String {
        self.blobs
            .entry(sha256.to_owned())
            .or_insert_with(|| compressed.to_vec());
        format!("mem:{sha256}")
    }
    fn get(&self, blob_ref: &str) -> Option<Vec<u8>> {
        self.blobs.get(blob_ref.strip_prefix("mem:")?).cloned()
    }
    fn delete(&mut self, blob_ref: &str) {
        if let Some(k) = blob_ref.strip_prefix("mem:") {
            self.blobs.remove(k);
        }
    }
}

/// Compresses text for a blob.
#[must_use]
pub fn compress(text: &str) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec(text.as_bytes(), 6)
}

/// Decompresses a blob, bounded by [`MAX_BLOB_BYTES`].
#[must_use]
pub fn decompress(bytes: &[u8]) -> Option<String> {
    let raw = miniz_oxide::inflate::decompress_to_vec_with_limit(bytes, MAX_BLOB_BYTES).ok()?;
    String::from_utf8(raw).ok()
}

/// One row of `content_versions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContentVersion {
    /// The row ID.
    pub id: u64,
    /// The tenant.
    pub tenant: String,
    /// The host.
    pub host: String,
    /// The path, normalised.
    pub path: String,
    /// The version number, from 1.
    pub version: u32,
    /// The content's SHA-256, lowercase hex.
    pub sha256: String,
    /// The size in bytes.
    pub size: u64,
    /// The encoding.
    pub encoding: DetectedEncoding,
    /// The blob, for text versions.
    pub blob_ref: Option<String>,
    /// When it was recorded, in milliseconds.
    pub created_at: i64,
    /// Whether it is the base version.
    pub is_base: bool,
}

/// What an upload carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewVersion {
    /// The tenant.
    pub tenant: String,
    /// The host.
    pub host: String,
    /// The path, normalised by the agent.
    pub path: String,
    /// The content's SHA-256, lowercase hex.
    pub sha256: String,
    /// The size in bytes.
    pub size: u64,
    /// The encoding.
    pub encoding: DetectedEncoding,
    /// The text, for text versions.
    pub content: Option<String>,
    /// When it was observed, in milliseconds.
    pub created_at: i64,
}

/// A permissioned change to the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum AuditAction {
    /// The base was set.
    SetBase {
        /// The version.
        version: u32,
    },
    /// Versions were deleted.
    DeleteVersions {
        /// The versions.
        versions: Vec<u32>,
    },
}

/// The audit record of a permissioned change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// Who.
    pub actor: String,
    /// The tenant.
    pub tenant: String,
    /// The host.
    pub host: String,
    /// The path.
    pub path: String,
    /// What.
    pub action: AuditAction,
    /// When, in milliseconds.
    pub at: i64,
}

/// Why a store operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// The actor lacks the `content_versions.manage` permission.
    Forbidden,
    /// No such path or version.
    NotFound,
    /// The operation would remove every version.
    WouldRemoveAll,
    /// The upload's hash does not match its content.
    HashMismatch,
    /// A version has no content to compare (binary or hash-only).
    NoContent,
}

type Key = (String, String, String);

/// The version table.
#[derive(Clone, Debug)]
pub struct VersionStore<B: BlobStore> {
    blobs: B,
    rows: BTreeMap<Key, Vec<ContentVersion>>,
    next_id: u64,
    next_version: BTreeMap<Key, u32>,
    max_versions: u32,
    /// The audit trail of permissioned changes.
    pub audit: Vec<AuditRecord>,
}

fn key(tenant: &str, host: &str, path: &str) -> Key {
    (tenant.to_owned(), host.to_owned(), path.to_owned())
}

impl<B: BlobStore> VersionStore<B> {
    /// A store keeping at most `max_versions` (at least 2) per file.
    #[must_use]
    pub fn new(blobs: B, max_versions: u32) -> Self {
        Self {
            blobs,
            rows: BTreeMap::new(),
            next_id: 1,
            next_version: BTreeMap::new(),
            max_versions: max_versions.max(2),
            audit: Vec::new(),
        }
    }

    /// The blob store.
    #[must_use]
    pub const fn blobs(&self) -> &B {
        &self.blobs
    }

    /// Records an upload. An upload whose hash equals the latest version's
    /// is not a new version and returns that version. Returns the versions
    /// pruned to stay within the limit as well.
    ///
    /// # Errors
    ///
    /// [`VersionError::HashMismatch`] when text content does not hash to
    /// the declared SHA-256.
    pub fn add(
        &mut self,
        v: NewVersion,
    ) -> Result<(ContentVersion, Vec<ContentVersion>), VersionError> {
        if let Some(text) = &v.content {
            let digest = Sha256::digest(text.as_bytes());
            let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            if !actual.eq_ignore_ascii_case(&v.sha256) {
                return Err(VersionError::HashMismatch);
            }
        }
        let k = key(&v.tenant, &v.host, &v.path);
        if let Some(last) = self.rows.get(&k).and_then(|r| r.last())
            && last.sha256.eq_ignore_ascii_case(&v.sha256)
        {
            return Ok((last.clone(), Vec::new()));
        }
        let blob_ref = v.content.as_deref().map(|t| {
            let sha = v.sha256.to_ascii_lowercase();
            self.blobs.put(&sha, &compress(t))
        });
        let version = {
            let n = self.next_version.entry(k.clone()).or_insert(1);
            let this = *n;
            *n = n.saturating_add(1);
            this
        };
        let rows = self.rows.entry(k).or_default();
        let row = ContentVersion {
            id: self.next_id,
            tenant: v.tenant,
            host: v.host,
            path: v.path,
            version,
            sha256: v.sha256.to_ascii_lowercase(),
            size: v.size,
            encoding: v.encoding,
            blob_ref,
            created_at: v.created_at,
            is_base: rows.is_empty(),
        };
        self.next_id = self.next_id.saturating_add(1);
        rows.push(row.clone());
        let mut pruned = Vec::new();
        while rows.len() > self.max_versions as usize {
            let old = rows.remove(0);
            if old.is_base
                && let Some(first) = rows.first_mut()
            {
                first.is_base = true;
            }
            pruned.push(old);
        }
        for p in &pruned {
            self.release(p);
        }
        Ok((row, pruned))
    }

    /// Releases `v`'s blob if no remaining version refers to it.
    fn release(&mut self, v: &ContentVersion) {
        let Some(r) = &v.blob_ref else {
            return;
        };
        let used = self
            .rows
            .values()
            .flatten()
            .any(|x| x.blob_ref.as_ref() == Some(r));
        if !used {
            self.blobs.delete(r);
        }
    }

    /// The versions of a file, oldest first.
    #[must_use]
    pub fn versions(&self, tenant: &str, host: &str, path: &str) -> &[ContentVersion] {
        self.rows
            .get(&key(tenant, host, path))
            .map_or(&[], Vec::as_slice)
    }

    fn find(&self, tenant: &str, host: &str, path: &str, version: u32) -> Option<&ContentVersion> {
        self.versions(tenant, host, path)
            .iter()
            .find(|v| v.version == version)
    }

    /// The text of a version.
    ///
    /// # Errors
    ///
    /// [`VersionError::NotFound`] or [`VersionError::NoContent`].
    pub fn content(&self, v: &ContentVersion) -> Result<String, VersionError> {
        let r = v.blob_ref.as_ref().ok_or(VersionError::NoContent)?;
        self.blobs
            .get(r)
            .and_then(|b| decompress(&b))
            .ok_or(VersionError::NotFound)
    }

    /// Makes `version` the base. Needs `can_manage`; audited.
    ///
    /// # Errors
    ///
    /// [`VersionError::Forbidden`] or [`VersionError::NotFound`].
    #[expect(
        clippy::too_many_arguments,
        reason = "the table key plus the audit context"
    )]
    pub fn set_base(
        &mut self,
        actor: &str,
        can_manage: bool,
        tenant: &str,
        host: &str,
        path: &str,
        version: u32,
        at: i64,
    ) -> Result<(), VersionError> {
        if !can_manage {
            return Err(VersionError::Forbidden);
        }
        let rows = self
            .rows
            .get_mut(&key(tenant, host, path))
            .ok_or(VersionError::NotFound)?;
        if !rows.iter().any(|v| v.version == version) {
            return Err(VersionError::NotFound);
        }
        for v in rows.iter_mut() {
            v.is_base = v.version == version;
        }
        self.audit.push(AuditRecord {
            actor: actor.to_owned(),
            tenant: tenant.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            action: AuditAction::SetBase { version },
            at,
        });
        Ok(())
    }

    /// Deletes `versions`. Needs `can_manage`; audited. Deleting the base
    /// makes the oldest remaining version the base.
    ///
    /// # Errors
    ///
    /// [`VersionError::Forbidden`], [`VersionError::NotFound`] (a version
    /// that does not exist), or [`VersionError::WouldRemoveAll`].
    #[expect(
        clippy::too_many_arguments,
        reason = "the table key plus the audit context"
    )]
    pub fn delete_versions(
        &mut self,
        actor: &str,
        can_manage: bool,
        tenant: &str,
        host: &str,
        path: &str,
        versions: &[u32],
        at: i64,
    ) -> Result<Vec<ContentVersion>, VersionError> {
        if !can_manage {
            return Err(VersionError::Forbidden);
        }
        let rows = self
            .rows
            .get_mut(&key(tenant, host, path))
            .ok_or(VersionError::NotFound)?;
        if versions
            .iter()
            .any(|n| !rows.iter().any(|v| v.version == *n))
        {
            return Err(VersionError::NotFound);
        }
        if rows.iter().all(|v| versions.contains(&v.version)) {
            return Err(VersionError::WouldRemoveAll);
        }
        let (removed, kept): (Vec<_>, Vec<_>) =
            rows.drain(..).partition(|v| versions.contains(&v.version));
        *rows = kept;
        if !rows.iter().any(|v| v.is_base)
            && let Some(first) = rows.first_mut()
        {
            first.is_base = true;
        }
        for r in &removed {
            self.release(r);
        }
        let mut sorted = versions.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        self.audit.push(AuditRecord {
            actor: actor.to_owned(),
            tenant: tenant.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            action: AuditAction::DeleteVersions { versions: sorted },
            at,
        });
        Ok(removed)
    }

    fn diff_versions(
        &self,
        a: &ContentVersion,
        b: &ContentVersion,
    ) -> Result<UnifiedDiff, VersionError> {
        let (old, new) = (self.content(a)?, self.content(b)?);
        Ok(unified(
            &format!("{}:{} v{}", a.host, a.path, a.version),
            &old,
            &format!("{}:{} v{}", b.host, b.path, b.version),
            &new,
            &b.path,
        ))
    }

    /// Compares `version` with the version before it.
    ///
    /// # Errors
    ///
    /// [`VersionError::NotFound`] (including for the first version) or
    /// [`VersionError::NoContent`].
    pub fn diff_previous(
        &self,
        tenant: &str,
        host: &str,
        path: &str,
        version: u32,
    ) -> Result<UnifiedDiff, VersionError> {
        let rows = self.versions(tenant, host, path);
        let i = rows
            .iter()
            .position(|v| v.version == version)
            .ok_or(VersionError::NotFound)?;
        let prev = i.checked_sub(1).ok_or(VersionError::NotFound)?;
        self.diff_versions(&rows[prev], &rows[i])
    }

    /// Compares the base with `version`.
    ///
    /// # Errors
    ///
    /// [`VersionError::NotFound`] or [`VersionError::NoContent`].
    pub fn diff_base(
        &self,
        tenant: &str,
        host: &str,
        path: &str,
        version: u32,
    ) -> Result<UnifiedDiff, VersionError> {
        let rows = self.versions(tenant, host, path);
        let base = rows
            .iter()
            .find(|v| v.is_base)
            .ok_or(VersionError::NotFound)?;
        let v = self
            .find(tenant, host, path, version)
            .ok_or(VersionError::NotFound)?;
        self.diff_versions(base, v)
    }

    /// Compares any two versions of a file.
    ///
    /// # Errors
    ///
    /// [`VersionError::NotFound`] or [`VersionError::NoContent`].
    pub fn diff_any(
        &self,
        tenant: &str,
        host: &str,
        path: &str,
        a: u32,
        b: u32,
    ) -> Result<UnifiedDiff, VersionError> {
        let va = self
            .find(tenant, host, path, a)
            .ok_or(VersionError::NotFound)?;
        let vb = self
            .find(tenant, host, path, b)
            .ok_or(VersionError::NotFound)?;
        self.diff_versions(va, vb)
    }

    /// Compares the latest versions of the same path on two hosts.
    ///
    /// # Errors
    ///
    /// [`VersionError::NotFound`] or [`VersionError::NoContent`].
    pub fn diff_hosts(
        &self,
        tenant: &str,
        path: &str,
        host_a: &str,
        host_b: &str,
    ) -> Result<UnifiedDiff, VersionError> {
        let va = self
            .versions(tenant, host_a, path)
            .last()
            .ok_or(VersionError::NotFound)?;
        let vb = self
            .versions(tenant, host_b, path)
            .last()
            .ok_or(VersionError::NotFound)?;
        self.diff_versions(va, vb)
    }
}
