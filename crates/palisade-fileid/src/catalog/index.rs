//! Persistent HMAC-authenticated catalog index (#51) for fast startup and incremental updates.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::settings::{CatalogLookup, CatalogSettings};
use super::store::{CatalogSource, CatalogStatus, CatalogStore, DigestKind, FileDigests};
use crate::fsctx::NormalizedPath;
use crate::hash::MAC_LEN;
use crate::hash::cache::FILEID_LIB_VERSION;
use crate::hash::{Digest, HashAlgorithm, MacKey};

/// Persistent index wire format version; mismatched formats trigger a rebuild.
pub const INDEX_FORMAT: u8 = 1;
/// Maximum encoded index size read or written (512 MiB).
pub const MAX_INDEX_SIZE: usize = 512 * 1024 * 1024;
const MAX_INDEX_CATALOGS: usize = 1 << 20;
const MAX_INDEX_MEMBERS: usize = 1 << 24;
const MAX_INDEX_TEXT: usize = 32_767 * 3;
const MAGIC: &[u8; 4] = b"PCI1";

/// Build completion state of a [`CatalogIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexState {
    /// Initial build is in progress; lookup misses return [`CatalogLookup::Indeterminate`].
    Building,
    /// Initial build completed; lookup misses are authoritative.
    Ready,
}

/// Persisted verification status of an indexed catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexedStatus {
    /// Signature is valid and members are indexed.
    Valid,
    /// Signature failed verification; no members indexed.
    InvalidSignature,
    /// Catalog could not be decoded; no members indexed.
    Unreadable,
}

/// Persisted metadata for one catalog in a [`CatalogIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedCatalog {
    /// SHA-256 of the catalog file (`None` only if too large to read).
    pub id: Option<Digest>,
    /// Source file path, if loaded from disk.
    pub path: Option<PathBuf>,
    /// Catalog namespace.
    pub source: CatalogSource,
    /// Verification status.
    pub status: IndexedStatus,
    /// Whether the signer chain is trusted.
    pub trusted: bool,
    /// Whether signature validity was checked and passed ([`super::CatalogRecord::usable`]).
    pub usable: bool,
    /// Trusted signer publisher name (leaf CN or O).
    pub publisher: Option<String>,
    /// Signer leaf certificate SHA-256 thumbprint.
    pub signer_thumbprint: Option<String>,
    /// Number of members listed in the catalog.
    pub member_count: usize,
    /// Catalog-wide OS attribute.
    pub os_attr: Option<String>,
    /// `ctlThisUpdate` in Unix seconds (UTC).
    pub this_update: Option<i64>,
    /// Whether any members were omitted from indexing.
    pub index_truncated: bool,
    /// Whether the catalog's own signature uses SHA-2.
    pub signature_sha2: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry<const N: usize> {
    digest: [u8; N],
    catalog: u32,
    member: u32,
    pe_image: bool,
}

/// A catalog match returned from [`CatalogIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexMatch<'a> {
    /// Index into [`CatalogIndex::catalogs`].
    pub catalog: usize,
    /// Matching catalog metadata.
    pub record: &'a IndexedCatalog,
    /// Member index within the catalog's CTL.
    pub member: usize,
    /// Digest kind that matched.
    pub matched_by: DigestKind,
}

impl IndexMatch<'_> {
    /// Whether the match depends on SHA-1 in either the member digest or catalog signature.
    #[must_use]
    pub const fn relies_on_sha1(&self) -> bool {
        self.matched_by.is_sha1() || !self.record.signature_sha2
    }
}

/// Why a persisted [`CatalogIndex`] could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexError {
    /// HMAC-SHA-256 tag verification failed (tampered or wrong key).
    BadMac,
    /// Index format or library version differs from this build; rebuild required.
    Rebuild {
        /// Format version stored in the index.
        format: u8,
        /// Library version string stored in the index.
        library: String,
    },
    /// Authenticated payload is structurally malformed.
    Malformed,
    /// Input exceeds [`MAX_INDEX_SIZE`].
    TooLarge(usize),
}

crate::impl_display_error!(IndexError => {
    Self::BadMac => "catalog index failed its MAC check";
    Self::Rebuild { format, library } => "catalog index format {format} from library {library} needs a rebuild";
    Self::Malformed => "catalog index is malformed";
    Self::TooLarge(n) => "catalog index of {n} bytes is too large";
});

/// Persistent, incrementally updatable digest index of verified catalogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogIndex {
    state: IndexState,
    catalogs: Vec<IndexedCatalog>,
    removed: Vec<bool>,
    seen: BTreeSet<(CatalogSource, [u8; 32])>,
    sha256: Vec<Entry<32>>,
    sha1: Vec<Entry<20>>,
}

impl Default for CatalogIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl CatalogIndex {
    /// Creates an empty index in [`IndexState::Building`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: IndexState::Building,
            catalogs: Vec::new(),
            removed: Vec::new(),
            seen: BTreeSet::new(),
            sha256: Vec::new(),
            sha1: Vec::new(),
        }
    }

    /// Creates an index populated from `store` in [`IndexState::Building`].
    #[must_use]
    pub fn from_store(store: &CatalogStore) -> Self {
        let mut index = Self::new();
        index.merge(store);
        index
    }

    /// Returns whether the initial build is complete.
    #[must_use]
    pub const fn state(&self) -> IndexState {
        self.state
    }
    /// Transitions the index to [`IndexState::Ready`].
    pub fn finish_build(&mut self) {
        self.state = IndexState::Ready;
    }
    /// Returns all catalog slots in insertion order, including removed slots.
    #[must_use]
    pub fn catalogs(&self) -> &[IndexedCatalog] {
        &self.catalogs
    }
    /// Returns whether the catalog slot at `index` was removed.
    #[must_use]
    pub fn is_removed(&self, index: usize) -> bool {
        self.removed.get(index).copied().unwrap_or(true)
    }

    /// Returns the number of live indexed member entries.
    #[must_use]
    pub fn indexed_members(&self) -> usize {
        let live = |c: u32| !self.is_removed(usize::try_from(c).unwrap_or(usize::MAX));
        self.sha256.iter().filter(|e| live(e.catalog)).count()
            + self.sha1.iter().filter(|e| live(e.catalog)).count()
    }

    /// Merges unseen catalogs from `store` within index limits, returning how many were added.
    pub fn merge(&mut self, store: &CatalogStore) -> usize {
        let mut added = 0;
        let mut map: Vec<Option<u32>> = Vec::with_capacity(store.records().len());
        for record in store.records() {
            let key = record
                .id
                .as_ref()
                .and_then(|d| <[u8; 32]>::try_from(d.as_bytes()).ok());
            let duplicate = key.is_some_and(|k| self.seen.contains(&(record.source, k)));
            if duplicate || self.catalogs.len() >= MAX_INDEX_CATALOGS {
                map.push(None);
                continue;
            }
            let Ok(slot) = u32::try_from(self.catalogs.len()) else {
                map.push(None);
                continue;
            };
            if let Some(k) = key {
                self.seen.insert((record.source, k));
            }
            let signer = record.signer.and_then(|i| store.signers().get(i));
            let identity = signer.and_then(|s| s.identity.as_ref());
            self.catalogs.push(IndexedCatalog {
                id: record.id.clone(),
                path: record.path.clone(),
                source: record.source,
                status: match record.status {
                    CatalogStatus::Valid => IndexedStatus::Valid,
                    CatalogStatus::InvalidSignature(_) => IndexedStatus::InvalidSignature,
                    _ => IndexedStatus::Unreadable,
                },
                trusted: record.trusted,
                usable: record.usable(),
                publisher: identity
                    .and_then(|i| i.publisher_name.as_ref())
                    .map(|n| n.value.clone()),
                signer_thumbprint: signer
                    .and_then(|s| s.trust.chain.as_ref())
                    .and_then(|c| c.leaf_cert())
                    .map(|c| c.sha256_thumbprint.clone()),
                member_count: record.member_count,
                os_attr: record.os_attr.clone(),
                this_update: record.this_update,
                index_truncated: record.index_truncated,
                signature_sha2: record
                    .signature_digest_alg
                    .is_some_and(crate::authenticode::DigestAlgorithm::is_sha2),
            });
            self.removed.push(false);
            map.push(Some(slot));
            added += 1;
        }
        let mut truncated = BTreeSet::new();
        push_entries(
            &mut self.sha256,
            self.sha1.len(),
            store.entries_sha256(),
            &map,
            &mut truncated,
        );
        push_entries(
            &mut self.sha1,
            self.sha256.len(),
            store.entries_sha1(),
            &map,
            &mut truncated,
        );
        for slot in truncated {
            if let Some(c) = self.catalogs.get_mut(slot as usize) {
                c.index_truncated = true;
            }
        }
        self.sha256.sort_unstable();
        self.sha1.sort_unstable();
        added
    }

    /// Removes all live catalogs loaded from `path` and their indexed members, returning the count removed.
    pub fn remove_path(&mut self, path: &Path) -> usize {
        let mut dropped = 0;
        for (i, c) in self.catalogs.iter().enumerate() {
            if c.path.as_deref() == Some(path) && !self.removed.get(i).copied().unwrap_or(true) {
                if let Some(r) = self.removed.get_mut(i) {
                    *r = true;
                }
                if let Some(k) =
                    c.id.as_ref()
                        .and_then(|d| <[u8; 32]>::try_from(d.as_bytes()).ok())
                {
                    self.seen.remove(&(c.source, k));
                }
                dropped += 1;
            }
        }
        if dropped > 0 {
            let removed = &self.removed;
            let live = |c: u32| !removed.get(c as usize).copied().unwrap_or(true);
            self.sha256.retain(|e| live(e.catalog));
            self.sha1.retain(|e| live(e.catalog));
        }
        dropped
    }

    /// Looks up `digests` across all sources, returning up to [`super::MAX_MATCHES`] ordered matches.
    #[must_use]
    pub fn lookup(&self, digests: &FileDigests) -> Vec<IndexMatch<'_>> {
        self.lookup_in(digests, super::CatalogScope::All.sources())
    }

    /// Looks up `digests` under `settings`, returning [`CatalogLookup::Indeterminate`] on misses while building.
    #[must_use]
    pub fn lookup_with(
        &self,
        digests: &FileDigests,
        settings: &CatalogSettings,
        path: Option<&NormalizedPath>,
    ) -> CatalogLookup<Vec<IndexMatch<'_>>> {
        match settings.gate(path, || {
            self.lookup_in(digests, settings.catalog_scope.sources())
        }) {
            CatalogLookup::Done(m) if m.is_empty() && self.state == IndexState::Building => {
                CatalogLookup::Indeterminate
            }
            other => other,
        }
    }

    fn lookup_in(&self, digests: &FileDigests, sources: &[CatalogSource]) -> Vec<IndexMatch<'_>> {
        let (mut found, mut seen) = (Vec::new(), BTreeSet::new());
        for (kind, digest) in digests.in_order() {
            let Some(digest) = digest else { continue };
            let mut visit = |catalog: u32, member: u32, pe_image: bool| {
                if pe_image != kind.is_authenticode() {
                    return;
                }
                let catalog = catalog as usize;
                let Some(record) = self.catalogs.get(catalog) else {
                    return;
                };
                if !self.is_removed(catalog)
                    && sources.contains(&record.source)
                    && seen.insert(catalog)
                {
                    found.push(IndexMatch {
                        catalog,
                        record,
                        member: member as usize,
                        matched_by: kind,
                    });
                }
            };
            match (kind.algorithm(), digest.algorithm()) {
                (HashAlgorithm::Sha256, HashAlgorithm::Sha256) => {
                    for e in find(&self.sha256, digest.as_bytes()) {
                        visit(e.catalog, e.member, e.pe_image);
                    }
                }
                (HashAlgorithm::Sha1, HashAlgorithm::Sha1) => {
                    for e in find(&self.sha1, digest.as_bytes()) {
                        visit(e.catalog, e.member, e.pe_image);
                    }
                }
                _ => {}
            }
        }
        found.sort_by_key(|m| {
            (
                !m.record.usable,
                !m.record.trusted,
                m.matched_by,
                !m.record.signature_sha2,
                m.catalog,
            )
        });
        found.truncate(super::MAX_MATCHES);
        found
    }

    /// Serialises the live index and appends an HMAC-SHA-256 tag under `key`.
    #[must_use]
    pub fn encode(&self, key: &MacKey) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(INDEX_FORMAT);
        put_str(&mut out, FILEID_LIB_VERSION);
        out.push(u8::from(self.state == IndexState::Ready));
        let live: Vec<usize> = (0..self.catalogs.len())
            .filter(|i| !self.is_removed(*i))
            .collect();
        let mut renumber = vec![u32::MAX; self.catalogs.len()];
        for (new, &old) in live.iter().enumerate() {
            if let Some(slot) = renumber.get_mut(old) {
                *slot = u32::try_from(new).unwrap_or(u32::MAX);
            }
        }
        put_u32(&mut out, live.len());
        for &i in &live {
            if let Some(c) = self.catalogs.get(i) {
                put_catalog(&mut out, c);
            }
        }
        put_entries(&mut out, &self.sha256, &renumber);
        put_entries(&mut out, &self.sha1, &renumber);
        out.extend_from_slice(&key.tag(&out));
        out
    }

    /// Verifies the HMAC-SHA-256 tag under `key` and decodes a persisted index.
    pub fn decode(bytes: &[u8], key: &MacKey) -> Result<Self, IndexError> {
        if bytes.len() > MAX_INDEX_SIZE {
            return Err(IndexError::TooLarge(bytes.len()));
        }
        let split = bytes.len().checked_sub(MAC_LEN).ok_or(IndexError::BadMac)?;
        let (body, tag) = bytes.split_at(split);
        if !key.verify(body, tag) {
            return Err(IndexError::BadMac);
        }
        let mut r = Reader(body);
        if r.take(4).ok_or(IndexError::Malformed)? != MAGIC {
            return Err(IndexError::Malformed);
        }
        let format = r.u8().ok_or(IndexError::Malformed)?;
        let library = r.string(64).ok_or(IndexError::Malformed)?;
        if format != INDEX_FORMAT || library != FILEID_LIB_VERSION {
            return Err(IndexError::Rebuild { format, library });
        }
        decode_rest(&mut r).ok_or(IndexError::Malformed)
    }
}

fn push_entries<const N: usize>(
    dst: &mut Vec<Entry<N>>,
    other_len: usize,
    src: impl Iterator<Item = (u32, u32, [u8; N], bool)>,
    map: &[Option<u32>],
    truncated: &mut BTreeSet<u32>,
) {
    for (cat, member, digest, pe_image) in src {
        let Some(Some(catalog)) = map.get(cat as usize).copied() else {
            continue;
        };
        if dst.len() + other_len < MAX_INDEX_MEMBERS {
            dst.push(Entry {
                digest,
                catalog,
                member,
                pe_image,
            });
        } else {
            truncated.insert(catalog);
        }
    }
}

fn put_entries<const N: usize>(out: &mut Vec<u8>, entries: &[Entry<N>], renumber: &[u32]) {
    put_u32(out, entries.len());
    for e in entries {
        let cat = renumber
            .get(e.catalog as usize)
            .copied()
            .unwrap_or(u32::MAX);
        out.extend_from_slice(&e.digest);
        out.extend_from_slice(&cat.to_le_bytes());
        out.extend_from_slice(&e.member.to_le_bytes());
        out.push(u8::from(e.pe_image));
    }
}

fn find<'a, const N: usize>(table: &'a [Entry<N>], digest: &[u8]) -> &'a [Entry<N>] {
    let Ok(key) = <[u8; N]>::try_from(digest) else {
        return &[];
    };
    let start = table.partition_point(|e| e.digest < key);
    let len = table
        .get(start..)
        .unwrap_or_default()
        .partition_point(|e| e.digest == key);
    table
        .get(start..start.saturating_add(len))
        .unwrap_or_default()
}

fn put_u32(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len());
    out.extend_from_slice(s.as_bytes());
}
fn put_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    if let Some(s) = s {
        out.push(1);
        put_str(out, s);
    } else {
        out.push(0);
    }
}

fn put_catalog(out: &mut Vec<u8>, c: &IndexedCatalog) {
    if let Some(d) = &c.id {
        out.push(1);
        out.extend_from_slice(d.as_bytes());
    } else {
        out.push(0);
    }
    put_opt_str(out, c.path.as_deref().and_then(Path::to_str));
    out.push(match c.source {
        CatalogSource::System => 0,
        CatalogSource::DriverStore => 1,
        _ => 2,
    });
    out.push(match c.status {
        IndexedStatus::Valid => 0,
        IndexedStatus::InvalidSignature => 1,
        IndexedStatus::Unreadable => 2,
    });
    out.push(
        u8::from(c.trusted)
            | (u8::from(c.usable) << 1)
            | (u8::from(c.index_truncated) << 2)
            | (u8::from(c.signature_sha2) << 3),
    );
    put_opt_str(out, c.publisher.as_deref());
    put_opt_str(out, c.signer_thumbprint.as_deref());
    put_u32(out, c.member_count);
    put_opt_str(out, c.os_attr.as_deref());
    if let Some(t) = c.this_update {
        out.push(1);
        out.extend_from_slice(&t.to_le_bytes());
    } else {
        out.push(0);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn count(&mut self, item: usize, max: usize) -> Option<usize> {
        let n = usize::try_from(self.u32()?).ok()?;
        (n <= max && n.checked_mul(item)? <= self.0.len()).then_some(n)
    }
    fn string(&mut self, max: usize) -> Option<String> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > max {
            return None;
        }
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }
    fn opt_string(&mut self, max: usize) -> Option<Option<String>> {
        if self.flag()? {
            Some(Some(self.string(max)?))
        } else {
            Some(None)
        }
    }
}

fn decode_rest(r: &mut Reader<'_>) -> Option<CatalogIndex> {
    let state = match r.u8()? {
        0 => IndexState::Building,
        1 => IndexState::Ready,
        _ => return None,
    };
    let n = r.count(13, MAX_INDEX_CATALOGS)?;
    let (mut catalogs, mut seen) = (Vec::with_capacity(n), BTreeSet::new());
    for _ in 0..n {
        let id = if r.flag()? {
            let bytes: [u8; 32] = r.take(32)?.try_into().ok()?;
            Some(Digest::new(HashAlgorithm::Sha256, &bytes).ok()?)
        } else {
            None
        };
        let path = r.opt_string(MAX_INDEX_TEXT)?.map(PathBuf::from);
        let source = match r.u8()? {
            0 => CatalogSource::System,
            1 => CatalogSource::DriverStore,
            2 => CatalogSource::Policy,
            _ => return None,
        };
        let status = match r.u8()? {
            0 => IndexedStatus::Valid,
            1 => IndexedStatus::InvalidSignature,
            2 => IndexedStatus::Unreadable,
            _ => return None,
        };
        let flags = r.u8()?;
        if flags & !0x0f != 0 {
            return None;
        }
        let publisher = r.opt_string(MAX_INDEX_TEXT)?;
        let signer_thumbprint = r.opt_string(128)?;
        let member_count = usize::try_from(r.u32()?).ok()?;
        let os_attr = r.opt_string(MAX_INDEX_TEXT)?;
        let this_update = if r.flag()? { Some(r.i64()?) } else { None };
        if let Some(d) = &id
            && !seen.insert((source, <[u8; 32]>::try_from(d.as_bytes()).ok()?))
        {
            return None;
        }
        catalogs.push(IndexedCatalog {
            id,
            path,
            source,
            status,
            trusted: flags & 1 != 0,
            usable: flags & 2 != 0,
            index_truncated: flags & 4 != 0,
            signature_sha2: flags & 8 != 0,
            publisher,
            signer_thumbprint,
            member_count,
            os_attr,
            this_update,
        });
    }
    let (sha256, sha1) = (
        entries::<32>(r, catalogs.len())?,
        entries::<20>(r, catalogs.len())?,
    );
    if !r.0.is_empty() || sha256.len() + sha1.len() > MAX_INDEX_MEMBERS {
        return None;
    }
    let valid = |c: u32| {
        catalogs
            .get(c as usize)
            .is_some_and(|x| x.status == IndexedStatus::Valid)
    };
    if !sha256.iter().all(|e| valid(e.catalog)) || !sha1.iter().all(|e| valid(e.catalog)) {
        return None;
    }
    let removed = vec![false; catalogs.len()];
    Some(CatalogIndex {
        state,
        catalogs,
        removed,
        seen,
        sha256,
        sha1,
    })
}

fn entries<const N: usize>(r: &mut Reader<'_>, catalogs: usize) -> Option<Vec<Entry<N>>> {
    let n = r.count(N + 9, MAX_INDEX_MEMBERS)?;
    let mut out: Vec<Entry<N>> = Vec::with_capacity(n);
    for _ in 0..n {
        let (digest, catalog, member, pe_image) = (
            <[u8; N]>::try_from(r.take(N)?).ok()?,
            r.u32()?,
            r.u32()?,
            r.flag()?,
        );
        if catalog as usize >= catalogs {
            return None;
        }
        let e = Entry {
            digest,
            catalog,
            member,
            pe_image,
        };
        if out.last().is_some_and(|last| *last > e) {
            return None;
        }
        out.push(e);
    }
    Some(out)
}
