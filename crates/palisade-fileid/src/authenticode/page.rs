//! Authenticode 4 KiB page hash tables and verification (#47).

#![forbid(unsafe_code)]

use std::fmt;

use super::hash::{AuthenticodeStatus, HashRanges, NonConformance};
use super::signature::{PageHashes, SignatureCheck, SignatureInfo, SignatureStatus};
use crate::hash::{AlgorithmSet, Digest, HashAlgorithm, MultiHasher};
use crate::pe::{DataDirectoryKind, FileRange, PeInfo};

/// Page size used by page hash tables (4 KiB).
pub const PAGE_SIZE: u64 = 4096;

const CHECKSUM_SIZE: u64 = 4;
const DIRECTORY_ENTRY_SIZE: u64 = 8;
const OFFSET_SIZE: usize = 4;

pub(super) fn large_header_digests(
    info: &PeInfo,
    prefix: &[u8],
    error: Option<&PageHashError>,
) -> Option<crate::hash::FlatHashes> {
    if !matches!(error, Some(PageHashError::HeadersLargerThanPage { .. })) {
        return None;
    }
    let page = prefix.get(..usize::try_from(PAGE_SIZE).ok()?)?;
    let mut hash = MultiHasher::new(AlgorithmSet::SHA1 | AlgorithmSet::SHA256);
    for range in HashRanges::from_pe(info).included() {
        let start = usize::try_from(range.offset.min(PAGE_SIZE)).ok()?;
        let end = usize::try_from(range.offset.saturating_add(range.size).min(PAGE_SIZE)).ok()?;
        hash.update(page.get(start..end)?);
    }
    Some(hash.finalize())
}

/// Why no page hash table could be built or checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PageHashError {
    /// Image layout is not Authenticode-conformant.
    NonConformantImage(Vec<NonConformance>),
    /// `SizeOfHeaders` exceeds one 4 KiB page.
    HeadersLargerThanPage {
        /// `SizeOfHeaders`.
        size_of_headers: u32,
    },
    /// Section data ends past 4 GiB and does not fit in 32 bits.
    OffsetTooLarge {
        /// Overflowing offset.
        offset: u64,
    },
    /// Page hashes exist only for SHA-1 and SHA-256.
    UnsupportedAlgorithm(HashAlgorithm),
    /// Sections with raw data are not in file order in the section table.
    SectionsNotInFileOrder,
    /// Table byte length is not a whole number of entries.
    MalformedTable {
        /// Table length in bytes.
        len: usize,
    },
    /// Input byte length does not match [`PageLayout::file_size`].
    LengthMismatch {
        /// Expected file size.
        expected: u64,
        /// Actual bytes supplied.
        actual: u64,
    },
}

impl fmt::Display for PageHashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonConformantImage(reasons) => {
                f.write_str("the image layout is not Authenticode-conformant")?;
                if let Some(first) = reasons.first() {
                    write!(f, ": {first}")?;
                }
                Ok(())
            }
            Self::HeadersLargerThanPage { size_of_headers } => {
                write!(
                    f,
                    "SizeOfHeaders {size_of_headers:#x} is larger than one {PAGE_SIZE}-byte page"
                )
            }
            Self::OffsetTooLarge { offset } => {
                write!(f, "offset {offset:#x} does not fit in 32 bits")
            }
            Self::SectionsNotInFileOrder => f.write_str("the section table is not in file order"),
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "there are no {alg} page hashes (only sha1 and sha256)")
            }
            Self::MalformedTable { len } => write!(
                f,
                "a {len}-byte page hash table is not a whole number of entries"
            ),
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "expected {expected} bytes of image data for the page hashes, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for PageHashError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Page {
    offset: u32,
    len: u32,
}

impl Page {
    fn end(self) -> u64 {
        u64::from(self.offset) + u64::from(self.len)
    }
}

/// Page map of a conformant PE image, built once from [`PeInfo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageLayout {
    file_size: u64,
    pages: Vec<Page>,
    excluded: [FileRange; 2],
    end: u32,
}

impl PageLayout {
    /// Computes the page layout from `info`; fails if non-conformant or headers exceed one page.
    pub fn from_pe(info: &PeInfo) -> Result<Self, PageHashError> {
        if let AuthenticodeStatus::NonConformant(reasons) = HashRanges::from_pe(info).status() {
            return Err(PageHashError::NonConformantImage(reasons.clone()));
        }
        let size_of_headers = info.optional.size_of_headers;
        if u64::from(size_of_headers) > PAGE_SIZE {
            return Err(PageHashError::HeadersLargerThanPage { size_of_headers });
        }
        let security = info
            .data_directories
            .get(DataDirectoryKind::Security.index())
            .ok_or_else(|| {
                PageHashError::NonConformantImage(vec![NonConformance::NoSecurityDirectoryEntry])
            })?;
        let excluded = [
            FileRange {
                offset: info.optional.checksum_offset,
                size: CHECKSUM_SIZE,
            },
            FileRange {
                offset: security.entry_offset,
                size: DIRECTORY_ENTRY_SIZE,
            },
        ];
        let sections: Vec<(u32, u32)> = info
            .sections
            .iter()
            .filter(|s| s.size_of_raw_data != 0)
            .map(|s| (s.pointer_to_raw_data, s.size_of_raw_data))
            .collect();
        if !sections.is_sorted_by_key(|(pointer, _)| *pointer) {
            return Err(PageHashError::SectionsNotInFileOrder);
        }
        if let Some(&(pointer, size)) = sections.last() {
            let end = u64::from(pointer) + u64::from(size);
            if u32::try_from(end).is_err() {
                return Err(PageHashError::OffsetTooLarge { offset: end });
            }
        }
        let mut pages = vec![Page {
            offset: 0,
            len: size_of_headers,
        }];
        let mut end = u64::from(size_of_headers);
        for (pointer, size) in sections {
            end = u64::from(pointer) + u64::from(size);
            let mut offset = u64::from(pointer);
            while offset < end {
                let start =
                    u32::try_from(offset).map_err(|_| PageHashError::OffsetTooLarge { offset })?;
                let len = u32::try_from((end - offset).min(PAGE_SIZE)).unwrap_or(0);
                pages.push(Page { offset: start, len });
                offset += PAGE_SIZE;
            }
        }
        let end = u32::try_from(end).map_err(|_| PageHashError::OffsetTooLarge { offset: end })?;
        Ok(Self {
            file_size: info.file_size,
            pages,
            excluded,
            end,
        })
    }

    /// Length of the file the layout was built for.
    #[must_use]
    pub const fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Number of table entries including the final zero-digest sentinel.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.pages.len().saturating_add(1)
    }
}

impl PageHashes {
    /// Number of whole entries in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.table.len() / OFFSET_SIZE.saturating_add(self.algorithm.digest_len())
    }

    /// Whether the table has no whole entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Digest of the first (header page) entry.
    #[must_use]
    pub fn first_page(&self) -> Option<Digest> {
        let (_, digest) = self.entries().next()?;
        Digest::new(self.algorithm, digest).ok()
    }
}

/// SHA-1 and SHA-256 page hash tables for one image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageHashTables {
    /// SHA-1 page hash table (v1; not collision resistant).
    pub sha1: Option<PageHashes>,
    /// SHA-256 page hash table (v2).
    pub sha256: Option<PageHashes>,
}

impl PageHashTables {
    /// Table for `alg` (only SHA-1 and SHA-256 exist).
    #[must_use]
    pub const fn table(&self, alg: HashAlgorithm) -> Option<&PageHashes> {
        match alg {
            HashAlgorithm::Sha1 => self.sha1.as_ref(),
            HashAlgorithm::Sha256 => self.sha256.as_ref(),
            _ => None,
        }
    }

    /// SHA-1 header-page digest (not collision resistant).
    #[must_use]
    pub fn page_sha1(&self) -> Option<Digest> {
        self.sha1.as_ref()?.first_page()
    }

    /// SHA-256 header-page digest.
    #[must_use]
    pub fn page_sha256(&self) -> Option<Digest> {
        self.sha256.as_ref()?.first_page()
    }
}

fn page_algorithms() -> AlgorithmSet {
    AlgorithmSet::SHA1 | AlgorithmSet::SHA256
}

/// Streams an image through its [`PageLayout`] in one pass to build page hash tables.
#[derive(Debug, Clone)]
pub struct PageHasher {
    layout: PageLayout,
    set: AlgorithmSet,
    next: usize,
    current: Option<MultiHasher>,
    position: u64,
    sha1: Vec<u8>,
    sha256: Vec<u8>,
}

impl PageHasher {
    /// Creates a hasher over `layout` for SHA-1, SHA-256, or both.
    pub fn new(layout: PageLayout, set: AlgorithmSet) -> Result<Self, PageHashError> {
        if let Some(alg) = set.iter().find(|a| !page_algorithms().contains(*a)) {
            return Err(PageHashError::UnsupportedAlgorithm(alg));
        }
        let entries = layout.entry_count();
        let cap = |alg: HashAlgorithm| {
            if set.contains(alg) {
                entries.saturating_mul(OFFSET_SIZE + alg.digest_len())
            } else {
                0
            }
        };
        Ok(Self {
            sha1: Vec::with_capacity(cap(HashAlgorithm::Sha1)),
            sha256: Vec::with_capacity(cap(HashAlgorithm::Sha256)),
            layout,
            set,
            next: 0,
            current: None,
            position: 0,
        })
    }

    /// Feeds the next chunk of the file.
    pub fn update(&mut self, chunk: &[u8]) {
        let start = self.position;
        let end = start.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        while let Some(page) = self.layout.pages.get(self.next).copied() {
            if u64::from(page.offset) >= end {
                break;
            }
            let (from, to) = (u64::from(page.offset).max(start), page.end().min(end));
            if from < to {
                let set = self.set;
                let hasher = self.current.get_or_insert_with(|| MultiHasher::new(set));
                feed_excluding(hasher, chunk, start, from, to, &self.layout.excluded);
            }
            if page.end() > end {
                break;
            }
            self.finish_page(page);
        }
        self.position = end;
    }

    fn finish_page(&mut self, page: Page) {
        let mut hasher = self
            .current
            .take()
            .unwrap_or_else(|| MultiHasher::new(self.set));
        let zeros = [0_u8; 512];
        let mut padding = PAGE_SIZE.saturating_sub(u64::from(page.len));
        while padding > 0 {
            let n = padding.min(512);
            hasher.update(
                zeros
                    .get(..usize::try_from(n).unwrap_or(0))
                    .unwrap_or_default(),
            );
            padding -= n;
        }
        let flat = hasher.finalize();
        for (alg, table) in [
            (HashAlgorithm::Sha1, &mut self.sha1),
            (HashAlgorithm::Sha256, &mut self.sha256),
        ] {
            if let Some(digest) = flat.get(alg) {
                table.extend_from_slice(&page.offset.to_le_bytes());
                table.extend_from_slice(digest.as_bytes());
            }
        }
        self.next = self.next.saturating_add(1);
    }

    /// Finalizes the tables; fails if fed bytes do not equal [`PageLayout::file_size`].
    pub fn finalize(mut self) -> Result<PageHashTables, PageHashError> {
        if self.position != self.layout.file_size || self.next != self.layout.pages.len() {
            return Err(PageHashError::LengthMismatch {
                expected: self.layout.file_size,
                actual: self.position,
            });
        }
        let end = self.layout.end.to_le_bytes();
        let finish = |alg: HashAlgorithm, mut table: Vec<u8>| {
            self.set.contains(alg).then(|| {
                table.extend_from_slice(&end);
                table.resize(table.len().saturating_add(alg.digest_len()), 0);
                PageHashes {
                    algorithm: alg,
                    table,
                }
            })
        };
        Ok(PageHashTables {
            sha1: finish(HashAlgorithm::Sha1, std::mem::take(&mut self.sha1)),
            sha256: finish(HashAlgorithm::Sha256, std::mem::take(&mut self.sha256)),
        })
    }
}

fn feed_excluding(
    hasher: &mut MultiHasher,
    chunk: &[u8],
    start: u64,
    from: u64,
    to: u64,
    excluded: &[FileRange; 2],
) {
    let mut cursor = from;
    for range in excluded {
        let skip_from = range.offset.clamp(cursor, to);
        feed(hasher, chunk, start, cursor, skip_from);
        cursor = cursor.max(range.offset.saturating_add(range.size).min(to));
    }
    feed(hasher, chunk, start, cursor, to);
}

fn feed(hasher: &mut MultiHasher, chunk: &[u8], start: u64, from: u64, to: u64) {
    if from >= to {
        return;
    }
    let (Ok(a), Ok(b)) = (usize::try_from(from - start), usize::try_from(to - start)) else {
        return;
    };
    if let Some(part) = chunk.get(a..b) {
        hasher.update(part);
    }
}

/// Computes SHA-1 and SHA-256 page hash tables for `data`.
pub fn page_hash_tables(data: &[u8], info: &PeInfo) -> Result<PageHashTables, PageHashError> {
    let mut hasher = PageHasher::new(PageLayout::from_pe(info)?, page_algorithms())?;
    hasher.update(data);
    hasher.finalize()
}

/// Computes the page hash table of `data` for one algorithm (SHA-1 or SHA-256).
pub fn page_hash_table(
    data: &[u8],
    info: &PeInfo,
    alg: HashAlgorithm,
) -> Result<PageHashes, PageHashError> {
    let mut hasher = PageHasher::new(PageLayout::from_pe(info)?, alg.into())?;
    hasher.update(data);
    hasher
        .finalize()?
        .table(alg)
        .cloned()
        .ok_or(PageHashError::UnsupportedAlgorithm(alg))
}

/// Result of verifying a signed page hash table against a file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PageHashCheck {
    /// Every entry matches the file.
    Match,
    /// First entry disagreeing with the file.
    Mismatch(PageHashMismatch),
    /// File has no comparable page hash table or signed table is malformed.
    Unavailable(PageHashError),
    /// Carrying signature did not verify cryptographically.
    SignatureNotValid,
}

impl PageHashCheck {
    /// Whether every entry matched.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        matches!(self, Self::Match)
    }
}

/// First entry where a signed page hash table and the file disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageHashMismatch {
    /// Entry index starting from 0.
    pub index: usize,
    /// File offset of the mismatched page.
    pub offset: u32,
    /// Kind of mismatch.
    pub kind: PageMismatchKind,
}

/// How a page hash entry differs from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PageMismatchKind {
    /// Page digest differs from the signed digest.
    Digest {
        /// Signed digest.
        expected: Vec<u8>,
        /// Computed file digest.
        actual: Vec<u8>,
    },
    /// Signed entry offset differs from the file's page offset.
    Offset {
        /// File's page offset.
        actual: u32,
    },
    /// Signed table ends before the file's pages do.
    MissingEntry,
    /// Signed table has extra entries beyond the file's pages.
    ExtraEntry,
}

/// Compares a signed page hash table against `data` and reports the first mismatch.
#[must_use]
pub fn verify_page_hashes(data: &[u8], info: &PeInfo, signed: &PageHashes) -> PageHashCheck {
    let record = OFFSET_SIZE.saturating_add(signed.algorithm.digest_len());
    if !signed.table.len().is_multiple_of(record) {
        return PageHashCheck::Unavailable(PageHashError::MalformedTable {
            len: signed.table.len(),
        });
    }
    let ours = match page_hash_table(data, info, signed.algorithm) {
        Ok(t) => t,
        Err(e) => return PageHashCheck::Unavailable(e),
    };
    let mismatch = |index, offset, kind| {
        PageHashCheck::Mismatch(PageHashMismatch {
            index,
            offset,
            kind,
        })
    };
    let mut theirs = signed.entries();
    for (index, (offset, digest)) in ours.entries().enumerate() {
        let Some((signed_offset, signed_digest)) = theirs.next() else {
            return mismatch(index, offset, PageMismatchKind::MissingEntry);
        };
        if signed_offset != offset {
            return mismatch(
                index,
                signed_offset,
                PageMismatchKind::Offset { actual: offset },
            );
        }
        if signed_digest != digest {
            return mismatch(
                index,
                offset,
                PageMismatchKind::Digest {
                    expected: signed_digest.to_vec(),
                    actual: digest.to_vec(),
                },
            );
        }
    }
    if let Some((offset, _)) = theirs.next() {
        return mismatch(ours.len(), offset, PageMismatchKind::ExtraEntry);
    }
    PageHashCheck::Match
}

/// Verifies `signature`'s embedded page hash table if the signature cryptographically verified.
#[must_use]
pub fn verify_signature_page_hashes(
    data: &[u8],
    info: &PeInfo,
    signature: &SignatureInfo,
) -> Option<PageHashCheck> {
    let table = signature.page_hashes.as_ref()?;
    let verified = signature.signature_valid == SignatureCheck::Valid
        && matches!(
            signature.status,
            SignatureStatus::Valid | SignatureStatus::DigestMismatch
        );
    if !verified {
        return Some(PageHashCheck::SignatureNotValid);
    }
    Some(verify_page_hashes(data, info, table))
}
