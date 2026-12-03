//! Authenticode PE image hashing (#47).

#![forbid(unsafe_code)]

use super::page::{PageHashError, PageHashTables, PageHasher, PageLayout};
use crate::hash::{AlgorithmSet, Digest, FlatHashes, HashAlgorithm, MultiHasher};
use crate::pe::{self, DataDirectoryKind, FileRange, PeInfo, WarningKind};

const CHECKSUM_SIZE: u64 = 4;
const DIRECTORY_ENTRY_SIZE: u64 = 8;
const SECTION_HEADER_SIZE: u64 = 40;
const CERTIFICATE_ALIGNMENT: u64 = 8;

/// Load context an OS policy hash rule applies to (digest is identical for both).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashScenario {
    /// User-mode code (applications, DLLs, script hosts).
    UserMode,
    /// Kernel-mode code (drivers).
    KernelMode,
}

impl HashScenario {
    /// Both scenarios, in the order rules are emitted.
    pub const ALL: [Self; 2] = [Self::UserMode, Self::KernelMode];
}

/// Whether an image's layout conforms to the Authenticode specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticodeStatus {
    /// Layout conforms to the specification; the digest is authoritative.
    Conformant,
    /// Layout departs from the specification; digest is best-effort.
    NonConformant(Vec<NonConformance>),
}

impl AuthenticodeStatus {
    /// Whether the status is [`AuthenticodeStatus::Conformant`].
    #[must_use]
    pub const fn is_conformant(&self) -> bool {
        matches!(self, Self::Conformant)
    }

    /// Reasons the image is not conformant; empty when conformant.
    #[must_use]
    pub fn reasons(&self) -> &[NonConformance] {
        match self {
            Self::Conformant => &[],
            Self::NonConformant(reasons) => reasons,
        }
    }
}

/// One way an image's layout departs from the Authenticode specification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NonConformance {
    /// Optional header has no certificate table directory entry.
    NoSecurityDirectoryEntry,
    /// Fewer section headers were read than `NumberOfSections` declares.
    SectionTableIncomplete {
        /// `NumberOfSections`.
        declared: u16,
        /// Section headers read.
        parsed: u16,
    },
    /// `SizeOfHeaders` ends before the section table does.
    SizeOfHeadersTooSmall {
        /// `SizeOfHeaders`.
        size_of_headers: u32,
        /// File offset where the section table ends.
        headers_end: u64,
    },
    /// `SizeOfHeaders` is larger than the file.
    HeadersOutOfFile {
        /// `SizeOfHeaders`.
        size_of_headers: u32,
    },
    /// A section's raw data has a gap or overlap relative to the prior region.
    SectionNotContiguous {
        /// Index of the section in the section table.
        index: u16,
        /// Where its data should start.
        expected: u64,
        /// Its `PointerToRawData`.
        pointer_to_raw_data: u32,
    },
    /// A section's raw data runs past the end of the file.
    SectionOutOfFile {
        /// Index of the section in the section table.
        index: u16,
    },
    /// Certificate table entry is non-zero but was rejected by the PE parser.
    CertificateTableRejected {
        /// The entry's file offset field.
        offset: u32,
        /// The entry's size field.
        size: u32,
        /// The parser's reason ([`PeInfo::certificate_table_issue`]).
        reason: Option<WarningKind>,
    },
    /// Certificate table starts before the end of section raw data.
    CertificateTableInsideSectionData {
        /// The table's file offset.
        offset: u64,
        /// Where the section data ends.
        sections_end: u64,
    },
    /// Certificate table does not start on an 8-byte boundary.
    CertificateTableMisaligned {
        /// Its file offset.
        offset: u64,
    },
    /// Extra bytes follow the certificate table.
    DataAfterCertificateTable {
        /// File offset where the extra data starts.
        offset: u64,
        /// Its size in bytes.
        size: u64,
    },
}

crate::impl_display!(NonConformance => {
    Self::NoSecurityDirectoryEntry => "the optional header has no certificate table entry";
    Self::SectionTableIncomplete { declared, parsed } => "only {parsed} of {declared} section headers were read";
    Self::SizeOfHeadersTooSmall { size_of_headers, headers_end } => "SizeOfHeaders {size_of_headers:#x} ends before the section table ({headers_end:#x})";
    Self::HeadersOutOfFile { size_of_headers } => "SizeOfHeaders {size_of_headers:#x} is past the end of the file";
    Self::SectionNotContiguous { index, expected, pointer_to_raw_data } => "section {index} starts at {pointer_to_raw_data:#x}, not at {expected:#x}";
    Self::SectionOutOfFile { index } => "section {index} runs past the end of the file";
    Self::CertificateTableRejected { offset, size, .. } => "the certificate table entry ({offset:#x}, {size:#x}) is not a valid table";
    Self::CertificateTableInsideSectionData { offset, sections_end } => "the certificate table at {offset:#x} starts before the section data ends ({sections_end:#x})";
    Self::CertificateTableMisaligned { offset } => "the certificate table at {offset:#x} is not 8-byte aligned";
    Self::DataAfterCertificateTable { offset, size } => "{size} bytes follow the certificate table at {offset:#x}";
});

/// Byte ranges of one image covered by the Authenticode hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashRanges {
    file_size: u64,
    included: Vec<FileRange>,
    padding: u64,
    status: AuthenticodeStatus,
}

impl HashRanges {
    /// Computes which bytes of `info` are hashed and checks layout conformance.
    #[must_use]
    pub fn from_pe(info: &PeInfo) -> Self {
        let file_size = info.file_size;
        let mut reasons = Vec::new();

        let mut excluded = Vec::with_capacity(3);
        excluded.push(FileRange {
            offset: info.optional.checksum_offset,
            size: CHECKSUM_SIZE,
        });
        let security = info
            .data_directories
            .get(DataDirectoryKind::Security.index());
        match security {
            Some(entry) => excluded.push(FileRange {
                offset: entry.entry_offset,
                size: DIRECTORY_ENTRY_SIZE,
            }),
            None => reasons.push(NonConformance::NoSecurityDirectoryEntry),
        }
        match (info.certificate_table, security) {
            (Some(table), _) => {
                excluded.push(table);
                if table.offset % CERTIFICATE_ALIGNMENT != 0 {
                    reasons.push(NonConformance::CertificateTableMisaligned {
                        offset: table.offset,
                    });
                }
                let end = table.offset.saturating_add(table.size);
                if end < file_size {
                    reasons.push(NonConformance::DataAfterCertificateTable {
                        offset: end,
                        size: file_size - end,
                    });
                }
            }
            (None, Some(entry)) if entry.size != 0 => {
                reasons.push(NonConformance::CertificateTableRejected {
                    offset: entry.virtual_address,
                    size: entry.size,
                    reason: info.certificate_table_issue.clone(),
                });
            }
            (None, _) => {}
        }

        let sections_end = check_layout(info, &mut reasons);
        if let (Some(table), Some(end)) = (info.certificate_table, sections_end)
            && table.offset < end
        {
            reasons.push(NonConformance::CertificateTableInsideSectionData {
                offset: table.offset,
                sections_end: end,
            });
        }

        excluded.sort_by_key(|r| r.offset);
        let mut included = Vec::with_capacity(excluded.len() + 1);
        let mut cursor = 0_u64;
        for range in &excluded {
            let start = range.offset.min(file_size);
            if start > cursor {
                included.push(FileRange {
                    offset: cursor,
                    size: start - cursor,
                });
            }
            cursor = cursor.max(range.offset.saturating_add(range.size).min(file_size));
        }
        if cursor < file_size {
            included.push(FileRange {
                offset: cursor,
                size: file_size - cursor,
            });
        }

        let padding = if info.certificate_table.is_some() {
            0
        } else {
            (CERTIFICATE_ALIGNMENT - file_size % CERTIFICATE_ALIGNMENT) % CERTIFICATE_ALIGNMENT
        };

        let status = if reasons.is_empty() {
            AuthenticodeStatus::Conformant
        } else {
            AuthenticodeStatus::NonConformant(reasons)
        };
        Self {
            file_size,
            included,
            padding,
            status,
        }
    }

    /// Length of the file the ranges were built for.
    #[must_use]
    pub const fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Disjoint, non-empty file ranges hashed in file order.
    #[must_use]
    pub fn included(&self) -> &[FileRange] {
        &self.included
    }

    /// Zero padding bytes hashed after the last range (0..=7, 0 when signed).
    #[must_use]
    pub const fn padding(&self) -> u64 {
        self.padding
    }

    /// Whether the layout conforms to the specification.
    #[must_use]
    pub const fn status(&self) -> &AuthenticodeStatus {
        &self.status
    }
}

fn check_layout(info: &PeInfo, reasons: &mut Vec<NonConformance>) -> Option<u64> {
    let file_size = info.file_size;
    let parsed = u16::try_from(info.sections.len()).unwrap_or(u16::MAX);
    if parsed < info.coff.number_of_sections {
        reasons.push(NonConformance::SectionTableIncomplete {
            declared: info.coff.number_of_sections,
            parsed,
        });
    }

    let size_of_headers = info.optional.size_of_headers;
    let table_start = info
        .optional
        .offset
        .saturating_add(u64::from(info.coff.size_of_optional_header));
    let headers_end = info.sections.last().map_or(table_start, |s| {
        s.header_offset.saturating_add(SECTION_HEADER_SIZE)
    });
    if u64::from(size_of_headers) < headers_end {
        reasons.push(NonConformance::SizeOfHeadersTooSmall {
            size_of_headers,
            headers_end,
        });
    } else if u64::from(size_of_headers) > file_size {
        reasons.push(NonConformance::HeadersOutOfFile { size_of_headers });
    }

    let mut with_data: Vec<(u32, u32, u16)> = info
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.size_of_raw_data != 0)
        .map(|(i, s)| {
            (
                s.pointer_to_raw_data,
                s.size_of_raw_data,
                u16::try_from(i).unwrap_or(u16::MAX),
            )
        })
        .collect();
    with_data.sort_by_key(|(pointer, _, _)| *pointer);
    let mut cursor = u64::from(size_of_headers);
    for (pointer, size, index) in with_data {
        if u64::from(pointer) != cursor {
            reasons.push(NonConformance::SectionNotContiguous {
                index,
                expected: cursor,
                pointer_to_raw_data: pointer,
            });
            return None;
        }
        let end = u64::from(pointer) + u64::from(size);
        if end > file_size {
            reasons.push(NonConformance::SectionOutOfFile { index });
            return None;
        }
        cursor = end;
    }
    Some(cursor)
}

/// Why an Authenticode hash could not be computed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticodeError {
    /// Supplied byte length does not match [`HashRanges::file_size`].
    LengthMismatch {
        /// [`HashRanges::file_size`].
        expected: u64,
        /// Bytes supplied.
        actual: u64,
    },
}

crate::impl_display_error!(AuthenticodeError => {
    Self::LengthMismatch { expected, actual } => "expected {expected} bytes of image data for the Authenticode hash, got {actual}";
});

/// Authenticode hashes of one image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeHashes {
    /// One digest per algorithm computed, in [`HashAlgorithm::ALL`] order.
    pub digests: Vec<Digest>,
    /// Bytes fed to each hash, including any zero padding.
    pub hashed_bytes: u64,
    /// Whether the layout conforms to the specification.
    pub status: AuthenticodeStatus,
    /// SHA-1 and SHA-256 page hash tables, or `None` if not computed.
    pub page_hashes: Option<Result<PageHashTables, PageHashError>>,
    /// Code integrity's first-page hashes for an image with multi-page headers.
    pub policy_header: Option<FlatHashes>,
}

impl AuthenticodeHashes {
    /// Digest for `alg`, if computed.
    #[must_use]
    pub fn get(&self, alg: HashAlgorithm) -> Option<&Digest> {
        self.digests.iter().find(|d| d.algorithm() == alg)
    }

    /// SHA-256 digest, if computed.
    #[must_use]
    pub fn sha256(&self) -> Option<&Digest> {
        self.get(HashAlgorithm::Sha256)
    }

    /// SHA-1 digest (not collision resistant), if computed.
    #[must_use]
    pub fn sha1(&self) -> Option<&Digest> {
        self.get(HashAlgorithm::Sha1)
    }

    /// Page hash tables, if computed and present.
    #[must_use]
    pub fn page_tables(&self) -> Option<&PageHashTables> {
        self.page_hashes.as_ref()?.as_ref().ok()
    }

    /// SHA-256 code integrity page hash rule value, if available.
    #[must_use]
    pub fn page_sha256(&self) -> Option<Digest> {
        self.page_tables()
            .and_then(PageHashTables::page_sha256)
            .or_else(|| {
                self.policy_header
                    .as_ref()?
                    .get(HashAlgorithm::Sha256)
                    .cloned()
            })
    }

    /// SHA-1 code integrity page hash rule value (not collision resistant), if available.
    #[must_use]
    pub fn page_sha1(&self) -> Option<Digest> {
        self.page_tables()
            .and_then(PageHashTables::page_sha1)
            .or_else(|| {
                self.policy_header
                    .as_ref()?
                    .get(HashAlgorithm::Sha1)
                    .cloned()
            })
    }
}

/// Streams an image through its [`HashRanges`] in one pass.
///
/// ```
/// use palisade_fileid::authenticode::{HashRanges, RangeHasher};
/// use palisade_fileid::hash::{AlgorithmSet, MultiHasher};
/// # fn demo(data: &[u8]) -> Option<()> {
/// let info = palisade_fileid::pe::parse(data).ok()?;
/// let mut image = RangeHasher::new(HashRanges::from_pe(&info), AlgorithmSet::SHA256);
/// let mut flat = MultiHasher::new(AlgorithmSet::SHA256);
/// for chunk in data.chunks(64 * 1024) {
///     image.update(chunk);
///     flat.update(chunk);
/// }
/// let (image, flat) = (image.finalize().ok()?, flat.finalize());
/// # let _ = (image, flat);
/// # Some(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct RangeHasher {
    ranges: HashRanges,
    hasher: MultiHasher,
    position: u64,
}

impl RangeHasher {
    /// Creates a hasher for the algorithms in `set` over `ranges`.
    #[must_use]
    pub fn new(ranges: HashRanges, set: AlgorithmSet) -> Self {
        Self {
            ranges,
            hasher: MultiHasher::new(set),
            position: 0,
        }
    }

    /// Feeds the next chunk of the file.
    pub fn update(&mut self, chunk: &[u8]) {
        let start = self.position;
        let end = start.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        for range in &self.ranges.included {
            let from = range.offset.max(start);
            let to = range.offset.saturating_add(range.size).min(end);
            if from >= to {
                continue;
            }
            let (Ok(a), Ok(b)) = (usize::try_from(from - start), usize::try_from(to - start))
            else {
                continue;
            };
            if let Some(part) = chunk.get(a..b) {
                self.hasher.update(part);
            }
        }
        self.position = end;
    }

    /// Finalizes the hashes; fails if fed bytes do not equal [`HashRanges::file_size`].
    pub fn finalize(mut self) -> Result<AuthenticodeHashes, AuthenticodeError> {
        if self.position != self.ranges.file_size {
            return Err(AuthenticodeError::LengthMismatch {
                expected: self.ranges.file_size,
                actual: self.position,
            });
        }
        let zeros = [0_u8; 8];
        let padding = usize::try_from(self.ranges.padding).unwrap_or(0);
        self.hasher.update(zeros.get(..padding).unwrap_or_default());
        let hashed_bytes = self.hasher.bytes_hashed();
        Ok(AuthenticodeHashes {
            digests: self.hasher.finalize().digests,
            hashed_bytes,
            status: self.ranges.status,
            page_hashes: None,
            policy_header: None,
        })
    }
}

/// Computes Authenticode digests (SHA-256, SHA-1, plus `extra`) and page hash tables for `data`.
pub fn authenticode_hashes(
    data: &[u8],
    info: &PeInfo,
    extra: AlgorithmSet,
) -> Result<AuthenticodeHashes, AuthenticodeError> {
    let actual = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if actual != info.file_size {
        return Err(AuthenticodeError::LengthMismatch {
            expected: info.file_size,
            actual,
        });
    }
    let set = extra | AlgorithmSet::SHA256 | AlgorithmSet::SHA1;
    let mut hasher = RangeHasher::new(HashRanges::from_pe(info), set);
    let mut pages = PageLayout::from_pe(info)
        .and_then(|layout| PageHasher::new(layout, AlgorithmSet::SHA1 | AlgorithmSet::SHA256));
    hasher.update(data);
    if let Ok(p) = &mut pages {
        p.update(data);
    }
    let mut hashes = hasher.finalize()?;
    hashes.policy_header = super::page::large_header_digests(info, data, pages.as_ref().err());
    hashes.page_hashes = Some(pages.and_then(PageHasher::finalize));
    Ok(hashes)
}

pub(crate) fn image_digests(
    data: &[u8],
    info: &PeInfo,
    set: AlgorithmSet,
) -> Result<AuthenticodeHashes, AuthenticodeError> {
    let actual = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if actual != info.file_size {
        return Err(AuthenticodeError::LengthMismatch {
            expected: info.file_size,
            actual,
        });
    }
    let mut hasher = RangeHasher::new(HashRanges::from_pe(info), set);
    hasher.update(data);
    hasher.finalize()
}

/// Parses PE headers from `data` and returns its Authenticode hashes, or `None` if not a PE.
#[must_use]
pub fn hash_pe(data: &[u8], extra: AlgorithmSet) -> Option<AuthenticodeHashes> {
    let file_len = u64::try_from(data.len()).ok()?;
    let info = pe::parse_headers_only(data, file_len).ok()?;
    authenticode_hashes(data, &info, extra).ok()
}
