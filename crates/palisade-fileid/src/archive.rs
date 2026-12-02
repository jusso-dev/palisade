//! Bounded recursive archive extraction (`deep_crawl`, #72) for folder and
//! share application capture.
//!
//! Supported container formats, detected by magic bytes:
//! - **ZIP** (`PK\x03\x04` / `PK\x05\x06`): stored (method 0) and raw DEFLATE
//!   (method 8) members, checked against CRC-32 and streaming size bounds;
//! - **MSI** (MS-CFB compound files, `D0 CF 11 E0 A1 B1 1A E1`): every stream
//!   in the compound file, including embedded CAB streams and binary payloads,
//!   reusing [`crate::installer::cfb::CompoundFile`];
//! - **CAB** (Cabinet archive, `MSCF`): `NONE` and `MSZIP` folders;
//! - **ISO** (ISO 9660 and Joliet Supplementary Volume Descriptor, `CD001`):
//!   directory tree traversal with extent-cycle protection;
//! - **WIM** (Windows Imaging Format, `MSWIM\0\0\0`): image metadata tree and
//!   uncompressed or XPRESS-compressed file resources.
//!
//! # Safety and bounds
//!
//! Untrusted archives (including zip bombs and recursive archive quines) are
//! bounded by [`CrawlLimits`]:
//! - [`CrawlLimits::max_total_bytes`]: total extracted bytes across the entire
//!   crawl (default [`MAX_TOTAL_EXTRACTED_BYTES`], 2 GiB). Decompression stops
//!   the instant a stream would cross the remaining budget, returning
//!   [`CrawlError::BudgetExceeded`].
//! - [`CrawlLimits::max_entry_bytes`]: cap on any single extracted member.
//! - [`CrawlLimits::max_depth`]: maximum archive nesting depth.
//! - [`CrawlLimits::max_entries`]: maximum extracted entries emitted.
//!
//! Every entry path is sanitised: traversal segments (`..`, `.`), NUL bytes,
//! empty segments and absolute roots are refused.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::installer::cfb::{CompoundFile, Entry as CfbEntry};
use crate::installer::database::decode_stream_name;
use crate::package::zip::crc as crc32;

/// Default total extracted bytes limit across one crawl: 2 GiB.
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default cap on one extracted member in memory: 128 MiB.
pub const MAX_SINGLE_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
/// Default maximum nested archive recursion depth.
pub const DEFAULT_MAX_DEPTH: usize = 8;
/// Default maximum entries produced across one crawl.
pub const DEFAULT_MAX_ENTRIES: usize = 50_000;

const ZIP_LOCAL_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP_FLAG_STRONG: u16 = 0x0040;
const ZIP_FLAG_MASKED: u16 = 0x2000;

const CFB_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const CAB_MAGIC: [u8; 4] = *b"MSCF";
const WIM_MAGIC: [u8; 8] = *b"MSWIM\0\0\0";

/// Supported archive container kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArchiveKind {
    /// ZIP archive (including `.zip`, `.msix`, `.appx`, `.nupkg`, `.jar`).
    Zip,
    /// Compound File Binary / Windows Installer package (`.msi`, `.msm`, `.msp`).
    Msi,
    /// Cabinet archive (`.cab`).
    Cab,
    /// ISO 9660 / Joliet optical disc image (`.iso`).
    Iso,
    /// Windows Imaging Format container (`.wim`, `.esd`).
    Wim,
}

impl ArchiveKind {
    /// Detects the container kind from leading bytes and ISO volume descriptor
    /// signatures. Returns `None` for non-archive content (e.g. plain PE/text).
    #[must_use]
    pub fn detect(data: &[u8]) -> Option<Self> {
        if data.len() >= 8 && data.get(..8) == Some(&CFB_MAGIC) {
            return Some(Self::Msi);
        }
        if data.len() >= 8 && data.get(..8) == Some(&WIM_MAGIC) {
            return Some(Self::Wim);
        }
        if data.len() >= 4 && data.get(..4) == Some(&CAB_MAGIC) {
            return Some(Self::Cab);
        }
        if data.len() >= 4 {
            let sig = u32_le(data, 0);
            if sig == Some(ZIP_LOCAL_SIG) || sig == Some(ZIP_EOCD_SIG) {
                return Some(Self::Zip);
            }
        }
        // ISO 9660 Primary Volume Descriptor at sector 16 (byte 32768):
        // byte 0 = descriptor type (1 = primary), bytes 1..6 = "CD001".
        if data.get(0x8001..0x8006) == Some(b"CD001") {
            return Some(Self::Iso);
        }
        None
    }
}

/// Bounds applied across an entire recursive crawl.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrawlLimits {
    /// Maximum total extracted bytes across all archives and nesting levels.
    pub max_total_bytes: u64,
    /// Maximum extracted size of any single member.
    pub max_entry_bytes: u64,
    /// Maximum recursion depth for nested archives.
    pub max_depth: usize,
    /// Maximum number of extracted entries visited.
    pub max_entries: usize,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: MAX_TOTAL_EXTRACTED_BYTES,
            max_entry_bytes: MAX_SINGLE_ENTRY_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

/// Why an archive crawl stopped or rejected an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrawlError {
    /// Extracting another byte would exceed [`CrawlLimits::max_total_bytes`].
    BudgetExceeded {
        /// The configured byte limit.
        limit: u64,
    },
    /// A single archive entry exceeded [`CrawlLimits::max_entry_bytes`].
    EntryTooLarge {
        /// Virtual path of the oversized entry.
        path: String,
        /// The configured single-entry limit.
        limit: u64,
    },
    /// Nested archives exceeded [`CrawlLimits::max_depth`].
    MaxDepthExceeded {
        /// Virtual path of the overly nested archive.
        path: String,
        /// The configured depth limit.
        max_depth: usize,
    },
    /// More than [`CrawlLimits::max_entries`] entries were encountered.
    TooManyEntries {
        /// The configured entry limit.
        limit: usize,
    },
    /// The archive header, directory or compressed stream is corrupt.
    Malformed {
        /// Container kind, if detected.
        kind: ArchiveKind,
        /// Virtual path of the archive.
        path: String,
        /// Short explanation.
        detail: String,
    },
    /// An unsupported archive feature (encryption or unsupported codec).
    Unsupported {
        /// Container kind.
        kind: ArchiveKind,
        /// Virtual path.
        path: String,
        /// Short explanation.
        detail: String,
    },
}

impl fmt::Display for CrawlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetExceeded { limit } => {
                write!(f, "archive extraction exceeded {limit}-byte total budget")
            }
            Self::EntryTooLarge { path, limit } => {
                write!(f, "archive entry {path:?} exceeds {limit}-byte entry limit")
            }
            Self::MaxDepthExceeded { path, max_depth } => write!(
                f,
                "nested archive {path:?} exceeded maximum depth {max_depth}"
            ),
            Self::TooManyEntries { limit } => {
                write!(f, "archive crawl exceeded {limit} entries")
            }
            Self::Malformed { kind, path, detail } => {
                write!(f, "malformed {kind:?} archive {path:?}: {detail}")
            }
            Self::Unsupported { kind, path, detail } => {
                write!(f, "unsupported {kind:?} feature in {path:?}: {detail}")
            }
        }
    }
}

impl std::error::Error for CrawlError {}

/// Shared extraction budget tracked across all files in a folder/share crawl.
#[derive(Clone, Debug)]
pub struct CrawlBudget {
    limits: CrawlLimits,
    extracted_bytes: u64,
    entries_seen: usize,
}

impl CrawlBudget {
    /// Creates a fresh budget with `limits`.
    #[must_use]
    pub const fn new(limits: CrawlLimits) -> Self {
        Self {
            limits,
            extracted_bytes: 0,
            entries_seen: 0,
        }
    }

    /// Configured limits.
    #[must_use]
    pub const fn limits(&self) -> CrawlLimits {
        self.limits
    }

    /// Total bytes extracted so far across every crawled archive.
    #[must_use]
    pub const fn extracted_bytes(&self) -> u64 {
        self.extracted_bytes
    }

    /// Remaining byte budget before [`CrawlError::BudgetExceeded`].
    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.limits
            .max_total_bytes
            .saturating_sub(self.extracted_bytes)
    }

    /// Total entries visited so far.
    #[must_use]
    pub const fn entries_seen(&self) -> usize {
        self.entries_seen
    }

    fn record_entry(&mut self) -> Result<(), CrawlError> {
        if self.entries_seen >= self.limits.max_entries {
            return Err(CrawlError::TooManyEntries {
                limit: self.limits.max_entries,
            });
        }
        self.entries_seen = self.entries_seen.saturating_add(1);
        Ok(())
    }

    fn consume_bytes(&mut self, n: u64) -> Result<(), CrawlError> {
        let next = self
            .extracted_bytes
            .checked_add(n)
            .filter(|&v| v <= self.limits.max_total_bytes)
            .ok_or(CrawlError::BudgetExceeded {
                limit: self.limits.max_total_bytes,
            })?;
        self.extracted_bytes = next;
        Ok(())
    }

    fn entry_cap(&self, path: &str, declared: Option<u64>) -> Result<u64, CrawlError> {
        if let Some(size) = declared {
            if size > self.limits.max_entry_bytes {
                return Err(CrawlError::EntryTooLarge {
                    path: path.to_owned(),
                    limit: self.limits.max_entry_bytes,
                });
            }
            if size > self.remaining_bytes() {
                return Err(CrawlError::BudgetExceeded {
                    limit: self.limits.max_total_bytes,
                });
            }
        }
        Ok(self.limits.max_entry_bytes.min(self.remaining_bytes()))
    }
}

/// One extracted leaf entry produced by [`crawl_archive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedEntry {
    /// Virtual path joining nested archives with `!`, e.g.
    /// `bundle.zip!installer.msi!Data1.cab!app.exe`.
    pub virtual_path: String,
    /// Raw extracted bytes.
    pub bytes: Vec<u8>,
}

/// Non-fatal note recorded while crawling an archive (for example, a member
/// using an unsupported compression codec inside a CAB or WIM).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrawlWarning {
    /// Virtual path where the warning occurred.
    pub path: String,
    /// Human-readable reason.
    pub reason: String,
}

/// Outcome of crawling one archive with [`crawl_archive`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrawlOutput {
    /// Extracted leaf entries (and any nested archive members).
    pub entries: Vec<ExtractedEntry>,
    /// Non-fatal warnings (e.g. skipped unsupported codec members).
    pub warnings: Vec<CrawlWarning>,
}

/// Recursively extracts all members from `data` (at `container_path`) into
/// `out`, charging every extracted byte to `budget`.
///
/// If `data` is not a recognised archive ([`ArchiveKind::detect`] returns
/// `None`), does nothing and returns `Ok(())`.
///
/// # Errors
///
/// Returns [`CrawlError`] if extraction exceeds the total byte budget, single
/// entry limit, entry count limit, recursion depth limit, or encounters a
/// malformed archive.
pub fn crawl_archive(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
    out: &mut CrawlOutput,
) -> Result<(), CrawlError> {
    let Some(kind) = ArchiveKind::detect(data) else {
        return Ok(());
    };
    crawl_inner(container_path, kind, data, 1, budget, out)
}

fn crawl_inner(
    container_path: &str,
    kind: ArchiveKind,
    data: &[u8],
    depth: usize,
    budget: &mut CrawlBudget,
    out: &mut CrawlOutput,
) -> Result<(), CrawlError> {
    if depth > budget.limits.max_depth {
        return Err(CrawlError::MaxDepthExceeded {
            path: container_path.to_owned(),
            max_depth: budget.limits.max_depth,
        });
    }
    let members = match kind {
        ArchiveKind::Zip => extract_zip(container_path, data, budget, &mut out.warnings)?,
        ArchiveKind::Msi => extract_msi(container_path, data, budget)?,
        ArchiveKind::Cab => extract_cab(container_path, data, budget, &mut out.warnings)?,
        ArchiveKind::Iso => extract_iso(container_path, data, budget)?,
        ArchiveKind::Wim => extract_wim(container_path, data, budget, &mut out.warnings)?,
    };

    for (rel_path, bytes) in members {
        let vpath = format!("{container_path}!{rel_path}");
        if let Some(nested) = ArchiveKind::detect(&bytes) {
            // Recurse into nested container (ZIP/MSI/CAB/ISO/WIM). Also emit
            // MSI packages themselves so installer identities are captured.
            if nested == ArchiveKind::Msi {
                out.entries.push(ExtractedEntry {
                    virtual_path: vpath.clone(),
                    bytes: bytes.clone(),
                });
            }
            crawl_inner(&vpath, nested, &bytes, depth + 1, budget, out)?;
        } else {
            out.entries.push(ExtractedEntry {
                virtual_path: vpath,
                bytes,
            });
        }
    }
    Ok(())
}

/// Sanitises an archive member name, rejecting path traversal, NULs and
/// absolute paths, and normalising separators to `\`.
fn sanitise_member_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let replaced = raw.replace('/', "\\");
    if replaced.starts_with('\\') || replaced.contains(':') {
        return None;
    }
    let trimmed = replaced.trim_end_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts.join("\\"))
}

fn u16_le(data: &[u8], at: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn u32_le(data: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn u64_le(data: &[u8], at: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn malformed(kind: ArchiveKind, path: &str, detail: impl Into<String>) -> CrawlError {
    CrawlError::Malformed {
        kind,
        path: path.to_owned(),
        detail: detail.into(),
    }
}

/// Streaming raw-DEFLATE inflate that enforces both `entry_limit` and `budget`
/// incrementally, stopping immediately on a zip bomb before allocating past the
/// budget.
fn inflate_bounded(
    input: &[u8],
    path: &str,
    kind: ArchiveKind,
    entry_limit: u64,
    budget: &mut CrawlBudget,
) -> Result<Vec<u8>, CrawlError> {
    use miniz_oxide::inflate::stream::{InflateState, inflate};
    use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut scratch = vec![0_u8; 64 * 1024];
    let mut out = Vec::new();
    let mut remaining = input;
    let mut produced = 0_u64;

    loop {
        let res = inflate(&mut state, remaining, &mut scratch, MZFlush::None);
        remaining = remaining.get(res.bytes_consumed..).unwrap_or_default();
        let chunk = scratch.get(..res.bytes_written).unwrap_or_default();
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        produced = produced.saturating_add(chunk_len);
        if produced > entry_limit {
            if budget.extracted_bytes.saturating_add(chunk_len) > budget.limits.max_total_bytes {
                return Err(CrawlError::BudgetExceeded {
                    limit: budget.limits.max_total_bytes,
                });
            }
            return Err(CrawlError::EntryTooLarge {
                path: path.to_owned(),
                limit: budget.limits.max_entry_bytes,
            });
        }
        budget.consume_bytes(chunk_len)?;
        out.extend_from_slice(chunk);

        match res.status {
            Ok(MZStatus::StreamEnd) => return Ok(out),
            Ok(MZStatus::Ok) | Err(MZError::Buf)
                if res.bytes_written > 0 || res.bytes_consumed > 0 => {}
            _ => {
                return Err(malformed(kind, path, "corrupt DEFLATE stream"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ZIP reader (general bounded ZIP, supports stored + DEFLATE)
// ---------------------------------------------------------------------------

fn find_zip_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65_535);
    let mut pos = data.len().checked_sub(22)?;
    loop {
        if u32_le(data, pos) == Some(ZIP_EOCD_SIG) {
            let comment_len = usize::from(u16_le(data, pos + 20)?);
            if pos.checked_add(22)?.checked_add(comment_len) == Some(data.len()) {
                return Some(pos);
            }
        }
        if pos == min_pos {
            return None;
        }
        pos = pos.saturating_sub(1);
    }
}

fn extract_zip(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
    warnings: &mut Vec<CrawlWarning>,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    let eocd = find_zip_eocd(data)
        .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "missing EOCD record"))?;
    let total_entries = usize::from(
        u16_le(data, eocd + 10)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short EOCD"))?,
    );
    let cd_size = usize::try_from(
        u32_le(data, eocd + 12)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short EOCD"))?,
    )
    .map_err(|_| malformed(ArchiveKind::Zip, container_path, "invalid CD size"))?;
    let cd_offset = usize::try_from(
        u32_le(data, eocd + 16)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short EOCD"))?,
    )
    .map_err(|_| malformed(ArchiveKind::Zip, container_path, "invalid CD offset"))?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| {
            malformed(
                ArchiveKind::Zip,
                container_path,
                "central directory outside archive",
            )
        })?;

    let mut out = Vec::new();
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if u32_le(data, cursor) != Some(ZIP_CENTRAL_SIG) {
            return Err(malformed(
                ArchiveKind::Zip,
                container_path,
                "invalid central directory signature",
            ));
        }
        let flags = u16_le(data, cursor + 8)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?;
        let method = u16_le(data, cursor + 10)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?;
        let expected_crc = u32_le(data, cursor + 16)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?;
        let comp_size = u64::from(
            u32_le(data, cursor + 20)
                .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?,
        );
        let uncomp_size = u64::from(
            u32_le(data, cursor + 24)
                .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?,
        );
        let name_len = usize::from(
            u16_le(data, cursor + 28)
                .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?,
        );
        let extra_len = usize::from(
            u16_le(data, cursor + 30)
                .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?,
        );
        let comment_len = usize::from(
            u16_le(data, cursor + 32)
                .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?,
        );
        let local_off = usize::try_from(
            u32_le(data, cursor + 42)
                .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "short CD entry"))?,
        )
        .map_err(|_| malformed(ArchiveKind::Zip, container_path, "invalid local offset"))?;

        let name_start = cursor
            .checked_add(46)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "offset overflow"))?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "offset overflow"))?;
        let name_bytes = data
            .get(name_start..name_end)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "truncated entry name"))?;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| malformed(ArchiveKind::Zip, container_path, "CD entry past end"))?;
        cursor = next_cursor;

        let raw_name = std::str::from_utf8(name_bytes)
            .map_err(|_| malformed(ArchiveKind::Zip, container_path, "non-UTF-8 entry name"))?;
        if raw_name.ends_with('/') || raw_name.ends_with('\\') {
            continue;
        }
        let Some(clean_name) = sanitise_member_path(raw_name) else {
            return Err(malformed(
                ArchiveKind::Zip,
                container_path,
                format!("unsafe entry path {raw_name:?}"),
            ));
        };
        budget.record_entry()?;
        let vpath = format!("{container_path}!{clean_name}");

        if flags & (ZIP_FLAG_ENCRYPTED | ZIP_FLAG_STRONG | ZIP_FLAG_MASKED) != 0 {
            warnings.push(CrawlWarning {
                path: vpath,
                reason: "encrypted ZIP member skipped".to_owned(),
            });
            continue;
        }
        if !matches!(method, 0 | 8) {
            warnings.push(CrawlWarning {
                path: vpath,
                reason: format!("unsupported ZIP compression method {method}"),
            });
            continue;
        }
        if u32_le(data, local_off) != Some(ZIP_LOCAL_SIG) {
            return Err(malformed(
                ArchiveKind::Zip,
                &vpath,
                "invalid local file header signature",
            ));
        }
        let l_name_len = usize::from(
            u16_le(data, local_off + 26)
                .ok_or_else(|| malformed(ArchiveKind::Zip, &vpath, "short local header"))?,
        );
        let l_extra_len = usize::from(
            u16_le(data, local_off + 28)
                .ok_or_else(|| malformed(ArchiveKind::Zip, &vpath, "short local header"))?,
        );
        let data_start = local_off
            .checked_add(30)
            .and_then(|v| v.checked_add(l_name_len))
            .and_then(|v| v.checked_add(l_extra_len))
            .ok_or_else(|| malformed(ArchiveKind::Zip, &vpath, "local header overflow"))?;
        let comp_usize = usize::try_from(comp_size)
            .map_err(|_| malformed(ArchiveKind::Zip, &vpath, "compressed size overflow"))?;
        let data_end = data_start
            .checked_add(comp_usize)
            .filter(|&end| end <= cd_offset)
            .ok_or_else(|| malformed(ArchiveKind::Zip, &vpath, "compressed payload past CD"))?;
        let compressed = data
            .get(data_start..data_end)
            .ok_or_else(|| malformed(ArchiveKind::Zip, &vpath, "truncated payload"))?;

        let cap = budget.entry_cap(&vpath, Some(uncomp_size))?;
        let bytes = if method == 0 {
            if comp_size != uncomp_size {
                return Err(malformed(
                    ArchiveKind::Zip,
                    &vpath,
                    "stored member size mismatch",
                ));
            }
            budget.consume_bytes(uncomp_size)?;
            compressed.to_vec()
        } else {
            let inflated = inflate_bounded(compressed, &vpath, ArchiveKind::Zip, cap, budget)?;
            if u64::try_from(inflated.len()).unwrap_or(u64::MAX) != uncomp_size {
                return Err(malformed(
                    ArchiveKind::Zip,
                    &vpath,
                    "inflated size does not match central directory",
                ));
            }
            inflated
        };
        if crc32(&bytes) != expected_crc {
            return Err(malformed(ArchiveKind::Zip, &vpath, "CRC-32 mismatch"));
        }
        out.push((clean_name, bytes));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// MSI (MS-CFB) reader — extracts embedded streams (CABs, binaries, nested files)
// ---------------------------------------------------------------------------

fn extract_msi(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    let cfb = CompoundFile::parse(data)
        .map_err(|e| malformed(ArchiveKind::Msi, container_path, e.to_string()))?;
    let mut out = Vec::new();
    collect_cfb_streams(&cfb, &cfb.root, "", container_path, budget, &mut out)?;
    Ok(out)
}

fn collect_cfb_streams(
    cfb: &CompoundFile<'_>,
    entry: &CfbEntry,
    prefix: &str,
    container_path: &str,
    budget: &mut CrawlBudget,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), CrawlError> {
    for child in &entry.children {
        let decoded = decode_stream_name(&child.name);
        // Skip MSI internal metadata tables (start with U+4840) and OLE
        // summary/signature streams (start with '\x05').
        if decoded.starts_with('\u{4840}') || decoded.starts_with('\x05') {
            continue;
        }
        let cleaned = decoded
            .chars()
            .filter(|c| !c.is_control() && *c != ':' && *c != '/' && *c != '\\')
            .collect::<String>();
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            continue;
        }
        let rel = if prefix.is_empty() {
            cleaned
        } else {
            format!("{prefix}\\{cleaned}")
        };
        if child.is_storage {
            collect_cfb_streams(cfb, child, &rel, container_path, budget, out)?;
        } else {
            budget.record_entry()?;
            let vpath = format!("{container_path}!{rel}");
            let _ = budget.entry_cap(&vpath, Some(child.size))?;
            budget.consume_bytes(child.size)?;
            let bytes = cfb.stream(child);
            // Keep streams that look like nested archives or executable payloads.
            let is_interesting = ArchiveKind::detect(&bytes).is_some()
                || bytes.get(..2) == Some(b"MZ")
                || rel.to_ascii_lowercase().ends_with(".cab")
                || rel.to_ascii_lowercase().ends_with(".exe")
                || rel.to_ascii_lowercase().ends_with(".dll")
                || rel.to_ascii_lowercase().ends_with(".sys");
            if is_interesting {
                out.push((rel, bytes));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CAB (Cabinet archive) reader — NONE and MSZIP folders
// ---------------------------------------------------------------------------

struct CabFolder {
    data_offset: usize,
    data_blocks: usize,
    compression_type: u16,
}

struct CabFile {
    size: u64,
    folder_offset: u64,
    folder_index: usize,
    name: String,
}

fn extract_cab(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
    warnings: &mut Vec<CrawlWarning>,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    if data.len() < 36 || data.get(..4) != Some(&CAB_MAGIC) {
        return Err(malformed(ArchiveKind::Cab, container_path, "short header"));
    }
    let coff_files = usize::try_from(
        u32_le(data, 16)
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short header"))?,
    )
    .map_err(|_| malformed(ArchiveKind::Cab, container_path, "invalid file offset"))?;
    let c_folders = usize::from(
        u16_le(data, 26)
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short header"))?,
    );
    let c_files = usize::from(
        u16_le(data, 28)
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short header"))?,
    );
    let flags = u16_le(data, 30)
        .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short header"))?;

    let mut cursor = 36_usize;
    let mut cb_cf_folder = 0_usize;
    let mut cb_cf_data = 0_usize;
    if flags & 0x0004 != 0 {
        let cb_cf_header = usize::from(
            u16_le(data, cursor)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short reserve"))?,
        );
        cb_cf_folder = usize::from(
            data.get(cursor + 2)
                .copied()
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short reserve"))?,
        );
        cb_cf_data = usize::from(
            data.get(cursor + 3)
                .copied()
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short reserve"))?,
        );
        cursor = cursor
            .checked_add(4)
            .and_then(|v| v.checked_add(cb_cf_header))
            .ok_or_else(|| {
                malformed(ArchiveKind::Cab, container_path, "header reserve overflow")
            })?;
    }
    // Skip optional previous/next cabinet name strings (multi-cabinet sets).
    for bit in [0x0001_u16, 0x0002_u16] {
        if flags & bit != 0 {
            for _ in 0..2 {
                let nul = data
                    .get(cursor..)
                    .and_then(|s| s.iter().position(|&b| b == 0))
                    .ok_or_else(|| {
                        malformed(
                            ArchiveKind::Cab,
                            container_path,
                            "unterminated cabinet string",
                        )
                    })?;
                cursor = cursor
                    .checked_add(nul)
                    .and_then(|v| v.checked_add(1))
                    .ok_or_else(|| {
                        malformed(ArchiveKind::Cab, container_path, "offset overflow")
                    })?;
            }
        }
    }

    let mut folders = Vec::with_capacity(c_folders.min(1024));
    for _ in 0..c_folders {
        let data_offset =
            usize::try_from(u32_le(data, cursor).ok_or_else(|| {
                malformed(ArchiveKind::Cab, container_path, "short folder entry")
            })?)
            .map_err(|_| malformed(ArchiveKind::Cab, container_path, "invalid folder offset"))?;
        let data_blocks =
            usize::from(u16_le(data, cursor + 4).ok_or_else(|| {
                malformed(ArchiveKind::Cab, container_path, "short folder entry")
            })?);
        let compression_type = u16_le(data, cursor + 6)
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short folder entry"))?;
        cursor = cursor
            .checked_add(8)
            .and_then(|v| v.checked_add(cb_cf_folder))
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "folder offset overflow"))?;
        folders.push(CabFolder {
            data_offset,
            data_blocks,
            compression_type: compression_type & 0x000f,
        });
    }

    let mut files_by_folder: BTreeMap<usize, Vec<CabFile>> = BTreeMap::new();
    let mut fpos = coff_files;
    for _ in 0..c_files {
        let size = u64::from(
            u32_le(data, fpos)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short CFFILE"))?,
        );
        let folder_offset = u64::from(
            u32_le(data, fpos + 4)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short CFFILE"))?,
        );
        let folder_index = usize::from(
            u16_le(data, fpos + 8)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short CFFILE"))?,
        );
        let name_start = fpos
            .checked_add(16)
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "CFFILE overflow"))?;
        let nul = data
            .get(name_start..)
            .and_then(|s| s.iter().position(|&b| b == 0))
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "unterminated file name"))?;
        let raw_name = std::str::from_utf8(
            data.get(name_start..name_start + nul)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short file name"))?,
        )
        .map_err(|_| malformed(ArchiveKind::Cab, container_path, "non-UTF-8 file name"))?;
        fpos = name_start
            .checked_add(nul)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "CFFILE offset overflow"))?;

        let Some(clean_name) = sanitise_member_path(raw_name) else {
            return Err(malformed(
                ArchiveKind::Cab,
                container_path,
                format!("unsafe CAB member path {raw_name:?}"),
            ));
        };
        budget.record_entry()?;
        if folder_index >= folders.len() {
            warnings.push(CrawlWarning {
                path: format!("{container_path}!{clean_name}"),
                reason: "multi-volume CAB folder skipped".to_owned(),
            });
            continue;
        }
        files_by_folder
            .entry(folder_index)
            .or_default()
            .push(CabFile {
                size,
                folder_offset,
                folder_index,
                name: clean_name,
            });
    }

    let mut out = Vec::new();
    for (folder_idx, folder) in folders.iter().enumerate() {
        let Some(folder_files) = files_by_folder.get(&folder_idx) else {
            continue;
        };
        if !matches!(folder.compression_type, 0 | 1) {
            for f in folder_files {
                warnings.push(CrawlWarning {
                    path: format!("{container_path}!{}", f.name),
                    reason: format!(
                        "unsupported CAB compression type {}",
                        folder.compression_type
                    ),
                });
            }
            continue;
        }
        let mut uncompressed = Vec::new();
        let mut dpos = folder.data_offset;
        for _ in 0..folder.data_blocks {
            let cb_data = usize::from(
                u16_le(data, dpos + 4)
                    .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short CFDATA"))?,
            );
            let cb_uncomp = u64::from(
                u16_le(data, dpos + 6)
                    .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short CFDATA"))?,
            );
            let payload_start = dpos
                .checked_add(8)
                .and_then(|v| v.checked_add(cb_cf_data))
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "CFDATA overflow"))?;
            let payload_end = payload_start
                .checked_add(cb_data)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| {
                    malformed(ArchiveKind::Cab, container_path, "CFDATA past end of file")
                })?;
            let payload = data
                .get(payload_start..payload_end)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "truncated CFDATA"))?;
            dpos = payload_end;

            if folder.compression_type == 0 {
                if u64::try_from(payload.len()).unwrap_or(u64::MAX) != cb_uncomp {
                    return Err(malformed(
                        ArchiveKind::Cab,
                        container_path,
                        "uncompressed CFDATA size mismatch",
                    ));
                }
                budget.consume_bytes(cb_uncomp)?;
                uncompressed.extend_from_slice(payload);
            } else {
                // MSZIP: each block starts with "CK" followed by raw DEFLATE.
                if payload.get(..2) != Some(b"CK") {
                    return Err(malformed(
                        ArchiveKind::Cab,
                        container_path,
                        "MSZIP block missing CK signature",
                    ));
                }
                let cap = budget.entry_cap(container_path, Some(cb_uncomp))?;
                let block = inflate_bounded(
                    payload.get(2..).unwrap_or_default(),
                    container_path,
                    ArchiveKind::Cab,
                    cap,
                    budget,
                )?;
                if u64::try_from(block.len()).unwrap_or(u64::MAX) != cb_uncomp {
                    return Err(malformed(
                        ArchiveKind::Cab,
                        container_path,
                        "MSZIP block size mismatch",
                    ));
                }
                uncompressed.extend_from_slice(&block);
            }
        }

        for f in folder_files {
            debug_assert_eq!(f.folder_index, folder_idx);
            let start = usize::try_from(f.folder_offset).map_err(|_| {
                malformed(ArchiveKind::Cab, container_path, "folder offset overflow")
            })?;
            let len = usize::try_from(f.size)
                .map_err(|_| malformed(ArchiveKind::Cab, container_path, "file size overflow"))?;
            let end = start
                .checked_add(len)
                .filter(|&e| e <= uncompressed.len())
                .ok_or_else(|| {
                    malformed(
                        ArchiveKind::Cab,
                        container_path,
                        format!("file {:?} runs past folder end", f.name),
                    )
                })?;
            let slice = uncompressed
                .get(start..end)
                .ok_or_else(|| malformed(ArchiveKind::Cab, container_path, "short folder data"))?;
            out.push((f.name.clone(), slice.to_vec()));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ISO 9660 (+ Joliet) reader
// ---------------------------------------------------------------------------

fn extract_iso(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    let mut sector = 16_usize;
    let mut primary: Option<(usize, u32, u32)> = None;
    let mut joliet: Option<(usize, u32, u32)> = None;

    for _ in 0..64 {
        let off = sector
            .checked_mul(2048)
            .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "sector overflow"))?;
        let desc = data
            .get(off..off.saturating_add(2048))
            .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "truncated descriptors"))?;
        if desc.get(1..6) != Some(b"CD001") {
            return Err(malformed(
                ArchiveKind::Iso,
                container_path,
                "missing CD001 descriptor signature",
            ));
        }
        let kind = desc.first().copied().unwrap_or(0);
        if kind == 255 {
            break;
        }
        if kind == 1 || kind == 2 {
            let block_size = usize::from(
                u16_le(desc, 128)
                    .filter(|&b| b >= 512 && b.is_power_of_two())
                    .ok_or_else(|| {
                        malformed(
                            ArchiveKind::Iso,
                            container_path,
                            "invalid logical block size",
                        )
                    })?,
            );
            let root_lba = u32_le(desc, 156 + 2)
                .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "short root record"))?;
            let root_len = u32_le(desc, 156 + 10)
                .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "short root record"))?;
            if kind == 1 && primary.is_none() {
                primary = Some((block_size, root_lba, root_len));
            } else if kind == 2 {
                let esc = desc.get(88..91);
                if matches!(esc, Some(b"%/@" | b"%/C" | b"%/E")) {
                    joliet = Some((block_size, root_lba, root_len));
                }
            }
        }
        sector = sector.saturating_add(1);
    }

    let (use_joliet, (block_size, root_lba, root_len)) = match (joliet, primary) {
        (Some(j), _) => (true, j),
        (None, Some(p)) => (false, p),
        (None, None) => {
            return Err(malformed(
                ArchiveKind::Iso,
                container_path,
                "no primary volume descriptor",
            ));
        }
    };

    let mut out = Vec::new();
    let mut visited_dirs = BTreeSet::new();
    walk_iso_dir(
        container_path,
        data,
        block_size,
        use_joliet,
        root_lba,
        root_len,
        "",
        0,
        &mut visited_dirs,
        budget,
        &mut out,
    )?;
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal ISO directory recursion state"
)]
fn walk_iso_dir(
    container_path: &str,
    data: &[u8],
    block_size: usize,
    joliet: bool,
    lba: u32,
    len: u32,
    prefix: &str,
    dir_depth: usize,
    visited: &mut BTreeSet<u32>,
    budget: &mut CrawlBudget,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), CrawlError> {
    if dir_depth > 64 {
        return Err(malformed(
            ArchiveKind::Iso,
            container_path,
            "directory depth exceeds 64",
        ));
    }
    if !visited.insert(lba) {
        return Err(malformed(
            ArchiveKind::Iso,
            container_path,
            "directory extent cycle",
        ));
    }
    let dir_off = usize::try_from(lba)
        .ok()
        .and_then(|b| b.checked_mul(block_size))
        .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "LBA overflow"))?;
    let dir_len = usize::try_from(len)
        .map_err(|_| malformed(ArchiveKind::Iso, container_path, "dir length overflow"))?;
    let dir_end = dir_off
        .checked_add(dir_len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "directory past end"))?;

    let mut pos = dir_off;
    while pos < dir_end {
        let rec_len = usize::from(data.get(pos).copied().unwrap_or(0));
        if rec_len == 0 {
            // Advance to next logical block boundary.
            let next_block = ((pos - dir_off) / block_size + 1)
                .checked_mul(block_size)
                .and_then(|o| dir_off.checked_add(o))
                .unwrap_or(dir_end);
            pos = next_block.min(dir_end);
            continue;
        }
        if rec_len < 34 || pos.checked_add(rec_len).is_none_or(|e| e > dir_end) {
            return Err(malformed(
                ArchiveKind::Iso,
                container_path,
                "invalid directory record length",
            ));
        }
        let rec = data
            .get(pos..pos + rec_len)
            .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "short directory record"))?;
        pos += rec_len;

        let extent_lba = u32_le(rec, 2)
            .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "short extent"))?;
        let data_len = u32_le(rec, 10)
            .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "short data length"))?;
        let flags = rec.get(25).copied().unwrap_or(0);
        let id_len = usize::from(rec.get(32).copied().unwrap_or(0));
        let id_bytes = rec
            .get(33..33_usize.saturating_add(id_len))
            .ok_or_else(|| malformed(ArchiveKind::Iso, container_path, "short file identifier"))?;

        // Special dot (`\0`) and dot-dot (`\x01`) entries.
        if id_bytes == [0] || id_bytes == [1] {
            continue;
        }
        let raw_name = if joliet {
            if id_bytes.len() % 2 != 0 {
                return Err(malformed(
                    ArchiveKind::Iso,
                    container_path,
                    "odd-length Joliet filename",
                ));
            }
            let units: Vec<u16> = id_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            String::from_utf16(&units)
                .map_err(|_| malformed(ArchiveKind::Iso, container_path, "invalid UTF-16 name"))?
        } else {
            String::from_utf8_lossy(id_bytes).into_owned()
        };
        let stripped = raw_name
            .split_once(';')
            .map_or(raw_name.as_str(), |(n, _)| n)
            .trim_end_matches('.');
        let Some(clean) = sanitise_member_path(stripped) else {
            continue;
        };
        let rel = if prefix.is_empty() {
            clean
        } else {
            format!("{prefix}\\{clean}")
        };
        let is_dir = flags & 0x02 != 0;
        if is_dir {
            walk_iso_dir(
                container_path,
                data,
                block_size,
                joliet,
                extent_lba,
                data_len,
                &rel,
                dir_depth + 1,
                visited,
                budget,
                out,
            )?;
        } else {
            budget.record_entry()?;
            let vpath = format!("{container_path}!{rel}");
            let size_u64 = u64::from(data_len);
            let _ = budget.entry_cap(&vpath, Some(size_u64))?;
            let f_off = usize::try_from(extent_lba)
                .ok()
                .and_then(|b| b.checked_mul(block_size))
                .ok_or_else(|| malformed(ArchiveKind::Iso, &vpath, "file LBA overflow"))?;
            let f_len = usize::try_from(data_len)
                .map_err(|_| malformed(ArchiveKind::Iso, &vpath, "file size overflow"))?;
            let f_end = f_off
                .checked_add(f_len)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| malformed(ArchiveKind::Iso, &vpath, "file extent past end"))?;
            budget.consume_bytes(size_u64)?;
            let bytes = data
                .get(f_off..f_end)
                .ok_or_else(|| malformed(ArchiveKind::Iso, &vpath, "truncated file extent"))?;
            out.push((rel, bytes.to_vec()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// WIM (Windows Imaging Format) reader — uncompressed + XPRESS plain
// ---------------------------------------------------------------------------

const WIM_FLAG_COMPRESSION: u32 = 0x0000_0002;
const WIM_FLAG_XPRESS: u32 = 0x0002_0000;
const WIM_RESHDR_FLAG_METADATA: u8 = 0x02;
const WIM_RESHDR_FLAG_COMPRESSED: u8 = 0x04;
const WIM_ATTR_DIRECTORY: u32 = 0x0000_0010;

#[derive(Clone, Copy)]
struct WimResource {
    size: u64,
    flags: u8,
    offset: u64,
    original_size: u64,
}

fn parse_wim_reshdr_short(data: &[u8], at: usize) -> Option<WimResource> {
    let raw = u64_le(data, at)?;
    let size = raw & 0x00ff_ffff_ffff_ffff;
    let flags = u8::try_from(raw >> 56).ok()?;
    let offset = u64_le(data, at + 8)?;
    let original_size = u64_le(data, at + 16)?;
    Some(WimResource {
        size,
        flags,
        offset,
        original_size,
    })
}

fn read_wim_resource(
    container_path: &str,
    data: &[u8],
    res: WimResource,
    header_flags: u32,
    chunk_size: u32,
    budget: &mut CrawlBudget,
) -> Result<Option<Vec<u8>>, CrawlError> {
    let start = usize::try_from(res.offset)
        .map_err(|_| malformed(ArchiveKind::Wim, container_path, "resource offset overflow"))?;
    let comp_len = usize::try_from(res.size)
        .map_err(|_| malformed(ArchiveKind::Wim, container_path, "resource size overflow"))?;
    let end = start
        .checked_add(comp_len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "resource past end"))?;
    let raw = data
        .get(start..end)
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "truncated resource"))?;

    let _ = budget.entry_cap(container_path, Some(res.original_size))?;
    if res.flags & WIM_RESHDR_FLAG_COMPRESSED == 0 {
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) != res.original_size {
            return Err(malformed(
                ArchiveKind::Wim,
                container_path,
                "uncompressed resource size mismatch",
            ));
        }
        budget.consume_bytes(res.original_size)?;
        return Ok(Some(raw.to_vec()));
    }
    if header_flags & WIM_FLAG_COMPRESSION == 0 || header_flags & WIM_FLAG_XPRESS == 0 {
        return Ok(None);
    }
    let chunk_size = usize::try_from(chunk_size.max(32_768)).unwrap_or(32_768);
    let out = decompress_wim_xpress(container_path, raw, res.original_size, chunk_size, budget)?;
    Ok(Some(out))
}

/// Decompresses a chunked WIM XPRESS (LZ77 plain) resource with strict budget checks.
fn decompress_wim_xpress(
    container_path: &str,
    raw: &[u8],
    original_size: u64,
    chunk_size: usize,
    budget: &mut CrawlBudget,
) -> Result<Vec<u8>, CrawlError> {
    if original_size == 0 {
        return Ok(Vec::new());
    }
    let total = usize::try_from(original_size)
        .map_err(|_| malformed(ArchiveKind::Wim, container_path, "original size overflow"))?;
    let chunks = total.div_ceil(chunk_size);
    let entry_width: usize = if original_size < (1_u64 << 32) { 4 } else { 8 };
    let table_len = chunks
        .saturating_sub(1)
        .checked_mul(entry_width)
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "chunk table overflow"))?;
    if table_len > raw.len() {
        return Err(malformed(
            ArchiveKind::Wim,
            container_path,
            "truncated chunk table",
        ));
    }
    let mut offsets = Vec::with_capacity(chunks.saturating_add(1));
    offsets.push(0_usize);
    for i in 0..chunks.saturating_sub(1) {
        let at = i * entry_width;
        let val = if entry_width == 4 {
            usize::try_from(
                u32_le(raw, at)
                    .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short table"))?,
            )
            .map_err(|_| malformed(ArchiveKind::Wim, container_path, "chunk offset overflow"))?
        } else {
            usize::try_from(
                u64_le(raw, at)
                    .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short table"))?,
            )
            .map_err(|_| malformed(ArchiveKind::Wim, container_path, "chunk offset overflow"))?
        };
        offsets.push(val);
    }
    let body = raw.get(table_len..).unwrap_or_default();
    offsets.push(body.len());

    let mut out = Vec::with_capacity(total.min(1024 * 1024));
    for idx in 0..chunks {
        let start = offsets.get(idx).copied().unwrap_or(0);
        let end = offsets.get(idx + 1).copied().unwrap_or(0);
        if start > end || end > body.len() {
            return Err(malformed(
                ArchiveKind::Wim,
                container_path,
                "invalid chunk bounds",
            ));
        }
        let expected = if idx + 1 == chunks {
            total.saturating_sub(idx.saturating_mul(chunk_size))
        } else {
            chunk_size
        };
        let expected_u64 = u64::try_from(expected).unwrap_or(u64::MAX);
        budget.consume_bytes(expected_u64)?;
        let chunk = body.get(start..end).unwrap_or_default();
        if chunk.len() == expected {
            // Uncompressed chunk stored verbatim.
            out.extend_from_slice(chunk);
        } else {
            let dec = decode_xpress_plain(chunk, expected)
                .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "bad XPRESS stream"))?;
            out.extend_from_slice(&dec);
        }
    }
    Ok(out)
}

/// Decodes one MS-XCA Plain LZ77 (XPRESS) chunk of `expected` bytes.
fn decode_xpress_plain(input: &[u8], expected: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0_usize;
    let mut flags = 0_u32;
    let mut bits_left = 0_u8;
    let mut nibble_pos: Option<usize> = None;

    while out.len() < expected {
        if bits_left == 0 {
            flags = u32_le(input, pos)?;
            pos = pos.checked_add(4)?;
            bits_left = 32;
        }
        let is_match = (flags & 0x8000_0000) != 0;
        flags <<= 1;
        bits_left -= 1;

        if !is_match {
            let b = *input.get(pos)?;
            pos = pos.checked_add(1)?;
            out.push(b);
            continue;
        }
        let token = u16_le(input, pos)?;
        pos = pos.checked_add(2)?;
        let offset = usize::from(token >> 3).checked_add(1)?;
        let mut length = usize::from(token & 0x07);
        if length == 7 {
            let nib = match nibble_pos.take() {
                Some(np) => usize::from(*input.get(np)? >> 4),
                None => {
                    let b = *input.get(pos)?;
                    nibble_pos = Some(pos);
                    pos = pos.checked_add(1)?;
                    usize::from(b & 0x0f)
                }
            };
            length = nib;
            if length == 15 {
                let extra = usize::from(*input.get(pos)?);
                pos = pos.checked_add(1)?;
                length = if extra == 255 {
                    let v = usize::from(u16_le(input, pos)?);
                    pos = pos.checked_add(2)?;
                    v.checked_sub(7)?
                } else {
                    extra.checked_add(15)?
                };
            }
            length = length.checked_add(7)?;
        }
        length = length.checked_add(3)?;
        if offset > out.len() || out.len().saturating_add(length) > expected {
            return None;
        }
        for _ in 0..length {
            let src = out.len().checked_sub(offset)?;
            let b = *out.get(src)?;
            out.push(b);
        }
    }
    Some(out)
}

fn extract_wim(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
    warnings: &mut Vec<CrawlWarning>,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    if data.len() < 208 || data.get(..8) != Some(&WIM_MAGIC) {
        return Err(malformed(ArchiveKind::Wim, container_path, "short header"));
    }
    let header_size = u32_le(data, 8)
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short header"))?;
    if header_size < 208 {
        return Err(malformed(
            ArchiveKind::Wim,
            container_path,
            "header smaller than 208 bytes",
        ));
    }
    let header_flags = u32_le(data, 16)
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short header"))?;
    let chunk_size = u32_le(data, 20)
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short header"))?;
    let offset_table = parse_wim_reshdr_short(data, 48)
        .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "missing offset table"))?;

    let Some(table_bytes) = read_wim_resource(
        container_path,
        data,
        offset_table,
        header_flags,
        chunk_size,
        budget,
    )?
    else {
        warnings.push(CrawlWarning {
            path: container_path.to_owned(),
            reason: "WIM offset table uses unsupported compression".to_owned(),
        });
        return Ok(Vec::new());
    };
    if table_bytes.len() % 50 != 0 {
        return Err(malformed(
            ArchiveKind::Wim,
            container_path,
            "offset table is not a multiple of 50 bytes",
        ));
    }

    let mut resources_by_sha1: BTreeMap<[u8; 20], WimResource> = BTreeMap::new();
    let mut metadata_resources: Vec<WimResource> = Vec::new();
    for entry in table_bytes.as_chunks::<50>().0 {
        let Some(res) = parse_wim_reshdr_short(entry, 0) else {
            continue;
        };
        let hash_bytes: [u8; 20] = entry
            .get(30..50)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 20]);
        if res.flags & WIM_RESHDR_FLAG_METADATA != 0 {
            metadata_resources.push(res);
        } else {
            resources_by_sha1.insert(hash_bytes, res);
        }
    }

    let mut out = Vec::new();
    for (img_idx, meta_res) in metadata_resources.into_iter().enumerate() {
        let Some(meta) = read_wim_resource(
            container_path,
            data,
            meta_res,
            header_flags,
            chunk_size,
            budget,
        )?
        else {
            warnings.push(CrawlWarning {
                path: container_path.to_owned(),
                reason: format!(
                    "WIM image {} metadata uses unsupported compression",
                    img_idx + 1
                ),
            });
            continue;
        };
        let sec_len = usize::try_from(
            u32_le(&meta, 0)
                .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short metadata"))?,
        )
        .map_err(|_| malformed(ArchiveKind::Wim, container_path, "security block overflow"))?;
        // Security block is padded to an 8-byte boundary (at least 8 bytes).
        let root_off = sec_len.max(8).next_multiple_of(8);
        let img_prefix = if img_idx == 0 {
            String::new()
        } else {
            format!("image_{}", img_idx + 1)
        };
        let mut visited = BTreeSet::new();
        walk_wim_dir(
            container_path,
            data,
            &meta,
            root_off,
            &img_prefix,
            0,
            header_flags,
            chunk_size,
            &resources_by_sha1,
            &mut visited,
            budget,
            warnings,
            &mut out,
        )?;
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal WIM metadata traversal state"
)]
fn walk_wim_dir(
    container_path: &str,
    data: &[u8],
    meta: &[u8],
    start: usize,
    prefix: &str,
    depth: usize,
    header_flags: u32,
    chunk_size: u32,
    resources: &BTreeMap<[u8; 20], WimResource>,
    visited: &mut BTreeSet<usize>,
    budget: &mut CrawlBudget,
    warnings: &mut Vec<CrawlWarning>,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), CrawlError> {
    if depth > 64 {
        return Err(malformed(
            ArchiveKind::Wim,
            container_path,
            "directory depth exceeds 64",
        ));
    }
    if !visited.insert(start) {
        return Err(malformed(
            ArchiveKind::Wim,
            container_path,
            "metadata directory cycle",
        ));
    }
    let mut pos = start;
    while pos.saturating_add(8) <= meta.len() {
        let entry_len = usize::try_from(
            u64_le(meta, pos)
                .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short DIRENTRY"))?,
        )
        .map_err(|_| malformed(ArchiveKind::Wim, container_path, "DIRENTRY length overflow"))?;
        if entry_len == 0 {
            break;
        }
        if entry_len < 102 || pos.checked_add(entry_len).is_none_or(|e| e > meta.len()) {
            return Err(malformed(
                ArchiveKind::Wim,
                container_path,
                "invalid DIRENTRY length",
            ));
        }
        let rec = meta
            .get(pos..pos + entry_len)
            .ok_or_else(|| malformed(ArchiveKind::Wim, container_path, "short DIRENTRY"))?;
        pos += entry_len;

        let attrs = u32_le(rec, 8).unwrap_or(0);
        let subdir_off = usize::try_from(u64_le(rec, 16).unwrap_or(0)).unwrap_or(0);
        let sha1: [u8; 20] = rec
            .get(64..84)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 20]);
        let name_bytes_len = usize::from(u16_le(rec, 100).unwrap_or(0));
        let raw_name = if name_bytes_len == 0 {
            String::new()
        } else {
            let name_slice = rec
                .get(102..102_usize.saturating_add(name_bytes_len))
                .ok_or_else(|| {
                    malformed(ArchiveKind::Wim, container_path, "truncated WIM filename")
                })?;
            if name_slice.len() % 2 != 0 {
                return Err(malformed(
                    ArchiveKind::Wim,
                    container_path,
                    "odd-length UTF-16 WIM filename",
                ));
            }
            let units: Vec<u16> = name_slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            String::from_utf16(&units)
                .map_err(|_| malformed(ArchiveKind::Wim, container_path, "invalid UTF-16 name"))?
        };

        let rel = if raw_name.is_empty() {
            prefix.to_owned()
        } else {
            let Some(clean) = sanitise_member_path(&raw_name) else {
                continue;
            };
            if prefix.is_empty() {
                clean
            } else {
                format!("{prefix}\\{clean}")
            }
        };

        if attrs & WIM_ATTR_DIRECTORY != 0 {
            if subdir_off != 0 {
                walk_wim_dir(
                    container_path,
                    data,
                    meta,
                    subdir_off,
                    &rel,
                    depth + 1,
                    header_flags,
                    chunk_size,
                    resources,
                    visited,
                    budget,
                    warnings,
                    out,
                )?;
            }
        } else if !rel.is_empty() && sha1 != [0; 20] {
            budget.record_entry()?;
            let Some(&res) = resources.get(&sha1) else {
                continue;
            };
            let vpath = format!("{container_path}!{rel}");
            match read_wim_resource(&vpath, data, res, header_flags, chunk_size, budget)? {
                Some(bytes) => out.push((rel, bytes)),
                None => warnings.push(CrawlWarning {
                    path: vpath,
                    reason: "WIM file resource uses unsupported compression".to_owned(),
                }),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid ZIP file from `(name, content, deflate)` tuples.
    fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, content, deflate) in entries {
            let local_off = u32::try_from(out.len()).unwrap();
            let method: u16 = if deflate { 8 } else { 0 };
            let compressed = if deflate {
                miniz_oxide::deflate::compress_to_vec(content, 6)
            } else {
                content.to_vec()
            };
            let c = crc32(content);
            let comp_len = u32::try_from(compressed.len()).unwrap();
            let uncomp_len = u32::try_from(content.len()).unwrap();
            let name_len = u16::try_from(name.len()).unwrap();

            // Local file header
            out.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes()); // mod time/date
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&compressed);

            // Central directory header
            cd.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
            cd.extend_from_slice(&20_u16.to_le_bytes());
            cd.extend_from_slice(&20_u16.to_le_bytes());
            cd.extend_from_slice(&0x0800_u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0_u32.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(cd.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    /// Builds a minimal valid CAB file with one folder (`mszip` or `none`).
    fn make_cab(files: &[(&str, &[u8])], mszip: bool) -> Vec<u8> {
        let mut folder_data = Vec::new();
        let mut offsets = Vec::new();
        for &(_, content) in files {
            offsets.push(u32::try_from(folder_data.len()).unwrap());
            folder_data.extend_from_slice(content);
        }
        let payload = if mszip {
            let mut p = b"CK".to_vec();
            p.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(&folder_data, 6));
            p
        } else {
            folder_data.clone()
        };

        let header_len = 36_usize;
        let folder_len = 8_usize;
        let coff_files = header_len + folder_len;
        let mut cffiles = Vec::new();
        for (&(name, content), off) in files.iter().zip(offsets) {
            cffiles.extend_from_slice(&u32::try_from(content.len()).unwrap().to_le_bytes());
            cffiles.extend_from_slice(&off.to_le_bytes());
            cffiles.extend_from_slice(&0_u16.to_le_bytes()); // iFolder
            cffiles.extend_from_slice(&0_u16.to_le_bytes()); // date
            cffiles.extend_from_slice(&0_u16.to_le_bytes()); // time
            cffiles.extend_from_slice(&0_u16.to_le_bytes()); // attribs
            cffiles.extend_from_slice(name.as_bytes());
            cffiles.push(0);
        }
        let coff_cab_start = coff_files + cffiles.len();
        let cb_cabinet = coff_cab_start + 8 + payload.len();

        let mut out = Vec::with_capacity(cb_cabinet);
        out.extend_from_slice(&CAB_MAGIC);
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(cb_cabinet).unwrap().to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(coff_files).unwrap().to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.push(3); // versionMinor
        out.push(1); // versionMajor
        out.extend_from_slice(&1_u16.to_le_bytes()); // cFolders
        out.extend_from_slice(&u16::try_from(files.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&0_u16.to_le_bytes()); // setID
        out.extend_from_slice(&0_u16.to_le_bytes()); // iCabinet
        // CFFOLDER
        out.extend_from_slice(&u32::try_from(coff_cab_start).unwrap().to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes()); // cCFData
        out.extend_from_slice(&(if mszip { 1_u16 } else { 0_u16 }).to_le_bytes());
        // CFFILEs
        out.extend_from_slice(&cffiles);
        // CFDATA
        out.extend_from_slice(&0_u32.to_le_bytes()); // csum
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u16::try_from(folder_data.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    /// Builds a minimal valid ISO 9660 image with one root file.
    fn make_iso(name: &str, content: &[u8]) -> Vec<u8> {
        let sector_size = 2048_usize;
        let file_sectors = content.len().div_ceil(sector_size).max(1);
        // Sectors: 0..16 system, 16 PVD, 17 terminator, 18 root dir, 19.. file.
        let total_sectors = 19 + file_sectors;
        let mut iso = vec![0_u8; total_sectors * sector_size];

        // Primary Volume Descriptor at sector 16.
        let pvd = &mut iso[16 * sector_size..17 * sector_size];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        pvd[128..130].copy_from_slice(&2048_u16.to_le_bytes());
        // Root directory record at PVD offset 156 (34 bytes).
        pvd[156] = 34;
        pvd[156 + 2..156 + 6].copy_from_slice(&18_u32.to_le_bytes());
        pvd[156 + 10..156 + 14].copy_from_slice(&2048_u32.to_le_bytes());
        pvd[156 + 25] = 0x02;
        pvd[156 + 32] = 1;
        pvd[156 + 33] = 0;

        // Volume Descriptor Set Terminator at sector 17.
        let term = &mut iso[17 * sector_size..18 * sector_size];
        term[0] = 255;
        term[1..6].copy_from_slice(b"CD001");
        term[6] = 1;

        // Root directory at sector 18: `.`, `..`, and our file.
        let dir = &mut iso[18 * sector_size..19 * sector_size];
        let mut off = 0_usize;
        // `.`
        dir[off] = 34;
        dir[off + 2..off + 6].copy_from_slice(&18_u32.to_le_bytes());
        dir[off + 10..off + 14].copy_from_slice(&2048_u32.to_le_bytes());
        dir[off + 25] = 0x02;
        dir[off + 32] = 1;
        dir[off + 33] = 0;
        off += 34;
        // `..`
        dir[off] = 34;
        dir[off + 2..off + 6].copy_from_slice(&18_u32.to_le_bytes());
        dir[off + 10..off + 14].copy_from_slice(&2048_u32.to_le_bytes());
        dir[off + 25] = 0x02;
        dir[off + 32] = 1;
        dir[off + 33] = 1;
        off += 34;
        // File record
        let id = format!("{name};1");
        let rec_len = (33 + id.len() + usize::from(id.len() % 2 == 0)).max(34);
        dir[off] = u8::try_from(rec_len).unwrap();
        dir[off + 2..off + 6].copy_from_slice(&19_u32.to_le_bytes());
        dir[off + 10..off + 14]
            .copy_from_slice(&u32::try_from(content.len()).unwrap().to_le_bytes());
        dir[off + 25] = 0;
        dir[off + 32] = u8::try_from(id.len()).unwrap();
        dir[off + 33..off + 33 + id.len()].copy_from_slice(id.as_bytes());

        // File content at sector 19.
        iso[19 * sector_size..19 * sector_size + content.len()].copy_from_slice(content);
        iso
    }

    /// Builds a minimal uncompressed WIM container holding one file.
    fn make_wim(file_name: &str, content: &[u8]) -> Vec<u8> {
        use sha1::{Digest as _, Sha1};
        let file_sha1: [u8; 20] = Sha1::digest(content).into();

        // Build metadata resource: 8-byte security header + root DIRENTRY + child DIRENTRY + terminators.
        let mut meta = Vec::new();
        meta.extend_from_slice(&8_u32.to_le_bytes()); // dwTotalLength
        meta.extend_from_slice(&0_u32.to_le_bytes()); // dwNumEntries

        let name_utf16: Vec<u8> = file_name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let root_len = 104_usize; // >= 102, 8-byte aligned
        let child_off = 8 + root_len + 8; // after root + 8-byte terminator
        let child_len = (102 + name_utf16.len() + 2).next_multiple_of(8);

        // Root directory entry at offset 8
        let mut root = vec![0_u8; root_len];
        root[0..8].copy_from_slice(&u64::try_from(root_len).unwrap().to_le_bytes());
        root[8..12].copy_from_slice(&WIM_ATTR_DIRECTORY.to_le_bytes());
        root[16..24].copy_from_slice(&u64::try_from(child_off).unwrap().to_le_bytes());
        meta.extend_from_slice(&root);
        meta.extend_from_slice(&0_u64.to_le_bytes()); // end of root level

        // Child file entry at child_off
        let mut child = vec![0_u8; child_len];
        child[0..8].copy_from_slice(&u64::try_from(child_len).unwrap().to_le_bytes());
        child[8..12].copy_from_slice(&0x20_u32.to_le_bytes()); // ARCHIVE
        child[64..84].copy_from_slice(&file_sha1);
        child[100..102].copy_from_slice(&u16::try_from(name_utf16.len()).unwrap().to_le_bytes());
        child[102..102 + name_utf16.len()].copy_from_slice(&name_utf16);
        meta.extend_from_slice(&child);
        meta.extend_from_slice(&0_u64.to_le_bytes()); // end of dir

        let file_off = 208_u64;
        let meta_off = file_off + u64::try_from(content.len()).unwrap();
        let table_off = meta_off + u64::try_from(meta.len()).unwrap();

        let pack_short = |size: u64, flags: u8, off: u64, orig: u64| -> [u8; 24] {
            let mut b = [0_u8; 24];
            let sf = (size & 0x00ff_ffff_ffff_ffff) | (u64::from(flags) << 56);
            b[0..8].copy_from_slice(&sf.to_le_bytes());
            b[8..16].copy_from_slice(&off.to_le_bytes());
            b[16..24].copy_from_slice(&orig.to_le_bytes());
            b
        };

        let mut offset_table = Vec::new();
        // Entry 1: file data
        let mut e1 = [0_u8; 50];
        e1[0..24].copy_from_slice(&pack_short(
            u64::try_from(content.len()).unwrap(),
            0,
            file_off,
            u64::try_from(content.len()).unwrap(),
        ));
        e1[24..26].copy_from_slice(&1_u16.to_le_bytes());
        e1[26..30].copy_from_slice(&1_u32.to_le_bytes());
        e1[30..50].copy_from_slice(&file_sha1);
        offset_table.extend_from_slice(&e1);

        // Entry 2: metadata resource
        let meta_sha1: [u8; 20] = Sha1::digest(&meta).into();
        let mut e2 = [0_u8; 50];
        e2[0..24].copy_from_slice(&pack_short(
            u64::try_from(meta.len()).unwrap(),
            WIM_RESHDR_FLAG_METADATA,
            meta_off,
            u64::try_from(meta.len()).unwrap(),
        ));
        e2[24..26].copy_from_slice(&1_u16.to_le_bytes());
        e2[26..30].copy_from_slice(&1_u32.to_le_bytes());
        e2[30..50].copy_from_slice(&meta_sha1);
        offset_table.extend_from_slice(&e2);

        let mut header = vec![0_u8; 208];
        header[0..8].copy_from_slice(&WIM_MAGIC);
        header[8..12].copy_from_slice(&208_u32.to_le_bytes());
        header[12..16].copy_from_slice(&0x0001_0d00_u32.to_le_bytes());
        header[40..44].copy_from_slice(&1_u32.to_le_bytes()); // dwImageCount
        header[48..72].copy_from_slice(&pack_short(
            u64::try_from(offset_table.len()).unwrap(),
            0,
            table_off,
            u64::try_from(offset_table.len()).unwrap(),
        ));

        let mut out = header;
        out.extend_from_slice(content);
        out.extend_from_slice(&meta);
        out.extend_from_slice(&offset_table);
        out
    }

    #[test]
    fn nested_iso_wim_cab_zip_deep_crawl() {
        let payload = b"MZ\x90\x00fake-lob-binary-payload";
        let inner_zip = make_zip(&[("bin/lob.exe", payload, true)]);
        let cab = make_cab(&[("bundle.zip", &inner_zip)], true);
        let wim = make_wim("payload.cab", &cab);
        let iso = make_iso("INSTALL.WIM", &wim);

        let mut budget = CrawlBudget::new(CrawlLimits::default());
        let mut out = CrawlOutput::default();
        crawl_archive("media.iso", &iso, &mut budget, &mut out).unwrap();

        assert_eq!(out.entries.len(), 1);
        assert_eq!(
            out.entries[0].virtual_path,
            r"media.iso!INSTALL.WIM!payload.cab!bundle.zip!bin\lob.exe"
        );
        assert_eq!(out.entries[0].bytes, payload);
        assert!(budget.extracted_bytes() > 0);
    }

    #[test]
    fn zip_bomb_hits_budget_cap_safely() {
        // 512 KiB of zeroes compresses to < 1 KiB with DEFLATE.
        let zeros = vec![0_u8; 512 * 1024];
        let bomb = make_zip(&[("bomb.bin", &zeros, true)]);
        assert!(bomb.len() < 4096);

        let limits = CrawlLimits {
            max_total_bytes: 64 * 1024,
            max_entry_bytes: 1024 * 1024,
            ..CrawlLimits::default()
        };
        let mut budget = CrawlBudget::new(limits);
        let mut out = CrawlOutput::default();
        let err = crawl_archive("bomb.zip", &bomb, &mut budget, &mut out).unwrap_err();
        assert_eq!(err, CrawlError::BudgetExceeded { limit: 64 * 1024 });
        assert!(out.entries.is_empty());
    }

    #[test]
    fn default_total_budget_is_two_gib() {
        assert_eq!(
            CrawlLimits::default().max_total_bytes,
            2 * 1024 * 1024 * 1024
        );
    }

    #[test]
    fn nested_depth_limit_stops_recursive_archives() {
        let mut data = make_zip(&[("leaf.bin", b"ok", false)]);
        for _ in 0..4 {
            data = make_zip(&[("inner.zip", &data, false)]);
        }
        let limits = CrawlLimits {
            max_depth: 3,
            ..CrawlLimits::default()
        };
        let mut budget = CrawlBudget::new(limits);
        let mut out = CrawlOutput::default();
        let err = crawl_archive("outer.zip", &data, &mut budget, &mut out).unwrap_err();
        assert!(matches!(
            err,
            CrawlError::MaxDepthExceeded { max_depth: 3, .. }
        ));
    }

    #[test]
    fn zip_traversal_path_is_rejected() {
        let bad = make_zip(&[("../evil.exe", b"MZ", false)]);
        let mut budget = CrawlBudget::new(CrawlLimits::default());
        let mut out = CrawlOutput::default();
        assert!(matches!(
            crawl_archive("bad.zip", &bad, &mut budget, &mut out),
            Err(CrawlError::Malformed {
                kind: ArchiveKind::Zip,
                ..
            })
        ));
    }

    #[test]
    fn msi_compound_file_extracts_embedded_cab() {
        // Build a minimal version-3 CFB with one stream named "Data1.cab" containing a CAB.
        let cab = make_cab(&[("app.dll", b"MZ-embedded-dll")], false);
        let sector = 512_usize;
        // Pad CAB to >= 4096 bytes so it lives in regular FAT sectors (not mini stream).
        let mut padded_cab = cab.clone();
        padded_cab.resize(4096, 0);
        // Layout: header (512), sector 0 = FAT, sector 1 = Directory, sectors 2..10 = Data1.cab
        let cab_sectors = padded_cab.len() / sector;
        let total_sectors = 2 + cab_sectors;
        let mut cfb = vec![0_u8; (1 + total_sectors) * sector];
        // Header
        cfb[0..8].copy_from_slice(&CFB_MAGIC);
        cfb[0x18..0x1a].copy_from_slice(&0x003e_u16.to_le_bytes()); // minor version
        cfb[0x1a..0x1c].copy_from_slice(&3_u16.to_le_bytes()); // version 3
        cfb[0x1c..0x1e].copy_from_slice(&0xfffe_u16.to_le_bytes()); // byte order
        cfb[0x1e..0x20].copy_from_slice(&9_u16.to_le_bytes()); // sector shift (512)
        cfb[0x20..0x22].copy_from_slice(&6_u16.to_le_bytes()); // mini shift (64)
        cfb[0x2c..0x30].copy_from_slice(&1_u32.to_le_bytes()); // FAT sector count
        cfb[0x30..0x34].copy_from_slice(&1_u32.to_le_bytes()); // first dir sector
        cfb[0x38..0x3c].copy_from_slice(&4096_u32.to_le_bytes()); // mini cutoff
        cfb[0x3c..0x40].copy_from_slice(&0xffff_fffe_u32.to_le_bytes()); // first mini FAT
        cfb[0x40..0x44].copy_from_slice(&0_u32.to_le_bytes()); // mini FAT count
        cfb[0x44..0x48].copy_from_slice(&0xffff_fffe_u32.to_le_bytes()); // first DIFAT
        cfb[0x48..0x4c].copy_from_slice(&0_u32.to_le_bytes()); // DIFAT count
        // DIFAT[0] = sector 0, rest FREESECT
        cfb[0x4c..0x50].copy_from_slice(&0_u32.to_le_bytes());
        for i in 1..109 {
            cfb[0x4c + i * 4..0x50 + i * 4].copy_from_slice(&0xffff_ffff_u32.to_le_bytes());
        }

        // Sector 0: FAT
        let fat_off = sector;
        for i in 0..(sector / 4) {
            cfb[fat_off + i * 4..fat_off + i * 4 + 4]
                .copy_from_slice(&0xffff_ffff_u32.to_le_bytes());
        }
        // sector 0 = FATSECT, sector 1 = ENDOFCHAIN (dir), sectors 2..2+cab_sectors = stream chain
        cfb[fat_off..fat_off + 4].copy_from_slice(&0xffff_fffd_u32.to_le_bytes());
        cfb[fat_off + 4..fat_off + 8].copy_from_slice(&0xffff_fffe_u32.to_le_bytes());
        for i in 0..cab_sectors {
            let next = if i + 1 == cab_sectors {
                0xffff_fffe_u32
            } else {
                u32::try_from(2 + i + 1).unwrap()
            };
            let idx = 2 + i;
            cfb[fat_off + idx * 4..fat_off + idx * 4 + 4].copy_from_slice(&next.to_le_bytes());
        }

        // Sector 1: Directory (entry 0 = Root Entry, entry 1 = Data1.cab)
        let dir_off = 2 * sector;
        let write_dir_entry =
            |buf: &mut [u8], name: &str, kind: u8, child: u32, start: u32, size: u64| {
                let utf16: Vec<u16> = name.encode_utf16().chain([0]).collect();
                for (i, u) in utf16.iter().enumerate() {
                    buf[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
                buf[0x40..0x42]
                    .copy_from_slice(&u16::try_from(utf16.len() * 2).unwrap().to_le_bytes());
                buf[0x42] = kind;
                buf[0x43] = 1; // black
                buf[0x44..0x48].copy_from_slice(&0xffff_ffff_u32.to_le_bytes());
                buf[0x48..0x4c].copy_from_slice(&0xffff_ffff_u32.to_le_bytes());
                buf[0x4c..0x50].copy_from_slice(&child.to_le_bytes());
                buf[0x74..0x78].copy_from_slice(&start.to_le_bytes());
                buf[0x78..0x80].copy_from_slice(&size.to_le_bytes());
            };
        write_dir_entry(
            &mut cfb[dir_off..dir_off + 128],
            "Root Entry",
            5,
            1,
            0xffff_fffe,
            0,
        );
        write_dir_entry(
            &mut cfb[dir_off + 128..dir_off + 256],
            "Data1.cab",
            2,
            0xffff_ffff,
            2,
            u64::try_from(padded_cab.len()).unwrap(),
        );

        // Sectors 2..: CAB stream
        let data_off = 3 * sector;
        cfb[data_off..data_off + padded_cab.len()].copy_from_slice(&padded_cab);

        let mut budget = CrawlBudget::new(CrawlLimits::default());
        let mut out = CrawlOutput::default();
        crawl_archive("setup.msi", &cfb, &mut budget, &mut out).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].virtual_path, "setup.msi!Data1.cab!app.dll");
        assert_eq!(out.entries[0].bytes, b"MZ-embedded-dll");
    }
}
