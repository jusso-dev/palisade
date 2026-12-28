//! Bounded recursive archive extraction (`deep_crawl`, #72): ZIP, MSI, CAB, ISO, WIM.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::bytes::{u16_le, u32_le, u64_le};

use crate::installer::cfb::{CompoundFile, Entry as CfbEntry};
use crate::installer::database::decode_stream_name;
use crate::package::zip::crc as crc32;

/// Default total extracted bytes limit across one crawl (2 GiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default cap on one extracted member in memory (128 MiB).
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
    /// ZIP archive (`.zip`, `.msix`, `.appx`, `.nupkg`, `.jar`).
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
    /// Detects the container kind from magic bytes or ISO PVD signature.
    #[must_use]
    pub fn detect(data: &[u8]) -> Option<Self> {
        if data.get(..8) == Some(&CFB_MAGIC[..]) {
            Some(Self::Msi)
        } else if data.get(..8) == Some(&WIM_MAGIC[..]) {
            Some(Self::Wim)
        } else if data.get(..4) == Some(&CAB_MAGIC[..]) {
            Some(Self::Cab)
        } else if matches!(u32_le(data, 0), Some(ZIP_LOCAL_SIG | ZIP_EOCD_SIG)) {
            Some(Self::Zip)
        } else if data.get(0x8001..0x8006) == Some(b"CD001") {
            Some(Self::Iso)
        } else {
            None
        }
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
        /// Configured byte limit.
        limit: u64,
    },
    /// A single archive entry exceeded [`CrawlLimits::max_entry_bytes`].
    EntryTooLarge {
        /// Virtual path of the oversized entry.
        path: String,
        /// Configured single-entry limit.
        limit: u64,
    },
    /// Nested archives exceeded [`CrawlLimits::max_depth`].
    MaxDepthExceeded {
        /// Virtual path of the overly nested archive.
        path: String,
        /// Configured depth limit.
        max_depth: usize,
    },
    /// More than [`CrawlLimits::max_entries`] entries were encountered.
    TooManyEntries {
        /// Configured entry limit.
        limit: usize,
    },
    /// Archive header, directory, or compressed stream is corrupt.
    Malformed {
        /// Container kind.
        kind: ArchiveKind,
        /// Virtual path of the archive.
        path: String,
        /// Short explanation.
        detail: String,
    },
    /// Unsupported archive feature (encryption or codec).
    Unsupported {
        /// Container kind.
        kind: ArchiveKind,
        /// Virtual path.
        path: String,
        /// Short explanation.
        detail: String,
    },
}

crate::impl_display_error!(CrawlError => {
    Self::BudgetExceeded { limit } => "archive extraction exceeded {limit}-byte total budget";
    Self::EntryTooLarge { path, limit } => "archive entry {path:?} exceeds {limit}-byte entry limit";
    Self::MaxDepthExceeded { path, max_depth } => "nested archive {path:?} exceeded maximum depth {max_depth}";
    Self::TooManyEntries { limit } => "archive crawl exceeded {limit} entries";
    Self::Malformed { kind, path, detail } => "malformed {kind:?} archive {path:?}: {detail}";
    Self::Unsupported { kind, path, detail } => "unsupported {kind:?} feature in {path:?}: {detail}";
});

/// Shared extraction budget tracked across a crawl.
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
    /// Virtual path joining nested archives with `!`.
    pub virtual_path: String,
    /// Raw extracted bytes.
    pub bytes: Vec<u8>,
}

/// Non-fatal warning recorded while crawling an archive.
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
    /// Extracted leaf entries (and nested MSI packages).
    pub entries: Vec<ExtractedEntry>,
    /// Non-fatal warnings (e.g. skipped unsupported codec members).
    pub warnings: Vec<CrawlWarning>,
}

/// Recursively extracts members from `data` (at `container_path`) into `out`, charging `budget`.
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

fn malformed(kind: ArchiveKind, path: &str, detail: impl Into<String>) -> CrawlError {
    CrawlError::Malformed {
        kind,
        path: path.to_owned(),
        detail: detail.into(),
    }
}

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
    let (mut out, mut remaining, mut produced) = (Vec::new(), input, 0_u64);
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
            _ => return Err(malformed(kind, path, "corrupt DEFLATE stream")),
        }
    }
}

// ---------------------------------------------------------------------------
// ZIP reader (stored + DEFLATE)
// ---------------------------------------------------------------------------

fn find_zip_eocd(data: &[u8]) -> Option<usize> {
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
    let err = |msg: &str| malformed(ArchiveKind::Zip, container_path, msg);
    let eocd = find_zip_eocd(data).ok_or_else(|| err("missing EOCD record"))?;
    let total_entries_u16 = u16_le(data, eocd + 10).ok_or_else(|| err("short EOCD"))?;
    let cd_size_u32 = u32_le(data, eocd + 12).ok_or_else(|| err("short EOCD"))?;
    let cd_offset_u32 = u32_le(data, eocd + 16).ok_or_else(|| err("short EOCD"))?;
    if total_entries_u16 == u16::MAX || cd_size_u32 == u32::MAX || cd_offset_u32 == u32::MAX {
        return Err(CrawlError::Unsupported {
            kind: ArchiveKind::Zip,
            path: container_path.to_owned(),
            detail: "ZIP64 records are not supported".to_owned(),
        });
    }
    let total_entries = usize::from(total_entries_u16);
    let cd_size = usize::try_from(cd_size_u32).map_err(|_| err("invalid CD size"))?;
    let cd_offset = usize::try_from(cd_offset_u32).map_err(|_| err("invalid CD offset"))?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| err("central directory outside archive"))?;

    let mut out = Vec::new();
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if u32_le(data, cursor) != Some(ZIP_CENTRAL_SIG) {
            return Err(err("invalid central directory signature"));
        }
        let u16_cd = |off| u16_le(data, cursor + off).ok_or_else(|| err("short CD entry"));
        let u32_cd = |off| u32_le(data, cursor + off).ok_or_else(|| err("short CD entry"));
        let flags = u16_cd(8)?;
        let method = u16_cd(10)?;
        let expected_crc = u32_cd(16)?;
        let comp_u32 = u32_cd(20)?;
        let uncomp_u32 = u32_cd(24)?;
        let (name_len, extra_len, comment_len) = (
            usize::from(u16_cd(28)?),
            usize::from(u16_cd(30)?),
            usize::from(u16_cd(32)?),
        );
        let local_off_u32 = u32_cd(42)?;
        if comp_u32 == u32::MAX || uncomp_u32 == u32::MAX || local_off_u32 == u32::MAX {
            return Err(CrawlError::Unsupported {
                kind: ArchiveKind::Zip,
                path: container_path.to_owned(),
                detail: "ZIP64 member fields are not supported".to_owned(),
            });
        }
        let comp_size = u64::from(comp_u32);
        let uncomp_size = u64::from(uncomp_u32);
        let local_off = usize::try_from(local_off_u32).map_err(|_| err("invalid local offset"))?;

        let name_start = cursor
            .checked_add(46)
            .ok_or_else(|| err("offset overflow"))?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| err("offset overflow"))?;
        let name_bytes = data
            .get(name_start..name_end)
            .ok_or_else(|| err("truncated entry name"))?;
        cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| err("CD entry past end"))?;

        let raw_name = std::str::from_utf8(name_bytes).map_err(|_| err("non-UTF-8 entry name"))?;
        if (raw_name.ends_with('/') || raw_name.ends_with('\\'))
            && uncomp_size == 0
            && comp_size == 0
        {
            continue;
        }
        let clean_name = sanitise_member_path(raw_name).ok_or_else(|| {
            malformed(
                ArchiveKind::Zip,
                container_path,
                format!("unsafe entry path {raw_name:?}"),
            )
        })?;
        budget.record_entry()?;
        let vpath = format!("{container_path}!{clean_name}");
        let verr = |msg: &str| malformed(ArchiveKind::Zip, &vpath, msg);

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
            return Err(verr("invalid local file header signature"));
        }
        let l_method = u16_le(data, local_off + 8).ok_or_else(|| verr("short local header"))?;
        let l_name_len =
            usize::from(u16_le(data, local_off + 26).ok_or_else(|| verr("short local header"))?);
        let l_extra_len =
            usize::from(u16_le(data, local_off + 28).ok_or_else(|| verr("short local header"))?);
        let l_name_start = local_off
            .checked_add(30)
            .ok_or_else(|| verr("local header overflow"))?;
        let l_name_end = l_name_start
            .checked_add(l_name_len)
            .ok_or_else(|| verr("local header overflow"))?;
        let local_name = data
            .get(l_name_start..l_name_end)
            .ok_or_else(|| verr("truncated local header name"))?;
        if l_method != method || local_name != name_bytes {
            return Err(verr("local header disagrees with central directory"));
        }
        let data_start = l_name_end
            .checked_add(l_extra_len)
            .ok_or_else(|| verr("local header overflow"))?;
        let comp_usize =
            usize::try_from(comp_size).map_err(|_| verr("compressed size overflow"))?;
        let data_end = data_start
            .checked_add(comp_usize)
            .filter(|&end| end <= cd_offset)
            .ok_or_else(|| verr("compressed payload past CD"))?;
        let compressed = data
            .get(data_start..data_end)
            .ok_or_else(|| verr("truncated payload"))?;

        let cap = budget.entry_cap(&vpath, Some(uncomp_size))?;
        let bytes = if method == 0 {
            if comp_size != uncomp_size {
                return Err(verr("stored member size mismatch"));
            }
            budget.consume_bytes(uncomp_size)?;
            compressed.to_vec()
        } else {
            let inflated = inflate_bounded(compressed, &vpath, ArchiveKind::Zip, cap, budget)?;
            if u64::try_from(inflated.len()).unwrap_or(u64::MAX) != uncomp_size {
                return Err(verr("inflated size does not match central directory"));
            }
            inflated
        };
        if crc32(&bytes) != expected_crc {
            return Err(verr("CRC-32 mismatch"));
        }
        out.push((clean_name, bytes));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// MSI (MS-CFB) reader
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
        if decoded.starts_with('\u{4840}') || decoded.starts_with('\x05') {
            continue;
        }
        let cleaned: String = decoded
            .chars()
            .filter(|c| !c.is_control() && !matches!(*c, ':' | '/' | '\\'))
            .collect();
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
            continue;
        }
        budget.record_entry()?;
        let _ = budget.entry_cap(&format!("{container_path}!{rel}"), Some(child.size))?;
        budget.consume_bytes(child.size)?;
        let bytes = cfb.stream(child);
        let lower = rel.to_ascii_lowercase();
        let interesting = ArchiveKind::detect(&bytes).is_some()
            || bytes.get(..2) == Some(b"MZ")
            || [".cab", ".exe", ".dll", ".sys"]
                .iter()
                .any(|ext| lower.ends_with(ext));
        if interesting {
            out.push((rel, bytes));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CAB reader (NONE + MSZIP)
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
    let err = |msg: &str| malformed(ArchiveKind::Cab, container_path, msg);
    if data.len() < 36 || data.get(..4) != Some(&CAB_MAGIC[..]) {
        return Err(err("short header"));
    }
    let coff_files = usize::try_from(u32_le(data, 16).ok_or_else(|| err("short header"))?)
        .map_err(|_| err("invalid file offset"))?;
    let c_folders = usize::from(u16_le(data, 26).ok_or_else(|| err("short header"))?);
    let c_files = usize::from(u16_le(data, 28).ok_or_else(|| err("short header"))?);
    let flags = u16_le(data, 30).ok_or_else(|| err("short header"))?;

    let (mut cursor, mut cb_cf_folder, mut cb_cf_data) = (36_usize, 0_usize, 0_usize);
    if flags & 0x0004 != 0 {
        let cb_cf_header = usize::from(u16_le(data, cursor).ok_or_else(|| err("short reserve"))?);
        cb_cf_folder = usize::from(
            data.get(cursor + 2)
                .copied()
                .ok_or_else(|| err("short reserve"))?,
        );
        cb_cf_data = usize::from(
            data.get(cursor + 3)
                .copied()
                .ok_or_else(|| err("short reserve"))?,
        );
        cursor = cursor
            .checked_add(4)
            .and_then(|v| v.checked_add(cb_cf_header))
            .ok_or_else(|| err("header reserve overflow"))?;
    }
    for bit in [0x0001_u16, 0x0002_u16] {
        if flags & bit != 0 {
            for _ in 0..2 {
                let nul = data
                    .get(cursor..)
                    .and_then(|s| s.iter().position(|&b| b == 0))
                    .ok_or_else(|| err("unterminated cabinet string"))?;
                cursor = cursor
                    .checked_add(nul)
                    .and_then(|v| v.checked_add(1))
                    .ok_or_else(|| err("offset overflow"))?;
            }
        }
    }

    let mut folders = Vec::with_capacity(c_folders.min(1024));
    for _ in 0..c_folders {
        let data_offset =
            usize::try_from(u32_le(data, cursor).ok_or_else(|| err("short folder entry"))?)
                .map_err(|_| err("invalid folder offset"))?;
        let data_blocks =
            usize::from(u16_le(data, cursor + 4).ok_or_else(|| err("short folder entry"))?);
        let compression_type =
            u16_le(data, cursor + 6).ok_or_else(|| err("short folder entry"))? & 0x000f;
        cursor = cursor
            .checked_add(8)
            .and_then(|v| v.checked_add(cb_cf_folder))
            .ok_or_else(|| err("folder offset overflow"))?;
        folders.push(CabFolder {
            data_offset,
            data_blocks,
            compression_type,
        });
    }

    let mut files_by_folder: BTreeMap<usize, Vec<CabFile>> = BTreeMap::new();
    let mut fpos = coff_files;
    for _ in 0..c_files {
        let size = u64::from(u32_le(data, fpos).ok_or_else(|| err("short CFFILE"))?);
        let folder_offset = u64::from(u32_le(data, fpos + 4).ok_or_else(|| err("short CFFILE"))?);
        let folder_index = usize::from(u16_le(data, fpos + 8).ok_or_else(|| err("short CFFILE"))?);
        let name_start = fpos.checked_add(16).ok_or_else(|| err("CFFILE overflow"))?;
        let nul = data
            .get(name_start..)
            .and_then(|s| s.iter().position(|&b| b == 0))
            .ok_or_else(|| err("unterminated file name"))?;
        let raw_name = std::str::from_utf8(
            data.get(name_start..name_start + nul)
                .ok_or_else(|| err("short file name"))?,
        )
        .map_err(|_| err("non-UTF-8 file name"))?;
        fpos = name_start
            .checked_add(nul)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| err("CFFILE offset overflow"))?;

        let clean_name = sanitise_member_path(raw_name).ok_or_else(|| {
            malformed(
                ArchiveKind::Cab,
                container_path,
                format!("unsafe CAB member path {raw_name:?}"),
            )
        })?;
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
            let cb_data = usize::from(u16_le(data, dpos + 4).ok_or_else(|| err("short CFDATA"))?);
            let cb_uncomp = u64::from(u16_le(data, dpos + 6).ok_or_else(|| err("short CFDATA"))?);
            let payload_start = dpos
                .checked_add(8)
                .and_then(|v| v.checked_add(cb_cf_data))
                .ok_or_else(|| err("CFDATA overflow"))?;
            let payload_end = payload_start
                .checked_add(cb_data)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| err("CFDATA past end of file"))?;
            let payload = data
                .get(payload_start..payload_end)
                .ok_or_else(|| err("truncated CFDATA"))?;
            dpos = payload_end;

            if folder.compression_type == 0 {
                if u64::try_from(payload.len()).unwrap_or(u64::MAX) != cb_uncomp {
                    return Err(err("uncompressed CFDATA size mismatch"));
                }
                budget.consume_bytes(cb_uncomp)?;
                uncompressed.extend_from_slice(payload);
            } else {
                if payload.get(..2) != Some(b"CK") {
                    return Err(err("MSZIP block missing CK signature"));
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
                    return Err(err("MSZIP block size mismatch"));
                }
                uncompressed.extend_from_slice(&block);
            }
        }
        let folder_bytes = u64::try_from(uncompressed.len()).unwrap_or(u64::MAX);
        let mut emitted_from_folder = 0_u64;
        for f in folder_files {
            debug_assert_eq!(f.folder_index, folder_idx);
            if f.size > budget.limits().max_entry_bytes {
                return Err(CrawlError::EntryTooLarge {
                    path: format!("{container_path}!{}", f.name),
                    limit: budget.limits().max_entry_bytes,
                });
            }
            let start =
                usize::try_from(f.folder_offset).map_err(|_| err("folder offset overflow"))?;
            let len = usize::try_from(f.size).map_err(|_| err("file size overflow"))?;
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
            let next_emitted = emitted_from_folder.saturating_add(f.size);
            let extra = next_emitted.saturating_sub(folder_bytes.max(emitted_from_folder));
            if extra > 0 {
                budget.consume_bytes(extra)?;
            }
            emitted_from_folder = next_emitted;
            let slice = uncompressed
                .get(start..end)
                .ok_or_else(|| err("short folder data"))?;
            out.push((f.name.clone(), slice.to_vec()));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ISO 9660 (+ Joliet) reader
// ---------------------------------------------------------------------------

struct IsoWalker<'a> {
    container_path: &'a str,
    data: &'a [u8],
    block_size: usize,
    joliet: bool,
    visited: BTreeSet<u32>,
    out: Vec<(String, Vec<u8>)>,
}

fn extract_iso(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    let err = |msg: &str| malformed(ArchiveKind::Iso, container_path, msg);
    let (mut primary, mut joliet) = (None, None);
    for sector in 16_usize..80 {
        let off = sector
            .checked_mul(2048)
            .ok_or_else(|| err("sector overflow"))?;
        let desc = data
            .get(off..off.saturating_add(2048))
            .ok_or_else(|| err("truncated descriptors"))?;
        if desc.get(1..6) != Some(b"CD001") {
            return Err(err("missing CD001 descriptor signature"));
        }
        let kind = desc.first().copied().unwrap_or(0);
        if kind == 255 {
            break;
        }
        if kind == 1 || kind == 2 {
            let block_size = usize::from(
                u16_le(desc, 128)
                    .filter(|&b| b >= 512 && b.is_power_of_two())
                    .ok_or_else(|| err("invalid logical block size"))?,
            );
            let root_lba = u32_le(desc, 158).ok_or_else(|| err("short root record"))?;
            let root_len = u32_le(desc, 166).ok_or_else(|| err("short root record"))?;
            if kind == 1 && primary.is_none() {
                primary = Some((block_size, root_lba, root_len));
            } else if kind == 2 && matches!(desc.get(88..91), Some(b"%/@" | b"%/C" | b"%/E")) {
                joliet = Some((block_size, root_lba, root_len));
            }
        }
    }
    let (use_joliet, (block_size, root_lba, root_len)) = match (joliet, primary) {
        (Some(j), _) => (true, j),
        (None, Some(p)) => (false, p),
        (None, None) => return Err(err("no primary volume descriptor")),
    };
    let mut walker = IsoWalker {
        container_path,
        data,
        block_size,
        joliet: use_joliet,
        visited: BTreeSet::new(),
        out: Vec::new(),
    };
    walker.walk_dir(root_lba, root_len, "", 0, budget)?;
    Ok(walker.out)
}

impl IsoWalker<'_> {
    fn walk_dir(
        &mut self,
        lba: u32,
        len: u32,
        prefix: &str,
        dir_depth: usize,
        budget: &mut CrawlBudget,
    ) -> Result<(), CrawlError> {
        let err = |msg: &str| malformed(ArchiveKind::Iso, self.container_path, msg);
        if dir_depth > 64 {
            return Err(err("directory depth exceeds 64"));
        }
        if !self.visited.insert(lba) {
            return Err(err("directory extent cycle"));
        }
        let dir_off = usize::try_from(lba)
            .ok()
            .and_then(|b| b.checked_mul(self.block_size))
            .ok_or_else(|| err("LBA overflow"))?;
        let dir_len = usize::try_from(len).map_err(|_| err("dir length overflow"))?;
        let dir_end = dir_off
            .checked_add(dir_len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| err("directory past end"))?;

        let mut pos = dir_off;
        while pos < dir_end {
            let rec_len = usize::from(self.data.get(pos).copied().unwrap_or(0));
            if rec_len == 0 {
                let next_block = ((pos - dir_off) / self.block_size + 1)
                    .checked_mul(self.block_size)
                    .and_then(|o| dir_off.checked_add(o))
                    .unwrap_or(dir_end);
                pos = next_block.min(dir_end);
                continue;
            }
            if rec_len < 34 || pos.checked_add(rec_len).is_none_or(|e| e > dir_end) {
                return Err(err("invalid directory record length"));
            }
            let rec = self
                .data
                .get(pos..pos + rec_len)
                .ok_or_else(|| err("short directory record"))?;
            pos += rec_len;

            let extent_lba = u32_le(rec, 2).ok_or_else(|| err("short extent"))?;
            let data_len = u32_le(rec, 10).ok_or_else(|| err("short data length"))?;
            let flags = rec.get(25).copied().unwrap_or(0);
            let id_len = usize::from(rec.get(32).copied().unwrap_or(0));
            let id_bytes = rec
                .get(33..33_usize.saturating_add(id_len))
                .ok_or_else(|| err("short file identifier"))?;
            if id_bytes == [0] || id_bytes == [1] {
                continue;
            }
            let raw_name = if self.joliet {
                if id_bytes.len() % 2 != 0 {
                    return Err(err("odd-length Joliet filename"));
                }
                let units: Vec<u16> = id_bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_be_bytes(c))
                    .collect();
                String::from_utf16(&units).map_err(|_| err("invalid UTF-16 name"))?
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
            if flags & 0x02 != 0 {
                self.walk_dir(extent_lba, data_len, &rel, dir_depth + 1, budget)?;
            } else {
                budget.record_entry()?;
                let vpath = format!("{}!{rel}", self.container_path);
                let verr = |msg: &str| malformed(ArchiveKind::Iso, &vpath, msg);
                let size_u64 = u64::from(data_len);
                let _ = budget.entry_cap(&vpath, Some(size_u64))?;
                let f_off = usize::try_from(extent_lba)
                    .ok()
                    .and_then(|b| b.checked_mul(self.block_size))
                    .ok_or_else(|| verr("file LBA overflow"))?;
                let f_len = usize::try_from(data_len).map_err(|_| verr("file size overflow"))?;
                let f_end = f_off
                    .checked_add(f_len)
                    .filter(|&e| e <= self.data.len())
                    .ok_or_else(|| verr("file extent past end"))?;
                budget.consume_bytes(size_u64)?;
                let bytes = self
                    .data
                    .get(f_off..f_end)
                    .ok_or_else(|| verr("truncated file extent"))?;
                self.out.push((rel, bytes.to_vec()));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// WIM reader (uncompressed + XPRESS plain)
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
    Some(WimResource {
        size: raw & 0x00ff_ffff_ffff_ffff,
        flags: u8::try_from(raw >> 56).ok()?,
        offset: u64_le(data, at + 8)?,
        original_size: u64_le(data, at + 16)?,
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
    let err = |msg: &str| malformed(ArchiveKind::Wim, container_path, msg);
    let start = usize::try_from(res.offset).map_err(|_| err("resource offset overflow"))?;
    let comp_len = usize::try_from(res.size).map_err(|_| err("resource size overflow"))?;
    let end = start
        .checked_add(comp_len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| err("resource past end"))?;
    let raw = data
        .get(start..end)
        .ok_or_else(|| err("truncated resource"))?;

    let _ = budget.entry_cap(container_path, Some(res.original_size))?;
    if res.flags & WIM_RESHDR_FLAG_COMPRESSED == 0 {
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) != res.original_size {
            return Err(err("uncompressed resource size mismatch"));
        }
        budget.consume_bytes(res.original_size)?;
        return Ok(Some(raw.to_vec()));
    }
    if header_flags & WIM_FLAG_COMPRESSION == 0 || header_flags & WIM_FLAG_XPRESS == 0 {
        return Ok(None);
    }
    const MAX_WIM_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
    if chunk_size > MAX_WIM_CHUNK_SIZE {
        return Err(err("WIM chunk size exceeds maximum"));
    }
    let chunk_size = usize::try_from(chunk_size.max(32_768)).unwrap_or(32_768);
    Ok(Some(decompress_wim_xpress(
        container_path,
        raw,
        res.original_size,
        chunk_size,
        budget,
    )?))
}

fn decompress_wim_xpress(
    container_path: &str,
    raw: &[u8],
    original_size: u64,
    chunk_size: usize,
    budget: &mut CrawlBudget,
) -> Result<Vec<u8>, CrawlError> {
    let err = |msg: &str| malformed(ArchiveKind::Wim, container_path, msg);
    if original_size == 0 {
        return Ok(Vec::new());
    }
    let total = usize::try_from(original_size).map_err(|_| err("original size overflow"))?;
    let chunks = total.div_ceil(chunk_size);
    let entry_width: usize = if original_size < (1_u64 << 32) { 4 } else { 8 };
    let table_len = chunks
        .saturating_sub(1)
        .checked_mul(entry_width)
        .ok_or_else(|| err("chunk table overflow"))?;
    if table_len > raw.len() {
        return Err(err("truncated chunk table"));
    }
    let mut offsets = Vec::with_capacity(chunks.saturating_add(1));
    offsets.push(0_usize);
    for i in 0..chunks.saturating_sub(1) {
        let at = i * entry_width;
        let raw_val = if entry_width == 4 {
            u32_le(raw, at).map(u64::from)
        } else {
            u64_le(raw, at)
        }
        .ok_or_else(|| err("short table"))?;
        offsets.push(usize::try_from(raw_val).map_err(|_| err("chunk offset overflow"))?);
    }
    let body = raw.get(table_len..).unwrap_or_default();
    offsets.push(body.len());

    let mut out = Vec::with_capacity(total.min(1024 * 1024));
    for idx in 0..chunks {
        let (start, end) = (
            offsets.get(idx).copied().unwrap_or(0),
            offsets.get(idx + 1).copied().unwrap_or(0),
        );
        if start > end || end > body.len() {
            return Err(err("invalid chunk bounds"));
        }
        let expected = if idx + 1 == chunks {
            total.saturating_sub(idx.saturating_mul(chunk_size))
        } else {
            chunk_size
        };
        budget.consume_bytes(u64::try_from(expected).unwrap_or(u64::MAX))?;
        let chunk = body.get(start..end).unwrap_or_default();
        if chunk.len() == expected {
            out.extend_from_slice(chunk);
        } else {
            out.extend_from_slice(
                &decode_xpress_plain(chunk, expected).ok_or_else(|| err("bad XPRESS stream"))?,
            );
        }
    }
    Ok(out)
}

fn decode_xpress_plain(input: &[u8], expected: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    decode_xpress_into(&mut out, input, expected)?;
    Some(out)
}

/// Decodes into the empty `out`, which on failure keeps what was decoded.
fn decode_xpress_into(out: &mut Vec<u8>, input: &[u8], expected: usize) -> Option<()> {
    // `expected` is the archive's claim: grow past this only as data arrives.
    out.reserve(expected.min(64 * 1024));
    let (mut pos, mut flags, mut bits_left, mut nibble_pos) = (0_usize, 0_u32, 0_u8, None::<usize>);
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
            out.push(*input.get(pos)?);
            pos = pos.checked_add(1)?;
            continue;
        }
        let token = u16_le(input, pos)?;
        pos = pos.checked_add(2)?;
        let offset = usize::from(token >> 3).checked_add(1)?;
        let mut length = usize::from(token & 0x07);
        if length == 7 {
            length = match nibble_pos.take() {
                Some(np) => usize::from(*input.get(np)? >> 4),
                None => {
                    let b = *input.get(pos)?;
                    nibble_pos = Some(pos);
                    pos = pos.checked_add(1)?;
                    usize::from(b & 0x0f)
                }
            };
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
            out.push(*out.get(src)?);
        }
    }
    Some(())
}

struct WimWalker<'a> {
    container_path: &'a str,
    data: &'a [u8],
    header_flags: u32,
    chunk_size: u32,
    resources: &'a BTreeMap<[u8; 20], WimResource>,
    warnings: &'a mut Vec<CrawlWarning>,
    out: &'a mut Vec<(String, Vec<u8>)>,
}

fn extract_wim(
    container_path: &str,
    data: &[u8],
    budget: &mut CrawlBudget,
    warnings: &mut Vec<CrawlWarning>,
) -> Result<Vec<(String, Vec<u8>)>, CrawlError> {
    let err = |msg: &str| malformed(ArchiveKind::Wim, container_path, msg);
    if data.len() < 208 || data.get(..8) != Some(&WIM_MAGIC[..]) {
        return Err(err("short header"));
    }
    if u32_le(data, 8).ok_or_else(|| err("short header"))? < 208 {
        return Err(err("header smaller than 208 bytes"));
    }
    let header_flags = u32_le(data, 16).ok_or_else(|| err("short header"))?;
    let chunk_size = u32_le(data, 20).ok_or_else(|| err("short header"))?;
    let offset_table =
        parse_wim_reshdr_short(data, 48).ok_or_else(|| err("missing offset table"))?;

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
        return Err(err("offset table is not a multiple of 50 bytes"));
    }

    let (mut resources_by_sha1, mut metadata_resources) = (BTreeMap::new(), Vec::new());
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
    let mut walker = WimWalker {
        container_path,
        data,
        header_flags,
        chunk_size,
        resources: &resources_by_sha1,
        warnings,
        out: &mut out,
    };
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
            walker.warnings.push(CrawlWarning {
                path: container_path.to_owned(),
                reason: format!(
                    "WIM image {} metadata uses unsupported compression",
                    img_idx + 1
                ),
            });
            continue;
        };
        let sec_len = usize::try_from(u32_le(&meta, 0).ok_or_else(|| err("short metadata"))?)
            .map_err(|_| err("security block overflow"))?;
        let root_off = sec_len
            .max(8)
            .checked_next_multiple_of(8)
            .ok_or_else(|| err("security block overflow"))?;
        let img_prefix = if img_idx == 0 {
            String::new()
        } else {
            format!("image_{}", img_idx + 1)
        };
        walker.walk_dir(
            &meta,
            root_off,
            &img_prefix,
            0,
            &mut BTreeSet::new(),
            budget,
        )?;
    }
    Ok(out)
}

impl WimWalker<'_> {
    fn walk_dir(
        &mut self,
        meta: &[u8],
        start: usize,
        prefix: &str,
        depth: usize,
        visited: &mut BTreeSet<usize>,
        budget: &mut CrawlBudget,
    ) -> Result<(), CrawlError> {
        let err = |msg: &str| malformed(ArchiveKind::Wim, self.container_path, msg);
        if depth > 64 {
            return Err(err("directory depth exceeds 64"));
        }
        if !visited.insert(start) {
            return Err(err("metadata directory cycle"));
        }
        let mut pos = start;
        while pos.saturating_add(8) <= meta.len() {
            let entry_len =
                usize::try_from(u64_le(meta, pos).ok_or_else(|| err("short DIRENTRY"))?)
                    .map_err(|_| err("DIRENTRY length overflow"))?;
            if entry_len == 0 {
                break;
            }
            if entry_len < 102 || pos.checked_add(entry_len).is_none_or(|e| e > meta.len()) {
                return Err(err("invalid DIRENTRY length"));
            }
            let rec = meta
                .get(pos..pos + entry_len)
                .ok_or_else(|| err("short DIRENTRY"))?;
            pos += entry_len;

            let attrs = u32_le(rec, 8).unwrap_or(0);
            let subdir_off = usize::try_from(u64_le(rec, 16).unwrap_or(0)).unwrap_or(0);
            let sha1: [u8; 20] = rec
                .get(64..84)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 20]);
            let name_len = usize::from(u16_le(rec, 100).unwrap_or(0));
            let raw_name = if name_len == 0 {
                String::new()
            } else {
                let slice = rec
                    .get(102..102_usize.saturating_add(name_len))
                    .ok_or_else(|| err("truncated WIM filename"))?;
                if slice.len() % 2 != 0 {
                    return Err(err("odd-length UTF-16 WIM filename"));
                }
                let units: Vec<u16> = slice
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect();
                String::from_utf16(&units).map_err(|_| err("invalid UTF-16 name"))?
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
                    self.walk_dir(meta, subdir_off, &rel, depth + 1, visited, budget)?;
                }
            } else if !rel.is_empty() && sha1 != [0; 20] {
                budget.record_entry()?;
                let Some(&res) = self.resources.get(&sha1) else {
                    continue;
                };
                let vpath = format!("{}!{rel}", self.container_path);
                match read_wim_resource(
                    &vpath,
                    self.data,
                    res,
                    self.header_flags,
                    self.chunk_size,
                    budget,
                )? {
                    Some(bytes) => self.out.push((rel, bytes)),
                    None => self.warnings.push(CrawlWarning {
                        path: vpath,
                        reason: "WIM file resource uses unsupported compression".to_owned(),
                    }),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(b: &mut Vec<u8>, v: u16) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut Vec<u8>, v: u32) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn set16(b: &mut [u8], at: usize, v: u16) {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn set32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn set64(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut out, mut cd) = (Vec::new(), Vec::new());
        for &(name, content, deflate) in entries {
            let local_off = u32::try_from(out.len()).unwrap();
            let method = if deflate { 8_u16 } else { 0 };
            let comp = if deflate {
                miniz_oxide::deflate::compress_to_vec(content, 6)
            } else {
                content.to_vec()
            };
            let (crc, comp_len, ulen, nlen) = (
                crc32(content),
                u32::try_from(comp.len()).unwrap(),
                u32::try_from(content.len()).unwrap(),
                u16::try_from(name.len()).unwrap(),
            );
            put32(&mut out, ZIP_LOCAL_SIG);
            put16(&mut out, 20);
            put16(&mut out, 0x0800);
            put16(&mut out, method);
            put32(&mut out, 0);
            put32(&mut out, crc);
            put32(&mut out, comp_len);
            put32(&mut out, ulen);
            put16(&mut out, nlen);
            put16(&mut out, 0);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);

            put32(&mut cd, ZIP_CENTRAL_SIG);
            put16(&mut cd, 20);
            put16(&mut cd, 20);
            put16(&mut cd, 0x0800);
            put16(&mut cd, method);
            put32(&mut cd, 0);
            put32(&mut cd, crc);
            put32(&mut cd, comp_len);
            put32(&mut cd, ulen);
            put16(&mut cd, nlen);
            for _ in 0..4 {
                put16(&mut cd, 0);
            }
            put32(&mut cd, 0);
            put32(&mut cd, local_off);
            cd.extend_from_slice(name.as_bytes());
        }
        let (cd_off, cd_size, count) = (
            u32::try_from(out.len()).unwrap(),
            u32::try_from(cd.len()).unwrap(),
            u16::try_from(entries.len()).unwrap(),
        );
        out.extend_from_slice(&cd);
        put32(&mut out, ZIP_EOCD_SIG);
        put16(&mut out, 0);
        put16(&mut out, 0);
        put16(&mut out, count);
        put16(&mut out, count);
        put32(&mut out, cd_size);
        put32(&mut out, cd_off);
        put16(&mut out, 0);
        out
    }

    fn make_cab(files: &[(&str, &[u8])], mszip: bool) -> Vec<u8> {
        let (mut folder_data, mut offsets) = (Vec::new(), Vec::new());
        for &(_, content) in files {
            offsets.push(u32::try_from(folder_data.len()).unwrap());
            folder_data.extend_from_slice(content);
        }
        let payload = if mszip {
            [
                b"CK".as_slice(),
                &miniz_oxide::deflate::compress_to_vec(&folder_data, 6),
            ]
            .concat()
        } else {
            folder_data.clone()
        };
        let coff_files = 44_usize;
        let mut cffiles = Vec::new();
        for (&(name, content), off) in files.iter().zip(offsets) {
            put32(&mut cffiles, u32::try_from(content.len()).unwrap());
            put32(&mut cffiles, off);
            for _ in 0..4 {
                put16(&mut cffiles, 0);
            }
            cffiles.extend_from_slice(name.as_bytes());
            cffiles.push(0);
        }
        let coff_cab_start = coff_files + cffiles.len();
        let cb_cabinet = coff_cab_start + 8 + payload.len();
        let mut out = Vec::with_capacity(cb_cabinet);
        out.extend_from_slice(&CAB_MAGIC);
        put32(&mut out, 0);
        put32(&mut out, u32::try_from(cb_cabinet).unwrap());
        put32(&mut out, 0);
        put32(&mut out, u32::try_from(coff_files).unwrap());
        put32(&mut out, 0);
        out.extend_from_slice(&[3, 1]);
        put16(&mut out, 1);
        put16(&mut out, u16::try_from(files.len()).unwrap());
        for _ in 0..3 {
            put16(&mut out, 0);
        }
        put32(&mut out, u32::try_from(coff_cab_start).unwrap());
        put16(&mut out, 1);
        put16(&mut out, u16::from(mszip));
        out.extend_from_slice(&cffiles);
        put32(&mut out, 0);
        put16(&mut out, u16::try_from(payload.len()).unwrap());
        put16(&mut out, u16::try_from(folder_data.len()).unwrap());
        out.extend_from_slice(&payload);
        out
    }

    fn make_iso(name: &str, content: &[u8]) -> Vec<u8> {
        let s = 2048_usize;
        let mut iso = vec![0_u8; (19 + content.len().div_ceil(s).max(1)) * s];
        let write_rec = |dst: &mut [u8], lba: u32, len: u32, flags: u8, id: &[u8]| {
            dst[0] =
                u8::try_from((33 + id.len() + usize::from(id.len().is_multiple_of(2))).max(34))
                    .unwrap();
            set32(dst, 2, lba);
            set32(dst, 10, len);
            dst[25] = flags;
            dst[32] = u8::try_from(id.len()).unwrap();
            dst[33..33 + id.len()].copy_from_slice(id);
        };
        let pvd = &mut iso[16 * s..17 * s];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        set16(pvd, 128, 2048);
        write_rec(&mut pvd[156..], 18, 2048, 0x02, &[0]);
        let term = &mut iso[17 * s..18 * s];
        term[0] = 255;
        term[1..6].copy_from_slice(b"CD001");
        term[6] = 1;
        let dir = &mut iso[18 * s..19 * s];
        write_rec(&mut dir[0..], 18, 2048, 0x02, &[0]);
        write_rec(&mut dir[34..], 18, 2048, 0x02, &[1]);
        write_rec(
            &mut dir[68..],
            19,
            u32::try_from(content.len()).unwrap(),
            0,
            format!("{name};1").as_bytes(),
        );
        iso[19 * s..19 * s + content.len()].copy_from_slice(content);
        iso
    }

    fn to_u64(n: usize) -> u64 {
        u64::try_from(n).unwrap()
    }

    fn make_wim(file_name: &str, content: &[u8]) -> Vec<u8> {
        use sha1::{Digest as _, Sha1};
        let file_sha1: [u8; 20] = Sha1::digest(content).into();
        let name_utf16: Vec<u8> = file_name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let (root_len, child_off, child_len) = (
            104_usize,
            120_usize,
            (102 + name_utf16.len() + 2).next_multiple_of(8),
        );
        let mut meta = Vec::new();
        put32(&mut meta, 8);
        put32(&mut meta, 0);
        let mut root = vec![0_u8; root_len];
        set64(&mut root, 0, to_u64(root_len));
        set32(&mut root, 8, WIM_ATTR_DIRECTORY);
        set64(&mut root, 16, to_u64(child_off));
        meta.extend_from_slice(&root);
        meta.extend_from_slice(&0_u64.to_le_bytes());
        let mut child = vec![0_u8; child_len];
        set64(&mut child, 0, to_u64(child_len));
        set32(&mut child, 8, 0x20);
        child[64..84].copy_from_slice(&file_sha1);
        set16(&mut child, 100, u16::try_from(name_utf16.len()).unwrap());
        child[102..102 + name_utf16.len()].copy_from_slice(&name_utf16);
        meta.extend_from_slice(&child);
        meta.extend_from_slice(&0_u64.to_le_bytes());

        let (file_off, meta_off) = (208_u64, 208 + to_u64(content.len()));
        let table_off = meta_off + to_u64(meta.len());
        let pack_short = |size: u64, flags: u8, off: u64, orig: u64| {
            let mut b = [0_u8; 24];
            set64(
                &mut b,
                0,
                (size & 0x00ff_ffff_ffff_ffff) | (u64::from(flags) << 56),
            );
            set64(&mut b, 8, off);
            set64(&mut b, 16, orig);
            b
        };
        let pack_entry = |size: u64, flags: u8, off: u64, sha: [u8; 20]| {
            let mut e = [0_u8; 50];
            e[0..24].copy_from_slice(&pack_short(size, flags, off, size));
            set16(&mut e, 24, 1);
            set32(&mut e, 26, 1);
            e[30..50].copy_from_slice(&sha);
            e
        };
        let meta_sha1: [u8; 20] = Sha1::digest(&meta).into();
        let table = [
            pack_entry(to_u64(content.len()), 0, file_off, file_sha1),
            pack_entry(
                to_u64(meta.len()),
                WIM_RESHDR_FLAG_METADATA,
                meta_off,
                meta_sha1,
            ),
        ]
        .concat();
        let mut header = vec![0_u8; 208];
        header[0..8].copy_from_slice(&WIM_MAGIC);
        set32(&mut header, 8, 208);
        set32(&mut header, 12, 0x0001_0d00);
        set32(&mut header, 40, 1);
        header[48..72].copy_from_slice(&pack_short(
            to_u64(table.len()),
            0,
            table_off,
            to_u64(table.len()),
        ));
        [header.as_slice(), content, &meta, &table].concat()
    }

    #[test]
    fn nested_crawl_limits_and_security() {
        let payload = b"MZ\x90\x00fake-lob-binary-payload";
        let iso = make_iso(
            "INSTALL.WIM",
            &make_wim(
                "payload.cab",
                &make_cab(
                    &[("bundle.zip", &make_zip(&[("bin/lob.exe", payload, true)]))],
                    true,
                ),
            ),
        );
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        crawl_archive("media.iso", &iso, &mut budget, &mut out).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(
            out.entries[0].virtual_path,
            r"media.iso!INSTALL.WIM!payload.cab!bundle.zip!bin\lob.exe"
        );
        assert_eq!(out.entries[0].bytes, payload);
        assert!(budget.extracted_bytes() > 0);
        assert_eq!(
            CrawlLimits::default().max_total_bytes,
            2 * 1024 * 1024 * 1024
        );

        let bomb = make_zip(&[("bomb.bin", &vec![0_u8; 512 * 1024], true)]);
        assert!(bomb.len() < 4096);
        let (mut b, mut o) = (
            CrawlBudget::new(CrawlLimits {
                max_total_bytes: 64 * 1024,
                max_entry_bytes: 1024 * 1024,
                ..CrawlLimits::default()
            }),
            CrawlOutput::default(),
        );
        assert_eq!(
            crawl_archive("bomb.zip", &bomb, &mut b, &mut o),
            Err(CrawlError::BudgetExceeded { limit: 64 * 1024 })
        );
        assert!(o.entries.is_empty());

        let mut deep = make_zip(&[("leaf.bin", b"ok", false)]);
        for _ in 0..4 {
            deep = make_zip(&[("inner.zip", &deep, false)]);
        }
        let (mut b, mut o) = (
            CrawlBudget::new(CrawlLimits {
                max_depth: 3,
                ..CrawlLimits::default()
            }),
            CrawlOutput::default(),
        );
        assert!(matches!(
            crawl_archive("outer.zip", &deep, &mut b, &mut o),
            Err(CrawlError::MaxDepthExceeded { max_depth: 3, .. })
        ));

        let bad = make_zip(&[("../evil.exe", b"MZ", false)]);
        let (mut b, mut o) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        assert!(matches!(
            crawl_archive("bad.zip", &bad, &mut b, &mut o),
            Err(CrawlError::Malformed {
                kind: ArchiveKind::Zip,
                ..
            })
        ));
    }

    #[test]
    fn msi_compound_file_extracts_embedded_cab() {
        let mut padded_cab = make_cab(&[("app.dll", b"MZ-embedded-dll")], false);
        padded_cab.resize(4096, 0);
        let (sector, cab_sectors) = (512_usize, padded_cab.len() / 512);
        let mut cfb = vec![0_u8; (3 + cab_sectors) * sector];
        cfb[0..8].copy_from_slice(&CFB_MAGIC);
        set16(&mut cfb, 0x18, 0x003e);
        set16(&mut cfb, 0x1a, 3);
        set16(&mut cfb, 0x1c, 0xfffe);
        set16(&mut cfb, 0x1e, 9);
        set16(&mut cfb, 0x20, 6);
        set32(&mut cfb, 0x2c, 1);
        set32(&mut cfb, 0x30, 1);
        set32(&mut cfb, 0x38, 4096);
        set32(&mut cfb, 0x3c, 0xffff_fffe);
        set32(&mut cfb, 0x44, 0xffff_fffe);
        for i in 1..109 {
            set32(&mut cfb, 0x4c + i * 4, 0xffff_ffff);
        }
        let fat = sector;
        for i in 0..(sector / 4) {
            set32(&mut cfb, fat + i * 4, 0xffff_ffff);
        }
        set32(&mut cfb, fat, 0xffff_fffd);
        set32(&mut cfb, fat + 4, 0xffff_fffe);
        for i in 0..cab_sectors {
            set32(
                &mut cfb,
                fat + (2 + i) * 4,
                if i + 1 == cab_sectors {
                    0xffff_fffe
                } else {
                    u32::try_from(3 + i).unwrap()
                },
            );
        }
        let write_dir =
            |buf: &mut [u8], name: &str, kind: u8, child: u32, start: u32, size: u64| {
                let u16s: Vec<u16> = name.encode_utf16().chain([0]).collect();
                for (i, &u) in u16s.iter().enumerate() {
                    set16(buf, i * 2, u);
                }
                set16(buf, 0x40, u16::try_from(u16s.len() * 2).unwrap());
                buf[0x42] = kind;
                buf[0x43] = 1;
                set32(buf, 0x44, 0xffff_ffff);
                set32(buf, 0x48, 0xffff_ffff);
                set32(buf, 0x4c, child);
                set32(buf, 0x74, start);
                set64(buf, 0x78, size);
            };
        let dir = 2 * sector;
        write_dir(&mut cfb[dir..dir + 128], "Root Entry", 5, 1, 0xffff_fffe, 0);
        write_dir(
            &mut cfb[dir + 128..dir + 256],
            "Data1.cab",
            2,
            0xffff_ffff,
            2,
            to_u64(padded_cab.len()),
        );
        cfb[3 * sector..3 * sector + padded_cab.len()].copy_from_slice(&padded_cab);

        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        crawl_archive("setup.msi", &cfb, &mut budget, &mut out).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].virtual_path, "setup.msi!Data1.cab!app.dll");
        assert_eq!(out.entries[0].bytes, b"MZ-embedded-dll");
    }

    #[test]
    fn cab_overlapping_files_are_charged_to_crawl_budget() {
        // Build a valid uncompressed CAB with one 16 KiB folder and 16 CFFILE
        // entries all pointing at offset 0 with size 16 KiB (256 KiB total).
        let folder_len = 16 * 1024_usize;
        let folder_data = vec![0x41_u8; folder_len];
        let count = 16_usize;
        let to_u32 = |n: usize| u32::try_from(n).unwrap();
        let mut files = Vec::new();
        for i in 0..count {
            let mut rec = Vec::new();
            rec.extend_from_slice(&to_u32(folder_len).to_le_bytes());
            rec.extend_from_slice(&0_u32.to_le_bytes()); // overlapping offset 0
            rec.extend_from_slice(&0_u16.to_le_bytes()); // folder 0
            rec.extend_from_slice(&[0; 6]);
            rec.extend_from_slice(format!("dup{i}.bin").as_bytes());
            rec.push(0);
            files.extend_from_slice(&rec);
        }
        let header_len = 36_usize;
        let folder_hdr_len = 8_usize;
        let coff_files = header_len + folder_hdr_len;
        let data_offset = coff_files + files.len();
        let mut cfdata = Vec::new();
        cfdata.extend_from_slice(&0_u32.to_le_bytes());
        cfdata.extend_from_slice(&u16::try_from(folder_len).unwrap().to_le_bytes());
        cfdata.extend_from_slice(&u16::try_from(folder_len).unwrap().to_le_bytes());
        cfdata.extend_from_slice(&folder_data);
        let total = data_offset + cfdata.len();

        let mut cab = vec![0_u8; header_len];
        cab[0..4].copy_from_slice(&CAB_MAGIC);
        set32(&mut cab, 8, to_u32(total));
        set32(&mut cab, 16, to_u32(coff_files));
        cab[24] = 3;
        cab[25] = 1;
        set16(&mut cab, 26, 1);
        set16(&mut cab, 28, u16::try_from(count).unwrap());
        let mut fhdr = vec![0_u8; folder_hdr_len];
        set32(&mut fhdr, 0, to_u32(data_offset));
        set16(&mut fhdr, 4, 1);
        set16(&mut fhdr, 6, 0);
        cab.extend_from_slice(&fhdr);
        cab.extend_from_slice(&files);
        cab.extend_from_slice(&cfdata);

        // Tight total budget: 64 KiB must reject the 256 KiB overlapping amplification.
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits {
                max_total_bytes: 64 * 1024,
                max_entry_bytes: 32 * 1024,
                ..CrawlLimits::default()
            }),
            CrawlOutput::default(),
        );
        assert_eq!(
            crawl_archive("overlap.cab", &cab, &mut budget, &mut out),
            Err(CrawlError::BudgetExceeded { limit: 64 * 1024 })
        );

        // Entry limit below the folder size must reject even the first file.
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits {
                max_total_bytes: 512 * 1024,
                max_entry_bytes: 8 * 1024,
                ..CrawlLimits::default()
            }),
            CrawlOutput::default(),
        );
        assert!(matches!(
            crawl_archive("overlap.cab", &cab, &mut budget, &mut out),
            Err(CrawlError::EntryTooLarge { limit: 8192, .. })
        ));
    }

    #[test]
    fn wim_rejects_oversized_chunk_size_and_truncated_xpress_without_huge_prealloc() {
        // Oversized chunk_size in header (> 4 MiB) is rejected on compressed resources.
        let mut header = vec![0_u8; 208];
        header[0..8].copy_from_slice(&WIM_MAGIC);
        set32(&mut header, 8, 208);
        set32(&mut header, 12, 0x0001_0d00);
        set32(&mut header, 16, WIM_FLAG_COMPRESSION | WIM_FLAG_XPRESS);
        set32(&mut header, 20, 64 * 1024 * 1024); // 64 MiB chunk_size
        set32(&mut header, 40, 1);
        let mut res = [0_u8; 24];
        set64(
            &mut res,
            0,
            16 | (u64::from(WIM_RESHDR_FLAG_COMPRESSED) << 56),
        );
        set64(&mut res, 8, 208);
        set64(&mut res, 16, 1024);
        header[48..72].copy_from_slice(&res);
        let mut wim = header;
        wim.extend_from_slice(&[0_u8; 16]);
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        // The exact detail: the zero payload is also a "bad XPRESS stream".
        assert_eq!(
            crawl_archive("huge-chunk.wim", &wim, &mut budget, &mut out),
            Err(malformed(
                ArchiveKind::Wim,
                "huge-chunk.wim",
                "WIM chunk size exceeds maximum"
            ))
        );

        // Truncated XPRESS stream claiming a huge expected length fails cleanly,
        // without reserving what it claims.
        let mut decoded = Vec::new();
        assert!(decode_xpress_into(&mut decoded, &[0x00, 0x00], 64 * 1024 * 1024).is_none());
        assert!(
            decoded.capacity() < 1024 * 1024,
            "reserved {} bytes",
            decoded.capacity()
        );
    }

    #[test]
    fn zip_rejects_zip64_sentinels_local_header_mismatch_and_crawls_nonempty_dir() {
        // 1. EOCD with ZIP64 sentinel count (0xffff) must fail as Unsupported.
        let mut z64 = vec![0_u8; 22];
        z64[0..4].copy_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        set16(&mut z64, 8, u16::MAX);
        set16(&mut z64, 10, u16::MAX);
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        assert!(matches!(
            crawl_archive("z64.zip", &z64, &mut budget, &mut out),
            Err(CrawlError::Unsupported {
                kind: ArchiveKind::Zip,
                ..
            })
        ));

        // Helper to build a single-entry stored ZIP with independent local/central names.
        let make_zip = |local_name: &[u8], cd_name: &[u8], body: &[u8]| -> Vec<u8> {
            let mut z = Vec::new();
            let c = crc32(body);
            let sz = u32::try_from(body.len()).unwrap();
            z.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
            z.extend_from_slice(&20_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&c.to_le_bytes());
            z.extend_from_slice(&sz.to_le_bytes());
            z.extend_from_slice(&sz.to_le_bytes());
            z.extend_from_slice(&u16::try_from(local_name.len()).unwrap().to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(local_name);
            z.extend_from_slice(body);
            let cd_off = u32::try_from(z.len()).unwrap();
            let cd_start = z.len();
            z.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
            z.extend_from_slice(&20_u16.to_le_bytes());
            z.extend_from_slice(&20_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&c.to_le_bytes());
            z.extend_from_slice(&sz.to_le_bytes());
            z.extend_from_slice(&sz.to_le_bytes());
            z.extend_from_slice(&u16::try_from(cd_name.len()).unwrap().to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u32.to_le_bytes());
            z.extend_from_slice(&0_u32.to_le_bytes());
            z.extend_from_slice(cd_name);
            let cd_size = u32::try_from(z.len() - cd_start).unwrap();
            z.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z.extend_from_slice(&1_u16.to_le_bytes());
            z.extend_from_slice(&1_u16.to_le_bytes());
            z.extend_from_slice(&cd_size.to_le_bytes());
            z.extend_from_slice(&cd_off.to_le_bytes());
            z.extend_from_slice(&0_u16.to_le_bytes());
            z
        };

        // 2. Local header filename mismatch against central directory must fail closed.
        let mismatch = make_zip(b"evil.exe", b"benign.txt", b"MZ");
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        assert!(matches!(
            crawl_archive("mismatch.zip", &mismatch, &mut budget, &mut out),
            Err(CrawlError::Malformed {
                kind: ArchiveKind::Zip,
                ..
            })
        ));

        // 3. Non-empty trailing-slash entry must not be silently skipped.
        let dir_payload = make_zip(b"hidden.exe/", b"hidden.exe/", b"MZ-payload");
        let (mut budget, mut out) = (
            CrawlBudget::new(CrawlLimits::default()),
            CrawlOutput::default(),
        );
        crawl_archive("dir.zip", &dir_payload, &mut budget, &mut out).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].virtual_path, "dir.zip!hidden.exe");
        assert_eq!(out.entries[0].bytes, b"MZ-payload");
    }
}
