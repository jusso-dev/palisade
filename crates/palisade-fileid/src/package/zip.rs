//! Strict, bounded OPC/ZIP container reader for MSIX/APPX app packages.

#![forbid(unsafe_code)]

use palisade_core::bytes::{u16_le, u32_le, u64_le};

/// Maximum number of central directory entries accepted.
pub const MAX_ENTRIES: usize = 65_535;
/// Maximum member size decompressed into memory (64 MiB).
pub const MAX_MEMBER_SIZE: u64 = 64 * 1024 * 1024;

const LOCAL_SIG: u32 = 0x0403_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const DESCRIPTOR_SIG: u32 = 0x0807_4b50;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DESCRIPTOR: u16 = 0x0008;
const FLAG_PATCH: u16 = 0x0020;
const FLAG_STRONG: u16 = 0x0040;
const FLAG_UTF8: u16 = 0x0800;
const FLAG_MASKED: u16 = 0x2000;

/// Error returned when an archive violates strict OPC/ZIP structure or limits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ZipError {
    /// Missing, commented, or duplicate end-of-central-directory record.
    EndRecord,
    /// Missing, unexpected, or inconsistent ZIP64 records.
    Zip64,
    /// Multi-disk archive.
    MultiDisk,
    /// Malformed or mislocated central directory.
    CentralDirectory,
    /// Entry count exceeds [`MAX_ENTRIES`].
    TooManyEntries,
    /// Local header is malformed, inconsistent with central entry, or not tightly tiled.
    LocalHeader(String),
    /// Member or decoded OPC part name violates path or UTF-8 rules.
    BadName(String),
    /// Duplicate case-folded OPC part name.
    DuplicateName(String),
    /// Unsupported compression method, flags, or extra field.
    Unsupported(String),
    /// Member fails decompression, size, or CRC-32 check.
    Corrupt(String),
    /// Member uncompressed size exceeds [`MAX_MEMBER_SIZE`].
    TooLarge(String),
}

crate::impl_display_error!(ZipError => {
    Self::EndRecord => "no single end-of-central-directory record at the end";
    Self::Zip64 => "ZIP64 records missing, unexpected or inconsistent";
    Self::MultiDisk => "multi-disk archives are not supported";
    Self::CentralDirectory => "malformed central directory";
    Self::TooManyEntries => "more than {MAX_ENTRIES} entries";
    Self::LocalHeader(n) => "local header of {n:?} is inconsistent";
    Self::BadName(n) => "unacceptable member name {n:?}";
    Self::DuplicateName(n) => "duplicate member name {n:?}";
    Self::Unsupported(n) => "unsupported method or flags in {n:?}";
    Self::Corrupt(n) => "member {n:?} does not match its size and CRC";
    Self::TooLarge(n) => "member {n:?} exceeds {MAX_MEMBER_SIZE} bytes";
});

type Result<T> = std::result::Result<T, ZipError>;

/// One validated ZIP archive member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Raw member name as stored in ZIP headers.
    pub name: String,
    /// Percent-decoded OPC part name used for lookups and uniqueness.
    pub part: String,
    /// Whether the central entry carries a ZIP64 extra field.
    pub has_zip64_extra: bool,
    /// Compression method (0 = stored, 8 = deflate).
    pub method: u16,
    /// Expected IEEE CRC-32.
    pub crc32: u32,
    /// Compressed byte size.
    pub compressed_size: u64,
    /// Uncompressed byte size.
    pub size: u64,
    /// File offset of the local file header.
    pub local_offset: u64,
    /// File offset of compressed member data.
    pub data_offset: u64,
    /// File offset immediately after member data and any data descriptor.
    pub end_offset: u64,
    /// `(offset, len)` of the raw central directory record.
    pub central_raw: (usize, usize),
}

/// Parsed strict OPC/ZIP archive backed by an in-memory slice.
#[derive(Debug, Clone)]
pub struct Archive<'a> {
    data: &'a [u8],
    /// Members in central-directory and file order.
    pub members: Vec<Member>,
    /// File offset of the central directory.
    pub central_offset: u64,
    /// File offset immediately past the central directory.
    pub central_end: u64,
    /// Whether the archive uses ZIP64 end records.
    pub zip64: bool,
}

fn to_usize(v: u64) -> Option<usize> {
    usize::try_from(v).ok()
}

fn zip64_extra(extra: &[u8], want: [bool; 3]) -> Option<[Option<u64>; 3]> {
    let mut out = [None; 3];
    if extra.is_empty() {
        return want.iter().all(|w| !w).then_some(out);
    }
    if !want.iter().any(|&w| w) || u16_le(extra, 0)? != 1 {
        return None;
    }
    let len = usize::from(u16_le(extra, 2)?);
    if extra.len() != 4 + len {
        return None;
    }
    let body = extra.get(4..)?;
    let mut pos = 0;
    for (slot, &w) in out.iter_mut().zip(&want) {
        if w {
            *slot = Some(u64_le(body, pos)?);
            pos += 8;
        }
    }
    (pos == body.len()).then_some(out)
}

/// Percent-decodes an OPC part name, rejecting invalid escapes, escaped slashes, or non-UTF-8.
pub fn decode_part_name(name: &str) -> Option<String> {
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = b.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let s = std::str::from_utf8(hex).ok()?;
            let v = u8::from_str_radix(s, 16).ok()?;
            if v == b'/' || v == b'\\' {
                return None;
            }
            out.push(v);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Returns the ASCII case-folded OPC part name key.
#[must_use]
pub fn fold(name: &str) -> String {
    name.to_ascii_lowercase()
}

fn check_name(name: &str) -> Result<()> {
    let bad = || ZipError::BadName(name.to_owned());
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return Err(bad());
    }
    let body = name.strip_suffix('/').unwrap_or(name);
    if body
        .split('/')
        .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(bad());
    }
    Ok(())
}

fn crc32(data: &[u8], crc: u32) -> u32 {
    palisade_core::crc32::update(crc, data)
}

impl<'a> Archive<'a> {
    /// Parses and structurally validates a ZIP archive from `data`.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let len = data.len();
        let eocd = len.checked_sub(22).ok_or(ZipError::EndRecord)?;
        if u32_le(data, eocd) != Some(EOCD_SIG) || u16_le(data, eocd + 20) != Some(0) {
            return Err(ZipError::EndRecord);
        }
        let field16 = |o| u16_le(data, eocd + o).ok_or(ZipError::EndRecord);
        let field32 = |o| u32_le(data, eocd + o).ok_or(ZipError::EndRecord);
        let (disk, cd_disk) = (field16(4)?, field16(6)?);
        let (n_disk, n_total) = (field16(8)?, field16(10)?);
        let (cd_size32, cd_off32) = (field32(12)?, field32(16)?);

        let needs64 =
            n_total == 0xffff || n_disk == 0xffff || cd_size32 == u32::MAX || cd_off32 == u32::MAX;
        let has_locator = eocd >= 20 && u32_le(data, eocd - 20) == Some(ZIP64_LOCATOR_SIG);
        let (entries, cd_size, cd_off, cd_end, zip64) = if has_locator {
            let loc = eocd - 20;
            if u32_le(data, loc + 4) != Some(0) || u32_le(data, loc + 16) != Some(1) {
                return Err(ZipError::MultiDisk);
            }
            let rec = u64_le(data, loc + 8)
                .and_then(to_usize)
                .ok_or(ZipError::Zip64)?;
            if u32_le(data, rec) != Some(ZIP64_EOCD_SIG) {
                return Err(ZipError::Zip64);
            }
            if u64_le(data, rec + 4) != Some(44) || rec.checked_add(56) != Some(loc) {
                return Err(ZipError::Zip64);
            }
            if u32_le(data, rec + 16) != Some(0) || u32_le(data, rec + 20) != Some(0) {
                return Err(ZipError::MultiDisk);
            }
            let e_disk = u64_le(data, rec + 24).ok_or(ZipError::Zip64)?;
            let e_total = u64_le(data, rec + 32).ok_or(ZipError::Zip64)?;
            let size = u64_le(data, rec + 40).ok_or(ZipError::Zip64)?;
            let off = u64_le(data, rec + 48).ok_or(ZipError::Zip64)?;
            let agrees16 = |c: u16, v: u64| c == 0xffff || u64::from(c) == v;
            let agrees32 = |c: u32, v: u64| c == u32::MAX || u64::from(c) == v;
            if e_disk != e_total
                || !agrees16(n_disk, e_disk)
                || !agrees16(n_total, e_total)
                || !agrees32(cd_size32, size)
                || !agrees32(cd_off32, off)
            {
                return Err(ZipError::Zip64);
            }
            (e_total, size, off, rec as u64, true)
        } else {
            if needs64 {
                return Err(ZipError::Zip64);
            }
            (
                u64::from(n_total),
                u64::from(cd_size32),
                u64::from(cd_off32),
                eocd as u64,
                false,
            )
        };
        let disk_ok = disk == 0 || (zip64 && disk == 0xffff);
        if !disk_ok || cd_disk != disk || (!zip64 && n_disk != n_total) {
            return Err(ZipError::MultiDisk);
        }
        let count = to_usize(entries).ok_or(ZipError::TooManyEntries)?;
        if count > MAX_ENTRIES {
            return Err(ZipError::TooManyEntries);
        }
        if cd_off.checked_add(cd_size) != Some(cd_end) {
            return Err(ZipError::CentralDirectory);
        }

        let mut members: Vec<Member> = Vec::with_capacity(count.min(len / 46));
        let mut at = to_usize(cd_off).ok_or(ZipError::CentralDirectory)?;
        let mut folded: Vec<String> = Vec::with_capacity(count.min(len / 46));
        for _ in 0..count {
            let m = Self::central_entry(data, at)?;
            at = m.central_raw.0 + m.central_raw.1;
            folded.push(fold(&m.part));
            members.push(m);
        }
        if at as u64 != cd_end {
            return Err(ZipError::CentralDirectory);
        }
        folded.sort_unstable();
        if let Some(w) = folded.windows(2).find(|w| w.first() == w.get(1)) {
            return Err(ZipError::DuplicateName(
                w.first().cloned().unwrap_or_default(),
            ));
        }

        let mut next = 0_u64;
        for m in &mut members {
            if m.local_offset != next {
                return Err(ZipError::LocalHeader(m.name.clone()));
            }
            Self::local_entry(data, m)?;
            next = m.end_offset;
        }
        if next != cd_off {
            return Err(ZipError::LocalHeader(String::from(
                "(after the last member)",
            )));
        }
        Ok(Self {
            data,
            members,
            central_offset: cd_off,
            central_end: cd_end,
            zip64,
        })
    }

    /// Parses a standard ZIP archive (such as a JAR or appended Python launcher
    /// archive), tolerating standard extra fields (timestamps, JAR `0xCAFE`
    /// markers) and EOCD comments while enforcing entry count, path-traversal,
    /// compression method, and bounds checks.
    pub(crate) fn parse_standard(data: &'a [u8]) -> Result<Self> {
        let len = data.len();
        if len < 22 {
            return Err(ZipError::EndRecord);
        }
        // Scan backwards up to 65,557 bytes (22 + max 65,535 comment) for EOCD.
        let min_pos = len.saturating_sub(22 + 65_535);
        let mut eocd = None;
        for pos in (min_pos..=len - 22).rev() {
            if u32_le(data, pos) == Some(EOCD_SIG) {
                let comment_len = usize::from(u16_le(data, pos + 20).unwrap_or(u16::MAX));
                if pos + 22 + comment_len == len {
                    eocd = Some(pos);
                    break;
                }
            }
        }
        let eocd = eocd.ok_or(ZipError::EndRecord)?;
        let field16 = |o| u16_le(data, eocd + o).ok_or(ZipError::EndRecord);
        let field32 = |o| u32_le(data, eocd + o).ok_or(ZipError::EndRecord);
        let (disk, cd_disk) = (field16(4)?, field16(6)?);
        let (n_disk, n_total) = (field16(8)?, field16(10)?);
        let (cd_size32, cd_off32) = (field32(12)?, field32(16)?);
        if disk != 0 || cd_disk != 0 || n_disk != n_total {
            return Err(ZipError::MultiDisk);
        }
        if n_total == 0xffff || cd_size32 == u32::MAX || cd_off32 == u32::MAX {
            return Err(ZipError::Zip64);
        }
        let count = usize::from(n_total);
        if count > MAX_ENTRIES {
            return Err(ZipError::TooManyEntries);
        }
        let cd_off = u64::from(cd_off32);
        let cd_size = u64::from(cd_size32);
        let cd_end = cd_off
            .checked_add(cd_size)
            .ok_or(ZipError::CentralDirectory)?;
        if cd_end > eocd as u64 {
            return Err(ZipError::CentralDirectory);
        }

        let mut members: Vec<Member> = Vec::with_capacity(count.min(len / 46));
        let mut folded: Vec<String> = Vec::with_capacity(count.min(len / 46));
        let mut at = to_usize(cd_off).ok_or(ZipError::CentralDirectory)?;
        for _ in 0..count {
            let m = Self::standard_central_entry(data, at)?;
            at = m.central_raw.0 + m.central_raw.1;
            folded.push(fold(&m.name));
            members.push(m);
        }
        if at as u64 != cd_end {
            return Err(ZipError::CentralDirectory);
        }
        folded.sort_unstable();
        if let Some(w) = folded.windows(2).find(|w| w.first() == w.get(1)) {
            return Err(ZipError::DuplicateName(
                w.first().cloned().unwrap_or_default(),
            ));
        }
        let mut spans: Vec<(u64, u64, usize)> = Vec::with_capacity(members.len());
        for (idx, m) in members.iter_mut().enumerate() {
            Self::standard_local_entry(data, m, cd_off)?;
            spans.push((m.local_offset, m.end_offset, idx));
        }
        // Reject overlapping local member byte ranges (ZIP smuggling).
        spans.sort_unstable_by_key(|&(start, end, _)| (start, end));
        for pair in spans.windows(2) {
            if let [(_, prev_end, _), (next_start, _, idx)] = pair
                && *next_start < *prev_end
            {
                let name = members
                    .get(*idx)
                    .map(|m| m.name.clone())
                    .unwrap_or_default();
                return Err(ZipError::LocalHeader(name));
            }
        }
        Ok(Self {
            data,
            members,
            central_offset: cd_off,
            central_end: cd_end,
            zip64: false,
        })
    }

    fn standard_central_entry(data: &[u8], at: usize) -> Result<Member> {
        let bad = || ZipError::CentralDirectory;
        if u32_le(data, at) != Some(CENTRAL_SIG) {
            return Err(bad());
        }
        let flags = u16_le(data, at + 8).ok_or_else(bad)?;
        let method = u16_le(data, at + 10).ok_or_else(bad)?;
        let crc = u32_le(data, at + 16).ok_or_else(bad)?;
        let csize32 = u32_le(data, at + 20).ok_or_else(bad)?;
        let usize32 = u32_le(data, at + 24).ok_or_else(bad)?;
        let name_len = usize::from(u16_le(data, at + 28).ok_or_else(bad)?);
        let extra_len = usize::from(u16_le(data, at + 30).ok_or_else(bad)?);
        let comment_len = usize::from(u16_le(data, at + 32).ok_or_else(bad)?);
        let disk = u16_le(data, at + 34).ok_or_else(bad)?;
        let off32 = u32_le(data, at + 42).ok_or_else(bad)?;
        let name_bytes = data.get(at + 46..at + 46 + name_len).ok_or_else(bad)?;
        let total = 46 + name_len + extra_len + comment_len;
        if data.get(at..at + total).is_none() {
            return Err(bad());
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| ZipError::BadName(String::from_utf8_lossy(name_bytes).into_owned()))?
            .to_owned();
        check_name(&name)?;
        if disk != 0 {
            return Err(ZipError::MultiDisk);
        }
        if flags & (FLAG_ENCRYPTED | FLAG_PATCH | FLAG_STRONG | FLAG_MASKED) != 0
            || !matches!(method, 0 | 8)
        {
            return Err(ZipError::Unsupported(name));
        }
        if usize32 == u32::MAX || csize32 == u32::MAX || off32 == u32::MAX {
            return Err(ZipError::Zip64);
        }
        let size = u64::from(usize32);
        let compressed_size = u64::from(csize32);
        let local_offset = u64::from(off32);
        if method == 0 && size != compressed_size {
            return Err(ZipError::Corrupt(name));
        }
        Ok(Member {
            part: name.clone(),
            name,
            has_zip64_extra: false,
            method,
            crc32: crc,
            compressed_size,
            size,
            local_offset,
            data_offset: 0,
            end_offset: 0,
            central_raw: (at, total),
        })
    }

    fn standard_local_entry(data: &[u8], m: &mut Member, cd_off: u64) -> Result<()> {
        let bad = || ZipError::LocalHeader(m.name.clone());
        let at = to_usize(m.local_offset).ok_or_else(bad)?;
        if u32_le(data, at) != Some(LOCAL_SIG) {
            return Err(bad());
        }
        let flags = u16_le(data, at + 6).ok_or_else(bad)?;
        let method = u16_le(data, at + 8).ok_or_else(bad)?;
        let crc = u32_le(data, at + 14).ok_or_else(bad)?;
        let csize32 = u32_le(data, at + 18).ok_or_else(bad)?;
        let usize32 = u32_le(data, at + 22).ok_or_else(bad)?;
        let name_len = usize::from(u16_le(data, at + 26).ok_or_else(bad)?);
        let extra_len = usize::from(u16_le(data, at + 28).ok_or_else(bad)?);
        let name = data.get(at + 30..at + 30 + name_len).ok_or_else(bad)?;
        if name != m.name.as_bytes() || method != m.method {
            return Err(bad());
        }
        let meaningful = FLAG_ENCRYPTED | FLAG_DESCRIPTOR | FLAG_PATCH | FLAG_STRONG | FLAG_MASKED;
        let central_flags = u16_le(data, m.central_raw.0 + 8).ok_or_else(bad)?;
        if flags & meaningful != central_flags & meaningful {
            return Err(bad());
        }
        if flags & FLAG_DESCRIPTOR == 0
            && (crc != m.crc32
                || u64::from(csize32) != m.compressed_size
                || u64::from(usize32) != m.size)
        {
            return Err(bad());
        }
        let data_offset = (at + 30 + name_len + extra_len) as u64;
        let data_end = data_offset
            .checked_add(m.compressed_size)
            .filter(|&e| e <= cd_off)
            .ok_or_else(bad)?;
        m.data_offset = data_offset;
        m.end_offset = data_end;
        Ok(())
    }

    fn central_entry(data: &[u8], at: usize) -> Result<Member> {
        let bad = || ZipError::CentralDirectory;
        if u32_le(data, at) != Some(CENTRAL_SIG) {
            return Err(bad());
        }
        let flags = u16_le(data, at + 8).ok_or_else(bad)?;
        let method = u16_le(data, at + 10).ok_or_else(bad)?;
        let crc = u32_le(data, at + 16).ok_or_else(bad)?;
        let csize32 = u32_le(data, at + 20).ok_or_else(bad)?;
        let usize32 = u32_le(data, at + 24).ok_or_else(bad)?;
        let name_len = usize::from(u16_le(data, at + 28).ok_or_else(bad)?);
        let extra_len = usize::from(u16_le(data, at + 30).ok_or_else(bad)?);
        let comment_len = usize::from(u16_le(data, at + 32).ok_or_else(bad)?);
        let disk = u16_le(data, at + 34).ok_or_else(bad)?;
        let off32 = u32_le(data, at + 42).ok_or_else(bad)?;
        let name_bytes = data.get(at + 46..at + 46 + name_len).ok_or_else(bad)?;
        let extra = data
            .get(at + 46 + name_len..at + 46 + name_len + extra_len)
            .ok_or_else(bad)?;
        let total = 46 + name_len + extra_len + comment_len;
        if data.get(at..at + total).is_none() {
            return Err(bad());
        }
        let name = if flags & FLAG_UTF8 != 0 || name_bytes.is_ascii() {
            std::str::from_utf8(name_bytes)
                .map_err(|_| ZipError::BadName(String::from_utf8_lossy(name_bytes).into_owned()))?
                .to_owned()
        } else {
            return Err(ZipError::BadName(
                String::from_utf8_lossy(name_bytes).into_owned(),
            ));
        };
        check_name(&name)?;
        let part = decode_part_name(&name).ok_or_else(|| ZipError::BadName(name.clone()))?;
        check_name(&part)?;
        if disk != 0 {
            return Err(ZipError::MultiDisk);
        }
        if flags & (FLAG_ENCRYPTED | FLAG_PATCH | FLAG_STRONG | FLAG_MASKED) != 0
            || !matches!(method, 0 | 8)
        {
            return Err(ZipError::Unsupported(name));
        }
        let want = [usize32 == u32::MAX, csize32 == u32::MAX, off32 == u32::MAX];
        if !extra.is_empty() && (u16_le(extra, 0) != Some(1) || want.iter().all(|w| !w)) {
            return Err(ZipError::Unsupported(
                String::from_utf8_lossy(name_bytes).into_owned(),
            ));
        }
        let [u64v, c64v, o64v] = zip64_extra(extra, want).ok_or(ZipError::Zip64)?;
        let size = u64v.unwrap_or(u64::from(usize32));
        let compressed_size = c64v.unwrap_or(u64::from(csize32));
        let local_offset = o64v.unwrap_or(u64::from(off32));
        if method == 0 && size != compressed_size {
            return Err(ZipError::Corrupt(name));
        }
        Ok(Member {
            name,
            part,
            has_zip64_extra: !extra.is_empty(),
            method,
            crc32: crc,
            compressed_size,
            size,
            local_offset,
            data_offset: 0,
            end_offset: 0,
            central_raw: (at, total),
        })
    }

    fn local_entry(data: &[u8], m: &mut Member) -> Result<()> {
        let bad = || ZipError::LocalHeader(m.name.clone());
        let at = to_usize(m.local_offset).ok_or_else(bad)?;
        if u32_le(data, at) != Some(LOCAL_SIG) {
            return Err(bad());
        }
        let version = u16_le(data, at + 4).ok_or_else(bad)?;
        let flags = u16_le(data, at + 6).ok_or_else(bad)?;
        let method = u16_le(data, at + 8).ok_or_else(bad)?;
        let crc = u32_le(data, at + 14).ok_or_else(bad)?;
        let csize32 = u32_le(data, at + 18).ok_or_else(bad)?;
        let usize32 = u32_le(data, at + 22).ok_or_else(bad)?;
        let name_len = usize::from(u16_le(data, at + 26).ok_or_else(bad)?);
        let extra_len = usize::from(u16_le(data, at + 28).ok_or_else(bad)?);
        let name = data.get(at + 30..at + 30 + name_len).ok_or_else(bad)?;
        let extra = data
            .get(at + 30 + name_len..at + 30 + name_len + extra_len)
            .ok_or_else(bad)?;
        if name != m.name.as_bytes() || method != m.method {
            return Err(bad());
        }
        if !extra.is_empty() && flags & FLAG_DESCRIPTOR != 0 {
            return Err(bad());
        }
        if (m.has_zip64_extra || !extra.is_empty()) && version < 45 {
            return Err(bad());
        }
        let meaningful =
            FLAG_ENCRYPTED | FLAG_DESCRIPTOR | FLAG_PATCH | FLAG_STRONG | FLAG_UTF8 | FLAG_MASKED;
        let central_flags = u16_le(data, m.central_raw.0 + 8).ok_or_else(bad)?;
        if flags & meaningful != central_flags & meaningful {
            return Err(bad());
        }
        let data_offset = (at + 30 + name_len + extra_len) as u64;
        let data_end = data_offset
            .checked_add(m.compressed_size)
            .filter(|&e| e <= data.len() as u64)
            .ok_or_else(bad)?;
        let end = if flags & FLAG_DESCRIPTOR != 0 {
            if crc != 0 || csize32 != 0 || usize32 != 0 {
                return Err(bad());
            }
            let d = to_usize(data_end).ok_or_else(bad)?;
            if u32_le(data, d) != Some(DESCRIPTOR_SIG) {
                return Err(bad());
            }
            let p = d + 4;
            let d_crc = u32_le(data, p).ok_or_else(bad)?;
            let wide = version >= 45;
            let (dc, du, n) = if wide {
                (
                    u64_le(data, p + 4).ok_or_else(bad)?,
                    u64_le(data, p + 12).ok_or_else(bad)?,
                    20,
                )
            } else {
                (
                    u64::from(u32_le(data, p + 4).ok_or_else(bad)?),
                    u64::from(u32_le(data, p + 8).ok_or_else(bad)?),
                    12,
                )
            };
            if d_crc != m.crc32 || dc != m.compressed_size || du != m.size {
                return Err(bad());
            }
            (p + n) as u64
        } else {
            let want = [usize32 == u32::MAX, csize32 == u32::MAX, false];
            let [u64v, c64v, _] = zip64_extra(extra, want).ok_or_else(bad)?;
            let lsize = u64v.unwrap_or(u64::from(usize32));
            let lcsize = c64v.unwrap_or(u64::from(csize32));
            if crc != m.crc32 || lsize != m.size || lcsize != m.compressed_size {
                return Err(bad());
            }
            data_end
        };
        m.data_offset = data_offset;
        m.end_offset = end;
        Ok(())
    }

    /// Looks up a member by OPC part name (ASCII case-insensitive).
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|m| m.part.eq_ignore_ascii_case(name))
    }

    /// Returns raw file bytes in `[from, to)`, or an empty slice if out of bounds.
    #[must_use]
    pub fn bytes(&self, from: u64, to: u64) -> &'a [u8] {
        match (to_usize(from), to_usize(to)) {
            (Some(a), Some(b)) => self.data.get(a..b).unwrap_or_default(),
            _ => &[],
        }
    }

    /// Returns the raw compressed payload bytes of `m`.
    #[must_use]
    pub fn raw_data(&self, m: &Member) -> &'a [u8] {
        self.bytes(
            m.data_offset,
            m.data_offset.saturating_add(m.compressed_size),
        )
    }

    /// Decompresses `m` into memory within [`MAX_MEMBER_SIZE`] and verifies size and CRC-32.
    pub fn read(&self, m: &Member) -> Result<Vec<u8>> {
        if m.size > MAX_MEMBER_SIZE {
            return Err(ZipError::TooLarge(m.name.clone()));
        }
        let initial_cap = to_usize(m.size).unwrap_or(0).min(64 * 1024);
        let mut out = Vec::with_capacity(initial_cap);
        self.stream(m, |chunk| out.extend_from_slice(chunk))?;
        Ok(out)
    }

    /// Streams decompressed bytes of `m` to `sink` and verifies size and CRC-32.
    pub fn stream(&self, m: &Member, mut sink: impl FnMut(&[u8])) -> Result<()> {
        let raw = self.raw_data(m);
        let corrupt = || ZipError::Corrupt(m.name.clone());
        let mut crc = 0_u32;
        let mut total = 0_u64;
        if m.method == 0 {
            crc = crc32(raw, crc);
            total = raw.len() as u64;
            sink(raw);
        } else {
            inflate_raw(raw, m.size, |chunk| {
                crc = crc32(chunk, crc);
                total = total.saturating_add(chunk.len() as u64);
                sink(chunk);
            })
            .ok_or_else(corrupt)?;
        }
        if total != m.size || crc != m.crc32 {
            return Err(corrupt());
        }
        Ok(())
    }

    /// Returns the raw central directory entry bytes for `m`.
    #[must_use]
    pub fn central_bytes(&self, m: &Member) -> &'a [u8] {
        let (at, len) = m.central_raw;
        self.data
            .get(at..at.saturating_add(len))
            .unwrap_or_default()
    }
}

pub(crate) fn inflate_raw(input: &[u8], max: u64, mut sink: impl FnMut(&[u8])) -> Option<()> {
    use miniz_oxide::inflate::stream::{InflateState, inflate};
    use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut buf = vec![0_u8; 64 * 1024];
    let mut input = input;
    let mut total = 0_u64;
    loop {
        let r = inflate(&mut state, input, &mut buf, MZFlush::None);
        input = input.get(r.bytes_consumed..).unwrap_or_default();
        let chunk = buf.get(..r.bytes_written).unwrap_or_default();
        total = total.saturating_add(chunk.len() as u64);
        if total > max {
            return None;
        }
        sink(chunk);
        match r.status {
            Ok(MZStatus::StreamEnd) => return input.is_empty().then_some(()),
            Ok(MZStatus::Ok) | Err(MZError::Buf) if r.bytes_written > 0 || r.bytes_consumed > 0 => {
            }
            _ => return None,
        }
    }
}

/// Computes IEEE CRC-32 of `data`.
#[must_use]
pub fn crc(data: &[u8]) -> u32 {
    crc32(data, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(id: u16, body: &[u8]) -> Vec<u8> {
        let mut v = id.to_le_bytes().to_vec();
        v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn zip64_extra_crc_names_and_eocd() {
        let (all, none) = ([true; 3], [false; 3]);
        let body: Vec<u8> = [1_u64, 2, 3].iter().flat_map(|v| v.to_le_bytes()).collect();
        assert_eq!(
            zip64_extra(&block(1, &body), all),
            Some([Some(1), Some(2), Some(3)])
        );
        assert_eq!(
            zip64_extra(&block(1, &7_u64.to_le_bytes()), [true, false, false]),
            Some([Some(7), None, None])
        );
        assert_eq!(zip64_extra(&[], none), Some([None; 3]));
        let (mut trailing, mut leading, mut extra_body, mut short) = (
            block(1, &body),
            block(0xcafe, &[0; 4]),
            body.clone(),
            block(1, &body),
        );
        trailing.extend(block(0xcafe, &[0; 4]));
        leading.extend(block(1, &body));
        extra_body.extend_from_slice(&0_u32.to_le_bytes());
        short.truncate(10);
        for (input, want) in [
            (&[][..], all),
            (&block(1, &[]), none),
            (&block(1, &body), none),
            (&trailing, all),
            (&leading, all),
            (&block(0xcafe, &body), all),
            (&block(1, &extra_body), all),
            (&block(1, &body[..16]), all),
            (&short, all),
        ] {
            assert_eq!(zip64_extra(input, want), None);
        }

        assert_eq!((crc(b"123456789"), crc(b"")), (0xcbf4_3926, 0));
        for ok in ["AppxManifest.xml", "a/b.dll", "dir/"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "/abs", "a\\b", "a/../b", "a//b", "./a", "a\0"] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }

        assert_eq!(Archive::parse(b"").unwrap_err(), ZipError::EndRecord);
        let mut empty = vec![0x50, 0x4b, 5, 6];
        empty.extend_from_slice(&[0; 18]);
        assert!(Archive::parse(&empty).is_ok());
        let mut commented = empty;
        commented[20] = 1;
        commented.push(b'x');
        assert_eq!(Archive::parse(&commented).unwrap_err(), ZipError::EndRecord);
    }

    #[test]
    fn parse_standard_rejects_overlapping_members_and_zip64_sentinels() {
        // 1. EOCD with ZIP64 entry count sentinel (0xffff) must fail with ZipError::Zip64.
        let mut z64 = vec![0x50, 0x4b, 5, 6];
        z64.extend_from_slice(&0_u16.to_le_bytes()); // disk
        z64.extend_from_slice(&0_u16.to_le_bytes()); // cd_disk
        z64.extend_from_slice(&0xffff_u16.to_le_bytes()); // n_disk
        z64.extend_from_slice(&0xffff_u16.to_le_bytes()); // n_total
        z64.extend_from_slice(&0_u32.to_le_bytes()); // cd_size
        z64.extend_from_slice(&0_u32.to_le_bytes()); // cd_off
        z64.extend_from_slice(&0_u16.to_le_bytes()); // comment_len
        assert_eq!(Archive::parse_standard(&z64).unwrap_err(), ZipError::Zip64);

        // 2. Two central directory entries whose local spans overlap must be rejected.
        // Build inner local entry `b` embedded inside outer entry `a`'s payload bytes.
        let mut inner = Vec::new();
        let b_name = b"b";
        let b_data = b"hi";
        let b_crc = crc(b_data);
        let b_len = u32::try_from(b_data.len()).unwrap();
        let b_name_len = u16::try_from(b_name.len()).unwrap();
        inner.extend_from_slice(&LOCAL_SIG.to_le_bytes());
        inner.extend_from_slice(&20_u16.to_le_bytes());
        inner.extend_from_slice(&0_u16.to_le_bytes());
        inner.extend_from_slice(&0_u16.to_le_bytes());
        inner.extend_from_slice(&0_u16.to_le_bytes());
        inner.extend_from_slice(&0_u16.to_le_bytes());
        inner.extend_from_slice(&b_crc.to_le_bytes());
        inner.extend_from_slice(&b_len.to_le_bytes());
        inner.extend_from_slice(&b_len.to_le_bytes());
        inner.extend_from_slice(&b_name_len.to_le_bytes());
        inner.extend_from_slice(&0_u16.to_le_bytes());
        inner.extend_from_slice(b_name);
        inner.extend_from_slice(b_data);

        let a_name = b"a";
        let a_data = inner.as_slice();
        let a_crc = crc(a_data);
        let a_len = u32::try_from(a_data.len()).unwrap();
        let a_name_len = u16::try_from(a_name.len()).unwrap();
        let b_offset = u32::try_from(30 + a_name.len()).unwrap();

        let mut zip = Vec::new();
        zip.extend_from_slice(&LOCAL_SIG.to_le_bytes());
        zip.extend_from_slice(&20_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&a_crc.to_le_bytes());
        zip.extend_from_slice(&a_len.to_le_bytes());
        zip.extend_from_slice(&a_len.to_le_bytes());
        zip.extend_from_slice(&a_name_len.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(a_name);
        zip.extend_from_slice(a_data);

        let cd_offset = u32::try_from(zip.len()).unwrap();
        let mut central = Vec::new();
        for (name, data, entry_crc, off) in [
            (a_name.as_slice(), a_data, a_crc, 0_u32),
            (b_name.as_slice(), b_data.as_slice(), b_crc, b_offset),
        ] {
            let dlen = u32::try_from(data.len()).unwrap();
            let nlen = u16::try_from(name.len()).unwrap();
            central.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&entry_crc.to_le_bytes());
            central.extend_from_slice(&dlen.to_le_bytes());
            central.extend_from_slice(&dlen.to_le_bytes());
            central.extend_from_slice(&nlen.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name);
        }
        let cd_size = u32::try_from(central.len()).unwrap();
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&EOCD_SIG.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&2_u16.to_le_bytes());
        zip.extend_from_slice(&2_u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());

        assert!(matches!(
            Archive::parse_standard(&zip),
            Err(ZipError::LocalHeader(_))
        ));
    }
}
