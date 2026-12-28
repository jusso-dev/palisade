//! Parsers for NTFS `FILE_STREAM_INFO`, `USN_JOURNAL_DATA`, and `USN_RECORD_V2`/`V3` buffers (#46, #54, #60).

#![forbid(unsafe_code)]

use palisade_core::bytes::{u16_le, u32_le, u64_le};

/// Maximum number of streams retained by [`parse_stream_info`].
pub const MAX_STREAMS: usize = 4096;
/// Maximum NTFS stream name length in UTF-16 code units.
pub const MAX_STREAM_NAME_UNITS: usize = 255;
/// Maximum accepted NTFS stream type length in UTF-16 code units.
pub const MAX_STREAM_TYPE_UNITS: usize = 64;
/// Maximum USN journal record filename length in UTF-16 code units.
pub const MAX_JOURNAL_NAME_UNITS: usize = 255;

const MAX_FIELD_UNITS: usize = 2 + MAX_STREAM_NAME_UNITS + MAX_STREAM_TYPE_UNITS;
const STREAM_HEADER: usize = 24;
const USN_V2_HEADER: usize = 60;
const USN_V3_HEADER: usize = 76;

/// One parsed `FILE_STREAM_INFO` entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamEntry {
    /// Stream name without leading `:` or trailing `:$DATA` (`""` for default stream).
    pub name: String,
    /// Stream type as reported (e.g. `"$DATA"`).
    pub kind: String,
    /// Stream logical length in bytes.
    pub size: u64,
    /// Allocated disk size in bytes.
    pub allocation_size: u64,
}

impl StreamEntry {
    /// Returns whether this stream has type `$DATA` (ASCII case-insensitive).
    #[must_use]
    pub fn is_data(&self) -> bool {
        self.kind.eq_ignore_ascii_case("$DATA")
    }

    /// Returns whether this is the unnamed default `$DATA` stream.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.name.is_empty() && self.is_data()
    }
}

/// Parsed list of streams for one file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamList {
    /// Streams in OS enumeration order.
    pub streams: Vec<StreamEntry>,
    /// True if more than [`MAX_STREAMS`] entries were present.
    pub truncated: bool,
}

impl StreamList {
    /// Iterates over named `$DATA` streams (alternate data streams).
    pub fn alternate(&self) -> impl Iterator<Item = &StreamEntry> {
        self.streams
            .iter()
            .filter(|s| !s.name.is_empty() && s.is_data())
    }
}

/// Error returned while parsing an NTFS stream or USN buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// Record or field extends past the end of the buffer.
    Truncated {
        /// Byte offset of the offending record.
        offset: usize,
    },
    /// Malformed, overlong, or unsafe stream or file name.
    BadStreamName {
        /// Byte offset of the offending record.
        offset: usize,
    },
    /// `NextEntryOffset` overlaps or fails to advance past the current record.
    BadNextOffset {
        /// Byte offset of the offending record.
        offset: usize,
    },
    /// Unsupported USN record major version (not 2 or 3).
    UnsupportedVersion(u16),
}

crate::impl_display_error!(RecordError => {
    Self::Truncated { offset } => "record at offset {offset} is truncated";
    Self::BadStreamName { offset } => "record at offset {offset} has a malformed stream name";
    Self::BadNextOffset { offset } => "record at offset {offset} has a bad next-entry offset";
    Self::UnsupportedVersion(v) => "unsupported change-journal record version {v}";
});

fn i64_le(b: &[u8], at: usize) -> Option<i64> {
    u64_le(b, at).map(u64::cast_signed)
}

/// Parses a `FILE_STREAM_INFO` buffer returned by `GetFileInformationByHandleEx`.
pub fn parse_stream_info(bytes: &[u8]) -> Result<StreamList, RecordError> {
    let mut list = StreamList::default();
    if bytes.is_empty() {
        return Ok(list);
    }
    let mut offset = 0_usize;
    loop {
        if list.streams.len() >= MAX_STREAMS {
            list.truncated = true;
            break;
        }
        let rec = bytes
            .get(offset..)
            .ok_or(RecordError::Truncated { offset })?;
        let (Some(next), Some(name_len), Some(size), Some(alloc)) = (
            u32_le(rec, 0),
            u32_le(rec, 4),
            i64_le(rec, 8),
            i64_le(rec, 16),
        ) else {
            return Err(RecordError::Truncated { offset });
        };
        let name_len = usize::try_from(name_len).map_err(|_| RecordError::Truncated { offset })?;
        if name_len % 2 != 0 || name_len / 2 > MAX_FIELD_UNITS {
            return Err(RecordError::BadStreamName { offset });
        }
        let raw = STREAM_HEADER
            .checked_add(name_len)
            .and_then(|end| rec.get(STREAM_HEADER..end))
            .ok_or(RecordError::Truncated { offset })?;
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let full = String::from_utf16(&units).map_err(|_| RecordError::BadStreamName { offset })?;
        let plain = |t: &str| !t.contains(['\\', '/', '\0', ':']);
        let (name, kind) = full
            .strip_prefix(':')
            .and_then(|rest| rest.rsplit_once(':'))
            .filter(|(n, k)| {
                !k.is_empty()
                    && plain(n)
                    && plain(k)
                    && n.encode_utf16().count() <= MAX_STREAM_NAME_UNITS
                    && k.encode_utf16().count() <= MAX_STREAM_TYPE_UNITS
            })
            .ok_or(RecordError::BadStreamName { offset })?;
        list.streams.push(StreamEntry {
            name: name.to_owned(),
            kind: kind.to_owned(),
            size: u64::try_from(size).unwrap_or(0),
            allocation_size: u64::try_from(alloc).unwrap_or(0),
        });
        if next == 0 {
            break;
        }
        let next = usize::try_from(next).map_err(|_| RecordError::BadNextOffset { offset })?;
        if next < STREAM_HEADER.saturating_add(name_len) {
            return Err(RecordError::BadNextOffset { offset });
        }
        offset = offset
            .checked_add(next)
            .ok_or(RecordError::BadNextOffset { offset })?;
    }
    Ok(list)
}

/// Summary fields from a file's `USN_RECORD_V2` or `USN_RECORD_V3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UsnFacts {
    /// Record major version (2 or 3).
    pub major_version: u16,
    /// File's last update sequence number.
    pub usn: i64,
    /// 128-bit file reference number (64-bit V2 IDs are zero-extended).
    pub file_reference: [u8; 16],
}

/// Parses a `USN_RECORD_V2` or `USN_RECORD_V3` from `FSCTL_READ_FILE_USN_DATA`.
pub fn parse_usn_record(bytes: &[u8]) -> Result<UsnFacts, RecordError> {
    let truncated = RecordError::Truncated { offset: 0 };
    let length = usize::try_from(u32_le(bytes, 0).ok_or(truncated)?).map_err(|_| truncated)?;
    let major = u16_le(bytes, 4).ok_or(truncated)?;
    let record = bytes.get(..length).ok_or(truncated)?;
    let mut file_reference = [0_u8; 16];
    let usn = match major {
        2 => {
            copy_into(&mut file_reference, record.get(8..16).ok_or(truncated)?);
            i64_le(record, 24).ok_or(truncated)?
        }
        3 => {
            copy_into(&mut file_reference, record.get(8..24).ok_or(truncated)?);
            i64_le(record, 40).ok_or(truncated)?
        }
        other => return Err(RecordError::UnsupportedVersion(other)),
    };
    Ok(UsnFacts {
        major_version: major,
        usn,
        file_reference,
    })
}

/// `USN_REASON_*` bitmask constants.
pub mod reason {
    /// Default data stream overwritten.
    pub const DATA_OVERWRITE: u32 = 0x0000_0001;
    /// Default data stream extended.
    pub const DATA_EXTEND: u32 = 0x0000_0002;
    /// Default data stream truncated.
    pub const DATA_TRUNCATION: u32 = 0x0000_0004;
    /// Named data stream overwritten.
    pub const NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
    /// Named data stream extended.
    pub const NAMED_DATA_EXTEND: u32 = 0x0000_0020;
    /// Named data stream truncated.
    pub const NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
    /// File or directory created.
    pub const FILE_CREATE: u32 = 0x0000_0100;
    /// File or directory deleted.
    pub const FILE_DELETE: u32 = 0x0000_0200;
    /// Extended attributes changed.
    pub const EA_CHANGE: u32 = 0x0000_0400;
    /// Security descriptor changed.
    pub const SECURITY_CHANGE: u32 = 0x0000_0800;
    /// Renamed (old name).
    pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
    /// Renamed (new name).
    pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
    /// Content-indexing attribute changed.
    pub const INDEXABLE_CHANGE: u32 = 0x0000_4000;
    /// Basic attributes or timestamps changed.
    pub const BASIC_INFO_CHANGE: u32 = 0x0000_8000;
    /// Hard link added or removed.
    pub const HARD_LINK_CHANGE: u32 = 0x0001_0000;
    /// Compression state changed.
    pub const COMPRESSION_CHANGE: u32 = 0x0002_0000;
    /// Encryption state changed.
    pub const ENCRYPTION_CHANGE: u32 = 0x0004_0000;
    /// Object ID changed.
    pub const OBJECT_ID_CHANGE: u32 = 0x0008_0000;
    /// Reparse point modified.
    pub const REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
    /// Named stream added, removed, or renamed.
    pub const STREAM_CHANGE: u32 = 0x0020_0000;
    /// Transacted change.
    pub const TRANSACTED_CHANGE: u32 = 0x0040_0000;
    /// ReFS integrity attribute changed.
    pub const INTEGRITY_CHANGE: u32 = 0x0080_0000;
    /// Last handle closed.
    pub const CLOSE: u32 = 0x8000_0000;

    /// Mask of reasons that can modify file content, streams, links, or reparse data.
    pub const CONTENT: u32 = DATA_OVERWRITE
        | DATA_EXTEND
        | DATA_TRUNCATION
        | NAMED_DATA_OVERWRITE
        | NAMED_DATA_EXTEND
        | NAMED_DATA_TRUNCATION
        | STREAM_CHANGE
        | REPARSE_POINT_CHANGE
        | EA_CHANGE
        | HARD_LINK_CHANGE
        | TRANSACTED_CHANGE;
}

/// Volume change-journal metadata (`USN_JOURNAL_DATA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JournalData {
    /// Active journal identifier.
    pub journal_id: u64,
    /// First USN written to the journal.
    pub first_usn: i64,
    /// Next USN to be assigned.
    pub next_usn: i64,
    /// Oldest still-readable USN.
    pub lowest_valid_usn: i64,
    /// Maximum possible USN.
    pub max_usn: i64,
    /// Target journal size in bytes.
    pub maximum_size: u64,
}

impl JournalData {
    /// Returns whether a saved `(journal_id, next_usn)` cursor can resume without gaps.
    #[must_use]
    pub const fn can_resume(&self, journal_id: u64, next_usn: i64) -> bool {
        journal_id == self.journal_id
            && next_usn >= self.lowest_valid_usn
            && next_usn <= self.next_usn
    }
}

/// Parses `USN_JOURNAL_DATA` returned by `FSCTL_QUERY_USN_JOURNAL`.
pub fn parse_journal_data(bytes: &[u8]) -> Result<JournalData, RecordError> {
    let err = RecordError::Truncated { offset: 0 };
    Ok(JournalData {
        journal_id: u64_le(bytes, 0).ok_or(err)?,
        first_usn: i64_le(bytes, 8).ok_or(err)?,
        next_usn: i64_le(bytes, 16).ok_or(err)?,
        lowest_valid_usn: i64_le(bytes, 24).ok_or(err)?,
        max_usn: i64_le(bytes, 32).ok_or(err)?,
        maximum_size: u64_le(bytes, 40).ok_or(err)?,
    })
}

/// Full parsed `USN_RECORD_V2` or `USN_RECORD_V3`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JournalRecord {
    /// Record major version (2 or 3).
    pub major_version: u16,
    /// 128-bit file reference number (64-bit V2 zero-extended).
    pub file_reference: [u8; 16],
    /// 128-bit parent directory reference number (64-bit V2 zero-extended).
    pub parent_reference: [u8; 16],
    /// Record update sequence number.
    pub usn: i64,
    /// Windows `FILETIME` timestamp.
    pub timestamp: i64,
    /// Accumulated `USN_REASON_*` flags.
    pub reason: u32,
    /// `USN_SOURCE_*` flags.
    pub source_info: u32,
    /// Volume security descriptor ID.
    pub security_id: u32,
    /// `FILE_ATTRIBUTE_*` flags.
    pub attributes: u32,
    /// Single-component file name.
    pub name: String,
    /// True if `name` contained unpaired UTF-16 surrogates replaced with U+FFFD.
    pub name_lossy: bool,
}

impl JournalRecord {
    const DIRECTORY: u32 = 0x0010;

    /// Returns whether this record describes a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.attributes & Self::DIRECTORY != 0
    }

    /// Returns whether all bits in `mask` are set in [`Self::reason`].
    #[must_use]
    pub const fn has(&self, mask: u32) -> bool {
        self.reason & mask == mask
    }

    /// Returns whether any bit in `mask` is set in [`Self::reason`].
    #[must_use]
    pub const fn has_any(&self, mask: u32) -> bool {
        self.reason & mask != 0
    }
}

fn parse_journal_record(
    bytes: &[u8],
    offset: usize,
) -> Result<(JournalRecord, usize), RecordError> {
    let truncated = RecordError::Truncated { offset };
    let length = usize::try_from(u32_le(bytes, 0).ok_or(truncated)?).map_err(|_| truncated)?;
    let major = u16_le(bytes, 4).ok_or(truncated)?;
    let record = bytes.get(..length).ok_or(truncated)?;
    let (mut file_reference, mut parent_reference) = ([0_u8; 16], [0_u8; 16]);
    let (header, rest) = match major {
        2 => {
            copy_into(&mut file_reference, record.get(8..16).ok_or(truncated)?);
            copy_into(&mut parent_reference, record.get(16..24).ok_or(truncated)?);
            (USN_V2_HEADER, 24)
        }
        3 => {
            copy_into(&mut file_reference, record.get(8..24).ok_or(truncated)?);
            copy_into(&mut parent_reference, record.get(24..40).ok_or(truncated)?);
            (USN_V3_HEADER, 40)
        }
        other => return Err(RecordError::UnsupportedVersion(other)),
    };
    if length < header {
        return Err(truncated);
    }
    let field = |at: usize| u32_le(record, rest + at).ok_or(truncated);
    let name_len = usize::from(u16_le(record, rest + 32).ok_or(truncated)?);
    let name_offset = usize::from(u16_le(record, rest + 34).ok_or(truncated)?);
    let bad_name = RecordError::BadStreamName { offset };
    if name_len % 2 != 0 || name_len / 2 > MAX_JOURNAL_NAME_UNITS || name_offset < header {
        return Err(bad_name);
    }
    let name_bytes = record
        .get(name_offset..name_offset.checked_add(name_len).ok_or(truncated)?)
        .ok_or(truncated)?;
    let units: Vec<u16> = name_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    if units.is_empty()
        || units
            .iter()
            .any(|&u| u == 0 || u == u16::from(b'\\') || u == u16::from(b'/'))
    {
        return Err(bad_name);
    }
    let (name, name_lossy) = match String::from_utf16(&units) {
        Ok(n) => (n, false),
        Err(_) => (String::from_utf16_lossy(&units), true),
    };
    Ok((
        JournalRecord {
            major_version: major,
            file_reference,
            parent_reference,
            usn: i64_le(record, rest).ok_or(truncated)?,
            timestamp: i64_le(record, rest + 8).ok_or(truncated)?,
            reason: field(16)?,
            source_info: field(20)?,
            security_id: field(24)?,
            attributes: field(28)?,
            name,
            name_lossy,
        },
        length,
    ))
}

fn copy_into(dst: &mut [u8; 16], src: &[u8]) {
    if let Some(d) = dst.get_mut(..src.len()) {
        d.copy_from_slice(src);
    }
}

fn parse_records(bytes: &[u8]) -> Result<Vec<JournalRecord>, RecordError> {
    let mut out = Vec::new();
    let mut at = 8;
    while at < bytes.len() {
        let (record, length) = parse_journal_record(bytes.get(at..).unwrap_or_default(), at)?;
        out.push(record);
        at = at
            .checked_add(length)
            .ok_or(RecordError::Truncated { offset: at })?;
    }
    Ok(out)
}

/// Parses `FSCTL_READ_USN_JOURNAL` output into `(next_usn, records)`.
pub fn parse_read_journal(bytes: &[u8]) -> Result<(i64, Vec<JournalRecord>), RecordError> {
    let next = i64_le(bytes, 0).ok_or(RecordError::Truncated { offset: 0 })?;
    Ok((next, parse_records(bytes)?))
}

/// Parses `FSCTL_ENUM_USN_DATA` output into `(next_file_ref, records)`.
pub fn parse_enum_usn_data(bytes: &[u8]) -> Result<(u64, Vec<JournalRecord>), RecordError> {
    let next = u64_le(bytes, 0).ok_or(RecordError::Truncated { offset: 0 })?;
    Ok((next, parse_records(bytes)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream_record(next: u32, name: &str, size: i64) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut out = Vec::new();
        out.extend_from_slice(&next.to_le_bytes());
        out.extend_from_slice(&u32::try_from(units.len() * 2).unwrap().to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(size + 7).to_le_bytes());
        out.extend(units.into_iter().flat_map(u16::to_le_bytes));
        out
    }

    fn chain_streams(items: &[(&str, i64)]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (i, &(name, size)) in items.iter().enumerate() {
            let mut rec = stream_record(0, name, size);
            if i + 1 < items.len() {
                while !rec.len().is_multiple_of(8) {
                    rec.push(0);
                }
                let len = u32::try_from(rec.len()).unwrap().to_le_bytes();
                rec[..4].copy_from_slice(&len);
            }
            buf.extend_from_slice(&rec);
        }
        buf
    }

    fn usn_v2(usn: i64) -> Vec<u8> {
        let mut r = vec![0_u8; 64];
        r[..4].copy_from_slice(&64_u32.to_le_bytes());
        r[4..6].copy_from_slice(&2_u16.to_le_bytes());
        r[8..16].copy_from_slice(&0x1122_3344_5566_7788_u64.to_le_bytes());
        r[24..32].copy_from_slice(&usn.to_le_bytes());
        r
    }

    fn journal_record(
        version: u16,
        id: u8,
        parent: u8,
        usn: i64,
        reason: u32,
        name: &str,
    ) -> Vec<u8> {
        let (header, rest, id_len) = if version == 2 {
            (60, 24, 8)
        } else {
            (76, 40, 16)
        };
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut r = vec![0_u8; header];
        r[4..6].copy_from_slice(&version.to_le_bytes());
        r[8..8 + id_len].fill(id);
        r[8 + id_len..8 + 2 * id_len].fill(parent);
        r[rest..rest + 8].copy_from_slice(&usn.to_le_bytes());
        r[rest + 8..rest + 16].copy_from_slice(&1234_i64.to_le_bytes());
        r[rest + 16..rest + 20].copy_from_slice(&reason.to_le_bytes());
        r[rest + 28..rest + 32].copy_from_slice(&0x20_u32.to_le_bytes());
        r[rest + 32..rest + 34]
            .copy_from_slice(&u16::try_from(units.len() * 2).unwrap().to_le_bytes());
        r[rest + 34..rest + 36].copy_from_slice(&u16::try_from(header).unwrap().to_le_bytes());
        r.extend(units.into_iter().flat_map(u16::to_le_bytes));
        while !r.len().is_multiple_of(8) {
            r.push(0);
        }
        let len = u32::try_from(r.len()).unwrap();
        r[..4].copy_from_slice(&len.to_le_bytes());
        r
    }

    fn with_cursor(cursor: i64, records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = cursor.to_le_bytes().to_vec();
        for r in records {
            out.extend_from_slice(r);
        }
        out
    }

    #[test]
    fn stream_parsing_limits_and_errors() {
        assert_eq!(parse_stream_info(&[]).unwrap(), StreamList::default());
        let list = parse_stream_info(&chain_streams(&[
            ("::$DATA", 10),
            (":Zone.Identifier:$DATA", 3),
        ]))
        .unwrap();
        assert_eq!(list.streams.len(), 2);
        assert!(
            list.streams[0].is_default()
                && list.streams[0].size == 10
                && list.streams[0].allocation_size == 17
        );
        assert_eq!(
            (
                list.streams[1].name.as_str(),
                list.streams[1].kind.as_str(),
                list.truncated
            ),
            ("Zone.Identifier", "$DATA", false)
        );
        assert_eq!(
            list.alternate()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["Zone.Identifier"]
        );

        let list = parse_stream_info(&chain_streams(&[
            ("::$INDEX_ALLOCATION", 0),
            (":$EFS:$LOGGED_UTILITY_STREAM", 0),
            (":lower:$data", 1),
        ]))
        .unwrap();
        assert_eq!(list.streams.len(), 3);
        assert!(!list.streams[0].is_default());
        assert_eq!(
            list.alternate()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["lower"]
        );

        assert!(matches!(
            parse_stream_info(&[0; 10]),
            Err(RecordError::Truncated { .. })
        ));
        let mut rec = stream_record(0, "::$DATA", 1);
        rec.truncate(rec.len() - 2);
        assert!(matches!(
            parse_stream_info(&rec),
            Err(RecordError::Truncated { .. })
        ));
        for bad in [
            "Zone",
            ":Zone",
            ":a:b:$DATA",
            ":Zone:",
            ":a\\..\\b:$DATA",
            ":a/b:$DATA",
            ":a\0:$DATA",
            ":a:$DA/TA",
        ] {
            assert!(
                matches!(
                    parse_stream_info(&stream_record(0, bad, 1)),
                    Err(RecordError::BadStreamName { .. })
                ),
                "{bad:?}"
            );
        }
        let max = format!(":{}:$LOGGED_UTILITY_STREAM", "n".repeat(255));
        assert_eq!(
            parse_stream_info(&stream_record(0, &max, 1))
                .unwrap()
                .streams[0]
                .kind,
            "$LOGGED_UTILITY_STREAM"
        );
        for bad in [
            format!(":{}:x", "n".repeat(256)),
            format!(":{}:$DATA", "a".repeat(300)),
        ] {
            assert!(matches!(
                parse_stream_info(&stream_record(0, &bad, 1)),
                Err(RecordError::BadStreamName { .. })
            ));
        }
        let mut odd = stream_record(0, "::$DATA", 1);
        odd[4] = 3;
        assert!(matches!(
            parse_stream_info(&odd),
            Err(RecordError::BadStreamName { .. })
        ));
        let mut surr = stream_record(0, "::$DATA", 1);
        surr[24] = 0;
        surr[25] = 0xd8;
        assert!(matches!(
            parse_stream_info(&surr),
            Err(RecordError::BadStreamName { .. })
        ));
        for next in [8, 24, 36] {
            assert!(matches!(
                parse_stream_info(&stream_record(next, "::$DATA", 1)),
                Err(RecordError::BadNextOffset { .. })
            ));
        }
        assert!(matches!(
            parse_stream_info(&stream_record(4096, "::$DATA", 1)),
            Err(RecordError::Truncated { .. })
        ));
        assert_eq!(
            parse_stream_info(&stream_record(0, "::$DATA", -5))
                .unwrap()
                .streams[0]
                .size,
            0
        );

        let mut one = stream_record(0, ":s:$DATA", 1);
        while !one.len().is_multiple_of(8) {
            one.push(0);
        }
        let step = u32::try_from(one.len()).unwrap();
        one[..4].copy_from_slice(&step.to_le_bytes());
        let list = parse_stream_info(&one.repeat(MAX_STREAMS + 5)).unwrap();
        assert_eq!((list.streams.len(), list.truncated), (MAX_STREAMS, true));
    }

    #[test]
    fn usn_records_journal_and_errors() {
        let f = parse_usn_record(&usn_v2(12345)).unwrap();
        assert_eq!((f.major_version, f.usn), (2, 12345));
        assert_eq!(
            (&f.file_reference[..8], &f.file_reference[8..]),
            (&0x1122_3344_5566_7788_u64.to_le_bytes()[..], &[0; 8][..])
        );
        let mut v3 = vec![0_u8; 80];
        v3[..4].copy_from_slice(&80_u32.to_le_bytes());
        v3[4..6].copy_from_slice(&3_u16.to_le_bytes());
        v3[8..24].fill(9);
        v3[40..48].copy_from_slice(&77_i64.to_le_bytes());
        let f = parse_usn_record(&v3).unwrap();
        assert_eq!((f.major_version, f.usn, f.file_reference), (3, 77, [9; 16]));
        let mut v4 = usn_v2(1);
        v4[4..6].copy_from_slice(&4_u16.to_le_bytes());
        assert_eq!(
            parse_usn_record(&v4),
            Err(RecordError::UnsupportedVersion(4))
        );
        let mut long = usn_v2(1);
        long[..4].copy_from_slice(&1000_u32.to_le_bytes());
        let mut short = usn_v2(1);
        short[..4].copy_from_slice(&20_u32.to_le_bytes());
        assert!(
            parse_usn_record(&long).is_err()
                && parse_usn_record(&short).is_err()
                && parse_usn_record(&[]).is_err()
        );

        let buf = with_cursor(
            900,
            &[
                journal_record(2, 7, 5, 800, reason::FILE_CREATE | reason::CLOSE, "a.exe"),
                journal_record(3, 9, 6, 850, reason::RENAME_NEW_NAME, "b.dll"),
            ],
        );
        let (next, records) = parse_read_journal(&buf).unwrap();
        assert_eq!((next, records.len()), (900, 2));
        let (a, b) = (&records[0], &records[1]);
        assert_eq!(
            (
                a.major_version,
                a.usn,
                a.timestamp,
                a.name.as_str(),
                a.name_lossy,
                a.is_directory(),
                a.attributes
            ),
            (2, 800, 1234, "a.exe", false, false, 0x20)
        );
        assert_eq!(
            (
                &a.file_reference[..8],
                &a.file_reference[8..],
                &a.parent_reference[..8]
            ),
            (&[7; 8][..], &[0; 8][..], &[5; 8][..])
        );
        assert!(
            a.has(reason::FILE_CREATE | reason::CLOSE)
                && !a.has(reason::FILE_DELETE | reason::CLOSE)
        );
        assert!(a.has_any(reason::FILE_DELETE | reason::CLOSE) && !a.has_any(reason::CONTENT));
        assert_eq!(
            (
                b.major_version,
                b.file_reference,
                b.parent_reference,
                b.name.as_str()
            ),
            (3, [9; 16], [6; 16], "b.dll")
        );
        assert_eq!(
            parse_read_journal(&with_cursor(5, &[])).unwrap(),
            (5, Vec::new())
        );
        assert_eq!(
            parse_enum_usn_data(&with_cursor(-1, &[journal_record(2, 1, 1, 0, 0, "x")]))
                .map(|(n, r)| (n, r.len()))
                .unwrap(),
            (u64::MAX, 1)
        );
        assert!(parse_enum_usn_data(&[1, 2]).is_err() && parse_read_journal(&[]).is_err());

        let mut dir = journal_record(2, 1, 1, 0, 0, "d");
        dir[52..56].copy_from_slice(&0x10_u32.to_le_bytes());
        assert!(parse_read_journal(&with_cursor(0, &[dir])).unwrap().1[0].is_directory());
        let mut odd = journal_record(2, 1, 1, 0, 0, "ab");
        odd[60..62].copy_from_slice(&0xd800_u16.to_le_bytes());
        let (_, r) = parse_read_journal(&with_cursor(0, &[odd])).unwrap();
        assert!(r[0].name_lossy && r[0].name.starts_with(char::REPLACEMENT_CHARACTER));

        let good = journal_record(2, 1, 1, 0, 0, "ok");
        let check = |bad: Vec<u8>, what: &str| {
            assert!(
                parse_read_journal(&with_cursor(0, &[good.clone(), bad])).is_err(),
                "{what}"
            )
        };
        for (len, what) in [(0_u32, "zero"), (40, "short"), (4096, "past")] {
            let mut r = good.clone();
            r[..4].copy_from_slice(&len.to_le_bytes());
            check(r, what);
        }
        let mut r = good.clone();
        r[4..6].copy_from_slice(&4_u16.to_le_bytes());
        check(r, "v4");
        for (len, off, what) in [
            (3_u16, 60_u16, "odd"),
            (0, 60, "empty"),
            (512, 60, "too long"),
            (4, 40, "in header"),
            (4, 62, "past"),
        ] {
            let mut r = good.clone();
            r[56..58].copy_from_slice(&len.to_le_bytes());
            r[58..60].copy_from_slice(&off.to_le_bytes());
            check(r, what);
        }
        for bad in ["a\\b", "a/b", "a\0b"] {
            check(journal_record(2, 1, 1, 0, 0, bad), bad);
        }
        let mut cut = with_cursor(0, std::slice::from_ref(&good));
        cut.truncate(cut.len() - 9);
        assert!(parse_read_journal(&cut).is_err());
        let mut v3 = journal_record(3, 1, 1, 0, 0, "x");
        v3[..4].copy_from_slice(&70_u32.to_le_bytes());
        check(v3, "short v3");

        let mut jb = vec![0_u8; 64];
        for (i, v) in [7_i64, 10, 500, 100, i64::MAX, 32 << 20]
            .into_iter()
            .enumerate()
        {
            jb[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        let j = parse_journal_data(&jb).unwrap();
        assert_eq!(
            j,
            JournalData {
                journal_id: 7,
                first_usn: 10,
                next_usn: 500,
                lowest_valid_usn: 100,
                max_usn: i64::MAX,
                maximum_size: 32 << 20
            }
        );
        assert!(
            j.can_resume(7, 100)
                && j.can_resume(7, 500)
                && !j.can_resume(8, 200)
                && !j.can_resume(7, 99)
                && !j.can_resume(7, 501)
        );
        assert!(parse_journal_data(&jb[..47]).is_err());
    }
}
