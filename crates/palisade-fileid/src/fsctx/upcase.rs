//! NTFS `$UpCase` `$Info` CRC and non-resident `$DATA` run parsing (#332, #397).

#![forbid(unsafe_code)]

use std::io;

use palisade_core::bytes::{u16_le, u32_le, u64_le};
pub use palisade_core::upcase::{
    STANDARD_UPCASE_CRC, UPCASE_BYTE_LEN, UPCASE_UNITS, UpcaseError, UpcaseTable, crc64,
    fold_with_table, upcase_unit,
};

/// Upcase table status recorded by an NTFS volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeUpcase {
    /// Matches [`STANDARD_UPCASE_CRC`] (Windows 7+ table).
    Standard,
    /// Non-standard CRC (older or custom table).
    Other(u64),
    /// No `$UpCase:$Info` stream recorded.
    Unrecorded,
}

impl VolumeUpcase {
    /// Classifies an optional `$UpCase:$Info` CRC-64.
    #[must_use]
    pub const fn from_crc(crc: Option<u64>) -> Self {
        match crc {
            Some(STANDARD_UPCASE_CRC) => Self::Standard,
            Some(c) => Self::Other(c),
            None => Self::Unrecorded,
        }
    }

    /// Returns whether names on this volume fold identically to [`super::fold_case`].
    #[must_use]
    pub const fn folds_as_standard(self) -> bool {
        matches!(self, Self::Standard)
    }
}

/// Error returned while parsing an NTFS `FILE` record or its `$DATA` runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileRecordError {
    /// Invalid `FILE` signature or out-of-range header field.
    BadHeader,
    /// Malformed or out-of-bounds attribute header.
    BadAttribute {
        /// Byte offset of the invalid attribute.
        offset: usize,
    },
    /// `$UpCase:$Info` resident payload is shorter than its CRC field.
    ShortInfo,
    /// No unnamed `$DATA` attribute was present in the file record.
    MissingData,
    /// Attribute is compressed or encrypted, which is unsupported for `$UpCase`.
    UnsupportedEncoding,
    /// Malformed, truncated, out-of-range, or overly long NTFS data-run list.
    BadDataRun {
        /// Byte offset within the data-run stream where decoding failed.
        offset: usize,
    },
}

crate::impl_display_error!(FileRecordError => {
    Self::BadHeader => "not a valid NTFS file record";
    Self::BadAttribute { offset } => "malformed attribute at offset {offset} of the file record";
    Self::ShortInfo => "the $UpCase:$Info value is too short";
    Self::MissingData => "no unnamed $DATA attribute in the $UpCase file record";
    Self::UnsupportedEncoding => "compressed or encrypted $UpCase $DATA attribute is unsupported";
    Self::BadDataRun { offset } => "malformed NTFS data run at offset {offset}";
});

/// One decoded NTFS non-resident mapping-pair run (#397).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataRun {
    /// Number of contiguous clusters in this run (always `>= 1`).
    pub cluster_count: u64,
    /// Starting Logical Cluster Number (LCN), or `None` for a sparse (zero-filled) run.
    pub lcn: Option<u64>,
}

/// Location of the unnamed `$DATA` stream inside MFT record 10 (`$UpCase`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpcaseDataLocation {
    /// Small resident payload (used in synthetic test fixtures).
    Resident(Vec<u8>),
    /// Non-resident cluster runs on the volume (standard 128 KiB `$UpCase`).
    NonResident {
        /// Logical byte length declared by the attribute's real-size field.
        data_size: u64,
        /// Decoded mapping-pair runs in VCN order.
        runs: Vec<DataRun>,
    },
}

/// Raw cluster-reading abstraction over an NTFS volume handle (#397).
///
/// On Windows, the production implementation reads clusters at
/// `lcn * bytes_per_cluster` from an elevated volume handle (`\\?\Volume{GUID}`);
/// tests and fuzzers supply in-memory volume images without OS I/O.
pub trait VolumeClusterReader {
    /// Size of one NTFS allocation cluster in bytes (e.g. `4096`).
    fn bytes_per_cluster(&self) -> u32;

    /// Reads exactly `buf.len()` bytes starting at Logical Cluster Number `lcn`.
    ///
    /// Callers guarantee `buf.len()` is a non-zero multiple of
    /// [`Self::bytes_per_cluster`] and does not exceed [`UPCASE_BYTE_LEN`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the cluster range is out of bounds or cannot be read.
    fn read_clusters(&mut self, lcn: u64, buf: &mut [u8]) -> io::Result<()>;
}

/// Why a volume's `$UpCase` table could not be read or verified (#397).
#[derive(Debug)]
pub enum ReadUpcaseError {
    /// MFT record 10 header, attribute, or data-run parsing failed.
    Record(FileRecordError),
    /// `$UpCase:$Info` stream was absent, so the table CRC cannot be cross-checked.
    MissingInfoCrc,
    /// Volume cluster size is invalid (zero, non-power-of-two, or too large).
    InvalidClusterSize(u32),
    /// Declared `$DATA` size or decoded runs do not cover [`UPCASE_BYTE_LEN`].
    InvalidDataSize {
        /// Declared or covered byte length.
        actual: u64,
    },
    /// Raw cluster I/O failed.
    Io(io::Error),
    /// Raw 128 KiB bytes failed CRC-64 or sanity validation.
    Table(UpcaseError),
}

impl std::fmt::Display for ReadUpcaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Record(e) => write!(f, "{e}"),
            Self::MissingInfoCrc => {
                f.write_str("volume has no $UpCase:$Info CRC to verify against")
            }
            Self::InvalidClusterSize(sz) => write!(f, "invalid NTFS cluster size: {sz}"),
            Self::InvalidDataSize { actual } => write!(
                f,
                "$UpCase $DATA covers {actual} bytes, expected {UPCASE_BYTE_LEN}"
            ),
            Self::Io(e) => write!(f, "failed to read $UpCase clusters: {e}"),
            Self::Table(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ReadUpcaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Table(e) => Some(e),
            Self::MissingInfoCrc | Self::InvalidClusterSize(_) | Self::InvalidDataSize { .. } => {
                None
            }
        }
    }
}

/// Outcome of loading and verifying a volume's own `$UpCase` table (#397).
#[derive(Debug)]
pub enum VolumeTableResult {
    /// `$DATA` was read, its CRC-64 matched `$Info`, and all sanity invariants held.
    Verified(UpcaseTable),
    /// Volume must be treated as unknown fold (ADR 0018 fail-closed).
    UnknownFold(ReadUpcaseError),
}

impl VolumeTableResult {
    /// Returns the verified table when available, or `None` for unknown-fold volumes.
    #[must_use]
    pub const fn table(&self) -> Option<&UpcaseTable> {
        match self {
            Self::Verified(t) => Some(t),
            Self::UnknownFold(_) => None,
        }
    }
}

const ATTR_DATA: u32 = 0x80;
const ATTR_END: u32 = 0xFFFF_FFFF;
const USA_STRIDE: usize = 512;
const MAX_ATTRIBUTES: usize = 256;
const NON_RESIDENT_HEADER_MIN: usize = 64;
const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
/// Maximum number of NTFS mapping-pair runs accepted in one `$UpCase` attribute.
pub const MAX_DATA_RUNS: usize = 4096;
const MAX_CLUSTER_BYTES: u32 = 2 * 1024 * 1024;

fn apply_fixups(record: &mut [u8]) -> Option<()> {
    let usa = usize::from(u16_le(record, 4)?);
    let count = usize::from(u16_le(record, 6)?);
    let usn = u16_le(record, usa)?;
    for i in 1..count {
        let end = i.checked_mul(USA_STRIDE)?;
        let saved = u16_le(record, usa.checked_add(i.checked_mul(2)?)?)?;
        let at = end.checked_sub(2)?;
        if u16_le(record, at)? == usn {
            record
                .get_mut(at..end)?
                .copy_from_slice(&saved.to_le_bytes());
        }
    }
    Some(())
}

fn prepare_record(record: &[u8]) -> Result<(Vec<u8>, usize), FileRecordError> {
    if record.get(..4) != Some(b"FILE") {
        return Err(FileRecordError::BadHeader);
    }
    let mut owned = record.to_vec();
    apply_fixups(&mut owned).ok_or(FileRecordError::BadHeader)?;
    let first = usize::from(u16_le(&owned, 20).ok_or(FileRecordError::BadHeader)?);
    let in_use = u32_le(&owned, 24)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(FileRecordError::BadHeader)?;
    if in_use > owned.len() || first > in_use {
        return Err(FileRecordError::BadHeader);
    }
    owned.truncate(in_use);
    Ok((owned, first))
}

/// Reads the CRC-64 from the resident `$Info` `$DATA` attribute of a `$UpCase` MFT record.
pub fn parse_upcase_info(record: &[u8]) -> Result<Option<u64>, FileRecordError> {
    let (record, mut offset) = prepare_record(record)?;
    for _ in 0..MAX_ATTRIBUTES {
        let bad = FileRecordError::BadAttribute { offset };
        let kind = u32_le(&record, offset).ok_or(bad)?;
        if kind == ATTR_END {
            return Ok(None);
        }
        let len = u32_le(&record, offset.checked_add(4).ok_or(bad)?)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(bad)?;
        let attr = (len >= 16)
            .then(|| record.get(offset..offset.checked_add(len)?))
            .flatten()
            .ok_or(bad)?;
        if kind == ATTR_DATA
            && attr.get(8) == Some(&0)
            && attribute_name(attr).ok_or(bad)? == "$Info"
        {
            let value_len = u32_le(attr, 16)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(bad)?;
            let value_at = usize::from(u16_le(attr, 20).ok_or(bad)?);
            let value = attr
                .get(value_at..value_at.checked_add(value_len).ok_or(bad)?)
                .ok_or(bad)?;
            return u64_le(value, 8).map(Some).ok_or(FileRecordError::ShortInfo);
        }
        offset = offset.checked_add(len).ok_or(bad)?;
    }
    Err(FileRecordError::BadAttribute { offset })
}

/// Decodes NTFS non-resident mapping-pair data runs from `bytes` (#397).
///
/// Bounded by [`MAX_DATA_RUNS`] and completely panic-free on arbitrary or
/// malicious input. Sparse runs (`offset_size == 0`) are returned with
/// `lcn: None`.
///
/// # Errors
///
/// Returns [`FileRecordError::BadDataRun`] if a run header, length, signed
/// LCN delta, or run count is malformed or overflows.
pub fn parse_data_runs(bytes: &[u8]) -> Result<Vec<DataRun>, FileRecordError> {
    let mut runs = Vec::new();
    let mut pos: usize = 0;
    let mut prev_lcn: i64 = 0;

    while let Some(&header) = bytes.get(pos) {
        if header == 0 {
            return Ok(runs);
        }
        if runs.len() >= MAX_DATA_RUNS {
            return Err(FileRecordError::BadDataRun { offset: pos });
        }
        let run_offset = pos;
        let len_size = usize::from(header & 0x0F);
        let off_size = usize::from(header >> 4);
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(FileRecordError::BadDataRun { offset: run_offset });
        }
        pos = pos
            .checked_add(1)
            .ok_or(FileRecordError::BadDataRun { offset: run_offset })?;

        let len_end = pos
            .checked_add(len_size)
            .ok_or(FileRecordError::BadDataRun { offset: run_offset })?;
        let len_bytes = bytes
            .get(pos..len_end)
            .ok_or(FileRecordError::BadDataRun { offset: run_offset })?;
        let mut cluster_count: u64 = 0;
        for (i, &b) in len_bytes.iter().enumerate() {
            cluster_count |= u64::from(b) << (i * 8);
        }
        if cluster_count == 0 {
            return Err(FileRecordError::BadDataRun { offset: run_offset });
        }
        pos = len_end;

        let lcn = if off_size == 0 {
            None
        } else {
            let off_end = pos
                .checked_add(off_size)
                .ok_or(FileRecordError::BadDataRun { offset: run_offset })?;
            let off_bytes = bytes
                .get(pos..off_end)
                .ok_or(FileRecordError::BadDataRun { offset: run_offset })?;
            let delta = decode_signed_le(off_bytes);
            let next_lcn = prev_lcn
                .checked_add(delta)
                .ok_or(FileRecordError::BadDataRun { offset: run_offset })?;
            let next_u64 = u64::try_from(next_lcn)
                .map_err(|_| FileRecordError::BadDataRun { offset: run_offset })?;
            prev_lcn = next_lcn;
            pos = off_end;
            Some(next_u64)
        };

        runs.push(DataRun { cluster_count, lcn });
    }

    // Missing terminating 0x00 byte before end of attribute slice.
    Err(FileRecordError::BadDataRun { offset: pos })
}

fn decode_signed_le(bytes: &[u8]) -> i64 {
    let negative = bytes.last().is_some_and(|&b| b & 0x80 != 0);
    let mut raw: u64 = if negative { u64::MAX } else { 0 };
    for (i, &b) in bytes.iter().enumerate() {
        let shift = i * 8;
        raw &= !(0xFF_u64 << shift);
        raw |= u64::from(b) << shift;
    }
    i64::from_ne_bytes(raw.to_ne_bytes())
}

/// Parses the unnamed `$DATA` attribute (resident or non-resident data runs)
/// from MFT record 10 (`$UpCase`) (#397).
///
/// # Errors
///
/// Returns [`FileRecordError`] if the record header, attributes, flags, or
/// mapping-pair data runs are malformed.
pub fn parse_upcase_data(record: &[u8]) -> Result<UpcaseDataLocation, FileRecordError> {
    let (record, mut offset) = prepare_record(record)?;
    for _ in 0..MAX_ATTRIBUTES {
        let bad = FileRecordError::BadAttribute { offset };
        let kind = u32_le(&record, offset).ok_or(bad)?;
        if kind == ATTR_END {
            return Err(FileRecordError::MissingData);
        }
        let len = u32_le(&record, offset.checked_add(4).ok_or(bad)?)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(bad)?;
        let attr = (len >= 16)
            .then(|| record.get(offset..offset.checked_add(len)?))
            .flatten()
            .ok_or(bad)?;
        let name_units = *attr.get(9).ok_or(bad)?;
        if kind == ATTR_DATA && name_units == 0 {
            let flags = u16_le(attr, 12).ok_or(bad)?;
            if flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_ENCRYPTED) != 0 {
                return Err(FileRecordError::UnsupportedEncoding);
            }
            match attr.get(8).copied() {
                Some(0) => {
                    let value_len = u32_le(attr, 16)
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or(bad)?;
                    let value_at = usize::from(u16_le(attr, 20).ok_or(bad)?);
                    let value = attr
                        .get(value_at..value_at.checked_add(value_len).ok_or(bad)?)
                        .ok_or(bad)?;
                    return Ok(UpcaseDataLocation::Resident(value.to_vec()));
                }
                Some(1) => {
                    if attr.len() < NON_RESIDENT_HEADER_MIN {
                        return Err(bad);
                    }
                    let start_vcn = u64_le(attr, 16).ok_or(bad)?;
                    let compression_unit = u16_le(attr, 34).ok_or(bad)?;
                    if start_vcn != 0 || compression_unit != 0 {
                        return Err(FileRecordError::UnsupportedEncoding);
                    }
                    let run_offset = usize::from(u16_le(attr, 32).ok_or(bad)?);
                    let data_size = u64_le(attr, 48).ok_or(bad)?;
                    let run_bytes = attr.get(run_offset..).ok_or(bad)?;
                    let runs = parse_data_runs(run_bytes)?;
                    return Ok(UpcaseDataLocation::NonResident { data_size, runs });
                }
                _ => return Err(bad),
            }
        }
        offset = offset.checked_add(len).ok_or(bad)?;
    }
    Err(FileRecordError::BadAttribute { offset })
}

/// Reads and verifies the volume's own 128 KiB `$UpCase` table from MFT record 10
/// and a raw [`VolumeClusterReader`] (#397).
///
/// The table is accepted only when:
/// 1. `$UpCase:$Info` supplies a claimed CRC-64;
/// 2. unnamed `$DATA` decodes cleanly and covers exactly [`UPCASE_BYTE_LEN`];
/// 3. the computed CRC-64 of the 128 KiB table matches `$Info`; and
/// 4. all [`UpcaseTable`] sanity invariants hold (idempotence, ASCII isolation,
///    and surrogate preservation).
///
/// # Errors
///
/// Returns [`ReadUpcaseError`] on any parse, I/O, CRC, or sanity failure.
pub fn read_upcase_table(
    record: &[u8],
    reader: &mut dyn VolumeClusterReader,
) -> Result<UpcaseTable, ReadUpcaseError> {
    let claimed_crc = parse_upcase_info(record)
        .map_err(ReadUpcaseError::Record)?
        .ok_or(ReadUpcaseError::MissingInfoCrc)?;
    let location = parse_upcase_data(record).map_err(ReadUpcaseError::Record)?;
    let raw = match location {
        UpcaseDataLocation::Resident(bytes) => {
            if bytes.len() != UPCASE_BYTE_LEN {
                return Err(ReadUpcaseError::InvalidDataSize {
                    actual: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                });
            }
            bytes
        }
        UpcaseDataLocation::NonResident { data_size, runs } => {
            let expected_size = u64::try_from(UPCASE_BYTE_LEN).unwrap_or(u64::MAX);
            if data_size != expected_size {
                return Err(ReadUpcaseError::InvalidDataSize { actual: data_size });
            }
            let bpc = reader.bytes_per_cluster();
            if bpc == 0 || !bpc.is_power_of_two() || bpc > MAX_CLUSTER_BYTES {
                return Err(ReadUpcaseError::InvalidClusterSize(bpc));
            }
            let bpc_usize =
                usize::try_from(bpc).map_err(|_| ReadUpcaseError::InvalidClusterSize(bpc))?;
            let mut out = vec![0u8; UPCASE_BYTE_LEN];
            let mut written: usize = 0;

            for run in runs {
                if written >= UPCASE_BYTE_LEN {
                    break;
                }
                let remaining_bytes = UPCASE_BYTE_LEN - written;
                let remaining_clusters = remaining_bytes.div_ceil(bpc_usize);
                let clusters_to_read = usize::try_from(run.cluster_count)
                    .unwrap_or(remaining_clusters)
                    .min(remaining_clusters);
                let bytes_to_read = clusters_to_read
                    .checked_mul(bpc_usize)
                    .ok_or(ReadUpcaseError::InvalidClusterSize(bpc))?;

                match run.lcn {
                    None => {
                        // Sparse NTFS run reads as zeros; `out` is already zeroed.
                        let advance = bytes_to_read.min(remaining_bytes);
                        written = written.saturating_add(advance);
                    }
                    Some(lcn) => {
                        if bytes_to_read <= remaining_bytes {
                            let end = written.saturating_add(bytes_to_read);
                            let dst = out.get_mut(written..end).ok_or(
                                ReadUpcaseError::InvalidDataSize {
                                    actual: u64::try_from(written).unwrap_or(u64::MAX),
                                },
                            )?;
                            reader
                                .read_clusters(lcn, dst)
                                .map_err(ReadUpcaseError::Io)?;
                            written = end;
                        } else {
                            // Cluster size larger than remaining bytes (e.g. tail cluster).
                            let mut scratch = vec![0u8; bytes_to_read];
                            reader
                                .read_clusters(lcn, &mut scratch)
                                .map_err(ReadUpcaseError::Io)?;
                            let dst = out.get_mut(written..UPCASE_BYTE_LEN).ok_or(
                                ReadUpcaseError::InvalidDataSize {
                                    actual: u64::try_from(written).unwrap_or(u64::MAX),
                                },
                            )?;
                            if let Some(src) = scratch.get(..dst.len()) {
                                dst.copy_from_slice(src);
                            }
                            written = UPCASE_BYTE_LEN;
                        }
                    }
                }
            }

            if written < UPCASE_BYTE_LEN {
                return Err(ReadUpcaseError::InvalidDataSize {
                    actual: u64::try_from(written).unwrap_or(u64::MAX),
                });
            }
            out
        }
    };

    UpcaseTable::from_le_bytes(&raw, Some(claimed_crc)).map_err(ReadUpcaseError::Table)
}

/// Loads a volume's `$UpCase` table, returning [`VolumeTableResult::UnknownFold`]
/// whenever verification fails (ADR 0018 fail-closed).
#[must_use]
pub fn load_volume_upcase(
    record: &[u8],
    reader: &mut dyn VolumeClusterReader,
) -> VolumeTableResult {
    match read_upcase_table(record, reader) {
        Ok(table) => VolumeTableResult::Verified(table),
        Err(err) => VolumeTableResult::UnknownFold(err),
    }
}

fn attribute_name(attr: &[u8]) -> Option<String> {
    let units = usize::from(*attr.get(9)?);
    let at = usize::from(u16_le(attr, 10)?);
    let raw = attr.get(at..at.checked_add(units.checked_mul(2)?)?)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemVolume {
        cluster_size: u32,
        clusters: Vec<Vec<u8>>,
    }

    impl MemVolume {
        fn new(cluster_size: u32, total_clusters: usize) -> Self {
            Self {
                cluster_size,
                clusters: vec![vec![0u8; cluster_size as usize]; total_clusters],
            }
        }

        fn write_cluster(&mut self, lcn: usize, data: &[u8]) {
            let dst = &mut self.clusters[lcn];
            let n = data.len().min(dst.len());
            dst[..n].copy_from_slice(&data[..n]);
        }
    }

    impl VolumeClusterReader for MemVolume {
        fn bytes_per_cluster(&self) -> u32 {
            self.cluster_size
        }

        fn read_clusters(&mut self, lcn: u64, buf: &mut [u8]) -> io::Result<()> {
            let bpc = self.cluster_size as usize;
            let count = buf.len() / bpc;
            let start = usize::try_from(lcn)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "lcn overflow"))?;
            let end = start
                .checked_add(count)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range overflow"))?;
            if end > self.clusters.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "cluster out of range",
                ));
            }
            for i in 0..count {
                buf[i * bpc..(i + 1) * bpc].copy_from_slice(&self.clusters[start + i]);
            }
            Ok(())
        }
    }

    enum TestAttr<'a> {
        Resident {
            kind: u32,
            name: &'a str,
            value: &'a [u8],
        },
        NonResident {
            kind: u32,
            name: &'a str,
            flags: u16,
            start_vcn: u64,
            data_size: u64,
            runs: &'a [u8],
        },
    }

    fn build_record(attrs: &[TestAttr<'_>], size: usize) -> Vec<u8> {
        let mut r = vec![0_u8; size];
        r[..4].copy_from_slice(b"FILE");
        let strides = size / USA_STRIDE;
        let first = (0x30 + 2 * (strides + 1)).next_multiple_of(8);
        r[4..6].copy_from_slice(&0x30_u16.to_le_bytes());
        r[6..8].copy_from_slice(&u16::try_from(strides + 1).unwrap().to_le_bytes());
        r[20..22].copy_from_slice(&u16::try_from(first).unwrap().to_le_bytes());
        let mut at = first;
        for attr in attrs {
            match attr {
                TestAttr::Resident { kind, name, value } => {
                    let units: Vec<u16> = name.encode_utf16().collect();
                    let value_at = (24 + units.len() * 2).next_multiple_of(8);
                    let len = (value_at + value.len()).next_multiple_of(8);
                    r[at..at + 4].copy_from_slice(&kind.to_le_bytes());
                    r[at + 4..at + 8].copy_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
                    r[at + 8] = 0;
                    r[at + 9] = u8::try_from(units.len()).unwrap();
                    r[at + 10..at + 12].copy_from_slice(&24_u16.to_le_bytes());
                    r[at + 16..at + 20]
                        .copy_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
                    r[at + 20..at + 22]
                        .copy_from_slice(&u16::try_from(value_at).unwrap().to_le_bytes());
                    for (i, u) in units.iter().enumerate() {
                        r[at + 24 + 2 * i..at + 26 + 2 * i].copy_from_slice(&u.to_le_bytes());
                    }
                    r[at + value_at..at + value_at + value.len()].copy_from_slice(value);
                    at += len;
                }
                TestAttr::NonResident {
                    kind,
                    name,
                    flags,
                    start_vcn,
                    data_size,
                    runs,
                } => {
                    let units: Vec<u16> = name.encode_utf16().collect();
                    let run_offset = (64 + units.len() * 2).next_multiple_of(8);
                    let len = (run_offset + runs.len()).next_multiple_of(8);
                    r[at..at + 4].copy_from_slice(&kind.to_le_bytes());
                    r[at + 4..at + 8].copy_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
                    r[at + 8] = 1;
                    r[at + 9] = u8::try_from(units.len()).unwrap();
                    r[at + 10..at + 12].copy_from_slice(&64_u16.to_le_bytes());
                    r[at + 12..at + 14].copy_from_slice(&flags.to_le_bytes());
                    r[at + 16..at + 24].copy_from_slice(&start_vcn.to_le_bytes());
                    r[at + 32..at + 34]
                        .copy_from_slice(&u16::try_from(run_offset).unwrap().to_le_bytes());
                    r[at + 48..at + 56].copy_from_slice(&data_size.to_le_bytes());
                    for (i, u) in units.iter().enumerate() {
                        r[at + 64 + 2 * i..at + 66 + 2 * i].copy_from_slice(&u.to_le_bytes());
                    }
                    r[at + run_offset..at + run_offset + runs.len()].copy_from_slice(runs);
                    at += len;
                }
            }
        }
        r[at..at + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        r[24..28].copy_from_slice(&u32::try_from(at + 8).unwrap().to_le_bytes());
        r[28..32].copy_from_slice(&u32::try_from(size).unwrap().to_le_bytes());
        let usn = 0x0007_u16;
        r[0x30..0x32].copy_from_slice(&usn.to_le_bytes());
        for i in 1..=strides {
            let end = i * USA_STRIDE;
            let pair = [r[end - 2], r[end - 1]];
            r[0x30 + 2 * i..0x32 + 2 * i].copy_from_slice(&pair);
            r[end - 2..end].copy_from_slice(&usn.to_le_bytes());
        }
        r
    }

    fn file_record(attrs: &[(u32, &str, &[u8])], size: usize) -> Vec<u8> {
        let converted: Vec<TestAttr<'_>> = attrs
            .iter()
            .map(|&(kind, name, value)| TestAttr::Resident { kind, name, value })
            .collect();
        build_record(&converted, size)
    }

    fn info(crc: u64) -> Vec<u8> {
        let mut v = vec![0_u8; 32];
        v[..4].copy_from_slice(&32_u32.to_le_bytes());
        v[8..16].copy_from_slice(&crc.to_le_bytes());
        v
    }

    fn standard_table_bytes() -> Vec<u8> {
        (0..=u16::MAX)
            .flat_map(|u| upcase_unit(u).to_le_bytes())
            .collect()
    }

    fn encode_run(count: u64, lcn_delta: Option<i64>) -> Vec<u8> {
        let count_bytes = count.to_le_bytes();
        let len_size = count_bytes
            .iter()
            .rposition(|&b| b != 0)
            .map_or(1, |idx| idx + 1);
        let mut out = Vec::new();
        match lcn_delta {
            None => {
                out.push(u8::try_from(len_size).unwrap());
                out.extend_from_slice(&count_bytes[..len_size]);
            }
            Some(delta) => {
                let dbytes = delta.to_le_bytes();
                let mut off_size = 8usize;
                while off_size > 1 {
                    let top = dbytes[off_size - 1];
                    let prev = dbytes[off_size - 2];
                    if (delta >= 0 && top == 0 && (prev & 0x80) == 0)
                        || (delta < 0 && top == 0xFF && (prev & 0x80) != 0)
                    {
                        off_size -= 1;
                    } else {
                        break;
                    }
                }
                out.push(u8::try_from((off_size << 4) | len_size).unwrap());
                out.extend_from_slice(&count_bytes[..len_size]);
                out.extend_from_slice(&dbytes[..off_size]);
            }
        }
        out
    }

    #[test]
    fn info_crc_fixups_and_errors() {
        let upcase = file_record(
            &[
                (0x10, "", &[0; 48]),
                (0x30, "", &[0; 0x44]),
                (ATTR_DATA, "", &[]),
                (ATTR_DATA, "$Info", &info(STANDARD_UPCASE_CRC)),
            ],
            1024,
        );
        let crc = parse_upcase_info(&upcase).unwrap();
        assert_eq!(crc, Some(STANDARD_UPCASE_CRC));
        assert_eq!(VolumeUpcase::from_crc(crc), VolumeUpcase::Standard);
        assert!(VolumeUpcase::Standard.folds_as_standard());

        let older = file_record(&[(ATTR_DATA, "$Info", &info(0xBB10_874C_965D_2502))], 1024);
        let v = VolumeUpcase::from_crc(parse_upcase_info(&older).unwrap());
        assert_eq!(v, VolumeUpcase::Other(0xBB10_874C_965D_2502));
        assert!(!v.folds_as_standard());

        let mut nonresident = file_record(&[(ATTR_DATA, "$Info", &info(1))], 1024);
        let first = usize::from(u16_le(&nonresident, 20).unwrap());
        nonresident[first + 8] = 1;
        assert_eq!(parse_upcase_info(&nonresident), Ok(None));
        assert_eq!(
            parse_upcase_info(&file_record(
                &[(ATTR_DATA, "", &[]), (ATTR_DATA, "$Inf0", &info(1))],
                1024
            )),
            Ok(None)
        );
        assert_eq!(VolumeUpcase::from_crc(None), VolumeUpcase::Unrecorded);
        assert!(!VolumeUpcase::Unrecorded.folds_as_standard());

        let mut r = file_record(
            &[
                (0x10, "", &vec![0xAB_u8; 400]),
                (ATTR_DATA, "$Info", &info(0x1122_3344_5566_7788)),
            ],
            1024,
        );
        assert_eq!(parse_upcase_info(&r), Ok(Some(0x1122_3344_5566_7788)));
        apply_fixups(&mut r).unwrap();
        assert_eq!(parse_upcase_info(&r), Ok(Some(0x1122_3344_5566_7788)));

        assert_eq!(parse_upcase_info(b""), Err(FileRecordError::BadHeader));
        assert_eq!(
            parse_upcase_info(b"BAAD\0\0\0\0"),
            Err(FileRecordError::BadHeader)
        );
        let good = file_record(&[(ATTR_DATA, "$Info", &info(1))], 1024);
        let first = usize::from(u16_le(&good, 20).unwrap());
        for (off, bytes) in [
            (24, &4096_u32.to_le_bytes()[..]),
            (4, &0xFFF0_u16.to_le_bytes()[..]),
        ] {
            let mut m = good.clone();
            m[off..off + bytes.len()].copy_from_slice(bytes);
            assert_eq!(parse_upcase_info(&m), Err(FileRecordError::BadHeader));
        }
        for len in [0_u32, 8, 0x1000] {
            let mut m = good.clone();
            m[first + 4..first + 8].copy_from_slice(&len.to_le_bytes());
            assert_eq!(
                parse_upcase_info(&m),
                Err(FileRecordError::BadAttribute { offset: first })
            );
        }
        let mut m = good.clone();
        m[first + 9] = 200;
        assert!(matches!(
            parse_upcase_info(&m),
            Err(FileRecordError::BadAttribute { .. })
        ));
        let mut m = good;
        m[first + 16..first + 20].copy_from_slice(&0x400_u32.to_le_bytes());
        assert!(matches!(
            parse_upcase_info(&m),
            Err(FileRecordError::BadAttribute { .. })
        ));
        assert_eq!(
            parse_upcase_info(&file_record(&[(ATTR_DATA, "$Info", &[0; 12])], 1024)),
            Err(FileRecordError::ShortInfo)
        );
        let mut m = file_record(&[(ATTR_DATA, "", &[])], 1024);
        let end = usize::try_from(u32_le(&m, 24).unwrap()).unwrap() - 8;
        m[end..end + 4].copy_from_slice(&0x10_u32.to_le_bytes());
        assert!(matches!(
            parse_upcase_info(&m),
            Err(FileRecordError::BadAttribute { .. })
        ));
        let endless: Vec<_> = (0..300).map(|_| (0x10, "", &[][..])).collect();
        assert!(matches!(
            parse_upcase_info(&file_record(&endless, 8192)),
            Err(FileRecordError::BadAttribute { .. })
        ));
        for e in [
            FileRecordError::BadHeader,
            FileRecordError::BadAttribute { offset: 3 },
            FileRecordError::ShortInfo,
            FileRecordError::MissingData,
            FileRecordError::UnsupportedEncoding,
            FileRecordError::BadDataRun { offset: 4 },
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn resident_upcase_table_loads_and_verifies() {
        let raw = standard_table_bytes();
        let rec = build_record(
            &[
                TestAttr::Resident {
                    kind: ATTR_DATA,
                    name: "",
                    value: &raw,
                },
                TestAttr::Resident {
                    kind: ATTR_DATA,
                    name: "$Info",
                    value: &info(STANDARD_UPCASE_CRC),
                },
            ],
            UPCASE_BYTE_LEN + 2048,
        );
        let mut vol = MemVolume::new(4096, 1);
        let table = read_upcase_table(&rec, &mut vol).unwrap();
        assert!(table.is_standard());
        assert_eq!(
            fold_with_table("Stra\u{df}e.exe", Some(&table)),
            "STRA\u{df}E.EXE"
        );
    }

    #[test]
    fn fragmented_non_resident_runs_with_negative_deltas_verify() {
        // 128 KiB = 32 clusters of 4 KiB, split into 3 fragments:
        // Fragment 1: 10 clusters at LCN 50 (+50)
        // Fragment 2: 12 clusters at LCN 10 (-40, negative signed delta!)
        // Fragment 3: 10 clusters at LCN 200 (+190)
        let mut table_units: Vec<u16> = (0..=u16::MAX).map(upcase_unit).collect();
        // Make it a custom sane Vista-style table (leave U+0247 unmapped).
        table_units[0x0247] = 0x0247;
        let raw: Vec<u8> = table_units.iter().flat_map(|u| u.to_le_bytes()).collect();
        let custom_crc = crc64(&raw);
        assert_ne!(custom_crc, STANDARD_UPCASE_CRC);

        let mut vol = MemVolume::new(4096, 256);
        for i in 0..10 {
            vol.write_cluster(50 + i, &raw[i * 4096..(i + 1) * 4096]);
        }
        for i in 0..12 {
            vol.write_cluster(10 + i, &raw[(10 + i) * 4096..(11 + i) * 4096]);
        }
        for i in 0..10 {
            vol.write_cluster(200 + i, &raw[(22 + i) * 4096..(23 + i) * 4096]);
        }

        let mut run_bytes = Vec::new();
        run_bytes.extend(encode_run(10, Some(50)));
        run_bytes.extend(encode_run(12, Some(-40)));
        run_bytes.extend(encode_run(10, Some(190)));
        run_bytes.push(0x00);

        let decoded = parse_data_runs(&run_bytes).unwrap();
        assert_eq!(
            decoded,
            vec![
                DataRun {
                    cluster_count: 10,
                    lcn: Some(50)
                },
                DataRun {
                    cluster_count: 12,
                    lcn: Some(10)
                },
                DataRun {
                    cluster_count: 10,
                    lcn: Some(200)
                },
            ]
        );

        let rec = build_record(
            &[
                TestAttr::NonResident {
                    kind: ATTR_DATA,
                    name: "",
                    flags: 0,
                    start_vcn: 0,
                    data_size: UPCASE_BYTE_LEN as u64,
                    runs: &run_bytes,
                },
                TestAttr::Resident {
                    kind: ATTR_DATA,
                    name: "$Info",
                    value: &info(custom_crc),
                },
            ],
            1024,
        );

        let loaded = load_volume_upcase(&rec, &mut vol);
        let table = loaded.table().expect("custom sane table should verify");
        assert_eq!(table.crc(), custom_crc);
        assert!(!table.is_standard());
        assert_eq!(table.fold("abc\u{0247}"), "ABC\u{0247}");

        // Claiming the standard CRC over the custom table must fail closed (UnknownFold).
        let spoofed = build_record(
            &[
                TestAttr::NonResident {
                    kind: ATTR_DATA,
                    name: "",
                    flags: 0,
                    start_vcn: 0,
                    data_size: UPCASE_BYTE_LEN as u64,
                    runs: &run_bytes,
                },
                TestAttr::Resident {
                    kind: ATTR_DATA,
                    name: "$Info",
                    value: &info(STANDARD_UPCASE_CRC),
                },
            ],
            1024,
        );
        match load_volume_upcase(&spoofed, &mut vol) {
            VolumeTableResult::UnknownFold(ReadUpcaseError::Table(UpcaseError::CrcMismatch {
                expected,
                actual,
            })) => {
                assert_eq!(expected, STANDARD_UPCASE_CRC);
                assert_eq!(actual, custom_crc);
            }
            other => panic!("expected CrcMismatch, got {other:?}"),
        }
    }

    #[test]
    fn sparse_runs_decode_and_fail_sanity_as_unknown_fold() {
        let mut run_bytes = Vec::new();
        run_bytes.extend(encode_run(4, None)); // sparse first 4 clusters (all zeros -> breaks ASCII)
        run_bytes.extend(encode_run(28, Some(10)));
        run_bytes.push(0x00);

        let decoded = parse_data_runs(&run_bytes).unwrap();
        assert_eq!(
            decoded,
            vec![
                DataRun {
                    cluster_count: 4,
                    lcn: None
                },
                DataRun {
                    cluster_count: 28,
                    lcn: Some(10)
                },
            ]
        );

        let raw = standard_table_bytes();
        let mut expected_bytes = vec![0u8; 4 * 4096];
        expected_bytes.extend_from_slice(&raw[4 * 4096..]);
        let sparse_crc = crc64(&expected_bytes);

        let mut vol = MemVolume::new(4096, 64);
        for i in 0..28 {
            vol.write_cluster(10 + i, &raw[(4 + i) * 4096..(5 + i) * 4096]);
        }

        let rec = build_record(
            &[
                TestAttr::NonResident {
                    kind: ATTR_DATA,
                    name: "",
                    flags: 0,
                    start_vcn: 0,
                    data_size: UPCASE_BYTE_LEN as u64,
                    runs: &run_bytes,
                },
                TestAttr::Resident {
                    kind: ATTR_DATA,
                    name: "$Info",
                    value: &info(sparse_crc),
                },
            ],
            1024,
        );

        // Even with a matching CRC, sparse zeros break ASCII mapping -> UnknownFold.
        assert!(matches!(
            load_volume_upcase(&rec, &mut vol),
            VolumeTableResult::UnknownFold(ReadUpcaseError::Table(
                UpcaseError::AsciiMappingInvalid { .. }
            ))
        ));
    }

    #[test]
    fn corrupt_and_malformed_data_runs_are_rejected_without_panic() {
        // Missing terminator.
        assert_eq!(
            parse_data_runs(&[0x11, 0x01, 0x05]),
            Err(FileRecordError::BadDataRun { offset: 3 })
        );
        // len_size == 0.
        assert_eq!(
            parse_data_runs(&[0x10, 0x01, 0x00]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // len_size > 8.
        assert_eq!(
            parse_data_runs(&[0x19, 0x01, 0x00]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // off_size > 8.
        assert_eq!(
            parse_data_runs(&[0x91, 0x01, 0x00]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // Truncated cluster length bytes.
        assert_eq!(
            parse_data_runs(&[0x14, 0x01, 0x02]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // Truncated LCN offset bytes.
        assert_eq!(
            parse_data_runs(&[0x41, 0x01, 0x02, 0x03]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // Zero cluster count.
        assert_eq!(
            parse_data_runs(&[0x11, 0x00, 0x05, 0x00]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // Negative resulting LCN (-1 from 0).
        assert_eq!(
            parse_data_runs(&[0x11, 0x01, 0xFF, 0x00]),
            Err(FileRecordError::BadDataRun { offset: 0 })
        );
        // Overflowing LCN addition.
        let mut overflow_runs = vec![0x81, 0x01];
        overflow_runs.extend_from_slice(&i64::MAX.to_le_bytes());
        overflow_runs.extend_from_slice(&[0x11, 0x01, 0x01, 0x00]);
        assert_eq!(
            parse_data_runs(&overflow_runs),
            Err(FileRecordError::BadDataRun { offset: 10 })
        );
        // Exceeding MAX_DATA_RUNS.
        let mut too_many = Vec::with_capacity((MAX_DATA_RUNS + 1) * 3 + 1);
        for _ in 0..=MAX_DATA_RUNS {
            too_many.extend_from_slice(&[0x11, 0x01, 0x01]);
        }
        too_many.push(0x00);
        assert_eq!(
            parse_data_runs(&too_many),
            Err(FileRecordError::BadDataRun {
                offset: MAX_DATA_RUNS * 3
            })
        );

        // Compressed/encrypted $DATA rejected.
        let compressed = build_record(
            &[TestAttr::NonResident {
                kind: ATTR_DATA,
                name: "",
                flags: ATTR_FLAG_COMPRESSED,
                start_vcn: 0,
                data_size: UPCASE_BYTE_LEN as u64,
                runs: &[0x11, 0x20, 0x01, 0x00],
            }],
            1024,
        );
        assert_eq!(
            parse_upcase_data(&compressed),
            Err(FileRecordError::UnsupportedEncoding)
        );
    }
}
