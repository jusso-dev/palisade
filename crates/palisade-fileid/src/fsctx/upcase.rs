//! NTFS `$UpCase:$Info` CRC verification for case-folding compatibility (#332).

#![forbid(unsafe_code)]

use palisade_core::bytes::{u16_le, u32_le, u64_le};
pub use palisade_core::upcase::{STANDARD_UPCASE_CRC, upcase_unit};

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

/// Error returned while parsing an NTFS `FILE` record.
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
}

crate::impl_display_error!(FileRecordError => {
    Self::BadHeader => "not a valid NTFS file record";
    Self::BadAttribute { offset } => "malformed attribute at offset {offset} of the file record";
    Self::ShortInfo => "the $UpCase:$Info value is too short";
});

const ATTR_DATA: u32 = 0x80;
const ATTR_END: u32 = 0xFFFF_FFFF;
const USA_STRIDE: usize = 512;
const MAX_ATTRIBUTES: usize = 256;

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

/// Reads the CRC-64 from the resident `$Info` `$DATA` attribute of a `$UpCase` MFT record.
pub fn parse_upcase_info(record: &[u8]) -> Result<Option<u64>, FileRecordError> {
    if record.get(..4) != Some(b"FILE") {
        return Err(FileRecordError::BadHeader);
    }
    let mut record = record.to_vec();
    apply_fixups(&mut record).ok_or(FileRecordError::BadHeader)?;
    let first = usize::from(u16_le(&record, 20).ok_or(FileRecordError::BadHeader)?);
    let in_use = u32_le(&record, 24)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(FileRecordError::BadHeader)?;
    let record = record.get(..in_use).ok_or(FileRecordError::BadHeader)?;
    let mut offset = first;
    for _ in 0..MAX_ATTRIBUTES {
        let bad = FileRecordError::BadAttribute { offset };
        let kind = u32_le(record, offset).ok_or(bad)?;
        if kind == ATTR_END {
            return Ok(None);
        }
        let len = u32_le(record, offset.checked_add(4).ok_or(bad)?)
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

    fn file_record(attrs: &[(u32, &str, &[u8])], size: usize) -> Vec<u8> {
        let mut r = vec![0_u8; size];
        r[..4].copy_from_slice(b"FILE");
        let strides = size / USA_STRIDE;
        let first = (0x30 + 2 * (strides + 1)).next_multiple_of(8);
        r[4..6].copy_from_slice(&0x30_u16.to_le_bytes());
        r[6..8].copy_from_slice(&u16::try_from(strides + 1).unwrap().to_le_bytes());
        r[20..22].copy_from_slice(&u16::try_from(first).unwrap().to_le_bytes());
        let mut at = first;
        for (kind, name, value) in attrs {
            let units: Vec<u16> = name.encode_utf16().collect();
            let value_at = (24 + units.len() * 2).next_multiple_of(8);
            let len = (value_at + value.len()).next_multiple_of(8);
            r[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            r[at + 4..at + 8].copy_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
            r[at + 9] = u8::try_from(units.len()).unwrap();
            r[at + 10..at + 12].copy_from_slice(&24_u16.to_le_bytes());
            r[at + 16..at + 20].copy_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
            r[at + 20..at + 22].copy_from_slice(&u16::try_from(value_at).unwrap().to_le_bytes());
            for (i, u) in units.iter().enumerate() {
                r[at + 24 + 2 * i..at + 26 + 2 * i].copy_from_slice(&u.to_le_bytes());
            }
            r[at + value_at..at + value_at + value.len()].copy_from_slice(value);
            at += len;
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

    fn info(crc: u64) -> Vec<u8> {
        let mut v = vec![0_u8; 32];
        v[..4].copy_from_slice(&32_u32.to_le_bytes());
        v[8..16].copy_from_slice(&crc.to_le_bytes());
        v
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
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
