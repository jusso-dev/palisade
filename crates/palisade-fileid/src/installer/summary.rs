//! OLE `\u{5}SummaryInformation` property-set reader for Windows Installer packages.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::bytes::{u16_le, u32_le, u64_le};

const FMTID_SUMMARY: [u8; 16] = [
    0xe0, 0x85, 0x9f, 0xf2, 0xf9, 0x4f, 0x68, 0x10, 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3, 0xd9,
];

/// Maximum number of properties accepted in the summary section.
pub const MAX_PROPERTIES: usize = 64;
/// Maximum byte length of a single `VT_LPSTR` property value.
pub const MAX_STRING_LEN: usize = 64 * 1024;

pub(crate) mod pid {
    pub const CODEPAGE: u32 = 1;
    pub const TITLE: u32 = 2;
    pub const SUBJECT: u32 = 3;
    pub const AUTHOR: u32 = 4;
    pub const KEYWORDS: u32 = 5;
    pub const COMMENTS: u32 = 6;
    pub const TEMPLATE: u32 = 7;
    pub const LAST_AUTHOR: u32 = 8;
    pub const REVISION: u32 = 9;
    pub const EDIT_TIME: u32 = 10;
    pub const LAST_PRINTED: u32 = 11;
    pub const CREATED: u32 = 12;
    pub const LAST_SAVED: u32 = 13;
    pub const PAGE_COUNT: u32 = 14;
    pub const WORD_COUNT: u32 = 15;
    pub const CHAR_COUNT: u32 = 16;
    pub const APP_NAME: u32 = 18;
    pub const SECURITY: u32 = 19;
}

const VT_I2: u32 = 2;
const VT_I4: u32 = 3;
const VT_LPSTR: u32 = 30;
const VT_FILETIME: u32 = 64;

/// Typed value of one summary information property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyValue {
    /// 16-bit signed integer (`VT_I2`).
    I2(i16),
    /// 32-bit signed integer (`VT_I4`).
    I4(i32),
    /// Codepage-decoded string (`VT_LPSTR`) with its raw NUL-trimmed bytes.
    Text {
        /// Decoded text.
        text: String,
        /// Raw bytes before the first NUL terminator.
        raw: Vec<u8>,
    },
    /// Windows `FILETIME` (100 ns ticks since 1601-01-01 UTC).
    FileTime(u64),
}

/// Error returned when a summary information stream is malformed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SummaryError {
    /// Stream is truncated or has an invalid header field.
    Header(&'static str),
    /// Property is out of bounds, mistyped, or duplicated.
    Property(u32),
    /// Property count exceeds [`MAX_PROPERTIES`].
    TooManyProperties,
}

crate::impl_display_error!(SummaryError => {
    Self::Header(what) => "summary information header: {what}";
    Self::Property(id) => "summary information property {id} is malformed";
    Self::TooManyProperties => "too many summary information properties";
});

/// Decoded summary information property map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SummaryInfo {
    /// Properties keyed by numeric property ID.
    pub properties: BTreeMap<u32, PropertyValue>,
}

impl SummaryInfo {
    /// Returns the decoded text of property `id`, if present as `Text`.
    #[must_use]
    pub fn text(&self, id: u32) -> Option<&str> {
        match self.properties.get(&id) {
            Some(PropertyValue::Text { text, .. }) => Some(text),
            _ => None,
        }
    }

    /// Returns the integer value of property `id`, if present as `I2` or `I4`.
    #[must_use]
    pub fn int(&self, id: u32) -> Option<i32> {
        match self.properties.get(&id) {
            Some(PropertyValue::I4(v)) => Some(*v),
            Some(PropertyValue::I2(v)) => Some(i32::from(*v)),
            _ => None,
        }
    }

    /// Returns the `FILETIME` value of property `id`, if present.
    #[must_use]
    pub fn time(&self, id: u32) -> Option<u64> {
        match self.properties.get(&id) {
            Some(PropertyValue::FileTime(v)) => Some(*v),
            _ => None,
        }
    }
}

fn expected_type(id: u32) -> Option<u32> {
    use pid::*;
    Some(match id {
        CODEPAGE => VT_I2,
        TITLE | SUBJECT | AUTHOR | KEYWORDS | COMMENTS | TEMPLATE | LAST_AUTHOR | REVISION
        | APP_NAME => VT_LPSTR,
        EDIT_TIME | LAST_PRINTED | CREATED | LAST_SAVED => VT_FILETIME,
        PAGE_COUNT | WORD_COUNT | CHAR_COUNT | SECURITY => VT_I4,
        _ => return None,
    })
}

pub(crate) fn parse(
    data: &[u8],
    decode: impl Fn(&[u8], u32) -> (String, bool),
) -> Result<SummaryInfo, SummaryError> {
    if u16_le(data, 0) != Some(0xfffe) {
        return Err(SummaryError::Header("byte order"));
    }
    let sections = u32_le(data, 24).ok_or(SummaryError::Header("too short"))?;
    if sections == 0 || sections > 2 {
        return Err(SummaryError::Header("section count"));
    }
    if data.get(28..44) != Some(&FMTID_SUMMARY[..]) {
        return Err(SummaryError::Header("not summary information"));
    }
    let start = u32_le(data, 44)
        .and_then(|o| usize::try_from(o).ok())
        .ok_or(SummaryError::Header("section offset"))?;
    let section_len = u32_le(data, start)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(SummaryError::Header("section offset"))?;
    let section = start
        .checked_add(section_len)
        .and_then(|end| data.get(start..end))
        .filter(|s| s.len() >= 8)
        .ok_or(SummaryError::Header("section size"))?;
    let count = u32_le(section, 4)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(SummaryError::Header("property count"))?;
    if count > MAX_PROPERTIES {
        return Err(SummaryError::TooManyProperties);
    }
    let table_end = 8_usize
        .checked_add(
            count
                .checked_mul(8)
                .ok_or(SummaryError::Header("property table"))?,
        )
        .ok_or(SummaryError::Header("property table"))?;
    if table_end > section.len() {
        return Err(SummaryError::Header("property table"));
    }
    let entry = |i: usize| -> Option<(u32, usize)> {
        let at = 8 + 8 * i;
        let off = usize::try_from(u32_le(section, at + 4)?).ok()?;
        (off >= table_end && off < section.len()).then_some((u32_le(section, at)?, off))
    };
    let mut codepage = 0_u32;
    let mut saw_codepage = false;
    for i in 0..count {
        let (id, off) = entry(i).ok_or(SummaryError::Header("property table"))?;
        if id == pid::CODEPAGE {
            if saw_codepage || u32_le(section, off) != Some(VT_I2) {
                return Err(SummaryError::Property(id));
            }
            saw_codepage = true;
            codepage = u32::from(u16_le(section, off + 4).ok_or(SummaryError::Property(id))?);
        }
    }
    let mut out = SummaryInfo::default();
    for i in 0..count {
        let (id, off) = entry(i).ok_or(SummaryError::Header("property table"))?;
        let bad = || SummaryError::Property(id);
        let ty = u32_le(section, off).ok_or_else(bad)?;
        let Some(want) = expected_type(id) else {
            continue;
        };
        if ty != want {
            return Err(bad());
        }
        let value = match ty {
            VT_I2 => PropertyValue::I2(i16::from_le_bytes(
                u16_le(section, off + 4).ok_or_else(bad)?.to_le_bytes(),
            )),
            VT_I4 => PropertyValue::I4(i32::from_le_bytes(
                u32_le(section, off + 4).ok_or_else(bad)?.to_le_bytes(),
            )),
            VT_FILETIME => PropertyValue::FileTime(u64_le(section, off + 4).ok_or_else(bad)?),
            _ => {
                let len = u32_le(section, off + 4)
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|&n| n <= MAX_STRING_LEN)
                    .ok_or_else(bad)?;
                let bytes = section.get(off + 8..off + 8 + len).ok_or_else(bad)?;
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let raw = bytes.get(..end).unwrap_or_default().to_vec();
                PropertyValue::Text {
                    text: decode(&raw, codepage).0,
                    raw,
                }
            }
        };
        if out.properties.insert(id, value).is_some() {
            return Err(bad());
        }
    }
    Ok(out)
}

pub(crate) const TIME_PROPERTIES: [u32; 4] = [
    pid::EDIT_TIME,
    pid::LAST_PRINTED,
    pid::CREATED,
    pid::LAST_SAVED,
];

pub(crate) fn canonical_without_times(info: &SummaryInfo) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in &info.properties {
        if TIME_PROPERTIES.contains(id) {
            continue;
        }
        out.extend_from_slice(&id.to_le_bytes());
        match value {
            PropertyValue::I2(v) => {
                out.extend_from_slice(&VT_I2.to_le_bytes());
                out.extend_from_slice(&v.to_le_bytes());
            }
            PropertyValue::I4(v) => {
                out.extend_from_slice(&VT_I4.to_le_bytes());
                out.extend_from_slice(&v.to_le_bytes());
            }
            PropertyValue::Text { raw, .. } => {
                out.extend_from_slice(&VT_LPSTR.to_le_bytes());
                out.extend_from_slice(&u32::try_from(raw.len()).unwrap_or(u32::MAX).to_le_bytes());
                out.extend_from_slice(raw);
            }
            PropertyValue::FileTime(v) => {
                out.extend_from_slice(&VT_FILETIME.to_le_bytes());
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii(b: &[u8], _: u32) -> (String, bool) {
        (String::from_utf8_lossy(b).into_owned(), false)
    }

    fn stream(props: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let header = 8 + 8 * props.len();
        let (mut values, mut table) = (Vec::new(), Vec::new());
        for (id, ty, data) in props {
            table.extend_from_slice(&id.to_le_bytes());
            table.extend_from_slice(&u32::try_from(header + values.len()).unwrap().to_le_bytes());
            values.extend_from_slice(&ty.to_le_bytes());
            values.extend_from_slice(data);
            values.resize(values.len().next_multiple_of(4), 0);
        }
        let mut out = vec![0xfe, 0xff, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&FMTID_SUMMARY);
        out.extend_from_slice(&48_u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(header + values.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(props.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&table);
        out.extend_from_slice(&values);
        out
    }

    fn lpstr(s: &str) -> Vec<u8> {
        let mut v = u32::try_from(s.len() + 1).unwrap().to_le_bytes().to_vec();
        v.extend_from_slice(s.as_bytes());
        v.push(0);
        v
    }

    #[test]
    fn reads_typed_properties_and_rejects_malformed() {
        let mk = |t: u64| {
            stream(&[
                (pid::CODEPAGE, VT_I2, 1252_u16.to_le_bytes().to_vec()),
                (pid::REVISION, VT_LPSTR, lpstr("{GUID}")),
                (pid::PAGE_COUNT, VT_I4, 500_u32.to_le_bytes().to_vec()),
                (pid::CREATED, VT_FILETIME, t.to_le_bytes().to_vec()),
            ])
        };
        let info = parse(&mk(7), ascii).unwrap();
        assert_eq!(info.text(pid::REVISION), Some("{GUID}"));
        assert_eq!(
            (
                info.int(pid::PAGE_COUNT),
                info.int(pid::CODEPAGE),
                info.time(pid::CREATED)
            ),
            (Some(500), Some(1252), Some(7))
        );
        assert_eq!(
            canonical_without_times(&info),
            canonical_without_times(&parse(&mk(99), ascii).unwrap())
        );

        let mut long = lpstr("abc");
        long[0] = 200;
        assert_eq!(
            parse(
                &stream(&[(pid::REVISION, VT_I4, 1_u32.to_le_bytes().to_vec())]),
                ascii
            ),
            Err(SummaryError::Property(pid::REVISION))
        );
        assert_eq!(
            parse(
                &stream(&[
                    (pid::TITLE, VT_LPSTR, lpstr("a")),
                    (pid::TITLE, VT_LPSTR, lpstr("b"))
                ]),
                ascii
            ),
            Err(SummaryError::Property(pid::TITLE))
        );
        assert_eq!(
            parse(&stream(&[(pid::TITLE, VT_LPSTR, long)]), ascii),
            Err(SummaryError::Property(pid::TITLE))
        );
        // Property offset pointing inside the property table header must be rejected.
        let mut overlapping = stream(&[(pid::PAGE_COUNT, VT_I4, 1_u32.to_le_bytes().to_vec())]);
        // Section starts at offset 48; first entry's offset field is at 48 + 8 + 4 = 60.
        overlapping[60..64].copy_from_slice(&4_u32.to_le_bytes());
        assert_eq!(
            parse(&overlapping, ascii),
            Err(SummaryError::Header("property table"))
        );
        // Duplicate codepage property must be rejected before decoding strings.
        assert_eq!(
            parse(
                &stream(&[
                    (pid::CODEPAGE, VT_I2, 1252_u16.to_le_bytes().to_vec()),
                    (pid::CODEPAGE, VT_I2, 65001_u16.to_le_bytes().to_vec()),
                ]),
                ascii
            ),
            Err(SummaryError::Property(pid::CODEPAGE))
        );
        assert!(parse(b"", ascii).is_err());
    }
}
