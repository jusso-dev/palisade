//! Strict zero-copy DER reader for Authenticode structures.

#![forbid(unsafe_code)]

use std::fmt;

use palisade_core::time::{days_from_civil, days_in_month};
use serde::Serialize;

pub(crate) mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const ENUMERATED: u8 = 0x0a;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const NUMERIC_STRING: u8 = 0x12;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const TELETEX_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const VISIBLE_STRING: u8 = 0x1a;
    pub const UNIVERSAL_STRING: u8 = 0x1c;
    pub const BMP_STRING: u8 = 0x1e;

    pub const fn context_cons(n: u8) -> u8 {
        0xa0 | n
    }

    pub const fn context_prim(n: u8) -> u8 {
        0x80 | n
    }
}

/// Kind of DER decoding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Asn1ErrorKind {
    /// Element header or content runs past the end of its container.
    Truncated,
    /// BER indefinite length (`0x80`), forbidden in DER.
    IndefiniteLength,
    /// Long-form length that fits short form or has a leading zero octet.
    NonMinimalLength,
    /// Length exceeds four octets or uses reserved `0xff`.
    LengthTooLarge,
    /// Multi-octet (high) tag number.
    HighTagNumber,
    /// Constructed elements nested past `MAX_DEPTH` (64).
    TooDeep,
    /// Found a different tag than required.
    UnexpectedTag {
        /// Required tag.
        expected: u8,
        /// Actual tag.
        found: u8,
    },
    /// Required element missing because its container ended.
    Missing {
        /// Required tag.
        expected: u8,
    },
    /// Unconsumed trailing bytes inside a container.
    TrailingData,
    /// Element content is invalid for its ASN.1 type.
    InvalidValue,
}

crate::impl_display!(Asn1ErrorKind => {
    Self::Truncated => "element runs past the end of its container";
    Self::IndefiniteLength => "indefinite length (BER) is not DER";
    Self::NonMinimalLength => "length is not minimally encoded";
    Self::LengthTooLarge => "length is too large";
    Self::HighTagNumber => "multi-octet tag numbers are not supported";
    Self::TooDeep => "elements are nested too deeply";
    Self::UnexpectedTag { expected, found } => "expected tag {expected:#04x}, found {found:#04x}";
    Self::Missing { expected } => "missing element with tag {expected:#04x}";
    Self::TrailingData => "unexpected data after the last element";
    Self::InvalidValue => "invalid value encoding";
});

/// DER decoding error with byte offset of the offending element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Asn1Error {
    /// Error kind.
    pub kind: Asn1ErrorKind,
    /// Element offset relative to the signature blob start.
    pub offset: usize,
}

crate::impl_display_error!(Asn1Error => {
    Self { kind, offset } => "{kind} at offset {offset:#x}";
});

pub(crate) type Result<T> = std::result::Result<T, Asn1Error>;

macro_rules! impl_from_asn1 {
    ($ty:ty) => {
        impl From<$crate::authenticode::asn1::Asn1Error> for $ty {
            fn from(e: $crate::authenticode::asn1::Asn1Error) -> Self {
                Self::Asn1(e)
            }
        }
    };
}
pub(crate) use impl_from_asn1;

pub(crate) const fn err(kind: Asn1ErrorKind, offset: usize) -> Asn1Error {
    Asn1Error { kind, offset }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
    pub offset: usize,
    pub content_offset: usize,
}

impl<'a> Tlv<'a> {
    pub fn reader(&self) -> Reader<'a> {
        Reader::new(self.content, self.content_offset)
    }

    pub const fn error(&self, kind: Asn1ErrorKind) -> Asn1Error {
        err(kind, self.offset)
    }

    pub fn expect(self, tag: u8) -> Result<Self> {
        if self.tag == tag {
            Ok(self)
        } else {
            Err(self.error(Asn1ErrorKind::UnexpectedTag {
                expected: tag,
                found: self.tag,
            }))
        }
    }

    pub fn inner(&self, tag: u8) -> Result<Self> {
        single(self.content, self.content_offset, tag)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(data: &'a [u8], base: usize) -> Self {
        Self { data, pos: 0, base }
    }

    pub const fn offset(&self) -> usize {
        self.base.saturating_add(self.pos)
    }

    pub const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub fn read_any(&mut self) -> Result<Tlv<'a>> {
        let start = self.pos;
        let at = self.offset();
        let trunc = || err(Asn1ErrorKind::Truncated, at);
        let tag = *self.data.get(start).ok_or_else(trunc)?;
        if tag & 0x1f == 0x1f {
            return Err(err(Asn1ErrorKind::HighTagNumber, at));
        }
        let len_at = start.checked_add(1).ok_or_else(trunc)?;
        let first = *self.data.get(len_at).ok_or_else(trunc)?;
        let (len, header) = match first {
            0x00..=0x7f => (usize::from(first), 2_usize),
            0x80 => return Err(err(Asn1ErrorKind::IndefiniteLength, at)),
            0xff => return Err(err(Asn1ErrorKind::LengthTooLarge, at)),
            _ => {
                let n = usize::from(first & 0x7f);
                if n > 4 {
                    return Err(err(Asn1ErrorKind::LengthTooLarge, at));
                }
                let octets_at = len_at.checked_add(1).ok_or_else(trunc)?;
                let octets = octets_at
                    .checked_add(n)
                    .and_then(|end| self.data.get(octets_at..end))
                    .ok_or_else(trunc)?;
                if octets.first() == Some(&0) {
                    return Err(err(Asn1ErrorKind::NonMinimalLength, at));
                }
                let value = octets
                    .iter()
                    .fold(0_u64, |acc, b| (acc << 8) | u64::from(*b));
                if value < 0x80 {
                    return Err(err(Asn1ErrorKind::NonMinimalLength, at));
                }
                let len =
                    usize::try_from(value).map_err(|_| err(Asn1ErrorKind::LengthTooLarge, at))?;
                (len, n.saturating_add(2))
            }
        };
        let content_start = start.checked_add(header).ok_or_else(trunc)?;
        let end = content_start.checked_add(len).ok_or_else(trunc)?;
        let (Some(content), Some(raw)) =
            (self.data.get(content_start..end), self.data.get(start..end))
        else {
            return Err(trunc());
        };
        self.pos = end;
        Ok(Tlv {
            tag,
            content,
            raw,
            offset: at,
            content_offset: self.base.saturating_add(content_start),
        })
    }

    pub fn read(&mut self, tag: u8) -> Result<Tlv<'a>> {
        if self.is_empty() {
            return Err(err(Asn1ErrorKind::Missing { expected: tag }, self.offset()));
        }
        self.read_any()?.expect(tag)
    }

    pub fn read_optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) {
            self.read_any().map(Some)
        } else {
            Ok(None)
        }
    }

    pub fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(err(Asn1ErrorKind::TrailingData, self.offset()))
        }
    }
}

pub(crate) fn single(data: &[u8], base: usize, tag: u8) -> Result<Tlv<'_>> {
    let mut reader = Reader::new(data, base);
    let tlv = reader.read(tag)?;
    reader.finish()?;
    Ok(tlv)
}

pub(crate) fn oid_bytes<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    let content = tlv.expect(tag::OID)?.content;
    let invalid = tlv.error(Asn1ErrorKind::InvalidValue);
    if !content.last().is_some_and(|last| last & 0x80 == 0) {
        return Err(invalid);
    }
    let mut arc_start = true;
    for byte in content {
        if arc_start && *byte == 0x80 {
            return Err(invalid);
        }
        arc_start = byte & 0x80 == 0;
    }
    Ok(content)
}

pub(crate) fn read_oid<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8]> {
    oid_bytes(&reader.read(tag::OID)?)
}

pub(crate) fn integer_bytes<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    let content = tlv.expect(tag::INTEGER)?.content;
    if content.is_empty() {
        return Err(tlv.error(Asn1ErrorKind::InvalidValue));
    }
    Ok(content)
}

pub(crate) fn minimal_integer<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    let content = integer_bytes(tlv)?;
    if let [first, second, ..] = content
        && ((*first == 0x00 && second & 0x80 == 0) || (*first == 0xff && second & 0x80 != 0))
    {
        return Err(tlv.error(Asn1ErrorKind::InvalidValue));
    }
    Ok(content)
}

pub(crate) fn read_small_uint(reader: &mut Reader<'_>) -> Result<u32> {
    small_uint(&reader.read(tag::INTEGER)?)
}

pub(crate) fn small_uint(tlv: &Tlv<'_>) -> Result<u32> {
    let content = tlv.content;
    if content.is_empty()
        || content.len() > 4
        || content.first().is_some_and(|b| b & 0x80 != 0)
        || matches!(content, [0x00, second, ..] if second & 0x80 == 0)
    {
        return Err(tlv.error(Asn1ErrorKind::InvalidValue));
    }
    Ok(content
        .iter()
        .fold(0_u32, |acc, b| (acc << 8) | u32::from(*b)))
}

pub(crate) fn unsigned_integer<'a>(tlv: &Tlv<'a>) -> Result<(&'a [u8], u32)> {
    let content = integer_bytes(tlv)?;
    if content.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(tlv.error(Asn1ErrorKind::InvalidValue));
    }
    let start = content
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(content.len());
    let magnitude = content.get(start..).unwrap_or_default();
    let bits = magnitude.first().map_or(0, |top| {
        u32::try_from(magnitude.len())
            .unwrap_or(u32::MAX)
            .saturating_sub(1)
            .saturating_mul(8)
            .saturating_add(8 - top.leading_zeros())
    });
    Ok((magnitude, bits))
}

pub(crate) fn bit_string_octets<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    match tlv.expect(tag::BIT_STRING)?.content.split_first() {
        Some((0, rest)) => Ok(rest),
        _ => Err(tlv.error(Asn1ErrorKind::InvalidValue)),
    }
}

fn bit_string_parts<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    let invalid = tlv.error(Asn1ErrorKind::InvalidValue);
    let (unused, rest) = tlv
        .expect(tag::BIT_STRING)?
        .content
        .split_first()
        .ok_or(invalid)?;
    match (unused, rest.last()) {
        (0, _) => Ok(rest),
        (1..=7, Some(last)) if last & ((1_u8 << unused) - 1) == 0 => Ok(rest),
        _ => Err(invalid),
    }
}

pub(crate) fn bit_string_flags(tlv: &Tlv<'_>) -> Result<u8> {
    Ok(bit_string_parts(tlv)?.first().copied().unwrap_or(0))
}

pub(crate) fn bit_string_flags16(tlv: &Tlv<'_>) -> Result<u16> {
    let rest = bit_string_parts(tlv)?;
    let byte = |i: usize| u16::from(rest.get(i).copied().unwrap_or(0));
    Ok((byte(0) << 8) | byte(1))
}

pub(crate) fn boolean(tlv: &Tlv<'_>) -> Result<bool> {
    match tlv.expect(tag::BOOLEAN)?.content {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(tlv.error(Asn1ErrorKind::InvalidValue)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecodedText {
    pub text: String,
    pub lossy: bool,
}

pub(crate) fn x509_text(tlv: &Tlv<'_>) -> Result<Option<DecodedText>> {
    let content = tlv.content;
    let invalid = tlv.error(Asn1ErrorKind::InvalidValue);
    let decoded = match tlv.tag {
        tag::UTF8_STRING => match std::str::from_utf8(content) {
            Ok(text) => DecodedText {
                text: text.to_owned(),
                lossy: false,
            },
            Err(_) => DecodedText {
                text: String::from_utf8_lossy(content).into_owned(),
                lossy: true,
            },
        },
        tag::PRINTABLE_STRING | tag::IA5_STRING | tag::VISIBLE_STRING | tag::NUMERIC_STRING => {
            let allowed = |b: u8| match tlv.tag {
                tag::NUMERIC_STRING => b.is_ascii_digit() || b == b' ',
                tag::PRINTABLE_STRING => b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b),
                tag::VISIBLE_STRING => b.is_ascii_graphic() || b == b' ',
                _ => b.is_ascii(),
            };
            let lossy = !content.iter().all(|b| allowed(*b));
            let text = content
                .iter()
                .map(|b| {
                    if b.is_ascii() {
                        char::from(*b)
                    } else {
                        char::REPLACEMENT_CHARACTER
                    }
                })
                .collect();
            DecodedText { text, lossy }
        }
        tag::TELETEX_STRING => DecodedText {
            text: std::str::from_utf8(content).map_or_else(
                |_| content.iter().map(|b| char::from(*b)).collect(),
                str::to_owned,
            ),
            lossy: false,
        },
        tag::BMP_STRING | tag::UNIVERSAL_STRING => {
            let wide = tlv.tag == tag::UNIVERSAL_STRING;
            let step = if wide { 4 } else { 2 };
            if !content.len().is_multiple_of(step) {
                return Err(invalid);
            }
            let mut lossy = false;
            let mut decode = |cp: u32| {
                char::from_u32(cp).unwrap_or_else(|| {
                    lossy = true;
                    char::REPLACEMENT_CHARACTER
                })
            };
            let text = if wide {
                content
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|q| decode(u32::from_be_bytes(*q)))
                    .collect()
            } else {
                content
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| decode(u32::from(u16::from_be_bytes(*p))))
                    .collect()
            };
            DecodedText { text, lossy }
        }
        _ => return Ok(None),
    };
    Ok(Some(decoded))
}

pub(crate) const MAX_DEPTH: usize = 64;

pub(crate) fn read_extension<'a>(r: &mut Reader<'a>) -> Result<(&'a [u8], bool, Tlv<'a>)> {
    let mut x = r.read(tag::SEQUENCE)?.reader();
    let id = read_oid(&mut x)?;
    let critical = match x.read_optional(tag::BOOLEAN)? {
        Some(flag) if boolean(&flag)? => true,
        Some(flag) => return Err(flag.error(Asn1ErrorKind::InvalidValue)),
        None => false,
    };
    let value = x.read(tag::OCTET_STRING)?;
    x.finish()?;
    Ok((id, critical, value))
}

pub(crate) fn push_capped<T: PartialEq>(list: &mut Vec<T>, item: T, max: usize, truncated: T) {
    if list.contains(&item) {
        return;
    }
    if list.len() < max {
        list.push(item);
    } else if !list.contains(&truncated) {
        list.push(truncated);
    }
}

pub(crate) fn validate(tlv: &Tlv<'_>) -> Result<()> {
    validate_impl(tlv, false)
}

pub(crate) fn validate_strict(tlv: &Tlv<'_>) -> Result<()> {
    validate_impl(tlv, true)
}

fn validate_impl(tlv: &Tlv<'_>, strict: bool) -> Result<()> {
    let mut stack = Vec::new();
    check_element(tlv, &mut stack, strict)?;
    while let Some(top) = stack.last_mut() {
        if top.is_empty() {
            stack.pop();
            continue;
        }
        let child = top.read_any()?;
        check_element(&child, &mut stack, strict)?;
    }
    Ok(())
}

fn check_element<'a>(element: &Tlv<'a>, stack: &mut Vec<Reader<'a>>, strict: bool) -> Result<()> {
    if strict {
        match element.tag {
            tag::INTEGER => return minimal_integer(element).map(|_| ()),
            tag::BOOLEAN => return boolean(element).map(|_| ()),
            tag::OID => return oid_bytes(element).map(|_| ()),
            tag::NULL if !element.content.is_empty() => {
                return Err(element.error(Asn1ErrorKind::InvalidValue));
            }
            _ => {}
        }
    }
    if element.tag & 0x20 != 0 {
        if stack.len() >= MAX_DEPTH {
            return Err(element.error(Asn1ErrorKind::TooDeep));
        }
        stack.push(element.reader());
    }
    Ok(())
}

pub(crate) const MAX_TEXT_CHARS: usize = 4096;

pub(crate) struct Text {
    pub text: String,
    pub truncated: bool,
}

pub(crate) fn bmp_text(content: &[u8], at: usize) -> Result<Text> {
    if !content.len().is_multiple_of(2) {
        return Err(err(Asn1ErrorKind::InvalidValue, at));
    }
    let units = content
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p))
        .take_while(|u| *u != 0);
    let (mut text, mut truncated) = (String::new(), false);
    for (count, c) in char::decode_utf16(units).enumerate() {
        if count >= MAX_TEXT_CHARS {
            truncated = true;
            break;
        }
        text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Ok(Text { text, truncated })
}

pub(crate) fn ascii_text(content: &[u8]) -> Text {
    let (mut text, mut truncated) = (String::new(), false);
    for (count, byte) in content.iter().take_while(|b| **b != 0).enumerate() {
        if count >= MAX_TEXT_CHARS {
            truncated = true;
            break;
        }
        text.push(if byte.is_ascii() {
            char::from(*byte)
        } else {
            char::REPLACEMENT_CHARACTER
        });
    }
    Text { text, truncated }
}

pub(crate) fn time(tlv: &Tlv<'_>) -> Result<i64> {
    let invalid = tlv.error(Asn1ErrorKind::InvalidValue);
    let text = tlv.content;
    let (year, rest) = match tlv.tag {
        tag::UTC_TIME => {
            let yy = digits(text.get(..2).ok_or(invalid)?).ok_or(invalid)?;
            (
                if yy < 50 { 2000 + yy } else { 1900 + yy },
                text.get(2..).ok_or(invalid)?,
            )
        }
        tag::GENERALIZED_TIME => (
            digits(text.get(..4).ok_or(invalid)?).ok_or(invalid)?,
            text.get(4..).ok_or(invalid)?,
        ),
        found => {
            return Err(tlv.error(Asn1ErrorKind::UnexpectedTag {
                expected: tag::UTC_TIME,
                found,
            }));
        }
    };
    let field = |at: usize| {
        rest.get(at..at.saturating_add(2))
            .and_then(digits)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or(invalid)
    };
    let (month, day, hour, minute, second) =
        (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    let tail = rest.get(10..).ok_or(invalid)?;
    let zone_ok = match (tlv.tag, tail) {
        (_, b"Z") => true,
        (tag::GENERALIZED_TIME, [b'.', fraction @ .., b'Z']) => {
            !fraction.is_empty() && fraction.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    };
    let year_i64 = i64::from(year);
    if !zone_ok
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year_i64, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid);
    }
    let days = days_from_civil(year_i64, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn digits(text: &[u8]) -> Option<u32> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    text.iter().try_fold(0_u32, |acc, d| {
        acc.checked_mul(10)?.checked_add(u32::from(d - b'0'))
    })
}

#[cfg(test)]
pub(crate) fn header(tag: u8, len: usize) -> Vec<u8> {
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let significant = bytes.get(skip..).unwrap_or_default();
        out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
        out.extend_from_slice(significant);
    }
    out
}

#[cfg(test)]
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    [header(tag, content.len()), content.to_vec()].concat()
}

/// ASN.1 object identifier stored as DER content octets.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId(Vec<u8>);

impl ObjectId {
    pub(crate) fn from_der(content: &[u8]) -> Self {
        Self(content.to_vec())
    }

    /// DER content octets of this OID.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Parses dotted-decimal form (e.g. `1.3.6.1.5.5.7.3.3`) into DER content octets.
    #[must_use]
    pub fn from_dotted(text: &str) -> Option<Self> {
        let mut arcs = text.split('.').map(|p| {
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse::<u64>().ok()
            } else {
                None
            }
        });
        let (first, second) = (arcs.next()??, arcs.next()??);
        let head = match first {
            0 | 1 if second < 40 => u128::from(first * 40 + second),
            2 => u128::from(second) + 80,
            _ => return None,
        };
        let mut out = Vec::new();
        push_base128(&mut out, head);
        for arc in arcs {
            push_base128(&mut out, u128::from(arc?));
        }
        Some(Self(out))
    }
}

fn push_base128(out: &mut Vec<u8>, mut rest: u128) {
    let mut groups = [0_u8; 19];
    let mut count = 0_usize;
    loop {
        if let Some(slot) = groups.get_mut(count) {
            *slot = u8::try_from(rest & 0x7f).unwrap_or(0);
        }
        count += 1;
        rest >>= 7;
        if rest == 0 {
            break;
        }
    }
    for (i, group) in groups.iter().take(count).enumerate().rev() {
        out.push(if i == 0 { *group } else { group | 0x80 });
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mut value, mut first) = (Some(0_u128), true);
        for byte in &self.0 {
            value = value
                .and_then(|v| v.checked_mul(128))
                .and_then(|v| v.checked_add(u128::from(byte & 0x7f)));
            if byte & 0x80 != 0 {
                continue;
            }
            let (prefix, rest) = if first {
                match value {
                    Some(v @ 0..=39) => ("0.", u64::try_from(v).ok()),
                    Some(v @ 40..=79) => ("1.", u64::try_from(v - 40).ok()),
                    Some(v) => ("2.", u64::try_from(v - 80).ok()),
                    None => ("2.", None),
                }
            } else {
                (".", value.and_then(|v| u64::try_from(v).ok()))
            };
            match rest {
                Some(n) => write!(f, "{prefix}{n}")?,
                None => write!(f, "{prefix}?")?,
            }
            first = false;
            value = Some(0);
        }
        Ok(())
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({self})")
    }
}

pub(crate) mod oid {
    pub const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    pub const SPC_INDIRECT_DATA: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
    pub const SPC_PE_IMAGE_DATA: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
    pub const SPC_SIPINFO: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x1e];
    pub const SIGNED_METADATA_ARC: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x07];
    pub const SPC_STATEMENT_TYPE: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0b];
    pub const SPC_SP_OPUS_INFO: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0c];
    pub const SPC_INDIVIDUAL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x15];
    pub const SPC_COMMERCIAL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x16];
    pub const PAGE_HASHES_V1: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x03, 0x01];
    pub const PAGE_HASHES_V2: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x03, 0x02];
    pub const NESTED_SIGNATURE: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];
    pub const RFC3161_TIMESTAMP: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
    pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    pub const SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
    pub const COUNTER_SIGNATURE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06];
    pub const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    pub const TST_INFO: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
    ];
    pub const TIMESTAMP_TOKEN: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e,
    ];
    pub const SIGNING_CERTIFICATE: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c,
    ];
    pub const SIGNING_CERTIFICATE_V2: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
    ];
    pub const CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];
    pub const REASON_CODE: &[u8] = &[0x55, 0x1d, 0x15];
    pub const INVALIDITY_DATE: &[u8] = &[0x55, 0x1d, 0x18];
    pub const MD2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02];
    pub const MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
    pub const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub const MD2_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x02];
    pub const MD5_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
    pub const SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
    pub const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    pub const SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    pub const SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const ECDSA_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub const ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    pub const ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
    pub const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    pub const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    pub const ED448: &[u8] = &[0x2b, 0x65, 0x71];
    pub const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    pub const ISSUER_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x12];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const CRL_DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1d, 0x1f];
    pub const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
    pub const MS_APPLICATION_POLICIES: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x15, 0x0a];
    pub const AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x23];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub const AUTHORITY_INFO_ACCESS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
    pub const AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    pub const AD_CA_ISSUERS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
    pub const QT_CPS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01];
    pub const QT_UNOTICE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02];
    pub const AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    pub const AT_SURNAME: &[u8] = &[0x55, 0x04, 0x04];
    pub const AT_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];
    pub const AT_COUNTRY: &[u8] = &[0x55, 0x04, 0x06];
    pub const AT_LOCALITY: &[u8] = &[0x55, 0x04, 0x07];
    pub const AT_STATE: &[u8] = &[0x55, 0x04, 0x08];
    pub const AT_STREET: &[u8] = &[0x55, 0x04, 0x09];
    pub const AT_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
    pub const AT_ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 0x04, 0x0b];
    pub const AT_TITLE: &[u8] = &[0x55, 0x04, 0x0c];
    pub const AT_BUSINESS_CATEGORY: &[u8] = &[0x55, 0x04, 0x0f];
    pub const AT_POSTAL_CODE: &[u8] = &[0x55, 0x04, 0x11];
    pub const AT_GIVEN_NAME: &[u8] = &[0x55, 0x04, 0x2a];
    pub const AT_INITIALS: &[u8] = &[0x55, 0x04, 0x2b];
    pub const AT_EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
    pub const AT_DOMAIN_COMPONENT: &[u8] =
        &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];
    pub const AT_JURISDICTION_LOCALITY: &[u8] = &[
        0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3c, 0x02, 0x01, 0x01,
    ];
    pub const AT_JURISDICTION_STATE: &[u8] = &[
        0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3c, 0x02, 0x01, 0x02,
    ];
    pub const AT_JURISDICTION_COUNTRY: &[u8] = &[
        0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3c, 0x02, 0x01, 0x03,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_one(data: &[u8]) -> Result<Tlv<'_>> {
        Reader::new(data, 0).read_any()
    }

    #[test]
    fn lengths_tags_and_trailing() {
        let tlv = read_one(&[0x04, 0x02, 0xaa, 0xbb]).unwrap();
        assert_eq!(
            (tlv.tag, tlv.content, tlv.content_offset),
            (0x04, &[0xaa, 0xbb][..], 2)
        );
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend(std::iter::repeat_n(7, 0x80));
        let tlv = read_one(&long).unwrap();
        assert_eq!((tlv.content.len(), tlv.raw.len()), (0x80, long.len()));

        for (data, expected) in [
            (
                &[0x30, 0x80, 0x00, 0x00][..],
                Asn1ErrorKind::IndefiniteLength,
            ),
            (
                &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5],
                Asn1ErrorKind::NonMinimalLength,
            ),
            (&[0x04, 0x82, 0x00, 0x90], Asn1ErrorKind::NonMinimalLength),
            (&[0x04, 0x85, 1, 0, 0, 0, 0], Asn1ErrorKind::LengthTooLarge),
            (&[0x04, 0xff], Asn1ErrorKind::LengthTooLarge),
            (
                &[0x04, 0x84, 0x7f, 0xff, 0xff, 0xff],
                Asn1ErrorKind::Truncated,
            ),
            (&[0x04, 0x03, 1], Asn1ErrorKind::Truncated),
            (&[0x04], Asn1ErrorKind::Truncated),
            (&[], Asn1ErrorKind::Truncated),
            (&[0x1f, 0x81, 0x00], Asn1ErrorKind::HighTagNumber),
        ] {
            assert_eq!(read_one(data).unwrap_err().kind, expected);
        }

        let mut r = Reader::new(&[0x05, 0x00, 0x02, 0x01, 0x07], 10);
        assert_eq!(
            r.clone().read(tag::INTEGER).unwrap_err(),
            err(
                Asn1ErrorKind::UnexpectedTag {
                    expected: tag::INTEGER,
                    found: tag::NULL
                },
                10
            )
        );
        assert!(r.read_optional(tag::INTEGER).unwrap().is_none());
        r.read(tag::NULL).unwrap();
        assert_eq!(
            r.finish().unwrap_err(),
            err(Asn1ErrorKind::TrailingData, 12)
        );
        assert_eq!(read_small_uint(&mut r).unwrap(), 7);
        r.finish().unwrap();
        assert_eq!(
            r.read(tag::NULL).unwrap_err().kind,
            Asn1ErrorKind::Missing {
                expected: tag::NULL
            }
        );
        assert_eq!(
            single(&[0x05, 0x00, 0x00], 0, tag::NULL).unwrap_err().kind,
            Asn1ErrorKind::TrailingData
        );

        for len in [
            0_usize, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x1_0000, 0x100_0000,
        ] {
            let mut der = header(tag::OCTET_STRING, len);
            der.resize(der.len() + len, 0);
            assert_eq!(read_one(&der).unwrap().content.len(), len);
        }
    }

    #[test]
    fn object_identifiers_and_catalogue() {
        use oid::*;
        assert_eq!(
            ObjectId::from_der(
                oid_bytes(&read_one(&[0x06, 0x03, 0x2b, 0x65, 0x70]).unwrap()).unwrap()
            )
            .to_string(),
            "1.3.101.112"
        );
        for bad in [
            &[0x06, 0x00][..],
            &[0x06, 0x01, 0x81],
            &[0x06, 0x02, 0x80, 0x01],
        ] {
            assert_eq!(
                oid_bytes(&read_one(bad).unwrap()).unwrap_err().kind,
                Asn1ErrorKind::InvalidValue
            );
        }
        assert_eq!(
            ObjectId::from_der(&[
                0x2b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
            ])
            .to_string(),
            "1.3.?"
        );

        for o in [
            SIGNED_DATA,
            SPC_INDIRECT_DATA,
            SPC_PE_IMAGE_DATA,
            SPC_STATEMENT_TYPE,
            SPC_SP_OPUS_INFO,
            SPC_INDIVIDUAL,
            SPC_COMMERCIAL,
            PAGE_HASHES_V1,
            PAGE_HASHES_V2,
            NESTED_SIGNATURE,
            RFC3161_TIMESTAMP,
            CONTENT_TYPE,
            MESSAGE_DIGEST,
            SIGNING_TIME,
            COUNTER_SIGNATURE,
            DATA,
            TST_INFO,
            TIMESTAMP_TOKEN,
            SIGNING_CERTIFICATE,
            SIGNING_CERTIFICATE_V2,
            CRL_NUMBER,
            REASON_CODE,
            INVALIDITY_DATE,
            MD2,
            MD5,
            SHA1,
            SHA256,
            SHA384,
            SHA512,
            RSA_ENCRYPTION,
            MD2_WITH_RSA,
            MD5_WITH_RSA,
            SHA1_WITH_RSA,
            MGF1,
            RSASSA_PSS,
            SHA256_WITH_RSA,
            SHA384_WITH_RSA,
            SHA512_WITH_RSA,
            EC_PUBLIC_KEY,
            ECDSA_WITH_SHA1,
            ECDSA_WITH_SHA256,
            ECDSA_WITH_SHA384,
            ECDSA_WITH_SHA512,
            P256,
            P384,
            P521,
            ED25519,
            ED448,
            SUBJECT_KEY_IDENTIFIER,
            KEY_USAGE,
            SUBJECT_ALT_NAME,
            ISSUER_ALT_NAME,
            BASIC_CONSTRAINTS,
            CRL_DISTRIBUTION_POINTS,
            CERTIFICATE_POLICIES,
            MS_APPLICATION_POLICIES,
            AUTHORITY_KEY_IDENTIFIER,
            EXT_KEY_USAGE,
            AUTHORITY_INFO_ACCESS,
            AD_OCSP,
            AD_CA_ISSUERS,
            AT_COMMON_NAME,
            AT_SURNAME,
            AT_SERIAL_NUMBER,
            AT_COUNTRY,
            AT_LOCALITY,
            AT_STATE,
            AT_STREET,
            AT_ORGANIZATION,
            AT_ORGANIZATIONAL_UNIT,
            AT_TITLE,
            AT_BUSINESS_CATEGORY,
            AT_POSTAL_CODE,
            AT_GIVEN_NAME,
            AT_INITIALS,
            AT_EMAIL,
            AT_DOMAIN_COMPONENT,
            AT_JURISDICTION_LOCALITY,
            AT_JURISDICTION_STATE,
            AT_JURISDICTION_COUNTRY,
        ] {
            assert!(
                oid_bytes(&read_one(&tlv(tag::OID, o)).unwrap()).is_ok(),
                "{:?}",
                ObjectId::from_der(o)
            );
        }
        for (o, expected) in [
            (SIGNED_DATA, "1.2.840.113549.1.7.2"),
            (SHA256, "2.16.840.1.101.3.4.2.1"),
            (NESTED_SIGNATURE, "1.3.6.1.4.1.311.2.4.1"),
            (SPC_PE_IMAGE_DATA, "1.3.6.1.4.1.311.2.1.15"),
            (RFC3161_TIMESTAMP, "1.3.6.1.4.1.311.3.3.1"),
            (PAGE_HASHES_V2, "1.3.6.1.4.1.311.2.3.2"),
            (ECDSA_WITH_SHA384, "1.2.840.10045.4.3.3"),
            (P521, "1.3.132.0.35"),
            (RSASSA_PSS, "1.2.840.113549.1.1.10"),
            (SUBJECT_KEY_IDENTIFIER, "2.5.29.14"),
            (AUTHORITY_INFO_ACCESS, "1.3.6.1.5.5.7.1.1"),
            (AD_CA_ISSUERS, "1.3.6.1.5.5.7.48.2"),
            (AT_EMAIL, "1.2.840.113549.1.9.1"),
            (AT_DOMAIN_COMPONENT, "0.9.2342.19200300.100.1.25"),
            (AT_JURISDICTION_COUNTRY, "1.3.6.1.4.1.311.60.2.1.3"),
            (AT_INITIALS, "2.5.4.43"),
            (TST_INFO, "1.2.840.113549.1.9.16.1.4"),
            (TIMESTAMP_TOKEN, "1.2.840.113549.1.9.16.2.14"),
            (SIGNING_CERTIFICATE_V2, "1.2.840.113549.1.9.16.2.47"),
            (REASON_CODE, "2.5.29.21"),
            (INVALIDITY_DATE, "2.5.29.24"),
        ] {
            assert_eq!(ObjectId::from_der(o).to_string(), expected);
        }
        for text in [
            "1.3.6.1.5.5.7.3.3",
            "2.5.29.37.0",
            "0.9.2342.19200300.100.1.25",
            "1.3.6.1.4.1.311.10.3.13",
            "2.999.1",
            "2.18446744073709551615",
            "2.18446744073709551615.18446744073709551615",
            "1.39",
            "0.0",
        ] {
            let p = ObjectId::from_dotted(text).unwrap();
            assert_eq!(p.to_string(), text);
            assert!(
                oid_bytes(&read_one(&tlv(tag::OID, p.as_bytes())).unwrap()).is_ok(),
                "{text}"
            );
        }
        assert_eq!(
            ObjectId::from_dotted("1.3.6.1.5.5.7.3.3").unwrap(),
            ObjectId::from_der(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03])
        );
        for bad in [
            "",
            "1",
            "3.1",
            "1.40",
            "0.40",
            "1..2",
            "1.2.",
            ".1.2",
            "1.2.x",
            "1.-2",
            "+1.2",
            "1.2.3 ",
            "1.18446744073709551616",
            "2.18446744073709551616",
        ] {
            assert_eq!(ObjectId::from_dotted(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn integers_bit_strings_booleans_and_validate() {
        assert_eq!(
            unsigned_integer(&read_one(&[0x02, 0x03, 0x00, 0x80, 0x01]).unwrap()).unwrap(),
            (&[0x80, 0x01][..], 16)
        );
        assert!(unsigned_integer(&read_one(&[0x02, 0x01, 0x80]).unwrap()).is_err());
        assert!(integer_bytes(&read_one(&[0x02, 0x00]).unwrap()).is_err());
        assert_eq!(
            read_small_uint(&mut Reader::new(&[0x02, 0x01, 0x03], 0)).unwrap(),
            3
        );
        assert!(read_small_uint(&mut Reader::new(&[0x02, 0x05, 1, 0, 0, 0, 0], 0)).is_err());
        assert!(read_small_uint(&mut Reader::new(&[0x02, 0x02, 0x00, 0x01], 0)).is_err());
        for valid_int in [
            &[0x02, 0x01, 0x00][..],
            &[0x02, 0x01, 0x7f],
            &[0x02, 0x02, 0x00, 0x80],
            &[0x02, 0x01, 0x80],
            &[0x02, 0x02, 0xff, 0x7f],
        ] {
            validate_strict(&read_one(valid_int).unwrap()).unwrap();
        }
        for non_minimal_int in [
            &[0x02, 0x02, 0x00, 0x00][..],
            &[0x02, 0x02, 0x00, 0x01],
            &[0x02, 0x02, 0x00, 0x7f],
            &[0x02, 0x02, 0xff, 0x80],
            &[0x02, 0x02, 0xff, 0xff],
        ] {
            assert_eq!(
                validate_strict(&read_one(non_minimal_int).unwrap())
                    .unwrap_err()
                    .kind,
                Asn1ErrorKind::InvalidValue
            );
        }

        validate(&read_one(&[0x30, 0x06, 0x31, 0x02, 0x05, 0x00, 0x04, 0x00]).unwrap()).unwrap();
        assert_eq!(
            validate(&read_one(&[0x30, 0x04, 0x31, 0x02, 0x04, 0x05]).unwrap())
                .unwrap_err()
                .kind,
            Asn1ErrorKind::Truncated
        );
        assert_eq!(
            validate(&read_one(&[0xa0, 0x04, 0x30, 0x80, 0x00, 0x00]).unwrap())
                .unwrap_err()
                .kind,
            Asn1ErrorKind::IndefiniteLength
        );
        validate(&read_one(&[0x04, 0x02, 0x30, 0x80]).unwrap()).unwrap();
        let deep = (0..=MAX_DEPTH).fold(vec![0x05, 0x00], |d, _| tlv(tag::SEQUENCE, &d));
        assert_eq!(
            validate(&read_one(&deep).unwrap()).unwrap_err().kind,
            Asn1ErrorKind::TooDeep
        );

        assert_eq!(
            bit_string_octets(&read_one(&[0x03, 0x03, 0x00, 0xab, 0xcd]).unwrap()).unwrap(),
            &[0xab, 0xcd]
        );
        let padded = read_one(&[0x03, 0x02, 0x01, 0xfe]).unwrap();
        assert!(bit_string_octets(&padded).is_err());
        assert_eq!(bit_string_flags(&padded).unwrap(), 0xfe);
        assert!(bit_string_flags(&read_one(&[0x03, 0x02, 0x07, 0xff]).unwrap()).is_err());
        assert_eq!(
            bit_string_flags(&read_one(&[0x03, 0x02, 0x07, 0x80]).unwrap()).unwrap(),
            0x80
        );
        assert_eq!(
            bit_string_flags(&read_one(&[0x03, 0x01, 0x00]).unwrap()).unwrap(),
            0
        );
        assert!(bit_string_flags(&read_one(&[0x03, 0x01, 0x03]).unwrap()).is_err());

        assert_eq!(
            bit_string_flags16(&read_one(&[0x03, 0x03, 0x07, 0x86, 0x80]).unwrap()).unwrap(),
            0x8680
        );
        assert_eq!(
            bit_string_flags16(&read_one(&[0x03, 0x02, 0x01, 0x86]).unwrap()).unwrap(),
            0x8600
        );
        assert_eq!(
            bit_string_flags16(&read_one(&[0x03, 0x01, 0x00]).unwrap()).unwrap(),
            0
        );
        for bad in [
            &[0x03, 0x00][..],
            &[0x03, 0x01, 0x01],
            &[0x03, 0x02, 0x01, 0x87],
            &[0x03, 0x02, 0x08, 0x00],
        ] {
            assert!(bit_string_flags16(&read_one(bad).unwrap()).is_err());
        }
        assert!(boolean(&read_one(&[0x01, 0x01, 0xff]).unwrap()).unwrap());
        assert!(!boolean(&read_one(&[0x01, 0x01, 0x00]).unwrap()).unwrap());
        for bad in [
            &[0x01, 0x01, 0x01][..],
            &[0x01, 0x00],
            &[0x01, 0x02, 0xff, 0xff],
        ] {
            assert!(boolean(&read_one(bad).unwrap()).is_err());
        }
    }

    #[test]
    fn strings_and_times() {
        let text = |t: u8, c: &[u8]| x509_text(&read_one(&tlv(t, c)).unwrap());
        let ok = |t: u8, c: &[u8]| text(t, c).unwrap().unwrap();
        for (t, bytes, exp_text, exp_lossy) in [
            (tag::UTF8_STRING, "Tésts".as_bytes(), "Tésts", false),
            (tag::PRINTABLE_STRING, b"a\0b", "a\0b", true),
            (tag::UTF8_STRING, b"a\0b", "a\0b", false),
            (tag::UTF8_STRING, b"a\xffb", "a\u{FFFD}b", true),
            (tag::IA5_STRING, b"a\x80", "a\u{FFFD}", true),
            (tag::TELETEX_STRING, b"caf\xe9", "café", false),
            (tag::TELETEX_STRING, b"caf\xc3\xa9", "café", false),
            (tag::NUMERIC_STRING, b"A1", "A1", true),
            (tag::NUMERIC_STRING, b"12 34", "12 34", false),
            (tag::PRINTABLE_STRING, b"A&B", "A&B", true),
            (tag::PRINTABLE_STRING, b"a@b", "a@b", true),
            (
                tag::PRINTABLE_STRING,
                b"Tests, Pty (AU) 'x'+-./:=?",
                "Tests, Pty (AU) 'x'+-./:=?",
                false,
            ),
            (tag::VISIBLE_STRING, b"a\tb", "a\tb", true),
            (tag::VISIBLE_STRING, b"a@b~", "a@b~", false),
            (tag::IA5_STRING, b"a@b\t", "a@b\t", false),
            (tag::BMP_STRING, &[0x00, 0x41, 0x00, 0xe9], "Aé", false),
            (tag::BMP_STRING, &[0xd8, 0x00], "\u{FFFD}", true),
            (
                tag::BMP_STRING,
                &[0x00, 0x41, 0xd8, 0x3d, 0xde, 0x00],
                "A\u{FFFD}\u{FFFD}",
                true,
            ),
            (
                tag::UNIVERSAL_STRING,
                &[0, 0, 0, 0x41, 0, 1, 0xf6, 0x00],
                "A\u{1F600}",
                false,
            ),
            (tag::UNIVERSAL_STRING, &[0, 0x11, 0, 0], "\u{FFFD}", true),
        ] {
            assert_eq!(
                ok(t, bytes),
                DecodedText {
                    text: exp_text.into(),
                    lossy: exp_lossy
                }
            );
        }
        assert!(text(tag::BMP_STRING, &[0x00]).is_err());
        assert!(text(tag::UNIVERSAL_STRING, &[0, 0, 0]).is_err());
        assert_eq!(text(tag::OCTET_STRING, b"x").unwrap(), None);

        let bmp: Vec<u8> = "Pal\u{e9}"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(bmp_text(&bmp, 0).unwrap().text, "Pal\u{e9}");
        assert!(bmp_text(&[0x00], 0).is_err());
        assert_eq!(
            bmp_text(&[0xd8, 0x00, 0x00, 0x41], 0).unwrap().text,
            "\u{FFFD}A"
        );
        assert_eq!(
            bmp_text(&[0x00, 0x41, 0x00, 0x00, 0x00, 0x42], 0)
                .unwrap()
                .text,
            "A"
        );
        assert_eq!(ascii_text(b"ab\xffc\0d").text, "ab\u{FFFD}c");
        let cut = ascii_text(&vec![b'a'; MAX_TEXT_CHARS + 5]);
        assert!(cut.truncated && cut.text.len() == MAX_TEXT_CHARS);
        let long_bmp: Vec<u8> = std::iter::repeat_n([0x00, 0x61], MAX_TEXT_CHARS + 1)
            .flatten()
            .collect();
        assert!(bmp_text(&long_bmp, 0).unwrap().truncated);

        let t = |tag: u8, s: &str| time(&read_one(&tlv(tag, s.as_bytes())).unwrap());
        for (tag, s, expected) in [
            (tag::UTC_TIME, "231114221320Z", 1_700_000_000),
            (tag::GENERALIZED_TIME, "20231114221320Z", 1_700_000_000),
            (tag::GENERALIZED_TIME, "20231114221320.5Z", 1_700_000_000),
            (tag::UTC_TIME, "700101000000Z", 0),
            (tag::UTC_TIME, "491231235959Z", 2_524_607_999),
            (tag::GENERALIZED_TIME, "19000301000000Z", -2_203_891_200),
            (tag::GENERALIZED_TIME, "20240229000000Z", 1_709_164_800),
        ] {
            assert_eq!(t(tag, s).unwrap(), expected);
        }
        for bad in [
            "231114221320",
            "2311142213Z",
            "231314221320Z",
            "230230000000Z",
            "231114241320Z",
            "23111422132aZ",
            "231114221320+0100",
            "231114221320.5Z",
        ] {
            assert!(t(tag::UTC_TIME, bad).is_err(), "{bad}");
        }
        assert!(t(tag::GENERALIZED_TIME, "20230229000000Z").is_err());
        assert!(t(tag::GENERALIZED_TIME, "20231114221320.Z").is_err());
        assert!(t(tag::OCTET_STRING, "231114221320Z").is_err());
    }
}
