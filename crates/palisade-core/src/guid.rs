//! Windows / RFC 4122 GUID values shared across core, policy and wire crates.
//!
//! Canonical text form is 36 lowercase hex characters with hyphens and no
//! braces (`a244370e-44c9-4c06-b551-f6016e563076`). OS-native XML uses braced
//! uppercase form (`{A244370E-44C9-4C06-B551-F6016E563076}`), and OS-native
//! `.cip` binary headers use Windows mixed-endian layout (`Data1`, `Data2`,
//! `Data3` little-endian, `Data4` big-endian).

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use crate::ParseError;

/// A 128-bit GUID stored in canonical (RFC 4122 / big-endian text) byte order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The all-zero NIL GUID (`00000000-0000-0000-0000-000000000000`).
    pub const NIL: Self = Self([0; 16]);

    /// Wraps 16 bytes in canonical text order.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the 16 bytes in canonical text order.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Creates a version 4 (random) RFC 4122 GUID from 16 caller-supplied bytes.
    #[must_use]
    pub const fn from_v4_bytes(mut bytes: [u8; 16]) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Encodes the GUID in Windows mixed-endian binary layout (used in `.cip`
    /// headers and EVTX binary GUID values): `Data1` (u32 LE), `Data2` (u16
    /// LE), `Data3` (u16 LE), `Data4` (8 bytes unchanged).
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let b = self.0;
        [
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ]
    }

    /// Decodes a GUID from Windows mixed-endian binary layout.
    #[must_use]
    pub const fn from_le_bytes(b: [u8; 16]) -> Self {
        Self([
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ])
    }

    /// Formats the GUID in braced uppercase form, as OS-native XML requires:
    /// `{A244370E-44C9-4C06-B551-F6016E563076}`.
    #[must_use]
    pub fn to_braced_upper(&self) -> String {
        let b = &self.0;
        format!(
            "{{{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }

    /// Parses a braced GUID (`{...}`), case-insensitively.
    pub fn parse_braced(s: &str) -> Result<Self, ParseError> {
        const ERR: ParseError = ParseError("expected a braced GUID such as {A244370E-...}");
        let inner = s
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .ok_or(ERR)?;
        parse_guid_inner(inner, true).ok_or(ERR)
    }

    /// Parses a braced or unbraced GUID, case-insensitively.
    pub fn parse_lenient(s: &str) -> Result<Self, ParseError> {
        const ERR: ParseError = ParseError("expected a GUID with or without braces");
        let inner = match (s.strip_prefix('{'), s.ends_with('}')) {
            (Some(rest), true) => rest.strip_suffix('}').ok_or(ERR)?,
            (None, false) => s,
            _ => return Err(ERR),
        };
        parse_guid_inner(inner, true).ok_or(ERR)
    }

    /// Const-parses a braced or unbraced GUID literal at compile time.
    ///
    /// # Panics
    ///
    /// Panics if `s` is not a valid 36-character hyphenated GUID (optionally
    /// surrounded by `{` and `}`).
    #[must_use]
    pub const fn parse_const(s: &str) -> Self {
        let bytes = s.as_bytes();
        let (start, len) = if bytes.len() == 38 && bytes[0] == b'{' && bytes[37] == b'}' {
            (1, 36)
        } else if bytes.len() == 36 {
            (0, 36)
        } else {
            panic!("invalid GUID literal length");
        };
        let mut out = [0u8; 16];
        let mut nibble = 0usize;
        let mut i = 0usize;
        while i < len {
            let c = bytes[start + i];
            if i == 8 || i == 13 || i == 18 || i == 23 {
                assert!(c == b'-', "expected hyphen in GUID literal");
            } else {
                let v = match hex_digit_any(c) {
                    Some(v) => v,
                    None => panic!("invalid hex digit in GUID literal"),
                };
                if nibble.is_multiple_of(2) {
                    out[nibble / 2] = v << 4;
                } else {
                    out[nibble / 2] |= v;
                }
                nibble += 1;
            }
            i += 1;
        }
        Self(out)
    }
}

const fn hex_digit_lower(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

const fn hex_digit_any(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_guid_inner(s: &str, allow_upper: bool) -> Option<Guid> {
    if s.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut nibble = 0usize;
    for (i, c) in s.bytes().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return None;
            }
            continue;
        }
        let val = if allow_upper {
            hex_digit_any(c)?
        } else {
            hex_digit_lower(c)?
        };
        let slot = out.get_mut(nibble / 2)?;
        if nibble.is_multiple_of(2) {
            *slot = val << 4;
        } else {
            *slot |= val;
        }
        nibble += 1;
    }
    Some(Guid(out))
}

impl FromStr for Guid {
    type Err = ParseError;

    /// Parses a GUID in canonical lowercase unbraced form.
    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse_guid_inner(s, false).ok_or(ParseError("expected a GUID in canonical lowercase form"))
    }
}

impl fmt::Display for Guid {
    /// Formats in canonical lowercase unbraced form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

crate::string_serde!(Guid, "a GUID in canonical lowercase form");

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Guid {
    fn schema_name() -> alloc::borrow::Cow<'static, str> {
        "Guid".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A GUID in canonical lowercase form, without braces.",
            "type": "string",
            "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn guid_round_trip_formats_and_mixed_endian() {
        let g = Guid::parse_const("{A244370E-44C9-4C06-B551-F6016E563076}");
        assert_eq!(g.to_string(), "a244370e-44c9-4c06-b551-f6016e563076");
        assert_eq!(
            g.to_braced_upper(),
            "{A244370E-44C9-4C06-B551-F6016E563076}"
        );
        assert_eq!(
            "a244370e-44c9-4c06-b551-f6016e563076"
                .parse::<Guid>()
                .unwrap(),
            g
        );
        assert_eq!(
            Guid::parse_braced("{A244370E-44C9-4C06-B551-F6016E563076}").unwrap(),
            g
        );
        assert_eq!(
            Guid::parse_lenient("A244370E-44C9-4C06-B551-F6016E563076").unwrap(),
            g
        );

        let le = g.to_le_bytes();
        assert_eq!(
            le,
            [
                0x0E, 0x37, 0x44, 0xA2, 0xC9, 0x44, 0x06, 0x4C, 0xB5, 0x51, 0xF6, 0x01, 0x6E, 0x56,
                0x30, 0x76
            ]
        );
        assert_eq!(Guid::from_le_bytes(le), g);
    }

    #[test]
    fn from_str_rejects_uppercase_and_braced() {
        assert!(
            "A244370E-44C9-4C06-B551-F6016E563076"
                .parse::<Guid>()
                .is_err()
        );
        assert!(
            "{a244370e-44c9-4c06-b551-f6016e563076}"
                .parse::<Guid>()
                .is_err()
        );
        assert!("not-a-guid".parse::<Guid>().is_err());
        assert!(Guid::parse_lenient("{a244370e-44c9-4c06-b551-f6016e563076").is_err());
    }

    #[test]
    fn v4_sets_version_and_variant() {
        let g = Guid::from_v4_bytes([0xff; 16]);
        assert_eq!(g.as_bytes()[6] >> 4, 4);
        assert_eq!(g.as_bytes()[8] >> 6, 0b10);
    }
}
