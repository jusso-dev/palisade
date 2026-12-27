//! UTF-16 to UTF-8 conversion into fixed buffers, for kernel `UNICODE_STRING`s (#111).
//!
//! The kernel hands names and command lines over as UTF-16 code units with
//! no terminator. The ABI carries UTF-8 in fixed frames. [`Utf8Buf`]
//! converts without allocating: an unpaired surrogate becomes U+FFFD, and
//! text that does not fit is cut on a character boundary with
//! [`Utf8Buf::truncated`] set.

#![forbid(unsafe_code)]

/// A fixed-capacity UTF-8 string built from UTF-16.
#[derive(Clone, Copy, Debug)]
pub struct Utf8Buf<const N: usize> {
    bytes: [u8; N],
    len: usize,
    truncated: bool,
}

impl<const N: usize> Default for Utf8Buf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Utf8Buf<N> {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
            truncated: false,
        }
    }

    /// Converts `units`, stopping at the first character that does not fit.
    #[must_use]
    pub fn from_utf16(units: &[u16]) -> Self {
        Self::from_utf16_iter(units.iter().copied())
    }

    /// Converts an iterator of UTF-16 code units without requiring an aligned
    /// slice, stopping at the first character that does not fit.
    #[must_use]
    pub fn from_utf16_iter(units: impl IntoIterator<Item = u16>) -> Self {
        let mut buf = Self::new();
        for decoded in char::decode_utf16(units) {
            let c = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
            if !buf.push(c) {
                buf.truncated = true;
                break;
            }
        }
        buf
    }

    /// Appends `s`, stopping at the first character that does not fit.
    /// Returns `true` when the entire string fit.
    pub fn push_str(&mut self, s: &str) -> bool {
        for c in s.chars() {
            if !self.push(c) {
                self.truncated = true;
                return false;
            }
        }
        true
    }

    fn push(&mut self, c: char) -> bool {
        let mut tmp = [0; 4];
        let encoded = c.encode_utf8(&mut tmp).as_bytes();
        let end = self.len + encoded.len();
        match self.bytes.get_mut(self.len..end) {
            Some(dest) => {
                dest.copy_from_slice(encoded);
                self.len = end;
                true
            }
            None => false,
        }
    }

    /// The converted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only whole characters are ever written, so this never fails.
        self.bytes
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Whether the input did not fit.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

/// ASCII case-insensitive `haystack.starts_with(prefix)`.
#[must_use]
pub fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// ASCII case-insensitive substring search.
#[must_use]
pub fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> std::vec::Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn converts_and_truncates_on_char_boundary() {
        let b: Utf8Buf<16> = Utf8Buf::from_utf16(&utf16(r"C:\Windows\cmd.exe"));
        assert_eq!(b.as_str(), r"C:\Windows\cmd.e");
        assert!(b.truncated());
        let b: Utf8Buf<4> = Utf8Buf::from_utf16(&utf16("aéé"));
        assert_eq!(b.as_str(), "aé");
        assert!(b.truncated());
        let b: Utf8Buf<64> = Utf8Buf::from_utf16(&utf16("ok 😀"));
        assert_eq!(b.as_str(), "ok 😀");
        assert!(!b.truncated());
    }

    #[test]
    fn unpaired_surrogates_become_replacement() {
        let b: Utf8Buf<16> = Utf8Buf::from_utf16(&[0x61, 0xD800, 0x62]);
        assert_eq!(b.as_str(), "a\u{FFFD}b");
        let mut s: Utf8Buf<8> = Utf8Buf::new();
        assert!(s.push_str("abc"));
        assert!(!s.push_str("defghi"));
        assert_eq!(s.as_str(), "abcdefgh");
        assert!(s.truncated());
    }

    #[test]
    fn ascii_case_helpers() {
        assert!(starts_with_ignore_ascii_case(
            r"\REGISTRY\Machine\x",
            r"\registry\MACHINE"
        ));
        assert!(!starts_with_ignore_ascii_case("ab", "abc"));
        assert!(contains_ignore_ascii_case(
            r"a\Image File Execution Options\b",
            "image file execution options"
        ));
        assert!(!contains_ignore_ascii_case("abc", "abx"));
    }
}
