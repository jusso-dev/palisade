//! Masked fixed-length byte patterns (`b & mask == value`).

#![forbid(unsafe_code)]

use super::rules::RuleErrorKind;
use super::{MAX_PATTERN_LEN, MIN_ATOM_LEN};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pattern {
    value: Vec<u8>,
    mask: Vec<u8>,
}

impl Pattern {
    pub(super) fn from_hex(text: &str) -> Result<Self, RuleErrorKind> {
        let mut nibbles = Vec::new();
        for c in text.chars() {
            if c.is_ascii_whitespace() {
                continue;
            }
            let nibble = match c {
                '?' => None,
                _ => Some(
                    u8::try_from(c.to_digit(16).ok_or(RuleErrorKind::BadHex)?)
                        .map_err(|_| RuleErrorKind::BadHex)?,
                ),
            };
            if nibbles.len() >= MAX_PATTERN_LEN * 2 {
                return Err(RuleErrorKind::PatternTooLong);
            }
            nibbles.push(nibble);
        }
        if nibbles.is_empty() {
            return Err(RuleErrorKind::EmptyPattern);
        }
        if nibbles.len() % 2 != 0 {
            return Err(RuleErrorKind::BadHex);
        }
        let (value, mask) = nibbles
            .chunks(2)
            .map(|pair| match pair {
                [high, low] => {
                    let (hv, hm) = high.map_or((0, 0), |n| (n << 4, 0xf0));
                    let (lv, lm) = low.map_or((0, 0), |n| (n, 0x0f));
                    (hv | lv, hm | lm)
                }
                _ => (0, 0),
            })
            .unzip();
        Ok(Self { value, mask })
    }

    pub(super) fn from_text(text: &str, wide: bool) -> Result<Self, RuleErrorKind> {
        if text.is_empty() {
            return Err(RuleErrorKind::EmptyPattern);
        }
        let len = if wide {
            text.len().saturating_mul(2)
        } else {
            text.len()
        };
        if len > MAX_PATTERN_LEN {
            return Err(RuleErrorKind::PatternTooLong);
        }
        let value: Vec<u8> = if wide {
            if !text.is_ascii() {
                return Err(RuleErrorKind::WideNotAscii);
            }
            text.bytes().flat_map(|b| [b, 0]).collect()
        } else {
            text.as_bytes().to_vec()
        };
        let mask = vec![0xff; value.len()];
        Ok(Self { value, mask })
    }

    pub(super) fn len(&self) -> usize {
        self.value.len()
    }

    pub(super) fn encode(&self, h: &mut sha2::Sha256) {
        use sha2::Digest as _;
        h.update(
            u64::try_from(self.value.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        h.update(&self.value);
        h.update(&self.mask);
    }

    pub(super) fn matches(&self, data: &[u8]) -> bool {
        data.len() >= self.value.len()
            && data
                .iter()
                .zip(self.value.iter().zip(&self.mask))
                .all(|(b, (v, m))| b & m == *v)
    }

    /// Longest run of exact (`0xff`) bytes, as `(offset, bytes)`, if `>= MIN_ATOM_LEN`.
    pub(super) fn atom(&self) -> Option<(usize, &[u8])> {
        let (mut best, mut start) = ((0, 0), 0);
        for (i, &m) in self.mask.iter().enumerate() {
            if m == 0xff {
                let run = i + 1 - start;
                if run > best.1 {
                    best = (start, run);
                }
            } else {
                start = i + 1;
            }
        }
        (best.1 >= MIN_ATOM_LEN)
            .then(|| self.value.get(best.0..best.0 + best.1).map(|b| (best.0, b)))
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_text_and_atoms() {
        let p = Pattern::from_hex("4D 5a ?? 0? ?f").unwrap();
        assert_eq!(p.len(), 5);
        for (input, want) in [
            (&b"MZ\x00\x05\x3f"[..], true),
            (b"MZ\xff\x0f\xff", true),
            (b"MZ\x00\x15\x3f", false),
            (b"MZ\x00\x05\x3e", false),
            (b"MZ\x00\x05", false),
        ] {
            assert_eq!(p.matches(input), want);
        }
        assert_eq!(
            Pattern::from_hex("4d5a").unwrap(),
            Pattern::from_hex("4D 5A").unwrap()
        );
        for (bad, err) in [
            ("4", RuleErrorKind::BadHex),
            ("4G", RuleErrorKind::BadHex),
            ("  ", RuleErrorKind::EmptyPattern),
            ("٣٣", RuleErrorKind::BadHex),
        ] {
            assert_eq!(Pattern::from_hex(bad), Err(err));
        }
        assert_eq!(
            Pattern::from_hex(&"00".repeat(MAX_PATTERN_LEN + 1)),
            Err(RuleErrorKind::PatternTooLong)
        );
        assert!(Pattern::from_hex(&"00".repeat(MAX_PATTERN_LEN)).is_ok());

        assert!(Pattern::from_text("ab", true).unwrap().matches(b"a\0b\0"));
        assert_eq!(
            Pattern::from_text("é", true),
            Err(RuleErrorKind::WideNotAscii)
        );
        assert_eq!(
            Pattern::from_text("", false),
            Err(RuleErrorKind::EmptyPattern)
        );
        assert!(
            Pattern::from_text("é", false)
                .unwrap()
                .matches("é".as_bytes())
        );

        assert_eq!(
            Pattern::from_hex("41 ?? 42 43 44 ?? 45 46 47")
                .unwrap()
                .atom(),
            Some((2, &b"BCD"[..]))
        );
        assert_eq!(Pattern::from_hex("41 ?? 42 4? 43").unwrap().atom(), None);
        assert_eq!(
            Pattern::from_hex("41 42").unwrap().atom(),
            Some((0, &b"AB"[..]))
        );
    }
}
