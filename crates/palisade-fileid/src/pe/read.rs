//! Bounds-checked little-endian reads from untrusted bytes.

#![forbid(unsafe_code)]

pub(crate) use palisade_core::bytes::{u16_le as u16_at, u32_le as u32_at, u64_le as u64_at};

pub(crate) fn bytes(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(len)?)
}
pub(crate) fn u8_at(data: &[u8], offset: usize) -> Option<u8> {
    data.get(offset).copied()
}
pub(crate) fn to_usize(value: u32) -> Option<usize> {
    usize::try_from(value).ok()
}
pub(crate) fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
pub(crate) fn align4(value: usize) -> Option<usize> {
    Some(value.checked_add(3)? & !3)
}

pub(crate) struct Utf16Text {
    pub text: String,
    pub consumed: usize,
    pub terminated: bool,
}

pub(crate) fn utf16_until_nul(data: &[u8]) -> Utf16Text {
    let pairs = data.as_chunks::<2>().0;
    let len = pairs
        .iter()
        .position(|p| u16::from_le_bytes(*p) == 0)
        .unwrap_or(pairs.len());
    let terminated = len < pairs.len();
    let units: Vec<u16> = pairs
        .iter()
        .take(len)
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    Utf16Text {
        text: String::from_utf16_lossy(&units),
        consumed: len
            .saturating_add(usize::from(terminated))
            .saturating_mul(2),
        terminated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_alignment_and_utf16() {
        let data = [1_u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(u8_at(&data, 7), Some(8));
        assert_eq!(u8_at(&data, 8), None);
        assert_eq!(u16_at(&data, 0), Some(0x0201));
        assert_eq!(u32_at(&data, 4), Some(0x0807_0605));
        assert_eq!(u64_at(&data, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(u16_at(&data, 7), None);
        assert_eq!(u32_at(&data, usize::MAX), None);
        assert_eq!(bytes(&data, usize::MAX, 2), None);
        assert_eq!(bytes(&data, 8, 0), Some(&[][..]));
        for (input, expected) in [(0, Some(0)), (1, Some(4)), (4, Some(4)), (usize::MAX, None)] {
            assert_eq!(align4(input), expected);
        }
        let text: Vec<u8> = "ab\0c".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let full = utf16_until_nul(&text);
        assert_eq!(
            (full.text.as_str(), full.consumed, full.terminated),
            ("ab", 6, true)
        );
        let cut = utf16_until_nul(text.get(..4).unwrap());
        assert_eq!(
            (cut.text.as_str(), cut.consumed, cut.terminated),
            ("ab", 4, false)
        );
        let odd = utf16_until_nul(&[0x00, 0xD8, 0x41]);
        assert_eq!((odd.text.as_str(), odd.consumed), ("\u{FFFD}", 2));
    }
}
