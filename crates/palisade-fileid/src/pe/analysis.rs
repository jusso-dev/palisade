//! The PE checksum and per-section Shannon entropy.

#![forbid(unsafe_code)]

/// Computes the standard PE image checksum, or `None` if `data.len()` exceeds `u32::MAX`.
#[must_use]
pub fn compute_checksum(data: &[u8], checksum_offset: usize) -> Option<u32> {
    let file_len = u32::try_from(data.len()).ok()?;
    let (words, tail) = data.as_chunks::<2>();
    let mut sum = words
        .iter()
        .map(|w| u64::from(u16::from_le_bytes(*w)))
        .fold(0, u64::wrapping_add);
    if let [lo] = tail {
        sum += u64::from(*lo);
    }
    if let Some(field) = data.get(checksum_offset..) {
        for (i, &byte) in field.iter().take(4).enumerate() {
            sum -= u64::from(byte) << (((checksum_offset + i) % 2) * 8);
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    Some(u32::try_from(sum).ok()?.wrapping_add(file_len))
}

/// Shannon entropy of `data` in bits per byte (`0.0` to `8.0`, `0.0` for empty input).
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u64; 256];
    for &byte in data {
        if let Some(slot) = counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
        }
    }
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c != 0)
        .map(|&c| {
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_and_entropy() {
        let cases: &[(&[u8], usize, Option<u32>)] = &[
            (&[1, 2, 3, 4], 100, Some(0x0604 + 4)),
            (&[1, 2, 3, 4, 9, 9, 9, 9], 4, Some(0x0604 + 8)),
            (&[1, 2, 3, 4, 5, 6], 1, Some(0x0001 + 0x0600 + 6)),
            (&[1, 2, 7], 100, Some(0x0201 + 7 + 3)),
            (&[0xff, 0xff, 1, 0], 100, Some(1 + 4)),
            (&[], 0, Some(0)),
        ];
        for &(data, offset, expected) in cases {
            assert_eq!(compute_checksum(data, offset), expected);
        }
        let big = vec![0xff; 200_001];
        assert_eq!(compute_checksum(&big, usize::MAX), Some(200_001 + 0xff));
        assert_eq!(compute_checksum(&big, 199_999), Some(200_001 + 0x00ff));
        assert!(shannon_entropy(&[]).abs() < f64::EPSILON);
        assert!(shannon_entropy(&[7; 100]).abs() < f64::EPSILON);
        assert!((shannon_entropy(&(0..=255).collect::<Vec<u8>>()) - 8.0).abs() < 1e-9);
        assert!((shannon_entropy(&[0, 1]) - 1.0).abs() < 1e-9);
    }
}
