//! OS-native enforcement compilers, multi-policy planner, PKCS#7 signing,
//! blocklist ingestion, managed installer, pre-deployment linter, simulator,
//! legacy rule-collection emitter, and event attribution
//! (#80, #81, #82, #83, #84, #85, #86, #87, #88, #90, #91).
//!
//! All modules in this tree are pure, deterministic, portable Rust with
//! `#![forbid(unsafe_code)]` and zero OS/network dependencies.

#![forbid(unsafe_code)]

pub mod attribute;
pub mod ci;
pub mod lint;
pub mod os_ids;
pub mod rulecoll;
pub mod simulate;

/// Encodes `bytes` as uppercase ASCII hexadecimal.
#[must_use]
pub(crate) fn hex_encode_upper(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes `bytes` as lowercase ASCII hexadecimal.
#[must_use]
pub(crate) fn hex_encode_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes an even-length ASCII hexadecimal string (case-insensitive) into bytes.
pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    if !s.len().is_multiple_of(2) {
        return Err("hex string must have an even number of characters");
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(hi_b).ok_or("invalid hexadecimal character")?;
        let lo = decode_nibble(lo_b).ok_or("invalid hexadecimal character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_helpers_cover_case_and_errors() {
        assert_eq!(hex_encode_upper(&[0x0a, 0xff]), "0AFF");
        assert_eq!(hex_encode_lower(&[0x0a, 0xff]), "0aff");
        assert_eq!(hex_decode("0aFf").unwrap(), vec![0x0a, 0xff]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
