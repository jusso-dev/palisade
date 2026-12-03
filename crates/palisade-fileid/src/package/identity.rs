//! MSIX/APPX package identity strings: publisher ID, family name, full name, and version.

#![forbid(unsafe_code)]

use crate::hash::sha256_of;

const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Derives the 13-character Crockford base32 publisher ID from a publisher DN string.
#[must_use]
pub fn publisher_id(publisher: &str) -> String {
    let utf16: Vec<u8> = publisher
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = sha256_of(&utf16);
    let mut first = [0_u8; 8];
    for (slot, b) in first.iter_mut().zip(digest.as_bytes()) {
        *slot = *b;
    }
    let bits = u128::from(u64::from_be_bytes(first)) << 1;
    (0..13)
        .map(|i| {
            let v = usize::try_from((bits >> (5 * (12 - i))) & 0x1f).unwrap_or(0);
            char::from(CROCKFORD.get(v).copied().unwrap_or(b'0'))
        })
        .collect()
}

/// Four-part package version `major.minor.build.revision` (each 0..=65535).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct PackageVersion(pub u16, pub u16, pub u16, pub u16);

impl PackageVersion {
    /// Parses four dot-separated decimal parts (`0..=65535`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = [0_u16; 4];
        let mut it = text.split('.');
        for slot in &mut parts {
            let p = it.next()?;
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = p.parse().ok()?;
        }
        it.next().is_none().then(|| {
            let [a, b, c, d] = parts;
            Self(a, b, c, d)
        })
    }
}

crate::impl_display!(PackageVersion => {
    Self(a, b, c, d) => "{a}.{b}.{c}.{d}";
});

/// Formats a package family name (`{name}_{publisher_id}`).
#[must_use]
pub fn family_name(name: &str, publisher_id: &str) -> String {
    format!("{name}_{publisher_id}")
}

/// Formats a package full name, lowercasing `arch` (or `"neutral"` when empty).
#[must_use]
pub fn full_name(
    name: &str,
    version: PackageVersion,
    arch: &str,
    resource_id: &str,
    publisher_id: &str,
) -> String {
    let arch = if arch.is_empty() {
        "neutral".to_owned()
    } else {
        arch.to_ascii_lowercase()
    };
    format!("{name}_{version}_{arch}_{resource_id}_{publisher_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_full_names() {
        assert_eq!(
            PackageVersion::parse("1.2.3.4"),
            Some(PackageVersion(1, 2, 3, 4))
        );
        assert_eq!(
            PackageVersion::parse("65535.0.01.0"),
            Some(PackageVersion(65535, 0, 1, 0))
        );
        for bad in [
            "1.2.3",
            "1.2.3.4.5",
            "1.2.3.65536",
            "1.2.3.-1",
            "1..2.3",
            " 1.2.3.4",
            "a.b.c.d",
        ] {
            assert_eq!(PackageVersion::parse(bad), None, "{bad}");
        }
        assert!(PackageVersion(10, 0, 0, 0) > PackageVersion(9, 9, 9, 9));
        assert_eq!(
            full_name("A.B", PackageVersion(1, 0, 0, 0), "X64", "", "abc"),
            "A.B_1.0.0.0_x64__abc"
        );
        assert_eq!(
            full_name("A", PackageVersion(1, 0, 0, 0), "", "en-us", "abc"),
            "A_1.0.0.0_neutral_en-us_abc"
        );
    }
}
