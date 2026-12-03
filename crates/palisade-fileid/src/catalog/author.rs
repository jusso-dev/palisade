//! Catalog authoring (#51): builds unsigned v2 DER CTL definitions from recorded files.

#![forbid(unsafe_code)]

use palisade_core::time::civil_from_days;

use super::ctl::oid;
use crate::authenticode::asn1::oid as asn1_oid;
use crate::hash::{Digest, HashAlgorithm};

/// Maximum distinct members one authored catalog definition may list.
pub const MAX_AUTHORED_MEMBERS: usize = super::MAX_MEMBERS;
/// Maximum file name or attribute value length in UTF-16 code units.
pub const MAX_AUTHORED_TEXT: usize = 1024;

/// How a catalog member file is hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// Conformant PE image hashed with Authenticode SHA-256.
    PeImage,
    /// Non-PE file hashed with flat SHA-256.
    Flat,
}

/// One recorded file entry to include in an authored catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    /// Hashing kind for this entry.
    pub kind: EntryKind,
    /// SHA-256 digest (Authenticode for [`EntryKind::PeImage`], flat for [`EntryKind::Flat`]).
    pub digest: Digest,
    /// Informational file name without directory.
    pub file_name: String,
}

impl CatalogEntry {
    /// Builds an entry from a file's identity hashes, returning `None` if unavailable or empty.
    #[must_use]
    pub fn from_digests(file_name: &str, digests: &super::FileDigests) -> Option<Self> {
        let (kind, digest) = match (&digests.authenticode_sha256, &digests.flat_sha256) {
            (Some(a), _) => (EntryKind::PeImage, a.clone()),
            (None, Some(f)) => (EntryKind::Flat, f.clone()),
            (None, None) => return None,
        };
        (digest.algorithm() == HashAlgorithm::Sha256).then(|| Self {
            kind,
            digest,
            file_name: file_name.to_owned(),
        })
    }
}

/// Why an unsigned catalog definition could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthorError {
    /// Input entry list is empty.
    Empty,
    /// Distinct entry count exceeds [`MAX_AUTHORED_MEMBERS`].
    TooManyMembers(usize),
    /// An entry's digest is not SHA-256.
    NotSha256 {
        /// Position of the offending entry in the input slice.
        entry: usize,
    },
    /// Catalog name, `OSAttr`, or file name is empty, too long, or contains control characters.
    BadText {
        /// Field name that failed validation.
        field: &'static str,
        /// Input entry index when validating a file name.
        entry: Option<usize>,
    },
    /// The same digest appears with conflicting [`EntryKind`] values.
    ConflictingKinds {
        /// Position of the conflicting entry in the input slice.
        entry: usize,
    },
}

crate::impl_display_error!(AuthorError => {
    Self::Empty => "a catalog must list at least one file";
    Self::TooManyMembers(n) => "{n} members is more than {MAX_AUTHORED_MEMBERS}";
    Self::NotSha256 { entry } => "entry {entry} is not a SHA-256 digest";
    Self::BadText { field, entry: Some(e) } => "entry {e}: unusable {field}";
    Self::BadText { field, entry: None } => "unusable {field}";
    Self::ConflictingKinds { entry } => "entry {entry} repeats a digest with another kind";
});

/// Unsigned DER-encoded `CertificateTrustList` ready to be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedCtl {
    /// DER-encoded CTL bytes.
    pub der: Vec<u8>,
    /// Number of unique members included.
    pub members: usize,
}

const TEXT_FLAGS: u32 = 0x1001_0001;
const PE_SIP: &str = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}";
const FLAT_SIP: &str = "{DE351A42-8E59-11D0-8C47-00C04FC295EE}";

/// Builds a deterministic unsigned v2 DER catalog definition for `entries`.
pub fn build_catalog(
    entries: &[CatalogEntry],
    name: &str,
    os_attr: &str,
    this_update: i64,
) -> Result<UnsignedCtl, AuthorError> {
    check_text(name, "catalog name", None)?;
    check_text(os_attr, "OSAttr", None)?;
    if entries.is_empty() {
        return Err(AuthorError::Empty);
    }
    let mut sorted: Vec<(usize, &CatalogEntry)> = entries.iter().enumerate().collect();
    for &(i, e) in &sorted {
        if e.digest.algorithm() != HashAlgorithm::Sha256 {
            return Err(AuthorError::NotSha256 { entry: i });
        }
        check_text(&e.file_name, "file name", Some(i))?;
    }
    sorted.sort_by(|a, b| {
        a.1.digest
            .as_bytes()
            .cmp(b.1.digest.as_bytes())
            .then(a.0.cmp(&b.0))
    });
    let mut unique: Vec<&CatalogEntry> = Vec::new();
    for (i, e) in sorted {
        match unique.last() {
            Some(last) if last.digest == e.digest => {
                if last.kind != e.kind {
                    return Err(AuthorError::ConflictingKinds { entry: i });
                }
            }
            _ => unique.push(e),
        }
    }
    if unique.len() > MAX_AUTHORED_MEMBERS {
        return Err(AuthorError::TooManyMembers(unique.len()));
    }
    let members: Vec<Vec<u8>> = unique.iter().map(|e| member(e, os_attr)).collect();
    let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    let ext = seq(&[
        &oid_tlv(oid::CAT_NAMEVALUE),
        &octets(&name_value("OSAttr", os_attr)),
    ]);
    let der = seq(&[
        &seq(&[&oid_tlv(oid::CATALOG_LIST)]),
        &octets(&utf16z(name)),
        &utc_time(this_update),
        &seq(&[&oid_tlv(oid::CATALOG_LIST_MEMBER2), &[0x05, 0x00]]),
        &seq(&refs),
        &tlv(0xa0, &seq(&[&ext])),
    ]);
    Ok(UnsignedCtl {
        der,
        members: unique.len(),
    })
}

fn member(entry: &CatalogEntry, os_attr: &str) -> Vec<u8> {
    let digest = entry.digest.as_bytes();
    let (data, sip) = match entry.kind {
        EntryKind::PeImage => (
            seq(&[
                &oid_tlv(oid::SPC_PE_IMAGE_DATA),
                &seq(&[&[0x03, 0x01, 0x00], &tlv(0xa0, &tlv(0xa2, &tlv(0x80, &[])))]),
            ]),
            PE_SIP,
        ),
        EntryKind::Flat => (
            seq(&[&oid_tlv(oid::SPC_CAB_DATA), &tlv(0xa2, &tlv(0x80, &[]))]),
            FLAT_SIP,
        ),
    };
    let sha256 = seq(&[&oid_tlv(asn1_oid::SHA256), &[0x05, 0x00]]);
    let indirect = seq(&[&data, &seq(&[&sha256, &octets(digest)])]);
    let attrs = [
        attribute(oid::CAT_NAMEVALUE, &name_value("File", &entry.file_name)),
        attribute(oid::CAT_NAMEVALUE, &name_value("OSAttr", os_attr)),
        attribute(oid::SPC_INDIRECT_DATA, &indirect),
        attribute(oid::CAT_MEMBERINFO, &seq(&[&bmp(sip), &integer(512)])),
    ];
    let refs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    seq(&[&octets(digest), &set(&refs)])
}

fn check_text(text: &str, field: &'static str, entry: Option<usize>) -> Result<(), AuthorError> {
    if text.is_empty()
        || text.encode_utf16().count() > MAX_AUTHORED_TEXT
        || text.chars().any(char::is_control)
    {
        return Err(AuthorError::BadText { field, entry });
    }
    Ok(())
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let sig = bytes.get(skip..).unwrap_or_default();
        out.push(0x80 | u8::try_from(sig.len()).unwrap_or(0));
        out.extend_from_slice(sig);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}
fn oid_tlv(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}
fn attribute(type_oid: &[u8], value: &[u8]) -> Vec<u8> {
    seq(&[&oid_tlv(type_oid), &set(&[value])])
}
fn name_value(name: &str, value: &str) -> Vec<u8> {
    seq(&[&bmp(name), &integer(TEXT_FLAGS), &octets(&utf16z(value))])
}

fn set(parts: &[&[u8]]) -> Vec<u8> {
    let mut sorted = parts.to_vec();
    sorted.sort_unstable();
    tlv(0x31, &sorted.concat())
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(3);
    let mut content = bytes.get(skip..).unwrap_or_default().to_vec();
    if content.first().is_some_and(|b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn bmp(text: &str) -> Vec<u8> {
    tlv(
        0x1e,
        &text
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>(),
    )
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn utc_time(t: i64) -> Vec<u8> {
    let t = t.clamp(-631_152_000, 2_524_607_999);
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y.rem_euclid(100),
        m,
        d,
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    );
    tlv(0x17, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_time_is_exact_in_range_and_clamped_outside() {
        for (ts, expected) in [
            (1_700_000_000, b"231114221320Z"),
            (0, b"700101000000Z"),
            (951_782_400, b"000229000000Z"),
            (i64::MIN, b"500101000000Z"),
            (i64::MAX, b"491231235959Z"),
        ] {
            assert_eq!(utc_time(ts), tlv(0x17, expected));
        }
    }

    #[test]
    fn integers_are_minimal() {
        for (v, expected) in [
            (0, &[0x02, 0x01, 0x00][..]),
            (0x80, &[0x02, 0x02, 0x00, 0x80]),
            (512, &[0x02, 0x02, 0x02, 0x00]),
            (TEXT_FLAGS, &[0x02, 0x04, 0x10, 0x01, 0x00, 0x01]),
        ] {
            assert_eq!(integer(v), expected);
        }
    }

    #[test]
    fn the_flat_data_oid_is_spc_cab_data() {
        assert_eq!(
            crate::authenticode::ObjectId::from_der(oid::SPC_CAB_DATA).to_string(),
            "1.3.6.1.4.1.311.2.1.25"
        );
    }
}
