//! `AppxBlockMap.xml` parser and archive-wide block hash verifier.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use super::xml::{self, Element};
use super::zip::{Archive, MAX_ENTRIES, Member, fold};
use crate::authenticode::DigestAlgorithm;
use crate::hash::{AlgorithmSet, MultiHasher};

/// Block map XML namespace URI.
pub const NS: &str = super::os_ids::BLOCK_MAP;
/// Uncompressed block size in bytes (64 KiB).
pub const BLOCK: u64 = 64 * 1024;
/// Maximum overall DEFLATE expansion ratio (`uncompressed / compressed`) beyond
/// [`MAX_EXPANSION_HEADROOM`].
pub const MAX_EXPANSION_RATIO: u64 = 32;
/// Fixed uncompressed DEFLATE headroom (16 MiB) permitted regardless of compressed size.
pub const MAX_EXPANSION_HEADROOM: u64 = 16 * 1024 * 1024;
/// Tighter DEFLATE expansion ratio applied when verifying self-signed packages.
pub(crate) const MAX_SELF_SIGNED_EXPANSION_RATIO: u64 = 16;
/// Tighter uncompressed DEFLATE headroom (4 MiB) applied when verifying self-signed packages.
pub(crate) const MAX_SELF_SIGNED_EXPANSION_HEADROOM: u64 = 4 * 1024 * 1024;
/// Maximum total deflated uncompressed bytes (64 MiB) verified for self-signed packages.
pub(crate) const MAX_SELF_SIGNED_INFLATED_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) const UNMAPPED: [&str; 4] = [
    "AppxSignature.p7x",
    "AppxBlockMap.xml",
    "[Content_Types].xml",
    "AppxMetadata/CodeIntegrity.cat",
];

/// One file entry in `AppxBlockMap.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedFile {
    /// Part name normalized to `/` separators.
    pub name: String,
    /// Uncompressed file size in bytes.
    pub size: u64,
    /// Declared ZIP local file header size.
    pub lfh_size: u64,
    /// Raw per-block digests.
    pub blocks: Vec<Vec<u8>>,
    /// Per-block compressed sizes, if specified.
    pub block_sizes: Vec<Option<u64>>,
}

/// Parsed `AppxBlockMap.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMap {
    /// Block hash algorithm (SHA-256, SHA-384, or SHA-512).
    pub hash: DigestAlgorithm,
    /// Listed files in document order.
    pub files: Vec<MappedFile>,
}

/// Error returned when a block map is malformed or does not match an archive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BlockMapError {
    /// XML is invalid or violates block map schema requirements.
    Malformed(String),
    /// `HashMethod` is not SHA-256, SHA-384, or SHA-512.
    HashMethod,
    /// File name appears more than once in the block map or bundle payloads.
    Duplicate(String),
    /// Archive member is missing from the block map, or vice versa.
    Unlisted(String),
    /// Member size, local header size, or compressed block size disagrees.
    Size(String),
    /// Member content fails block hash verification or decompression.
    Hash(String),
    /// Package-wide DEFLATE expansion exceeds the allowed decompression budget.
    ExpansionLimit,
}

crate::impl_display_error!(BlockMapError => {
    Self::Malformed(why) => "block map: {why}";
    Self::HashMethod => "block map hash method is not SHA-2";
    Self::Duplicate(n) => "{n:?} is listed twice in the block map";
    Self::Unlisted(n) => "{n:?} is in the package or the block map, not both";
    Self::Size(n) => "{n:?} does not have the size the block map gives";
    Self::Hash(n) => "{n:?} does not match its block hashes";
    Self::ExpansionLimit => "block map decompressed size exceeds the expansion budget";
});

fn bad(why: &str) -> BlockMapError {
    BlockMapError::Malformed(why.to_owned())
}

fn base64(text: &str) -> Option<Vec<u8>> {
    crate::script::decode_base64(text.as_bytes())
}

fn hash_method(uri: &str) -> Option<DigestAlgorithm> {
    Some(match uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => DigestAlgorithm::Sha256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => DigestAlgorithm::Sha384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => DigestAlgorithm::Sha512,
        _ => return None,
    })
}

fn number(e: &Element, name: &str) -> Result<Option<u64>, BlockMapError> {
    e.attr(name)
        .map(|v| {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("a size is not a decimal number"));
            }
            v.parse().map_err(|_| bad("a size is too large"))
        })
        .transpose()
}

/// Parses `AppxBlockMap.xml`.
pub fn parse(data: &[u8]) -> Result<BlockMap, BlockMapError> {
    let root = xml::parse(data).map_err(|e| BlockMapError::Malformed(e.0))?;
    if &*root.ns != NS || root.name != "BlockMap" {
        return Err(bad("not a block map"));
    }
    let hash = root
        .attr("HashMethod")
        .and_then(hash_method)
        .ok_or(BlockMapError::HashMethod)?;
    let mut files = Vec::new();
    for f in root.children_named(&[NS], "File") {
        if files.len() >= MAX_ENTRIES {
            return Err(bad("too many files"));
        }
        let name = f
            .attr("Name")
            .filter(|n| !n.is_empty())
            .ok_or_else(|| bad("a file has no name"))?
            .replace('\\', "/");
        if name.starts_with('/')
            || name.contains('\0')
            || name
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(bad("a file name is not a valid part name"));
        }
        let size = number(f, "Size")?.ok_or_else(|| bad("a file has no size"))?;
        let lfh_size = number(f, "LfhSize")?.ok_or_else(|| bad("a file has no LfhSize"))?;
        let (mut blocks, mut block_sizes) = (Vec::new(), Vec::new());
        for b in f.children_named(&[NS], "Block") {
            let h = b
                .attr("Hash")
                .and_then(base64)
                .filter(|h| h.len() == hash.digest_len())
                .ok_or_else(|| bad("a block hash is not valid base64 of the right length"))?;
            blocks.push(h);
            let bsize = number(b, "Size")?;
            if bsize == Some(0) {
                return Err(bad("a block size is zero"));
            }
            block_sizes.push(bsize);
        }
        if u64::try_from(blocks.len()).ok() != Some(size.div_ceil(BLOCK)) {
            return Err(BlockMapError::Size(name));
        }
        let with = block_sizes.iter().filter(|s| s.is_some()).count();
        if with != 0 && with != block_sizes.len() {
            return Err(BlockMapError::Size(name));
        }
        files.push(MappedFile {
            name,
            size,
            lfh_size,
            blocks,
            block_sizes,
        });
    }
    if files.is_empty() {
        return Err(bad("no files"));
    }
    Ok(BlockMap { hash, files })
}

fn local_header_len(m: &Member) -> u64 {
    m.data_offset.saturating_sub(m.local_offset)
}

/// Payload package entry listed in a bundle manifest for [`verify_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload<'n> {
    /// Member `FileName` inside the bundle archive.
    pub file_name: &'n str,
    /// Declared data `Offset` inside the bundle file.
    pub offset: Option<u64>,
    /// Declared uncompressed `Size`.
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifyBudget {
    pub max_ratio: u64,
    pub headroom: u64,
    pub max_inflated_bytes: u64,
}

impl VerifyBudget {
    pub const DEFAULT: Self = Self {
        max_ratio: MAX_EXPANSION_RATIO,
        headroom: MAX_EXPANSION_HEADROOM,
        max_inflated_bytes: super::MAX_PACKAGE_SIZE,
    };

    pub const SELF_SIGNED: Self = Self {
        max_ratio: MAX_SELF_SIGNED_EXPANSION_RATIO,
        headroom: MAX_SELF_SIGNED_EXPANSION_HEADROOM,
        max_inflated_bytes: MAX_SELF_SIGNED_INFLATED_BYTES,
    };

    fn allows(self, compressed: u64, uncompressed: u64) -> bool {
        if uncompressed > self.max_inflated_bytes {
            return false;
        }
        let ratio_cap = compressed
            .saturating_mul(self.max_ratio)
            .saturating_add(self.headroom);
        uncompressed <= ratio_cap
    }
}

/// Verifies a package block map against all members of `archive`.
pub fn verify(map: &BlockMap, archive: &Archive<'_>) -> Result<(), BlockMapError> {
    verify_with(map, archive, None, VerifyBudget::DEFAULT)
}

/// Verifies a bundle block map and declared `payloads` against `archive`.
pub fn verify_bundle(
    map: &BlockMap,
    archive: &Archive<'_>,
    payloads: &[Payload<'_>],
) -> Result<(), BlockMapError> {
    verify_with(map, archive, Some(payloads), VerifyBudget::DEFAULT)
}

pub(crate) fn verify_with_budget(
    map: &BlockMap,
    archive: &Archive<'_>,
    payloads: Option<&[Payload<'_>]>,
    budget: VerifyBudget,
) -> Result<(), BlockMapError> {
    verify_with(map, archive, payloads, budget)
}

fn verify_with(
    map: &BlockMap,
    archive: &Archive<'_>,
    payloads: Option<&[Payload<'_>]>,
    budget: VerifyBudget,
) -> Result<(), BlockMapError> {
    if !matches!(
        map.hash,
        DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512
    ) {
        return Err(BlockMapError::HashMethod);
    }
    let mut by_part: BTreeMap<String, Payload<'_>> = BTreeMap::new();
    for p in payloads.unwrap_or_default() {
        if by_part.insert(fold(p.file_name), *p).is_some() {
            return Err(BlockMapError::Duplicate(p.file_name.to_owned()));
        }
    }
    let mut payloads_seen = BTreeSet::new();
    if payloads.is_some()
        && !(map.files.len() == 1
            && map
                .files
                .first()
                .is_some_and(|f| fold(&f.name) == fold(super::BUNDLE_MANIFEST)))
    {
        let name = map
            .files
            .iter()
            .find(|f| fold(&f.name) != fold(super::BUNDLE_MANIFEST))
            .map_or_else(|| super::BUNDLE_MANIFEST.to_owned(), |f| f.name.clone());
        return Err(BlockMapError::Unlisted(name));
    }
    let mut listed: BTreeMap<String, &MappedFile> = BTreeMap::new();
    for f in &map.files {
        if listed.insert(fold(&f.name), f).is_some() {
            return Err(BlockMapError::Duplicate(f.name.clone()));
        }
    }
    let total = listed
        .values()
        .try_fold(0_u64, |a, f| a.checked_add(f.size))
        .filter(|&t| t <= super::MAX_PACKAGE_SIZE);
    if total.is_none() {
        return Err(BlockMapError::Size("(total)".into()));
    }
    let mut seen = BTreeSet::new();
    let (mut deflated_in, mut deflated_out) = (0_u64, 0_u64);
    for m in &archive.members {
        let key = fold(&m.part);
        if UNMAPPED.iter().any(|u| fold(u) == key) {
            continue;
        }
        if let Some(p) = by_part.get(&key) {
            if m.method != 0
                || p.size != Some(m.size)
                || p.offset != Some(m.data_offset)
                || listed.contains_key(&key)
            {
                return Err(BlockMapError::Size(m.name.clone()));
            }
            payloads_seen.insert(key);
            continue;
        }
        let Some(f) = listed.get(&key) else {
            return Err(BlockMapError::Unlisted(m.name.clone()));
        };
        if !seen.insert(key) {
            return Err(BlockMapError::Duplicate(f.name.clone()));
        }
        if f.size != m.size || f.lfh_size != local_header_len(m) {
            return Err(BlockMapError::Size(f.name.clone()));
        }
        let given: Vec<u64> = f.block_sizes.iter().flatten().copied().collect();
        if m.method == 8 {
            let sum = given.iter().try_fold(0_u64, |a, &x| a.checked_add(x));
            let fits = sum.is_some_and(|s| {
                s == m.compressed_size || s.checked_add(2) == Some(m.compressed_size)
            });
            if !f.blocks.is_empty() && (given.len() != f.blocks.len() || !fits) {
                return Err(BlockMapError::Size(f.name.clone()));
            }
            deflated_in = deflated_in.saturating_add(m.compressed_size);
            deflated_out = deflated_out.saturating_add(m.size);
        } else if !given.is_empty() {
            return Err(BlockMapError::Size(f.name.clone()));
        }
    }
    if let Some(missing) = by_part.keys().find(|k| !payloads_seen.contains(*k)) {
        return Err(BlockMapError::Unlisted(
            by_part
                .get(missing)
                .map_or_else(String::new, |p| p.file_name.to_owned()),
        ));
    }
    if let Some(missing) = listed.keys().find(|k| !seen.contains(*k)) {
        return Err(BlockMapError::Unlisted(
            listed
                .get(missing)
                .map_or_else(String::new, |f| f.name.clone()),
        ));
    }
    if deflated_out > 0 && !budget.allows(deflated_in, deflated_out) {
        return Err(BlockMapError::ExpansionLimit);
    }
    for m in &archive.members {
        let key = fold(&m.part);
        if let Some(f) = listed.get(&key)
            && !UNMAPPED.iter().any(|u| fold(u) == key)
        {
            check_blocks(map.hash, f, archive, m)?;
        }
    }
    Ok(())
}

fn check_blocks(
    alg: DigestAlgorithm,
    f: &MappedFile,
    archive: &Archive<'_>,
    m: &Member,
) -> Result<(), BlockMapError> {
    let Some(h) = alg.hash_algorithm() else {
        return Err(BlockMapError::HashMethod);
    };
    if m.method == 8 && !f.block_sizes.is_empty() {
        return check_deflated_blocks(h, f, archive, m);
    }
    let block = usize::try_from(BLOCK).unwrap_or(usize::MAX);
    let mut pending = Vec::with_capacity(block);
    let (mut index, mut ok) = (0_usize, true);
    let mut finish_block = |data: &[u8], index: &mut usize| {
        let mut hasher = MultiHasher::new(AlgorithmSet::from(h));
        hasher.update(data);
        ok &= hasher
            .finalize()
            .get(h)
            .zip(f.blocks.get(*index))
            .is_some_and(|(d, want)| d.as_bytes() == want.as_slice());
        *index += 1;
    };
    archive
        .stream(m, |mut chunk| {
            while !chunk.is_empty() {
                let (head, tail) = chunk.split_at((block - pending.len()).min(chunk.len()));
                pending.extend_from_slice(head);
                chunk = tail;
                if pending.len() == block {
                    finish_block(&pending, &mut index);
                    pending.clear();
                }
            }
        })
        .map_err(|_| BlockMapError::Hash(f.name.clone()))?;
    if !pending.is_empty() {
        finish_block(&pending, &mut index);
    }
    if ok && index == f.blocks.len() {
        Ok(())
    } else {
        Err(BlockMapError::Hash(f.name.clone()))
    }
}

/// Verifies per-block DEFLATE framing, decompressed block sizes, IEEE CRC-32, and per-block
/// digests in a single inflate pass.
fn check_deflated_blocks(
    h: crate::hash::HashAlgorithm,
    f: &MappedFile,
    archive: &Archive<'_>,
    m: &Member,
) -> Result<(), BlockMapError> {
    const FINAL: [u8; 2] = [0x03, 0x00];
    const FLUSH: [u8; 4] = [0x00, 0x00, 0xff, 0xff];
    let bad_size = || BlockMapError::Size(f.name.clone());
    let raw = archive.raw_data(m);
    let (mut at, mut left, count) = (0_usize, m.size, f.block_sizes.len());
    let mut segment_buf = Vec::new();
    let mut crc = 0_u32;
    let mut hashes_ok = true;
    let mut saw_final = false;
    for (i, size) in f.block_sizes.iter().enumerate() {
        let size = size
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(bad_size)?;
        let end = at.checked_add(size).ok_or_else(bad_size)?;
        let segment = raw.get(at..end).ok_or_else(bad_size)?;
        let want = left.min(BLOCK);
        let closes = i + 1 == count && end == raw.len() && segment.ends_with(&FINAL);
        if closes {
            saw_final = true;
        }
        let body = if closes {
            segment
                .get(..segment.len() - FINAL.len())
                .ok_or_else(bad_size)?
        } else {
            segment
        };
        if !body.ends_with(&FLUSH) {
            return Err(bad_size());
        }
        segment_buf.clear();
        segment_buf.extend_from_slice(body);
        segment_buf.extend_from_slice(&FINAL);
        let mut out = 0_u64;
        let mut hasher = MultiHasher::new(AlgorithmSet::from(h));
        super::zip::inflate_raw(&segment_buf, want, |c| {
            out = out.saturating_add(c.len() as u64);
            crc = palisade_core::crc32::update(crc, c);
            hasher.update(c);
        })
        .ok_or_else(bad_size)?;
        if out != want {
            return Err(bad_size());
        }
        hashes_ok &= hasher
            .finalize()
            .get(h)
            .zip(f.blocks.get(i))
            .is_some_and(|(d, want_hash)| d.as_bytes() == want_hash.as_slice());
        left -= want;
        at = end;
    }
    match (saw_final, raw.get(at..)) {
        (true, Some([])) | (false, Some([0x03, 0x00])) if left == 0 => {}
        _ => return Err(bad_size()),
    }
    if hashes_ok && count == f.blocks.len() && crc == m.crc32 {
        Ok(())
    } else {
        Err(BlockMapError::Hash(f.name.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_strict() {
        for (input, want) in [
            ("aGVsbG8=", Some(&b"hello"[..])),
            ("aGVsbA==", Some(&b"hell"[..])),
            ("YWJj", Some(&b"abc"[..])),
            ("", None),
            ("aGVsbG8", None),
            ("aGVsbG9=", None),
            ("a=Vs", None),
            ("aG Vs", None),
            (&"aGVsbA=="[..7], None),
        ] {
            assert_eq!(base64(input).as_deref(), want, "{input:?}");
        }
    }
}
