//! Encrypted support bundle archive format (`PLSB` v1, #67).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;

use base64::Engine as _;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use zeroize::Zeroizing;

use crate::comms::compression;
use crate::pki::crypto::{self, AeadKey, NONCE_LEN, TAG_LEN};

/// Magic header for an encrypted Palisade support bundle.
pub const MAGIC: [u8; 4] = *b"PLSB";
/// Format version.
pub const FORMAT_VERSION: u8 = 1;
/// Maximum encrypted or uncompressed bundle size (200 MB decimal, #67).
pub const MAX_BUNDLE_BYTES: usize = 200_000_000;
/// Minimum passphrase length in Unicode scalar values for local encryption (#67).
pub const MIN_PASSPHRASE_LEN: usize = 12;
/// Default PBKDF2-HMAC-SHA256 iteration count for passphrase encryption.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
/// Minimum PBKDF2-HMAC-SHA256 iteration count accepted on decryption.
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
/// Maximum PBKDF2-HMAC-SHA256 iteration count accepted on decryption (DoS bound).
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
/// Prefix for textual tenant support public keys.
pub const PUBLIC_KEY_PREFIX: &str = "pal-support-pub1:";

const MODE_X25519: u8 = 1;
const MODE_PASSPHRASE: u8 = 2;
const AAD_DOMAIN: &[u8] = b"palisade-support-bundle-v1\0";
const HKDF_INFO: &[u8] = b"palisade-support-bundle-v1-x25519\0";
const X25519_HEADER_LEN: usize = 4 + 1 + 1 + 32;
const PASSPHRASE_HEADER_LEN: usize = 4 + 1 + 1 + 4 + 16;
const ZSTD_WINDOW_BYTES: usize = 8 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 4096;
const ZIP_GP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP_GP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_GP_FLAG_STRONG_ENCRYPTED: u16 = 0x0040;
const ZIP_GP_DISALLOWED_FLAGS: u16 =
    ZIP_GP_FLAG_ENCRYPTED | ZIP_GP_FLAG_DATA_DESCRIPTOR | ZIP_GP_FLAG_STRONG_ENCRYPTED;

/// Errors sealing, opening or packaging a support bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleError {
    /// Passphrase is shorter than [`MIN_PASSPHRASE_LEN`] characters.
    PassphraseTooShort,
    /// Public or secret key text/bytes are invalid.
    InvalidKey(&'static str),
    /// Archive or entry violates bounds or safety rules.
    InvalidArchive(String),
    /// Bundle exceeds the requested limit or [`MAX_BUNDLE_BYTES`].
    TooLarge(usize),
    /// Ciphertext header or framing is malformed or unsupported.
    Malformed(&'static str),
    /// Bundle was encrypted with a different recipient mode than requested.
    WrongMode,
    /// Decryption or authentication failed (wrong key, wrong passphrase or tampering).
    Authentication,
    /// Underlying cryptographic primitive failed.
    Crypto(&'static str),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PassphraseTooShort => {
                write!(
                    f,
                    "support bundle passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
                )
            }
            Self::InvalidKey(msg) => write!(f, "invalid support bundle key: {msg}"),
            Self::InvalidArchive(msg) => write!(f, "invalid support bundle archive: {msg}"),
            Self::TooLarge(len) => {
                write!(
                    f,
                    "support bundle size ({len} bytes) exceeds the size limit"
                )
            }
            Self::Malformed(msg) => write!(f, "malformed encrypted support bundle: {msg}"),
            Self::WrongMode => f.write_str("support bundle uses a different encryption mode"),
            Self::Authentication => {
                f.write_str("support bundle decryption failed: wrong key/passphrase or corrupted")
            }
            Self::Crypto(msg) => write!(f, "support bundle crypto error: {msg}"),
        }
    }
}

impl std::error::Error for BundleError {}

/// A 32-byte X25519 tenant support public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SupportPublicKey([u8; 32]);

impl SupportPublicKey {
    /// Wraps raw 32-byte X25519 public key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats as `pal-support-pub1:<standard-base64>`.
    #[must_use]
    pub fn to_text(&self) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(self.0);
        format!("{PUBLIC_KEY_PREFIX}{encoded}")
    }

    /// Parses a public key from `pal-support-pub1:<base64>`, plain base64, or 64-character hex text (ignoring surrounding whitespace).
    pub fn parse_text(text: &str) -> Result<Self, BundleError> {
        let trimmed = text.trim();
        let body = trimmed.strip_prefix(PUBLIC_KEY_PREFIX).unwrap_or(trimmed);
        if body.len() == 64 && body.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut raw = [0u8; 32];
            let (pairs, _) = body.as_bytes().as_chunks::<2>();
            for (slot, pair) in raw.iter_mut().zip(pairs) {
                let s = std::str::from_utf8(pair).map_err(|_| BundleError::InvalidKey("hex"))?;
                *slot = u8::from_str_radix(s, 16).map_err(|_| BundleError::InvalidKey("hex"))?;
            }
            return Self::checked(raw);
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .map_err(|_| BundleError::InvalidKey("expected pal-support-pub1:<base64> or hex"))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| BundleError::InvalidKey("expected 32-byte X25519 public key"))?;
        Self::checked(arr)
    }

    fn checked(bytes: [u8; 32]) -> Result<Self, BundleError> {
        crypto::x25519_ephemeral_agree(&bytes)
            .map_err(|_| BundleError::InvalidKey("unusable X25519 recipient"))?;
        Ok(Self(bytes))
    }
}

impl TryFrom<String> for SupportPublicKey {
    type Error = BundleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse_text(&value)
    }
}

impl From<SupportPublicKey> for String {
    fn from(key: SupportPublicKey) -> Self {
        key.to_text()
    }
}

impl fmt::Debug for SupportPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SupportPublicKey({})", self.to_text())
    }
}

/// A 32-byte X25519 tenant support secret key (zeroized on drop).
#[derive(Clone)]
pub struct SupportSecretKey(Zeroizing<[u8; 32]>);

impl SupportSecretKey {
    /// Generates a fresh random X25519 secret key.
    pub fn generate() -> Result<Self, BundleError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        crypto::random(&mut *raw).map_err(|e| BundleError::Crypto(e.0))?;
        Ok(Self(raw))
    }

    /// Wraps raw 32-byte X25519 secret key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Derives the corresponding [`SupportPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> SupportPublicKey {
        SupportPublicKey(crypto::x25519_base(&self.0))
    }
}

impl fmt::Debug for SupportSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SupportSecretKey(..)")
    }
}

/// One entry in a support bundle ZIP archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntry {
    /// Relative UTF-8 path using `/` separators (never absolute or containing `..`).
    pub name: String,
    /// Uncompressed file contents.
    pub data: Vec<u8>,
}

/// Packages `entries` as a deterministic, standard PKZIP (stored) archive.
pub fn build_zip(
    entries: &[ZipEntry],
    unix_seconds: i64,
    limit: usize,
) -> Result<Vec<u8>, BundleError> {
    let limit = limit.min(MAX_BUNDLE_BYTES);
    if entries.len() > MAX_ZIP_ENTRIES {
        return Err(BundleError::InvalidArchive(format!(
            "too many ZIP entries ({} > {MAX_ZIP_ENTRIES})",
            entries.len()
        )));
    }
    let count = u16::try_from(entries.len())
        .map_err(|_| BundleError::InvalidArchive("entry count overflow".into()))?;
    let (dos_time, dos_date) = dos_date_time(unix_seconds);
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        if !is_safe_zip_name(&entry.name) {
            return Err(BundleError::InvalidArchive(format!(
                "unsafe ZIP entry path `{}`",
                entry.name
            )));
        }
        if !seen.insert(entry.name.as_str()) {
            return Err(BundleError::InvalidArchive(format!(
                "duplicate ZIP entry `{}`",
                entry.name
            )));
        }
        let offset = u32::try_from(out.len())
            .map_err(|_| BundleError::InvalidArchive("archive offset overflow".into()))?;
        let size = u32::try_from(entry.data.len())
            .map_err(|_| BundleError::InvalidArchive("entry size overflow".into()))?;
        let name_len = u16::try_from(entry.name.len())
            .map_err(|_| BundleError::InvalidArchive("entry name too long".into()))?;
        let crc = crc32(&entry.data);

        // Local file header (signature 0x04034b50).
        put32(&mut out, 0x0403_4b50);
        put16(&mut out, 10); // version needed 1.0
        put16(&mut out, 0x0800); // UTF-8 filename flag
        put16(&mut out, 0); // stored
        put16(&mut out, dos_time);
        put16(&mut out, dos_date);
        put32(&mut out, crc);
        put32(&mut out, size);
        put32(&mut out, size);
        put16(&mut out, name_len);
        put16(&mut out, 0);
        out.extend_from_slice(entry.name.as_bytes());
        out.extend_from_slice(&entry.data);

        // Central directory header (signature 0x02014b50).
        put32(&mut central, 0x0201_4b50);
        put16(&mut central, 10);
        put16(&mut central, 10);
        put16(&mut central, 0x0800);
        put16(&mut central, 0);
        put16(&mut central, dos_time);
        put16(&mut central, dos_date);
        put32(&mut central, crc);
        put32(&mut central, size);
        put32(&mut central, size);
        put16(&mut central, name_len);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put32(&mut central, 0);
        put32(&mut central, offset);
        central.extend_from_slice(entry.name.as_bytes());

        let projected = out.len().saturating_add(central.len()).saturating_add(22);
        if projected > limit {
            return Err(BundleError::TooLarge(projected));
        }
    }
    let central_offset = u32::try_from(out.len())
        .map_err(|_| BundleError::InvalidArchive("central directory offset overflow".into()))?;
    let central_size = u32::try_from(central.len())
        .map_err(|_| BundleError::InvalidArchive("central directory size overflow".into()))?;
    out.extend_from_slice(&central);
    put32(&mut out, 0x0605_4b50); // EOCD
    put16(&mut out, 0);
    put16(&mut out, 0);
    put16(&mut out, count);
    put16(&mut out, count);
    put32(&mut out, central_size);
    put32(&mut out, central_offset);
    put16(&mut out, 0);
    if out.len() > limit {
        return Err(BundleError::TooLarge(out.len()));
    }
    Ok(out)
}

/// Reads and verifies every stored entry in a PKZIP archive produced by [`build_zip`].
pub fn read_zip(bytes: &[u8], max_bytes: usize) -> Result<Vec<ZipEntry>, BundleError> {
    let limit = max_bytes.min(MAX_BUNDLE_BYTES);
    if bytes.len() > limit {
        return Err(BundleError::TooLarge(bytes.len()));
    }
    if bytes.len() < 22 {
        return Err(BundleError::InvalidArchive("ZIP archive too short".into()));
    }
    let eocd_pos = bytes
        .len()
        .checked_sub(22)
        .ok_or_else(|| BundleError::InvalidArchive("truncated EOCD".into()))?;
    if read_u32_le(bytes, eocd_pos)? != 0x0605_4b50 {
        return Err(BundleError::InvalidArchive("missing EOCD signature".into()));
    }
    let disk_number = read_u16_le(bytes, eocd_pos + 4)?;
    let cd_start_disk = read_u16_le(bytes, eocd_pos + 6)?;
    if disk_number != 0 || cd_start_disk != 0 {
        return Err(BundleError::InvalidArchive(
            "multi-disk ZIP archives are not supported".into(),
        ));
    }
    let disk_entries = usize::from(read_u16_le(bytes, eocd_pos + 8)?);
    let total_entries = usize::from(read_u16_le(bytes, eocd_pos + 10)?);
    if disk_entries != total_entries {
        return Err(BundleError::InvalidArchive(
            "EOCD disk entry count mismatch".into(),
        ));
    }
    if total_entries > MAX_ZIP_ENTRIES {
        return Err(BundleError::InvalidArchive("too many ZIP entries".into()));
    }
    let cd_size = usize::try_from(read_u32_le(bytes, eocd_pos + 12)?)
        .map_err(|_| BundleError::InvalidArchive("central directory size overflow".into()))?;
    let cd_offset = usize::try_from(read_u32_le(bytes, eocd_pos + 16)?)
        .map_err(|_| BundleError::InvalidArchive("central directory offset overflow".into()))?;
    let eocd_comment_len = read_u16_le(bytes, eocd_pos + 20)?;
    if eocd_comment_len != 0 {
        return Err(BundleError::InvalidArchive(
            "ZIP archive comment is not allowed".into(),
        ));
    }
    if cd_offset.checked_add(cd_size) != Some(eocd_pos) {
        return Err(BundleError::InvalidArchive(
            "central directory bounds mismatch".into(),
        ));
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut local_spans: Vec<(usize, usize)> = Vec::with_capacity(total_entries);
    let mut seen_names = BTreeSet::new();
    let mut cursor = cd_offset;
    let mut total_uncompressed = 0usize;
    for _ in 0..total_entries {
        if read_u32_le(bytes, cursor)? != 0x0201_4b50 {
            return Err(BundleError::InvalidArchive(
                "invalid central directory entry signature".into(),
            ));
        }
        let cd_flags = read_u16_le(bytes, cursor + 8)?;
        if cd_flags & ZIP_GP_DISALLOWED_FLAGS != 0 {
            return Err(BundleError::InvalidArchive(format!(
                "disallowed ZIP central directory flags 0x{cd_flags:04x}"
            )));
        }
        let method = read_u16_le(bytes, cursor + 10)?;
        if method != 0 {
            return Err(BundleError::InvalidArchive(format!(
                "unsupported ZIP compression method {method}"
            )));
        }
        let expected_crc = read_u32_le(bytes, cursor + 16)?;
        let comp_size_u32 = read_u32_le(bytes, cursor + 20)?;
        let uncomp_size_u32 = read_u32_le(bytes, cursor + 24)?;
        if comp_size_u32 != uncomp_size_u32 {
            return Err(BundleError::InvalidArchive(
                "stored entry size mismatch".into(),
            ));
        }
        let uncomp_size = usize::try_from(uncomp_size_u32)
            .map_err(|_| BundleError::InvalidArchive("entry size overflow".into()))?;
        let name_len = usize::from(read_u16_le(bytes, cursor + 28)?);
        let extra_len = usize::from(read_u16_le(bytes, cursor + 30)?);
        let comment_len = usize::from(read_u16_le(bytes, cursor + 32)?);
        let entry_disk = read_u16_le(bytes, cursor + 34)?;
        if entry_disk != 0 {
            return Err(BundleError::InvalidArchive(
                "multi-disk ZIP entry is not supported".into(),
            ));
        }
        let local_offset = usize::try_from(read_u32_le(bytes, cursor + 42)?)
            .map_err(|_| BundleError::InvalidArchive("local header offset overflow".into()))?;
        let name_start = cursor
            .checked_add(46)
            .ok_or_else(|| BundleError::InvalidArchive("offset overflow".into()))?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| BundleError::InvalidArchive("offset overflow".into()))?;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| BundleError::InvalidArchive("central cursor overflow".into()))?;
        if next_cursor > eocd_pos {
            return Err(BundleError::InvalidArchive(
                "central directory entry extends past EOCD".into(),
            ));
        }
        let name_bytes = bytes
            .get(name_start..name_end)
            .ok_or_else(|| BundleError::InvalidArchive("truncated entry name".into()))?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| BundleError::InvalidArchive("non-UTF-8 entry name".into()))?
            .to_owned();
        if !is_safe_zip_name(&name) {
            return Err(BundleError::InvalidArchive(format!(
                "unsafe ZIP entry path `{name}`"
            )));
        }
        if !seen_names.insert(name.clone()) {
            return Err(BundleError::InvalidArchive(format!(
                "duplicate ZIP entry `{name}`"
            )));
        }

        if read_u32_le(bytes, local_offset)? != 0x0403_4b50 {
            return Err(BundleError::InvalidArchive(
                "invalid local file header signature".into(),
            ));
        }
        let local_flags = read_u16_le(bytes, local_offset + 6)?;
        if local_flags & ZIP_GP_DISALLOWED_FLAGS != 0 {
            return Err(BundleError::InvalidArchive(format!(
                "disallowed ZIP local header flags 0x{local_flags:04x}"
            )));
        }
        if local_flags != cd_flags {
            return Err(BundleError::InvalidArchive(format!(
                "local header flags mismatch for `{name}`"
            )));
        }
        if read_u16_le(bytes, local_offset + 8)? != method {
            return Err(BundleError::InvalidArchive(
                "local header compression method mismatch".into(),
            ));
        }
        let local_crc = read_u32_le(bytes, local_offset + 14)?;
        let local_comp_size = read_u32_le(bytes, local_offset + 18)?;
        let local_uncomp_size = read_u32_le(bytes, local_offset + 22)?;
        if local_crc != expected_crc
            || local_comp_size != comp_size_u32
            || local_uncomp_size != uncomp_size_u32
        {
            return Err(BundleError::InvalidArchive(format!(
                "local header metadata mismatch for `{name}`"
            )));
        }
        let local_name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
        let local_extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);
        let local_name_start = local_offset
            .checked_add(30)
            .ok_or_else(|| BundleError::InvalidArchive("local name offset overflow".into()))?;
        let local_name_end = local_name_start
            .checked_add(local_name_len)
            .ok_or_else(|| BundleError::InvalidArchive("local name end overflow".into()))?;
        let local_name_bytes = bytes
            .get(local_name_start..local_name_end)
            .ok_or_else(|| BundleError::InvalidArchive("truncated local entry name".into()))?;
        if local_name_bytes != name_bytes {
            return Err(BundleError::InvalidArchive(format!(
                "local header filename mismatch for `{name}`"
            )));
        }
        let data_start = local_name_end
            .checked_add(local_extra_len)
            .ok_or_else(|| BundleError::InvalidArchive("local data offset overflow".into()))?;
        let data_end = data_start
            .checked_add(uncomp_size)
            .ok_or_else(|| BundleError::InvalidArchive("local data end overflow".into()))?;
        if data_end > cd_offset {
            return Err(BundleError::InvalidArchive(
                "entry payload overlaps central directory".into(),
            ));
        }
        let data = bytes
            .get(data_start..data_end)
            .ok_or_else(|| BundleError::InvalidArchive("truncated entry data".into()))?;
        if crc32(data) != expected_crc {
            return Err(BundleError::InvalidArchive(format!(
                "CRC-32 mismatch for `{name}`"
            )));
        }
        total_uncompressed = total_uncompressed.saturating_add(data.len());
        if total_uncompressed > limit {
            return Err(BundleError::TooLarge(total_uncompressed));
        }
        local_spans.push((local_offset, data_end));
        entries.push(ZipEntry {
            name,
            data: data.to_vec(),
        });
        cursor = next_cursor;
    }
    if cursor != eocd_pos {
        return Err(BundleError::InvalidArchive(
            "trailing bytes inside central directory".into(),
        ));
    }
    local_spans.sort_unstable_by_key(|&(start, _)| start);
    let mut expected_offset = 0usize;
    for (start, end) in local_spans {
        if start != expected_offset {
            return Err(BundleError::InvalidArchive(
                "local file headers do not contiguously tile archive payload".into(),
            ));
        }
        expected_offset = end;
    }
    if expected_offset != cd_offset {
        return Err(BundleError::InvalidArchive(
            "unreferenced bytes before central directory".into(),
        ));
    }
    Ok(entries)
}

/// Compresses and encrypts a ZIP payload to a tenant [`SupportPublicKey`] using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM.
pub fn seal_zip_for_public_key(
    zip_bytes: &[u8],
    recipient: &SupportPublicKey,
) -> Result<Vec<u8>, BundleError> {
    if zip_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(zip_bytes.len()));
    }
    let compressed = compress_to_vec(zip_bytes, CompressionLevel::Fastest);
    let (eph_pub, shared) = crypto::x25519_ephemeral_agree(recipient.as_bytes())
        .map_err(|e| BundleError::Crypto(e.0))?;
    let mut salt = [0u8; 64];
    let (s_left, s_right) = salt.split_at_mut(32);
    s_left.copy_from_slice(&eph_pub);
    s_right.copy_from_slice(recipient.as_bytes());
    let key_bytes =
        crypto::hkdf_sha256(&salt, &*shared, HKDF_INFO).map_err(|e| BundleError::Crypto(e.0))?;
    let aead = AeadKey::new(&key_bytes).map_err(|e| BundleError::Crypto(e.0))?;

    let mut header = Vec::with_capacity(X25519_HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.push(FORMAT_VERSION);
    header.push(MODE_X25519);
    header.extend_from_slice(&eph_pub);

    let aad = build_aad(&header);
    let sealed = aead
        .seal(&aad, &compressed)
        .map_err(|e| BundleError::Crypto(e.0))?;
    let total = header.len().saturating_add(sealed.len());
    if total > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(total));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Checks the framing of a public-key bundle before storage.
pub fn public_key_envelope(encrypted: &[u8]) -> Result<(&[u8], &[u8]), BundleError> {
    if encrypted.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(encrypted.len()));
    }
    let (header, sealed) = encrypted
        .split_at_checked(X25519_HEADER_LEN)
        .ok_or(BundleError::Malformed("truncated X25519 header"))?;
    check_magic_version(header)?;
    let mode = *header
        .get(5)
        .ok_or(BundleError::Malformed("missing mode byte"))?;
    if mode != MODE_X25519 {
        return Err(BundleError::WrongMode);
    }
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(BundleError::Malformed("truncated ciphertext"));
    }
    Ok((header, sealed))
}

/// Decrypts and decompresses an X25519-encrypted support bundle with `secret`, returning the raw PKZIP archive bytes.
pub fn open_zip_with_secret_key(
    encrypted: &[u8],
    secret: &SupportSecretKey,
) -> Result<Vec<u8>, BundleError> {
    let (header, sealed) = public_key_envelope(encrypted)?;
    let eph_pub: [u8; 32] = header
        .get(6..38)
        .and_then(|s| s.try_into().ok())
        .ok_or(BundleError::Malformed("truncated ephemeral public key"))?;
    let recipient_pub = secret.public_key();
    let shared = crypto::x25519_static_agree(&secret.0, &eph_pub)
        .map_err(|_| BundleError::Authentication)?;
    let mut salt = [0u8; 64];
    let (s_left, s_right) = salt.split_at_mut(32);
    s_left.copy_from_slice(&eph_pub);
    s_right.copy_from_slice(recipient_pub.as_bytes());
    let key_bytes =
        crypto::hkdf_sha256(&salt, &*shared, HKDF_INFO).map_err(|e| BundleError::Crypto(e.0))?;
    let aead = AeadKey::new(&key_bytes).map_err(|e| BundleError::Crypto(e.0))?;
    let aad = build_aad(header);
    let compressed = aead.open(&aad, sealed).ok_or(BundleError::Authentication)?;
    compression::decode_frame(&compressed, MAX_BUNDLE_BYTES, ZSTD_WINDOW_BYTES)
        .map_err(|e| BundleError::InvalidArchive(format!("decompression failed: {e}")))
}

/// Compresses and encrypts a ZIP payload using a passphrase of at least [`MIN_PASSPHRASE_LEN`] characters via PBKDF2-HMAC-SHA256 + AES-256-GCM.
pub fn seal_zip_with_passphrase(
    zip_bytes: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, BundleError> {
    seal_zip_with_passphrase_iters(zip_bytes, passphrase, DEFAULT_PBKDF2_ITERATIONS)
}

fn seal_zip_with_passphrase_iters(
    zip_bytes: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>, BundleError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(BundleError::PassphraseTooShort);
    }
    if zip_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(zip_bytes.len()));
    }
    let Some(iters) = NonZeroU32::new(iterations) else {
        return Err(BundleError::Crypto("invalid PBKDF2 iteration count"));
    };
    let mut salt = [0u8; 16];
    crypto::random(&mut salt).map_err(|e| BundleError::Crypto(e.0))?;
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    crypto::pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iters, &mut key_bytes);
    let aead = AeadKey::new(&key_bytes).map_err(|e| BundleError::Crypto(e.0))?;
    let compressed = compress_to_vec(zip_bytes, CompressionLevel::Fastest);

    let mut header = Vec::with_capacity(PASSPHRASE_HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.push(FORMAT_VERSION);
    header.push(MODE_PASSPHRASE);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);

    let aad = build_aad(&header);
    let sealed = aead
        .seal(&aad, &compressed)
        .map_err(|e| BundleError::Crypto(e.0))?;
    let total = header.len().saturating_add(sealed.len());
    if total > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(total));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypts and decompresses a passphrase-encrypted support bundle, returning the raw PKZIP archive bytes.
pub fn open_zip_with_passphrase(
    encrypted: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, BundleError> {
    if encrypted.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(encrypted.len()));
    }
    let (header, sealed) = encrypted
        .split_at_checked(PASSPHRASE_HEADER_LEN)
        .ok_or(BundleError::Malformed("truncated passphrase header"))?;
    check_magic_version(header)?;
    let mode = *header
        .get(5)
        .ok_or(BundleError::Malformed("missing mode byte"))?;
    if mode != MODE_PASSPHRASE {
        return Err(BundleError::WrongMode);
    }
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(BundleError::Malformed("truncated ciphertext"));
    }
    let iter_bytes: [u8; 4] = header
        .get(6..10)
        .and_then(|s| s.try_into().ok())
        .ok_or(BundleError::Malformed("truncated PBKDF2 iteration count"))?;
    let iterations = u32::from_be_bytes(iter_bytes);
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(BundleError::Malformed(
            "PBKDF2 iteration count outside allowed bounds",
        ));
    }
    let Some(iters) = NonZeroU32::new(iterations) else {
        return Err(BundleError::Malformed("zero PBKDF2 iterations"));
    };
    let salt: [u8; 16] = header
        .get(10..26)
        .and_then(|s| s.try_into().ok())
        .ok_or(BundleError::Malformed("truncated PBKDF2 salt"))?;
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    crypto::pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iters, &mut key_bytes);
    let aead = AeadKey::new(&key_bytes).map_err(|e| BundleError::Crypto(e.0))?;
    let aad = build_aad(header);
    let compressed = aead.open(&aad, sealed).ok_or(BundleError::Authentication)?;
    compression::decode_frame(&compressed, MAX_BUNDLE_BYTES, ZSTD_WINDOW_BYTES)
        .map_err(|e| BundleError::InvalidArchive(format!("decompression failed: {e}")))
}

/// Packages `entries` into a ZIP archive and encrypts it to `recipient`.
pub fn seal_entries_for_public_key(
    entries: &[ZipEntry],
    unix_seconds: i64,
    recipient: &SupportPublicKey,
) -> Result<Vec<u8>, BundleError> {
    let zip = build_zip(entries, unix_seconds, MAX_BUNDLE_BYTES)?;
    seal_zip_for_public_key(&zip, recipient)
}

/// Decrypts an X25519-encrypted bundle and reads back its ZIP entries.
pub fn open_entries_with_secret_key(
    encrypted: &[u8],
    secret: &SupportSecretKey,
) -> Result<Vec<ZipEntry>, BundleError> {
    let zip = open_zip_with_secret_key(encrypted, secret)?;
    read_zip(&zip, MAX_BUNDLE_BYTES)
}

/// Packages `entries` into a ZIP archive and encrypts it with `passphrase`.
pub fn seal_entries_with_passphrase(
    entries: &[ZipEntry],
    unix_seconds: i64,
    passphrase: &str,
) -> Result<Vec<u8>, BundleError> {
    let zip = build_zip(entries, unix_seconds, MAX_BUNDLE_BYTES)?;
    seal_zip_with_passphrase(&zip, passphrase)
}

/// Decrypts a passphrase-encrypted bundle and reads back its ZIP entries.
pub fn open_entries_with_passphrase(
    encrypted: &[u8],
    passphrase: &str,
) -> Result<Vec<ZipEntry>, BundleError> {
    let zip = open_zip_with_passphrase(encrypted, passphrase)?;
    read_zip(&zip, MAX_BUNDLE_BYTES)
}

fn check_magic_version(header: &[u8]) -> Result<(), BundleError> {
    let magic = header
        .get(..4)
        .ok_or(BundleError::Malformed("missing magic"))?;
    if magic != MAGIC {
        return Err(BundleError::Malformed("wrong magic"));
    }
    let version = *header
        .get(4)
        .ok_or(BundleError::Malformed("missing version"))?;
    if version != FORMAT_VERSION {
        return Err(BundleError::Malformed("unsupported version"));
    }
    Ok(())
}

fn build_aad(header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len().saturating_add(header.len()));
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(header);
    aad
}

fn is_safe_zip_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.contains(['\\', '\0', ':'])
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn put16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, BundleError> {
    palisade_core::bytes::u16_le(bytes, offset)
        .ok_or_else(|| BundleError::InvalidArchive("truncated u16".into()))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, BundleError> {
    palisade_core::bytes::u32_le(bytes, offset)
        .ok_or_else(|| BundleError::InvalidArchive("truncated u32".into()))
}

fn crc32(data: &[u8]) -> u32 {
    palisade_core::crc32::checksum(data)
}

fn dos_date_time(unix_seconds: i64) -> (u16, u16) {
    const MIN: i64 = 315_532_800; // 1980-01-01T00:00:00Z
    const MAX: i64 = 4_354_819_198; // 2107-12-31T23:59:58Z
    let t = unix_seconds.clamp(MIN, MAX);
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (year, month, day) = palisade_core::time::civil_from_days(days);
    let field = |v: i64| u16::try_from(v).unwrap_or(0);
    let time = (field(secs / 3600) << 11) | (field(secs / 60 % 60) << 5) | field(secs % 60 / 2);
    let date = (field(year - 1980) << 9) | (u16::from(month) << 5) | u16::from(day);
    (time, date)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn hex32(hex: &str) -> [u8; 32] {
        std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn rfc7748_x25519_test_vectors_match() {
        let a_priv = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub_want = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b_priv = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub_want = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let (a_pub, b_pub) = (crypto::x25519_base(&a_priv), crypto::x25519_base(&b_priv));
        assert_eq!((a_pub, b_pub), (a_pub_want, b_pub_want));
        assert_eq!(
            &*crypto::x25519_static_agree(&a_priv, &b_pub).unwrap(),
            &shared
        );
        assert_eq!(
            &*crypto::x25519_static_agree(&b_priv, &a_pub).unwrap(),
            &shared
        );
    }

    #[test]
    fn x25519_and_passphrase_bundle_round_trip_and_zip_validation() {
        let secret = SupportSecretKey::generate().unwrap();
        let pub_key = secret.public_key();
        let other = SupportSecretKey::generate().unwrap();
        let text = pub_key.to_text();
        assert!(text.starts_with(PUBLIC_KEY_PREFIX) && !format!("{secret:?}").contains(&text));
        assert_eq!(SupportPublicKey::parse_text(&text).unwrap(), pub_key);

        let entries = vec![
            ZipEntry {
                name: "versions.json".into(),
                data: br#"{"agent":"0.1.0"}"#.to_vec(),
            },
            ZipEntry {
                name: "logs/palisade-agent.log".into(),
                data: b"INFO startup complete\n".to_vec(),
            },
        ];
        let enc = seal_entries_for_public_key(&entries, 1_780_000_000, &pub_key).unwrap();
        assert!(
            !enc.windows(13).any(|w| w == b"versions.json")
                && !enc.windows(16).any(|w| w == b"startup complete")
        );
        assert_eq!(
            open_entries_with_secret_key(&enc, &secret).unwrap(),
            entries
        );
        assert_eq!(
            open_entries_with_secret_key(&enc, &other),
            Err(BundleError::Authentication)
        );
        assert_eq!(
            open_entries_with_passphrase(&enc, "long-enough-passphrase-123"),
            Err(BundleError::WrongMode)
        );
        let mut tampered = enc.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            open_entries_with_secret_key(&tampered, &secret),
            Err(BundleError::Authentication)
        );

        let single = vec![ZipEntry {
            name: "health.json".into(),
            data: br#"{"state":"running"}"#.to_vec(),
        }];
        assert_eq!(
            seal_entries_with_passphrase(&single, 1_780_000_000, "too-short"),
            Err(BundleError::PassphraseTooShort)
        );
        let zip = build_zip(&single, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        let pw_enc =
            seal_zip_with_passphrase_iters(&zip, "correct-horse-battery", MIN_PBKDF2_ITERATIONS)
                .unwrap();
        assert_eq!(
            open_entries_with_passphrase(&pw_enc, "correct-horse-battery").unwrap(),
            single
        );
        assert_eq!(
            open_entries_with_passphrase(&pw_enc, "wrong-horse-battery-99"),
            Err(BundleError::Authentication)
        );
        assert_eq!(
            open_entries_with_secret_key(&pw_enc, &secret),
            Err(BundleError::WrongMode)
        );

        for bad in ["../escape", "/abs", "a\\b", "c:drive", ""] {
            assert!(
                build_zip(
                    &[ZipEntry {
                        name: bad.into(),
                        data: b"x".to_vec()
                    }],
                    0,
                    MAX_BUNDLE_BYTES
                )
                .is_err()
            );
        }
        let dup = vec![
            ZipEntry {
                name: "a.txt".into(),
                data: b"1".to_vec(),
            },
            ZipEntry {
                name: "a.txt".into(),
                data: b"2".to_vec(),
            },
        ];
        assert!(build_zip(&dup, 0, MAX_BUNDLE_BYTES).is_err());

        // read_zip must reject local/CD name mismatch, duplicate CD names, and trailing CD bytes.
        let mut mismatch = build_zip(&single, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        // Local header filename starts at byte 30 ("health.json" -> "xealth.json").
        mismatch[30] = b'x';
        assert!(matches!(
            read_zip(&mismatch, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        let two = vec![
            ZipEntry {
                name: "a.txt".into(),
                data: b"1".to_vec(),
            },
            ZipEntry {
                name: "b.txt".into(),
                data: b"2".to_vec(),
            },
        ];
        let mut dup_cd = build_zip(&two, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        // Rename second entry "b.txt" -> "a.txt" in both local header and central directory.
        for i in 0..dup_cd.len().saturating_sub(5) {
            if &dup_cd[i..i + 5] == b"b.txt" {
                dup_cd[i] = b'a';
            }
        }
        assert!(matches!(
            read_zip(&dup_cd, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        let mut trailing_cd = build_zip(&single, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        let eocd_start = trailing_cd.len() - 22;
        let cd_size = read_u32_le(&trailing_cd, eocd_start + 12).unwrap();
        trailing_cd.splice(eocd_start..eocd_start, [0u8, 0u8, 0u8, 0u8]);
        let new_eocd_start = trailing_cd.len() - 22;
        let new_cd_size = (cd_size + 4).to_le_bytes();
        trailing_cd[new_eocd_start + 12..new_eocd_start + 16].copy_from_slice(&new_cd_size);
        assert!(matches!(
            read_zip(&trailing_cd, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));
    }

    #[test]
    fn read_zip_rejects_smuggling_and_header_desync_vectors() {
        // Empty archive is valid when cleanly formed, but not with unreferenced prefix bytes.
        let empty = build_zip(&[], 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        assert!(read_zip(&empty, MAX_BUNDLE_BYTES).unwrap().is_empty());

        let mut empty_with_prefix = b"SMUGGLED".to_vec();
        empty_with_prefix.extend_from_slice(&empty);
        let eocd = empty_with_prefix.len() - 22;
        empty_with_prefix[eocd + 16..eocd + 20].copy_from_slice(&8u32.to_le_bytes());
        assert!(matches!(
            read_zip(&empty_with_prefix, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        let two = vec![
            ZipEntry {
                name: "a.txt".into(),
                data: b"alpha".to_vec(),
            },
            ZipEntry {
                name: "b.txt".into(),
                data: b"bravo".to_vec(),
            },
        ];
        let base = build_zip(&two, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        let eocd = base.len() - 22;
        let cd_offset = usize::try_from(read_u32_le(&base, eocd + 16).unwrap()).unwrap();

        // 1. Multi-disk EOCD (disk_number != 0, cd_start_disk != 0, disk_entries != total_entries).
        for (rel, val) in [(4usize, 1u16), (6, 1), (8, 1)] {
            let mut bad = base.clone();
            bad[eocd + rel..eocd + rel + 2].copy_from_slice(&val.to_le_bytes());
            assert!(
                matches!(
                    read_zip(&bad, MAX_BUNDLE_BYTES),
                    Err(BundleError::InvalidArchive(_))
                ),
                "EOCD offset +{rel} should be rejected"
            );
        }

        // 2. Non-zero EOCD comment length and trailing bytes after EOCD.
        let mut bad_comment_len = base.clone();
        bad_comment_len[eocd + 20..eocd + 22].copy_from_slice(&1u16.to_le_bytes());
        assert!(matches!(
            read_zip(&bad_comment_len, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));
        let mut trailing_after_eocd = base.clone();
        trailing_after_eocd[eocd + 20..eocd + 22].copy_from_slice(&4u16.to_le_bytes());
        trailing_after_eocd.extend_from_slice(b"junk");
        assert!(matches!(
            read_zip(&trailing_after_eocd, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        // 3. Disallowed GP flags (encrypted 0x0001, data descriptor 0x0008, strong encrypted 0x0040)
        //    and local-vs-CD GP flags mismatch.
        for bad_flag in [0x0001u16, 0x0008, 0x0040] {
            let mut both = base.clone();
            let flags = (0x0800u16 | bad_flag).to_le_bytes();
            both[6..8].copy_from_slice(&flags);
            both[cd_offset + 8..cd_offset + 10].copy_from_slice(&flags);
            assert!(
                matches!(
                    read_zip(&both, MAX_BUNDLE_BYTES),
                    Err(BundleError::InvalidArchive(_))
                ),
                "GP flag 0x{bad_flag:04x} should be rejected"
            );
        }
        let mut flag_desync = base.clone();
        flag_desync[6..8].copy_from_slice(&0x0000u16.to_le_bytes());
        assert!(matches!(
            read_zip(&flag_desync, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        // 4. Local header CRC, compressed size, and uncompressed size parity vs CD.
        for local_field_offset in [14usize, 18, 22] {
            let mut desync = base.clone();
            desync[local_field_offset] ^= 0x01;
            assert!(
                matches!(
                    read_zip(&desync, MAX_BUNDLE_BYTES),
                    Err(BundleError::InvalidArchive(_))
                ),
                "local header field at +{local_field_offset} mismatch should be rejected"
            );
        }

        // 5. Multi-disk entry start disk in CD.
        let mut bad_entry_disk = base.clone();
        bad_entry_disk[cd_offset + 34..cd_offset + 36].copy_from_slice(&1u16.to_le_bytes());
        assert!(matches!(
            read_zip(&bad_entry_disk, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        // 6. Prepended forged local entry with shifted CD offsets (ZIP-smuggling).
        let smuggled = build_zip(
            &[ZipEntry {
                name: "forged.txt".into(),
                data: b"evil".to_vec(),
            }],
            1_780_000_000,
            MAX_BUNDLE_BYTES,
        )
        .unwrap();
        let forged_local_len =
            usize::try_from(read_u32_le(&smuggled, smuggled.len() - 22 + 16).unwrap()).unwrap();
        let mut prepended = Vec::with_capacity(forged_local_len + base.len());
        prepended.extend_from_slice(&smuggled[..forged_local_len]);
        prepended.extend_from_slice(&base);
        let shift = u32::try_from(forged_local_len).unwrap();
        let new_eocd = prepended.len() - 22;
        let new_cd_offset = read_u32_le(&base, eocd + 16).unwrap() + shift;
        prepended[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd_offset.to_le_bytes());
        let mut cur = usize::try_from(new_cd_offset).unwrap();
        for _ in 0..2 {
            let old_loc = read_u32_le(&prepended, cur + 42).unwrap();
            prepended[cur + 42..cur + 46].copy_from_slice(&(old_loc + shift).to_le_bytes());
            let nlen = usize::from(read_u16_le(&prepended, cur + 28).unwrap());
            let elen = usize::from(read_u16_le(&prepended, cur + 30).unwrap());
            let comment_len = usize::from(read_u16_le(&prepended, cur + 32).unwrap());
            cur += 46 + nlen + elen + comment_len;
        }
        assert!(matches!(
            read_zip(&prepended, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        // 7. Gap between two local entries.
        let second_local =
            usize::try_from(read_u32_le(&base, cd_offset + 46 + 5 + 42).unwrap()).unwrap();
        let mut gapped = base.clone();
        gapped.splice(second_local..second_local, [0u8; 4]);
        let g_eocd = gapped.len() - 22;
        let g_cd_offset = cd_offset + 4;
        gapped[g_eocd + 16..g_eocd + 20]
            .copy_from_slice(&u32::try_from(g_cd_offset).unwrap().to_le_bytes());
        let second_cd = g_cd_offset + 46 + 5;
        gapped[second_cd + 42..second_cd + 46]
            .copy_from_slice(&u32::try_from(second_local + 4).unwrap().to_le_bytes());
        assert!(matches!(
            read_zip(&gapped, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        // 8. Gap between last local entry and central directory.
        let mut tail_gap = base.clone();
        tail_gap.splice(cd_offset..cd_offset, [0u8; 4]);
        let t_eocd = tail_gap.len() - 22;
        tail_gap[t_eocd + 16..t_eocd + 20]
            .copy_from_slice(&u32::try_from(cd_offset + 4).unwrap().to_le_bytes());
        assert!(matches!(
            read_zip(&tail_gap, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));

        // 9. Overlapping local spans (two CD records pointing to the same local header).
        let same_data = vec![
            ZipEntry {
                name: "x.txt".into(),
                data: b"same".to_vec(),
            },
            ZipEntry {
                name: "y.txt".into(),
                data: b"same".to_vec(),
            },
        ];
        let mut overlap = build_zip(&same_data, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        let o_eocd = overlap.len() - 22;
        let o_cd = usize::try_from(read_u32_le(&overlap, o_eocd + 16).unwrap()).unwrap();
        let second_cd_pos = o_cd + 46 + 5;
        // Point second CD entry at offset 0 and rename its CD entry to match local header name check
        // (overlap check still triggers even if a valid duplicate local offset were crafted).
        overlap[second_cd_pos + 42..second_cd_pos + 46].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            read_zip(&overlap, MAX_BUNDLE_BYTES),
            Err(BundleError::InvalidArchive(_))
        ));
    }
}
