//! Encrypted support bundle archive format (`PLSB` v1, #67).
//!
//! Support bundles are packaged as a standard PKZIP archive (stored entries
//! with IEEE CRC-32 and UTF-8 relative paths), compressed with Zstandard
//! (`ruzstd`) and encrypted at rest using AES-256-GCM (ADR 0008, ADR 0017):
//!
//! - **Tenant support public key mode** (`mode = 1`): ephemeral-static X25519
//!   key agreement (`ring::agreement::X25519` on the encrypting endpoint,
//!   constant-time RFC 7748 X25519 on the decrypting server), HKDF-SHA256 key
//!   derivation bound to both ephemeral and recipient public keys, and
//!   AES-256-GCM with the envelope header as AAD. Only the holder of the
//!   matching tenant support secret key can decrypt the bundle.
//! - **Passphrase mode** (`mode = 2`): local operator collection with a
//!   passphrase of at least [`MIN_PASSPHRASE_LEN`] (12) characters,
//!   PBKDF2-HMAC-SHA256 key derivation (`DEFAULT_PBKDF2_ITERATIONS = 600_000`)
//!   with a fresh 16-byte random salt, and AES-256-GCM with the envelope header
//!   as AAD.
//!
//! # Wire format
//!
//! ```text
//! magic:    "PLSB" (4 bytes)
//! version:  1u8
//! mode:     1u8 (X25519) | 2u8 (PBKDF2 passphrase)
//!
//! mode == 1:
//!   ephemeral_pub: [u8; 32]
//!   sealed:        nonce[12] || ciphertext || tag[16]
//!
//! mode == 2:
//!   iterations:    u32 big-endian (>= MIN_PBKDF2_ITERATIONS)
//!   salt:          [u8; 16]
//!   sealed:        nonce[12] || ciphertext || tag[16]
//! ```
//!
//! AAD is `"palisade-support-bundle-v1\0" || header`.

#![forbid(unsafe_code)]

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

    /// Parses a public key from `pal-support-pub1:<base64>`, plain base64, or
    /// 64-character hex text (ignoring surrounding whitespace).
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::InvalidKey`] if the text does not decode to a usable X25519 recipient.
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
    ///
    /// # Errors
    ///
    /// Returns [`BundleError::Crypto`] if the OS CSPRNG fails.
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
///
/// # Errors
///
/// Returns [`BundleError::InvalidArchive`] on unsafe paths, duplicate names,
/// or too many entries, or [`BundleError::TooLarge`] if the result exceeds `limit`.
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
///
/// # Errors
///
/// Returns [`BundleError::InvalidArchive`] on malformed ZIP structures,
/// unsupported compression methods, CRC-32 mismatches, or unsafe paths.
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
    let total_entries = usize::from(read_u16_le(bytes, eocd_pos + 10)?);
    if total_entries > MAX_ZIP_ENTRIES {
        return Err(BundleError::InvalidArchive("too many ZIP entries".into()));
    }
    let cd_size = usize::try_from(read_u32_le(bytes, eocd_pos + 12)?)
        .map_err(|_| BundleError::InvalidArchive("central directory size overflow".into()))?;
    let cd_offset = usize::try_from(read_u32_le(bytes, eocd_pos + 16)?)
        .map_err(|_| BundleError::InvalidArchive("central directory offset overflow".into()))?;
    if cd_offset.saturating_add(cd_size) != eocd_pos {
        return Err(BundleError::InvalidArchive(
            "central directory bounds mismatch".into(),
        ));
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut cursor = cd_offset;
    let mut total_uncompressed = 0usize;
    for _ in 0..total_entries {
        if read_u32_le(bytes, cursor)? != 0x0201_4b50 {
            return Err(BundleError::InvalidArchive(
                "invalid central directory entry signature".into(),
            ));
        }
        let method = read_u16_le(bytes, cursor + 10)?;
        if method != 0 {
            return Err(BundleError::InvalidArchive(format!(
                "unsupported ZIP compression method {method}"
            )));
        }
        let expected_crc = read_u32_le(bytes, cursor + 16)?;
        let comp_size = usize::try_from(read_u32_le(bytes, cursor + 20)?)
            .map_err(|_| BundleError::InvalidArchive("entry size overflow".into()))?;
        let uncomp_size = usize::try_from(read_u32_le(bytes, cursor + 24)?)
            .map_err(|_| BundleError::InvalidArchive("entry size overflow".into()))?;
        if comp_size != uncomp_size {
            return Err(BundleError::InvalidArchive(
                "stored entry size mismatch".into(),
            ));
        }
        let name_len = usize::from(read_u16_le(bytes, cursor + 28)?);
        let extra_len = usize::from(read_u16_le(bytes, cursor + 30)?);
        let comment_len = usize::from(read_u16_le(bytes, cursor + 32)?);
        let local_offset = usize::try_from(read_u32_le(bytes, cursor + 42)?)
            .map_err(|_| BundleError::InvalidArchive("local header offset overflow".into()))?;
        let name_start = cursor
            .checked_add(46)
            .ok_or_else(|| BundleError::InvalidArchive("offset overflow".into()))?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| BundleError::InvalidArchive("offset overflow".into()))?;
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

        if read_u32_le(bytes, local_offset)? != 0x0403_4b50 {
            return Err(BundleError::InvalidArchive(
                "invalid local file header signature".into(),
            ));
        }
        let local_name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
        let local_extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);
        let data_start = local_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| BundleError::InvalidArchive("local data offset overflow".into()))?;
        let data_end = data_start
            .checked_add(uncomp_size)
            .ok_or_else(|| BundleError::InvalidArchive("local data end overflow".into()))?;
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
        entries.push(ZipEntry {
            name,
            data: data.to_vec(),
        });
        cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| BundleError::InvalidArchive("central cursor overflow".into()))?;
    }
    Ok(entries)
}

/// Compresses and encrypts a ZIP payload to a tenant [`SupportPublicKey`]
/// using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM.
///
/// # Errors
///
/// Returns [`BundleError::TooLarge`] if the input or ciphertext exceeds
/// [`MAX_BUNDLE_BYTES`], or [`BundleError::Crypto`] on cipher/RNG failure.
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

/// Checks the framing of a public-key bundle before storage. Only the support
/// secret key can authenticate the ciphertext. Returns the header and sealed payload.
///
/// # Errors
///
/// Returns an error on an oversized, truncated or non-X25519 envelope.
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

/// Decrypts and decompresses an X25519-encrypted support bundle with `secret`,
/// returning the raw PKZIP archive bytes.
///
/// # Errors
///
/// Returns [`BundleError::Malformed`], [`BundleError::WrongMode`],
/// [`BundleError::Authentication`], or [`BundleError::TooLarge`].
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

/// Compresses and encrypts a ZIP payload using a passphrase of at least
/// [`MIN_PASSPHRASE_LEN`] characters via PBKDF2-HMAC-SHA256 + AES-256-GCM.
///
/// # Errors
///
/// Returns [`BundleError::PassphraseTooShort`] if `passphrase` has fewer than
/// [`MIN_PASSPHRASE_LEN`] characters, [`BundleError::TooLarge`], or
/// [`BundleError::Crypto`].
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

/// Decrypts and decompresses a passphrase-encrypted support bundle, returning
/// the raw PKZIP archive bytes.
///
/// # Errors
///
/// Returns [`BundleError::Malformed`], [`BundleError::WrongMode`],
/// [`BundleError::Authentication`], or [`BundleError::TooLarge`].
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
///
/// # Errors
///
/// Propagates [`build_zip`] and [`seal_zip_for_public_key`] errors.
pub fn seal_entries_for_public_key(
    entries: &[ZipEntry],
    unix_seconds: i64,
    recipient: &SupportPublicKey,
) -> Result<Vec<u8>, BundleError> {
    let zip = build_zip(entries, unix_seconds, MAX_BUNDLE_BYTES)?;
    seal_zip_for_public_key(&zip, recipient)
}

/// Decrypts an X25519-encrypted bundle and reads back its ZIP entries.
///
/// # Errors
///
/// Propagates [`open_zip_with_secret_key`] and [`read_zip`] errors.
pub fn open_entries_with_secret_key(
    encrypted: &[u8],
    secret: &SupportSecretKey,
) -> Result<Vec<ZipEntry>, BundleError> {
    let zip = open_zip_with_secret_key(encrypted, secret)?;
    read_zip(&zip, MAX_BUNDLE_BYTES)
}

/// Packages `entries` into a ZIP archive and encrypts it with `passphrase`.
///
/// # Errors
///
/// Propagates [`build_zip`] and [`seal_zip_with_passphrase`] errors.
pub fn seal_entries_with_passphrase(
    entries: &[ZipEntry],
    unix_seconds: i64,
    passphrase: &str,
) -> Result<Vec<u8>, BundleError> {
    let zip = build_zip(entries, unix_seconds, MAX_BUNDLE_BYTES)?;
    seal_zip_with_passphrase(&zip, passphrase)
}

/// Decrypts a passphrase-encrypted bundle and reads back its ZIP entries.
///
/// # Errors
///
/// Propagates [`open_zip_with_passphrase`] and [`read_zip`] errors.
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
    let slice: [u8; 2] = bytes
        .get(offset..offset.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| BundleError::InvalidArchive("truncated u16".into()))?;
    Ok(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, BundleError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| BundleError::InvalidArchive("truncated u32".into()))?;
    Ok(u32::from_le_bytes(slice))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn dos_date_time(unix_seconds: i64) -> (u16, u16) {
    const MIN: i64 = 315_532_800; // 1980-01-01T00:00:00Z
    const MAX: i64 = 4_354_819_198; // 2107-12-31T23:59:58Z
    let t = unix_seconds.clamp(MIN, MAX);
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let field = |v: i64| u16::try_from(v).unwrap_or(0);
    let time = (field(secs / 3600) << 11) | (field(secs / 60 % 60) << 5) | field(secs % 60 / 2);
    let date = (field(year - 1980) << 9) | (field(month) << 5) | field(day);
    (time, date)
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn decode_hex32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc7748_x25519_test_vectors_match() {
        // RFC 7748 Section 6.1: Alice & Bob shared secret.
        let alice_priv =
            decode_hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_want =
            decode_hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv =
            decode_hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_want =
            decode_hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_want =
            decode_hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = crypto::x25519_base(&alice_priv);
        let bob_pub = crypto::x25519_base(&bob_priv);
        assert_eq!(alice_pub, alice_pub_want);
        assert_eq!(bob_pub, bob_pub_want);
        assert_eq!(
            &*crypto::x25519_static_agree(&alice_priv, &bob_pub).unwrap(),
            &shared_want
        );
        assert_eq!(
            &*crypto::x25519_static_agree(&bob_priv, &alice_pub).unwrap(),
            &shared_want
        );
    }

    #[test]
    fn x25519_bundle_round_trip_and_wrong_key_rejected() {
        let server_secret = SupportSecretKey::generate().unwrap();
        let server_pub = server_secret.public_key();
        let other_secret = SupportSecretKey::generate().unwrap();

        // Text parsing round-trip (prefixed base64 and hex).
        let text = server_pub.to_text();
        assert!(text.starts_with(PUBLIC_KEY_PREFIX));
        assert_eq!(SupportPublicKey::parse_text(&text).unwrap(), server_pub);
        assert!(!format!("{server_secret:?}").contains(&text));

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
        let encrypted = seal_entries_for_public_key(&entries, 1_780_000_000, &server_pub).unwrap();
        // Ciphertext must not contain cleartext filenames or content.
        assert!(!encrypted.windows(13).any(|w| w == b"versions.json"));
        assert!(!encrypted.windows(16).any(|w| w == b"startup complete"));

        // Matching secret key opens cleanly.
        let opened = open_entries_with_secret_key(&encrypted, &server_secret).unwrap();
        assert_eq!(opened, entries);

        // Wrong secret key is rejected.
        assert_eq!(
            open_entries_with_secret_key(&encrypted, &other_secret),
            Err(BundleError::Authentication)
        );

        // Passphrase opener refuses X25519 bundle.
        assert_eq!(
            open_entries_with_passphrase(&encrypted, "long-enough-passphrase-123"),
            Err(BundleError::WrongMode)
        );

        // Bit flip anywhere in header or ciphertext fails authentication.
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            open_entries_with_secret_key(&tampered, &server_secret),
            Err(BundleError::Authentication)
        );
    }

    #[test]
    fn passphrase_bundle_round_trip_and_minimum_length_enforced() {
        let entries = vec![ZipEntry {
            name: "health.json".into(),
            data: br#"{"state":"running"}"#.to_vec(),
        }];
        assert_eq!(
            seal_entries_with_passphrase(&entries, 1_780_000_000, "too-short"),
            Err(BundleError::PassphraseTooShort)
        );
        let zip = build_zip(&entries, 1_780_000_000, MAX_BUNDLE_BYTES).unwrap();
        let encrypted =
            seal_zip_with_passphrase_iters(&zip, "correct-horse-battery", MIN_PBKDF2_ITERATIONS)
                .unwrap();
        let opened = open_entries_with_passphrase(&encrypted, "correct-horse-battery").unwrap();
        assert_eq!(opened, entries);
        assert_eq!(
            open_entries_with_passphrase(&encrypted, "wrong-horse-battery-99"),
            Err(BundleError::Authentication)
        );
        let secret = SupportSecretKey::generate().unwrap();
        assert_eq!(
            open_entries_with_secret_key(&encrypted, &secret),
            Err(BundleError::WrongMode)
        );
    }

    #[test]
    fn zip_rejects_unsafe_paths_and_duplicates() {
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
    }
}
