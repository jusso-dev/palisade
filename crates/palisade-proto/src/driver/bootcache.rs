//! Versioned HMAC-SHA256-authenticated persisted boot-cache codec (#113, #125).
//!
//! At boot, before `palisade-agent` has started and connected to `\PalisadePort`,
//! the kernel driver loads a snapshot of recent allow verdicts keyed by file
//! identity (`volume_serial`, `file_id`, `usn_or_mtime`, `sha256`).
//!
//! Format (all multi-byte integers big-endian):
//!
//! - `magic`: `b"PLBC"` (4 bytes)
//! - `format_version`: `u16` (currently [`BOOT_CACHE_FORMAT_VERSION`])
//! - `reserved`: `u16` (must be `0`)
//! - `policy_generation`: `u64`
//! - `blocklist_version`: `u64` (invalidates cached allows whenever blocklists change, #125)
//! - `created_at_unix_secs`: `i64`
//! - `entry_count`: `u32` (at most [`MAX_BOOT_CACHE_ENTRIES`])
//! - `entries`: `entry_count * 89` bytes:
//!   - `volume_serial`: `u64` (8)
//!   - `file_id`: `[u8; 16]` (16)
//!   - `usn_or_mtime`: `i64` (8)
//!   - `sha256`: `[u8; 32]` (32)
//!   - `action`: `u8` (`0` = allow, `1` = deny, `2` = audit_allow)
//!   - `policy_generation`: `u64` (8)
//!   - `expires_at_unix_secs`: `i64` (8)
//!   - `reserved_flags`: `u64` (8)
//! - `hmac_sha256`: `[u8; 32]` over `DOMAIN_PREFIX || header || entries`
//!
//! Any tampered byte, wrong key, truncation, trailing bytes, or unsupported
//! version causes [`decode`] to fail closed so the driver ignores the cache and
//! raises an alert (#113).

#![forbid(unsafe_code)]

use palisade_core::driver_abi::VerdictAction;
use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::ByteReader;

/// Four-byte file magic (`PLBC`: Palisade Boot Cache).
pub const BOOT_CACHE_MAGIC: [u8; 4] = *b"PLBC";

/// Current binary format version.
pub const BOOT_CACHE_FORMAT_VERSION: u16 = 1;

/// Domain-separation prefix authenticated ahead of the header and entries.
pub const BOOT_CACHE_MAC_DOMAIN: &[u8] = b"palisade-bootcache-v1\0";

/// Minimum HMAC key length in bytes (256 bits).
pub const MIN_BOOT_CACHE_KEY_LEN: usize = 32;

/// Maximum entries accepted in one boot-cache snapshot (matches #104 64k budget).
pub const MAX_BOOT_CACHE_ENTRIES: usize = 65_536;

/// Serialised byte size of the fixed header before entries.
const HEADER_LEN: usize = 4 + 2 + 2 + 8 + 8 + 8 + 4;

/// Serialised byte size of one [`BootCacheEntry`].
const ENTRY_LEN: usize = 8 + 16 + 8 + 32 + 1 + 8 + 8 + 8;

/// Length of the trailing HMAC-SHA256 authentication tag.
const TAG_LEN: usize = 32;

/// Maximum encoded snapshot size accepted by [`decode`] (16 MiB).
pub const MAX_BOOT_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned while encoding or decoding a persisted boot cache.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootCacheError {
    /// HMAC key is shorter than [`MIN_BOOT_CACHE_KEY_LEN`] bytes.
    WeakKey,
    /// Snapshot exceeds [`MAX_BOOT_CACHE_ENTRIES`] or [`MAX_BOOT_CACHE_BYTES`].
    TooLarge,
    /// Input is shorter than the fixed header and authentication tag.
    TooShort,
    /// Leading magic bytes do not equal [`BOOT_CACHE_MAGIC`].
    BadMagic,
    /// Format version is not supported by this codec.
    UnsupportedVersion(u16),
    /// Reserved header field is non-zero.
    InvalidHeader,
    /// Entry count exceeds [`MAX_BOOT_CACHE_ENTRIES`].
    TooManyEntries(u32),
    /// Input ended before all declared entries were read.
    Truncated,
    /// Unexpected extra bytes followed the declared entries and tag.
    TrailingBytes,
    /// Entry contained an unrecognised verdict action code.
    InvalidAction(u8),
    /// HMAC-SHA256 verification failed (tampered cache or wrong device key).
    AuthenticationFailed,
}

crate::impl_display_error!(BootCacheError {
    Self::WeakKey => "boot cache MAC key must be at least 32 bytes",
    Self::TooLarge => "boot cache exceeds maximum size or entry limit",
    Self::TooShort => "boot cache is shorter than header and MAC tag",
    Self::BadMagic => "boot cache magic header is invalid",
    Self::UnsupportedVersion(v) => "unsupported boot cache format version {v}",
    Self::InvalidHeader => "boot cache header has non-zero reserved bytes",
    Self::TooManyEntries(n) => "boot cache declares {n} entries, exceeding maximum",
    Self::Truncated => "boot cache payload is truncated",
    Self::TrailingBytes => "boot cache contains unexpected trailing bytes",
    Self::InvalidAction(a) => "boot cache entry has unknown action code {a}",
    Self::AuthenticationFailed => "boot cache HMAC-SHA256 verification failed",
});

/// One persisted file-identity verdict cached for early-boot driver enforcement (#113).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootCacheEntry {
    /// Volume serial number of the file.
    pub volume_serial: u64,
    /// 128-bit NTFS/ReFS file reference ID.
    pub file_id: [u8; 16],
    /// USN change stamp or last-write timestamp at verdict time.
    pub usn_or_mtime: i64,
    /// Whole-file SHA-256 digest observed when the verdict was computed.
    pub sha256: [u8; 32],
    /// Cached verdict action (typically [`VerdictAction::Allow`]).
    pub action: VerdictAction,
    /// Policy generation under which this verdict was produced.
    pub policy_generation: u64,
    /// Unix epoch seconds after which this entry must not be honoured.
    pub expires_at_unix_secs: i64,
}

/// Persisted snapshot of recent driver verdicts authenticated with HMAC-SHA256 (#113).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootCacheSnapshot {
    /// Binary format version (must equal [`BOOT_CACHE_FORMAT_VERSION`]).
    pub format_version: u16,
    /// Active policy generation when the snapshot was written.
    pub policy_generation: u64,
    /// Active blocklist content version (#125); mismatches invalidate cached allows.
    pub blocklist_version: u64,
    /// Snapshot creation timestamp (Unix seconds).
    pub created_at_unix_secs: i64,
    /// Cached identity entries.
    pub entries: Vec<BootCacheEntry>,
}

impl BootCacheSnapshot {
    /// Creates a new snapshot at [`BOOT_CACHE_FORMAT_VERSION`].
    #[must_use]
    pub fn new(
        policy_generation: u64,
        blocklist_version: u64,
        created_at_unix_secs: i64,
        entries: Vec<BootCacheEntry>,
    ) -> Self {
        Self {
            format_version: BOOT_CACHE_FORMAT_VERSION,
            policy_generation,
            blocklist_version,
            created_at_unix_secs,
            entries,
        }
    }

    /// Looks up a valid, unexpired cached entry matching every file-identity key component.
    ///
    /// Returns `None` if `expected_blocklist_version` differs from the snapshot's
    /// `blocklist_version` (#125), if the wall clock appears rolled back prior to
    /// `created_at_unix_secs`, if the entry has expired (`now_unix_secs >= expires_at_unix_secs`),
    /// or if any identity component (`volume_serial`, `file_id`, `usn_or_mtime`, `sha256`)
    /// differs.
    #[must_use]
    pub fn lookup(
        &self,
        volume_serial: u64,
        file_id: [u8; 16],
        usn_or_mtime: i64,
        sha256: [u8; 32],
        now_unix_secs: i64,
        expected_blocklist_version: u64,
    ) -> Option<&BootCacheEntry> {
        self.lookup_with_floor(
            volume_serial,
            file_id,
            usn_or_mtime,
            sha256,
            now_unix_secs,
            self.created_at_unix_secs,
            expected_blocklist_version,
        )
    }

    /// Looks up a valid, unexpired cached entry while enforcing a monotonic `clock_floor_unix_secs`
    /// so rolling the wall clock backwards cannot revive expired entries (T-cache-06, #113).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_with_floor(
        &self,
        volume_serial: u64,
        file_id: [u8; 16],
        usn_or_mtime: i64,
        sha256: [u8; 32],
        now_unix_secs: i64,
        clock_floor_unix_secs: i64,
        expected_blocklist_version: u64,
    ) -> Option<&BootCacheEntry> {
        if self.blocklist_version != expected_blocklist_version {
            return None;
        }
        // Reject obvious wall-clock rollback prior to snapshot creation.
        if now_unix_secs < self.created_at_unix_secs {
            return None;
        }
        let effective_now = now_unix_secs.max(clock_floor_unix_secs);
        self.entries.iter().find(|entry| {
            entry.volume_serial == volume_serial
                && entry.file_id == file_id
                && entry.usn_or_mtime == usn_or_mtime
                && entry.sha256 == sha256
                && effective_now < entry.expires_at_unix_secs
        })
    }
}

/// Encodes and authenticates `snapshot` with HMAC-SHA256 using `mac_key`.
///
/// # Errors
///
/// Returns [`BootCacheError::WeakKey`] if `mac_key` is shorter than 32 bytes,
/// [`BootCacheError::UnsupportedVersion`] if `snapshot.format_version` is not
/// [`BOOT_CACHE_FORMAT_VERSION`], or [`BootCacheError::TooLarge`] if entry or
/// byte limits are exceeded.
pub fn encode(snapshot: &BootCacheSnapshot, mac_key: &[u8]) -> Result<Vec<u8>, BootCacheError> {
    if mac_key.len() < MIN_BOOT_CACHE_KEY_LEN {
        return Err(BootCacheError::WeakKey);
    }
    if snapshot.format_version != BOOT_CACHE_FORMAT_VERSION {
        return Err(BootCacheError::UnsupportedVersion(snapshot.format_version));
    }
    if snapshot.entries.len() > MAX_BOOT_CACHE_ENTRIES {
        return Err(BootCacheError::TooLarge);
    }
    let body_len = HEADER_LEN
        .checked_add(
            snapshot
                .entries
                .len()
                .checked_mul(ENTRY_LEN)
                .ok_or(BootCacheError::TooLarge)?,
        )
        .ok_or(BootCacheError::TooLarge)?;
    let total_len = body_len
        .checked_add(TAG_LEN)
        .ok_or(BootCacheError::TooLarge)?;
    if total_len > MAX_BOOT_CACHE_BYTES {
        return Err(BootCacheError::TooLarge);
    }
    let count = u32::try_from(snapshot.entries.len()).map_err(|_| BootCacheError::TooLarge)?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&BOOT_CACHE_MAGIC);
    out.extend_from_slice(&snapshot.format_version.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&snapshot.policy_generation.to_be_bytes());
    out.extend_from_slice(&snapshot.blocklist_version.to_be_bytes());
    out.extend_from_slice(&snapshot.created_at_unix_secs.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());

    for entry in &snapshot.entries {
        out.extend_from_slice(&entry.volume_serial.to_be_bytes());
        out.extend_from_slice(&entry.file_id);
        out.extend_from_slice(&entry.usn_or_mtime.to_be_bytes());
        out.extend_from_slice(&entry.sha256);
        out.push(action_to_byte(entry.action));
        out.extend_from_slice(&entry.policy_generation.to_be_bytes());
        out.extend_from_slice(&entry.expires_at_unix_secs.to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes());
    }

    let tag = compute_tag(mac_key, &out);
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

/// Verifies the HMAC-SHA256 tag before decoding `bytes` into a [`BootCacheSnapshot`].
///
/// Authentication runs before parsing entries so tampered bytes are rejected
/// fail-closed (threat: T-cache-06).
///
/// # Errors
///
/// Returns [`BootCacheError`] on weak key, size/framing violation, unsupported
/// version, or MAC verification failure.
pub fn decode(bytes: &[u8], mac_key: &[u8]) -> Result<BootCacheSnapshot, BootCacheError> {
    if mac_key.len() < MIN_BOOT_CACHE_KEY_LEN {
        return Err(BootCacheError::WeakKey);
    }
    if bytes.len() > MAX_BOOT_CACHE_BYTES {
        return Err(BootCacheError::TooLarge);
    }
    let min_len = HEADER_LEN + TAG_LEN;
    if bytes.len() < min_len {
        return Err(BootCacheError::TooShort);
    }
    let body_len = bytes.len() - TAG_LEN;
    let (body, tag) = bytes
        .split_at_checked(body_len)
        .ok_or(BootCacheError::TooShort)?;

    verify_tag(mac_key, body, tag)?;

    let mut reader = ByteReader(body);
    let magic = reader.array::<4, _>(BootCacheError::Truncated)?;
    if magic != BOOT_CACHE_MAGIC {
        return Err(BootCacheError::BadMagic);
    }
    let version = u16::from_be_bytes(reader.array::<2, _>(BootCacheError::Truncated)?);
    if version != BOOT_CACHE_FORMAT_VERSION {
        return Err(BootCacheError::UnsupportedVersion(version));
    }
    let reserved = u16::from_be_bytes(reader.array::<2, _>(BootCacheError::Truncated)?);
    if reserved != 0 {
        return Err(BootCacheError::InvalidHeader);
    }
    let policy_generation = reader.u64_be(BootCacheError::Truncated)?;
    let blocklist_version = reader.u64_be(BootCacheError::Truncated)?;
    let created_at_unix_secs = i64::from_be_bytes(reader.array::<8, _>(BootCacheError::Truncated)?);
    let count = reader.u32_be(BootCacheError::Truncated)?;
    let count_usize = usize::try_from(count).map_err(|_| BootCacheError::TooManyEntries(count))?;
    if count_usize > MAX_BOOT_CACHE_ENTRIES {
        return Err(BootCacheError::TooManyEntries(count));
    }
    let expected_remaining = count_usize
        .checked_mul(ENTRY_LEN)
        .ok_or(BootCacheError::TooLarge)?;
    if reader.0.len() < expected_remaining {
        return Err(BootCacheError::Truncated);
    }
    if reader.0.len() > expected_remaining {
        return Err(BootCacheError::TrailingBytes);
    }

    let mut entries = Vec::with_capacity(count_usize);
    for _ in 0..count_usize {
        let volume_serial = reader.u64_be(BootCacheError::Truncated)?;
        let file_id = reader.array::<16, _>(BootCacheError::Truncated)?;
        let usn_or_mtime = i64::from_be_bytes(reader.array::<8, _>(BootCacheError::Truncated)?);
        let sha256 = reader.array::<32, _>(BootCacheError::Truncated)?;
        let action_byte = reader.u8(BootCacheError::Truncated)?;
        let action = byte_to_action(action_byte)?;
        let entry_policy_gen = reader.u64_be(BootCacheError::Truncated)?;
        let expires_at_unix_secs =
            i64::from_be_bytes(reader.array::<8, _>(BootCacheError::Truncated)?);
        let reserved_flags = reader.u64_be(BootCacheError::Truncated)?;
        if reserved_flags != 0 {
            return Err(BootCacheError::InvalidHeader);
        }
        entries.push(BootCacheEntry {
            volume_serial,
            file_id,
            usn_or_mtime,
            sha256,
            action,
            policy_generation: entry_policy_gen,
            expires_at_unix_secs,
        });
    }
    reader.finish(BootCacheError::TrailingBytes)?;

    Ok(BootCacheSnapshot {
        format_version: version,
        policy_generation,
        blocklist_version,
        created_at_unix_secs,
        entries,
    })
}

const fn action_to_byte(action: VerdictAction) -> u8 {
    match action {
        VerdictAction::Allow => 0,
        VerdictAction::Deny => 1,
        VerdictAction::AuditAllow => 2,
    }
}

const fn byte_to_action(raw: u8) -> Result<VerdictAction, BootCacheError> {
    match raw {
        0 => Ok(VerdictAction::Allow),
        1 => Ok(VerdictAction::Deny),
        2 => Ok(VerdictAction::AuditAllow),
        other => Err(BootCacheError::InvalidAction(other)),
    }
}

fn compute_tag(mac_key: &[u8], body: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(BOOT_CACHE_MAC_DOMAIN);
    ctx.update(body);
    ctx.sign()
}

fn verify_tag(mac_key: &[u8], body: &[u8], tag: &[u8]) -> Result<(), BootCacheError> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
    let mut message = Vec::with_capacity(BOOT_CACHE_MAC_DOMAIN.len().saturating_add(body.len()));
    message.extend_from_slice(BOOT_CACHE_MAC_DOMAIN);
    message.extend_from_slice(body);
    hmac::verify(&key, &message, tag).map_err(|_| BootCacheError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use super::*;

    fn sample_key() -> [u8; 32] {
        [0x42; 32]
    }

    fn sample_snapshot() -> BootCacheSnapshot {
        BootCacheSnapshot::new(
            12,
            7,
            1_800_000_000,
            vec![
                BootCacheEntry {
                    volume_serial: 0x0102_0304_0506_0708,
                    file_id: [0xaa; 16],
                    usn_or_mtime: 9_876_543,
                    sha256: [0x11; 32],
                    action: VerdictAction::Allow,
                    policy_generation: 12,
                    expires_at_unix_secs: 1_800_086_400,
                },
                BootCacheEntry {
                    volume_serial: 0x1122_3344_5566_7788,
                    file_id: [0xbb; 16],
                    usn_or_mtime: 555,
                    sha256: [0x22; 32],
                    action: VerdictAction::AuditAllow,
                    policy_generation: 12,
                    expires_at_unix_secs: 1_800_003_600,
                },
            ],
        )
    }

    #[test]
    fn round_trip_and_lookup_behaviour() {
        let key = sample_key();
        let snap = sample_snapshot();
        let encoded = encode(&snap, &key).unwrap();
        let decoded = decode(&encoded, &key).unwrap();
        assert_eq!(decoded, snap);

        // Matching entry within TTL, matching SHA-256, and matching blocklist version.
        let hit = decoded.lookup(
            0x0102_0304_0506_0708,
            [0xaa; 16],
            9_876_543,
            [0x11; 32],
            1_800_000_100,
            7,
        );
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().action, VerdictAction::Allow);

        // Mismatched SHA-256 misses cache even when volume/file_id/USN match.
        assert!(
            decoded
                .lookup(
                    0x0102_0304_0506_0708,
                    [0xaa; 16],
                    9_876_543,
                    [0x99; 32],
                    1_800_000_100,
                    7,
                )
                .is_none()
        );

        // Blocklist update invalidates all cached allows (#125).
        assert!(
            decoded
                .lookup(
                    0x0102_0304_0506_0708,
                    [0xaa; 16],
                    9_876_543,
                    [0x11; 32],
                    1_800_000_100,
                    8,
                )
                .is_none()
        );

        // Expired entry is never returned.
        assert!(
            decoded
                .lookup(
                    0x0102_0304_0506_0708,
                    [0xaa; 16],
                    9_876_543,
                    [0x11; 32],
                    1_800_086_400,
                    7,
                )
                .is_none()
        );

        // Clock rollback prior to snapshot creation or below monotonic floor fails closed.
        assert!(
            decoded
                .lookup(
                    0x0102_0304_0506_0708,
                    [0xaa; 16],
                    9_876_543,
                    [0x11; 32],
                    1_799_999_999,
                    7,
                )
                .is_none()
        );
        assert!(
            decoded
                .lookup_with_floor(
                    0x0102_0304_0506_0708,
                    [0xaa; 16],
                    9_876_543,
                    [0x11; 32],
                    1_800_000_100,
                    1_800_086_400,
                    7,
                )
                .is_none()
        );

        // Modified USN misses cache (modify-after-allow protection).
        assert!(
            decoded
                .lookup(
                    0x0102_0304_0506_0708,
                    [0xaa; 16],
                    9_876_544,
                    [0x11; 32],
                    1_800_000_100,
                    7,
                )
                .is_none()
        );
    }

    #[test]
    fn any_single_bit_tamper_or_wrong_key_is_rejected() {
        let key = sample_key();
        let snap = sample_snapshot();
        let encoded = encode(&snap, &key).unwrap();

        for i in 0..encoded.len() {
            let mut tampered = encoded.clone();
            tampered[i] ^= 0x01;
            assert_eq!(
                decode(&tampered, &key),
                Err(BootCacheError::AuthenticationFailed),
                "byte {i} tamper must fail MAC verification"
            );
        }

        let wrong_key = [0x99; 32];
        assert_eq!(
            decode(&encoded, &wrong_key),
            Err(BootCacheError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_weak_key_truncation_and_unsupported_version() {
        let snap = sample_snapshot();
        assert_eq!(encode(&snap, &[0u8; 16]), Err(BootCacheError::WeakKey));
        assert_eq!(decode(&[0u8; 64], &[0u8; 16]), Err(BootCacheError::WeakKey));
        assert_eq!(
            decode(&[0u8; 10], &sample_key()),
            Err(BootCacheError::TooShort)
        );

        let mut bad_ver = snap;
        bad_ver.format_version = 99;
        assert_eq!(
            encode(&bad_ver, &sample_key()),
            Err(BootCacheError::UnsupportedVersion(99))
        );
    }
}
