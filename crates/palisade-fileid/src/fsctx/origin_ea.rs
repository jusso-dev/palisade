//! Origin tracking extended-attribute (`EA`) parsers and authenticated framing (#115).
//!
//! Covers two NTFS extended-attribute payloads:
//!
//! 1. **OS-native `$KERNEL.SMARTLOCKER.ORIGINCLAIM`** — read-only parser for the
//!    kernel-protected managed-installer / reputation origin claim. Palisade
//!    never writes `$KERNEL.SMARTLOCKER.ORIGINCLAIM`; setting it is reserved to
//!    the operating system kernel.
//! 2. **Palisade `PALISADE.ORIGIN` / `$KERNEL.PURGE.PALISADE.ORIGIN`** —
//!    tamper-evident, bounded canonical CBOR encoding of [`OriginRecord`]
//!    authenticated with HMAC-SHA-256 (`ring::hmac`) using a per-endpoint key.
//!    Authentication is verified in constant time *before* CBOR decoding so
//!    unauthenticated bytes never reach the parser.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use palisade_core::bytes::{u16_le, u32_le, u64_le};
use ring::hmac;
use serde::{Deserialize, Serialize};

/// OS-native kernel-only managed-installer / reputation origin claim EA name.
pub const NATIVE_ORIGIN_CLAIM_EA_NAME: &str = "$KERNEL.SMARTLOCKER.ORIGINCLAIM";

/// Regular NTFS EA name used when `$KERNEL.PURGE.` EAs are unavailable.
pub const PALISADE_ORIGIN_EA_NAME: &str = "PALISADE.ORIGIN";

/// Kernel-purged NTFS EA name automatically cleared by the OS on file write.
pub const PALISADE_PURGE_ORIGIN_EA_NAME: &str = "$KERNEL.PURGE.PALISADE.ORIGIN";

/// Maximum serialized size of a `PALISADE.ORIGIN` EA value (4 KiB, #115).
pub const MAX_ORIGIN_EA_BYTES: usize = 4096;

/// Maximum accepted size of an OS-native `$KERNEL.SMARTLOCKER.ORIGINCLAIM` payload.
pub const MAX_NATIVE_CLAIM_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a stored download or referrer URL (#115).
pub const MAX_ORIGIN_URL_BYTES: usize = 2048;

/// Maximum UTF-8 byte length of any other text field inside an [`OriginRecord`].
pub const MAX_ORIGIN_TEXT_BYTES: usize = 1024;

/// Length of an HMAC-SHA-256 authentication tag in bytes.
pub const ORIGIN_MAC_LEN: usize = 32;

/// Minimum length of an [`OriginMacKey`] in bytes.
pub const MIN_ORIGIN_KEY_LEN: usize = 32;

/// Current binary envelope version for `PALISADE.ORIGIN`.
pub const PALISADE_ORIGIN_FORMAT_VERSION: u16 = 1;

/// Current schema version stored inside [`OriginRecord::version`].
pub const ORIGIN_RECORD_SCHEMA_VERSION: u16 = 1;

const PALISADE_ORIGIN_MAGIC: [u8; 4] = *b"PLOG";
const PALISADE_ORIGIN_HEADER_LEN: usize = 4 + 2 + 2 + ORIGIN_MAC_LEN;
const PALISADE_ORIGIN_MAC_DOMAIN: &[u8] = b"palisade.origin.ea.v1\0";
const FLAG_TRUNCATED: u16 = 0x0001;

/// Maximum CBOR nesting depth accepted when decoding `PALISADE.ORIGIN`.
pub const MAX_CBOR_DEPTH: usize = 8;
const MAX_CBOR_ITEMS: usize = 64;
/// Maximum number of entries decoded from a single `FILE_FULL_EA_INFORMATION` buffer.
pub const MAX_EA_STREAM_ENTRIES: usize = 256;

/// Error returned when parsing, decoding, encoding, or verifying origin EAs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OriginEaError {
    /// Buffer was empty.
    Empty,
    /// Buffer ended before required header or body bytes.
    Truncated,
    /// Payload exceeded its maximum allowed byte size.
    Oversized {
        /// Observed or encoded byte count.
        len: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// Envelope did not start with the `PLOG` magic prefix.
    InvalidMagic,
    /// Envelope or claim version is unsupported.
    UnsupportedVersion(u32),
    /// Malformed or non-canonical CBOR structure.
    MalformedCbor(&'static str),
    /// CBOR nesting exceeded [`MAX_CBOR_DEPTH`].
    DepthExceeded,
    /// Supplied MAC key was shorter than [`MIN_ORIGIN_KEY_LEN`].
    MacKeyTooShort {
        /// Supplied key length in bytes.
        len: usize,
    },
    /// HMAC-SHA-256 verification failed (tampered or wrong-endpoint EA).
    MacMismatch,
    /// Verified record's SHA-256 does not match the current file bytes (stale).
    HashMismatch,
    /// Required or typed field inside the record was missing or invalid.
    InvalidField(&'static str),
}

crate::impl_display_error!(OriginEaError => {
    Self::Empty => "origin EA buffer is empty";
    Self::Truncated => "origin EA buffer is truncated";
    Self::Oversized { len, max } => "origin EA payload of {len} bytes exceeds limit of {max} bytes";
    Self::InvalidMagic => "invalid PALISADE.ORIGIN magic header";
    Self::UnsupportedVersion(v) => "unsupported origin EA version {v}";
    Self::MalformedCbor(detail) => "malformed origin CBOR payload: {detail}";
    Self::DepthExceeded => "origin CBOR nesting depth exceeded";
    Self::MacKeyTooShort { len } => "origin MAC key must be at least {MIN_ORIGIN_KEY_LEN} bytes, got {len}";
    Self::MacMismatch => "origin EA HMAC-SHA-256 verification failed";
    Self::HashMismatch => "origin record SHA-256 does not match current file content";
    Self::InvalidField(field) => "invalid or missing origin record field: {field}";
});

// ---------------------------------------------------------------------------
// OS-native $KERNEL.SMARTLOCKER.ORIGINCLAIM parser
// ---------------------------------------------------------------------------

/// Bitmask of flags carried by `$KERNEL.SMARTLOCKER.ORIGINCLAIM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct NativeOriginFlags(u32);

impl NativeOriginFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);
    /// File was written directly by a configured managed installer.
    pub const MANAGED_INSTALLER: Self = Self(0x0000_0001);
    /// File was written by a descendant of a managed installer (chained MI).
    pub const CHAINED_MANAGED_INSTALLER: Self = Self(0x0000_0002);
    /// File was authorised via the OS reputation service.
    pub const REPUTATION: Self = Self(0x0000_0004);
    /// File originated from the platform app store.
    pub const APP_STORE: Self = Self(0x0000_0008);
    /// File carried a catalog-verified OS trust claim.
    pub const SIGNED_CATALOG: Self = Self(0x0000_0010);

    /// Wraps raw OS flag bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Underlying raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether any managed-installer bit is set.
    #[must_use]
    pub const fn is_managed_installer(self) -> bool {
        (self.0 & (Self::MANAGED_INSTALLER.0 | Self::CHAINED_MANAGED_INSTALLER.0)) != 0
    }

    /// Returns whether chained (child-of-child) managed-installer inheritance is flagged.
    #[must_use]
    pub const fn is_chained(self) -> bool {
        (self.0 & Self::CHAINED_MANAGED_INSTALLER.0) != 0
    }

    /// Returns whether the reputation bit is set.
    #[must_use]
    pub const fn is_reputation(self) -> bool {
        (self.0 & Self::REPUTATION.0) != 0
    }

    /// Returns whether the platform app-store bit is set.
    #[must_use]
    pub const fn is_app_store(self) -> bool {
        (self.0 & Self::APP_STORE.0) != 0
    }

    /// Bitwise union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Primary source classification decoded from `$KERNEL.SMARTLOCKER.ORIGINCLAIM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOriginSource {
    /// Direct managed installer write (`chain_depth == 0`, not chained).
    ManagedInstallerDirect,
    /// Chained managed installer write (`chain_depth > 0` or chained bit set).
    ManagedInstallerChained,
    /// Reputation service claim.
    Reputation,
    /// Platform app store claim.
    AppStore,
    /// Unrecognised or vendor-specific flag combination.
    Unknown(u32),
}

/// Parsed OS-native `$KERNEL.SMARTLOCKER.ORIGINCLAIM` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeOriginClaim {
    /// Claim binary version (1 or 2).
    pub version: u32,
    /// Decoded origin claim flags.
    pub flags: NativeOriginFlags,
    /// High-level source classification.
    pub source: NativeOriginSource,
    /// Inheritance depth (`0` for direct, `>= 1` for chained).
    pub chain_depth: u32,
    /// Optional Windows FILETIME timestamp (100ns intervals since 1601-01-01) when present.
    pub filetime: Option<u64>,
}

/// Parses an OS-native `$KERNEL.SMARTLOCKER.ORIGINCLAIM` EA value.
///
/// Layout accepted (little-endian):
/// - `[0..4]` `version: u32` (`1` or `2`)
/// - `[4..8]` `flags: u32`
/// - `[8..12]` optional `chain_depth: u32` (defaults to `0` when buffer is 8 bytes)
/// - `[12..20]` optional `filetime: u64`
///
/// Fails closed on empty, truncated, oversized, or unknown-version buffers.
pub fn parse_native_origin_claim(bytes: &[u8]) -> Result<NativeOriginClaim, OriginEaError> {
    if bytes.is_empty() {
        return Err(OriginEaError::Empty);
    }
    if bytes.len() > MAX_NATIVE_CLAIM_BYTES {
        return Err(OriginEaError::Oversized {
            len: bytes.len(),
            max: MAX_NATIVE_CLAIM_BYTES,
        });
    }
    let version = u32_le(bytes, 0).ok_or(OriginEaError::Truncated)?;
    if !matches!(version, 1 | 2) {
        return Err(OriginEaError::UnsupportedVersion(version));
    }
    let raw_flags = u32_le(bytes, 4).ok_or(OriginEaError::Truncated)?;
    let flags = NativeOriginFlags::from_bits(raw_flags);

    let chain_depth = if bytes.len() == 8 {
        if flags.is_chained() { 1 } else { 0 }
    } else if bytes.len() >= 12 {
        u32_le(bytes, 8).ok_or(OriginEaError::Truncated)?
    } else {
        return Err(OriginEaError::Truncated);
    };

    let filetime = if bytes.len() >= 20 {
        u64_le(bytes, 12)
    } else if bytes.len() > 12 {
        return Err(OriginEaError::Truncated);
    } else {
        None
    };

    let source = if flags.is_chained() || (flags.is_managed_installer() && chain_depth > 0) {
        NativeOriginSource::ManagedInstallerChained
    } else if flags.is_managed_installer() {
        NativeOriginSource::ManagedInstallerDirect
    } else if flags.is_reputation() {
        NativeOriginSource::Reputation
    } else if flags.is_app_store() {
        NativeOriginSource::AppStore
    } else {
        NativeOriginSource::Unknown(raw_flags)
    };

    Ok(NativeOriginClaim {
        version,
        flags,
        source,
        chain_depth,
        filetime,
    })
}

/// One raw entry parsed from a Windows `FILE_FULL_EA_INFORMATION` buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEaEntry<'a> {
    /// Entry flags (`FILE_NEED_EA`, etc.).
    pub flags: u8,
    /// ASCII/UTF-8 EA name (without trailing NUL).
    pub name: &'a str,
    /// Raw EA value bytes.
    pub value: &'a [u8],
}

/// Parses a chain of Windows `FILE_FULL_EA_INFORMATION` records from a raw buffer.
///
/// Bounded by [`MAX_EA_STREAM_ENTRIES`] and safe against malicious next-entry offsets.
pub fn parse_full_ea_information(buf: &[u8]) -> Result<Vec<RawEaEntry<'_>>, OriginEaError> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let mut offset: usize = 0;

    while offset < buf.len() {
        if entries.len() >= MAX_EA_STREAM_ENTRIES {
            return Err(OriginEaError::Oversized {
                len: entries.len() + 1,
                max: MAX_EA_STREAM_ENTRIES,
            });
        }
        let next_off = u32_le(buf, offset).ok_or(OriginEaError::Truncated)?;
        let flags = *buf.get(offset + 4).ok_or(OriginEaError::Truncated)?;
        let name_len = usize::from(*buf.get(offset + 5).ok_or(OriginEaError::Truncated)?);
        let value_len = usize::from(u16_le(buf, offset + 6).ok_or(OriginEaError::Truncated)?);

        let name_start = offset.checked_add(8).ok_or(OriginEaError::Truncated)?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(OriginEaError::Truncated)?;
        if name_len == 0 {
            return Err(OriginEaError::InvalidField("ea_name"));
        }
        let name_bytes = buf
            .get(name_start..name_end)
            .ok_or(OriginEaError::Truncated)?;
        let name =
            std::str::from_utf8(name_bytes).map_err(|_| OriginEaError::InvalidField("ea_name"))?;
        if name.contains('\0') {
            return Err(OriginEaError::InvalidField("ea_name"));
        }

        // A NUL terminator sits between the name and the value in FILE_FULL_EA_INFORMATION.
        let nul = *buf.get(name_end).ok_or(OriginEaError::Truncated)?;
        if nul != 0 {
            return Err(OriginEaError::InvalidField("ea_name"));
        }
        let value_start = name_end.checked_add(1).ok_or(OriginEaError::Truncated)?;
        let value_end = value_start
            .checked_add(value_len)
            .ok_or(OriginEaError::Truncated)?;
        let value = buf
            .get(value_start..value_end)
            .ok_or(OriginEaError::Truncated)?;

        entries.push(RawEaEntry { flags, name, value });

        if next_off == 0 {
            break;
        }
        let step = usize::try_from(next_off).map_err(|_| OriginEaError::Truncated)?;
        let min_step = value_end.saturating_sub(offset);
        if step < min_step || step == 0 {
            return Err(OriginEaError::InvalidField("next_entry_offset"));
        }
        offset = offset.checked_add(step).ok_or(OriginEaError::Truncated)?;
        if offset >= buf.len() {
            return Err(OriginEaError::Truncated);
        }
    }

    Ok(entries)
}

// ---------------------------------------------------------------------------
// PALISADE.ORIGIN authenticated OriginRecord framing
// ---------------------------------------------------------------------------

/// Per-endpoint HMAC-SHA-256 key authenticating `PALISADE.ORIGIN` records.
#[derive(Clone)]
pub struct OriginMacKey(hmac::Key);

impl OriginMacKey {
    /// Creates a key from at least [`MIN_ORIGIN_KEY_LEN`] raw bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, OriginEaError> {
        if bytes.len() < MIN_ORIGIN_KEY_LEN {
            return Err(OriginEaError::MacKeyTooShort { len: bytes.len() });
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, bytes)))
    }

    fn sign(&self, header: &[u8; 8], body: &[u8]) -> [u8; ORIGIN_MAC_LEN] {
        let mut ctx = hmac::Context::with_key(&self.0);
        ctx.update(PALISADE_ORIGIN_MAC_DOMAIN);
        ctx.update(header);
        ctx.update(body);
        let tag = ctx.sign();
        let mut out = [0u8; ORIGIN_MAC_LEN];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn verify(&self, header: &[u8; 8], body: &[u8], tag: &[u8]) -> bool {
        let mut msg =
            Vec::with_capacity(PALISADE_ORIGIN_MAC_DOMAIN.len() + header.len() + body.len());
        msg.extend_from_slice(PALISADE_ORIGIN_MAC_DOMAIN);
        msg.extend_from_slice(header);
        msg.extend_from_slice(body);
        hmac::verify(&self.0, &msg, tag).is_ok()
    }
}

impl fmt::Debug for OriginMacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OriginMacKey(..)")
    }
}

/// High-level provenance category of a file (#115).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginSourceKind {
    /// Operating system component.
    OsComponent,
    /// Designated trusted installer (#114).
    TrustedInstaller,
    /// Built-in or custom updater (#119).
    Updater,
    /// Software distribution / endpoint management tool (#116).
    SoftwareDistributor,
    /// Trusted network share (#116).
    NetworkShare,
    /// Trusted local directory (#116).
    TrustedDirectory,
    /// Downloaded from an HTTPS URL (#116).
    UrlDownload,
    /// Removable media source (#116).
    RemovableMedia,
    /// Installed by a trusted user or group (#118).
    TrustedUser,
    /// Matched a created-by-process rule (#118).
    CreatedByRule,
    /// Tagged during an offline override (OTP) session (#120).
    OtpSession,
    /// Tagged during a maintenance/update window (#122).
    MaintenanceWindow,
    /// File already present at initial agent installation (#115).
    PreAgent,
    /// Local file with no recognised trusted provenance.
    LocalUnknown,
}

impl OriginSourceKind {
    /// Canonical `snake_case` string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsComponent => "os_component",
            Self::TrustedInstaller => "trusted_installer",
            Self::Updater => "updater",
            Self::SoftwareDistributor => "software_distributor",
            Self::NetworkShare => "network_share",
            Self::TrustedDirectory => "trusted_directory",
            Self::UrlDownload => "url_download",
            Self::RemovableMedia => "removable_media",
            Self::TrustedUser => "trusted_user",
            Self::CreatedByRule => "created_by_rule",
            Self::OtpSession => "otp_session",
            Self::MaintenanceWindow => "maintenance_window",
            Self::PreAgent => "pre_agent",
            Self::LocalUnknown => "local_unknown",
        }
    }

    /// Parses a `snake_case` source kind string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "os_component" => Some(Self::OsComponent),
            "trusted_installer" => Some(Self::TrustedInstaller),
            "updater" => Some(Self::Updater),
            "software_distributor" => Some(Self::SoftwareDistributor),
            "network_share" => Some(Self::NetworkShare),
            "trusted_directory" => Some(Self::TrustedDirectory),
            "url_download" => Some(Self::UrlDownload),
            "removable_media" => Some(Self::RemovableMedia),
            "trusted_user" => Some(Self::TrustedUser),
            "created_by_rule" => Some(Self::CreatedByRule),
            "otp_session" => Some(Self::OtpSession),
            "maintenance_window" => Some(Self::MaintenanceWindow),
            "pre_agent" => Some(Self::PreAgent),
            "local_unknown" => Some(Self::LocalUnknown),
            _ => None,
        }
    }
}

/// How the download host URL was captured (#115).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostUrlSource {
    /// Copied from the `Zone.Identifier` Mark-of-the-Web ADS.
    Motw,
    /// Captured from a browser download ETW provider.
    BrowserEtw,
    /// Captured via a Palisade download correlation hook.
    PalisadeDownloadHook,
}

impl HostUrlSource {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Motw => "motw",
            Self::BrowserEtw => "browser_etw",
            Self::PalisadeDownloadHook => "palisade_download_hook",
        }
    }

    #[must_use]
    fn parse(s: &str) -> Option<Self> {
        match s {
            "motw" => Some(Self::Motw),
            "browser_etw" => Some(Self::BrowserEtw),
            "palisade_download_hook" => Some(Self::PalisadeDownloadHook),
            _ => None,
        }
    }
}

/// Persistence tier for an [`OriginRecord`] (#115).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginPersistence {
    /// Persisted in an NTFS extended attribute (`PALISADE.ORIGIN`) plus `origin.db`.
    #[default]
    Ea,
    /// Persisted only in `origin.db` (FAT/exFAT/network or driver-absent fallback).
    IndexOnly,
}

impl OriginPersistence {
    /// Canonical `snake_case` string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ea => "ea",
            Self::IndexOnly => "index_only",
        }
    }

    /// Parses a persistence tier string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ea" => Some(Self::Ea),
            "index_only" => Some(Self::IndexOnly),
            _ => None,
        }
    }
}

/// Identity of a process that created or wrote a file (#115).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginWriter {
    /// Image path of the writing process.
    pub image_path: String,
    /// SHA-256 of the writing process image, if known.
    pub sha256: Option<[u8; 32]>,
    /// Verified publisher/signer common name, if signed.
    pub signer: Option<String>,
    /// OS process identifier.
    pub pid: Option<u32>,
    /// PID-reuse-safe `<pid>-<created>` process key.
    pub process_key: Option<String>,
}

/// Persisted provenance metadata attached to an executable file (#115).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRecord {
    /// Record schema version (currently [`ORIGIN_RECORD_SCHEMA_VERSION`]).
    pub version: u16,
    /// NTFS 128-bit file ID at tagging time.
    pub file_id: [u8; 16],
    /// Volume serial number at tagging time.
    pub volume_serial: u64,
    /// SHA-256 digest of the file content at tagging time.
    pub sha256: [u8; 32],
    /// File size in bytes at tagging time.
    pub size: u64,
    /// UTC tagging timestamp in whole seconds since the Unix epoch.
    pub tagged_at_unix_secs: i64,
    /// High-level provenance category.
    pub source_kind: OriginSourceKind,
    /// Designation, catalogue, or rule identifier that granted provenance.
    pub source_id: String,
    /// Installer, OTP, or maintenance-window session ID, if applicable.
    pub session_id: Option<String>,
    /// Process that wrote the file.
    pub writer: Option<OriginWriter>,
    /// Parent of the process that wrote the file.
    pub writer_parent: Option<OriginWriter>,
    /// Initiating user SID.
    pub user_sid: Option<String>,
    /// Download host URL (≤ 2,048 bytes, query-redacted as configured).
    pub url: Option<String>,
    /// Download referrer URL (≤ 2,048 bytes).
    pub referrer_url: Option<String>,
    /// Mark-of-the-Web `ZoneId` captured at tagging time (0–4).
    pub zone_id: Option<u32>,
    /// Where [`Self::url`] was obtained from.
    pub host_url_source: Option<HostUrlSource>,
    /// Policy revision active when the file was tagged.
    pub policy_version: u64,
    /// Storage assurance tier (`ea` vs `index_only`).
    pub persistence: OriginPersistence,
    /// True if optional URL fields were trimmed to stay within [`MAX_ORIGIN_EA_BYTES`].
    pub truncated: bool,
}

/// Redacts query strings and fragments from a URL before persisting it (#115).
#[must_use]
pub fn redact_url_query(url: &str) -> String {
    let trimmed = url.trim();
    let end = trimmed
        .find(['?', '#'])
        .unwrap_or(trimmed.len())
        .min(MAX_ORIGIN_URL_BYTES);
    let mut prefix = trimmed.get(..end).unwrap_or_default();
    while !prefix.is_empty() && !trimmed.is_char_boundary(prefix.len()) {
        prefix = prefix.get(..prefix.len() - 1).unwrap_or_default();
    }
    prefix.to_owned()
}

/// Encodes and authenticates `record` into a `PALISADE.ORIGIN` EA byte payload.
///
/// If the encoded record exceeds [`MAX_ORIGIN_EA_BYTES`], optional URL fields
/// (`referrer_url`, then `url`) are dropped in order and `truncated` is set,
/// per #115. Fails with [`OriginEaError::Oversized`] if it still cannot fit.
pub fn encode_origin_ea(
    record: &OriginRecord,
    key: &OriginMacKey,
) -> Result<Vec<u8>, OriginEaError> {
    if record.version != ORIGIN_RECORD_SCHEMA_VERSION {
        return Err(OriginEaError::UnsupportedVersion(u32::from(record.version)));
    }
    if record.source_id.len() > MAX_ORIGIN_TEXT_BYTES {
        return Err(OriginEaError::InvalidField("source_id"));
    }
    if record
        .session_id
        .as_deref()
        .is_some_and(|s| s.len() > MAX_ORIGIN_TEXT_BYTES)
    {
        return Err(OriginEaError::InvalidField("session_id"));
    }
    if record
        .user_sid
        .as_deref()
        .is_some_and(|s| s.len() > MAX_ORIGIN_TEXT_BYTES)
    {
        return Err(OriginEaError::InvalidField("user_sid"));
    }
    for writer in [&record.writer, &record.writer_parent]
        .into_iter()
        .flatten()
    {
        if writer.image_path.is_empty() || writer.image_path.len() > MAX_ORIGIN_TEXT_BYTES {
            return Err(OriginEaError::InvalidField("writer.image_path"));
        }
        if writer
            .signer
            .as_deref()
            .is_some_and(|s| s.len() > MAX_ORIGIN_TEXT_BYTES)
        {
            return Err(OriginEaError::InvalidField("writer.signer"));
        }
        if writer
            .process_key
            .as_deref()
            .is_some_and(|s| s.len() > MAX_ORIGIN_TEXT_BYTES)
        {
            return Err(OriginEaError::InvalidField("writer.process_key"));
        }
    }

    let mut working = record.clone();
    if let Some(u) = working.url.as_ref()
        && u.len() > MAX_ORIGIN_URL_BYTES
    {
        working.url = Some(truncate_utf8(u, MAX_ORIGIN_URL_BYTES));
        working.truncated = true;
    }
    if let Some(r) = working.referrer_url.as_ref()
        && r.len() > MAX_ORIGIN_URL_BYTES
    {
        working.referrer_url = Some(truncate_utf8(r, MAX_ORIGIN_URL_BYTES));
        working.truncated = true;
    }

    let mut body = encode_record_cbor(&working)?;
    if PALISADE_ORIGIN_HEADER_LEN + body.len() > MAX_ORIGIN_EA_BYTES
        && working.referrer_url.is_some()
    {
        working.referrer_url = None;
        working.truncated = true;
        body = encode_record_cbor(&working)?;
    }
    if PALISADE_ORIGIN_HEADER_LEN + body.len() > MAX_ORIGIN_EA_BYTES && working.url.is_some() {
        working.url = None;
        working.truncated = true;
        body = encode_record_cbor(&working)?;
    }

    let total_len = PALISADE_ORIGIN_HEADER_LEN + body.len();
    if total_len > MAX_ORIGIN_EA_BYTES {
        return Err(OriginEaError::Oversized {
            len: total_len,
            max: MAX_ORIGIN_EA_BYTES,
        });
    }

    let flags: u16 = if working.truncated { FLAG_TRUNCATED } else { 0 };
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&PALISADE_ORIGIN_MAGIC);
    header[4..6].copy_from_slice(&PALISADE_ORIGIN_FORMAT_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&flags.to_le_bytes());

    let mac = key.sign(&header, &body);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Verifies the HMAC-SHA-256 tag and decodes a `PALISADE.ORIGIN` EA payload.
///
/// Verification always precedes CBOR parsing; tampered buffers return
/// [`OriginEaError::MacMismatch`].
pub fn decode_and_verify_origin_ea(
    bytes: &[u8],
    key: &OriginMacKey,
) -> Result<OriginRecord, OriginEaError> {
    if bytes.is_empty() {
        return Err(OriginEaError::Empty);
    }
    if bytes.len() > MAX_ORIGIN_EA_BYTES {
        return Err(OriginEaError::Oversized {
            len: bytes.len(),
            max: MAX_ORIGIN_EA_BYTES,
        });
    }
    if bytes.len() < PALISADE_ORIGIN_HEADER_LEN {
        return Err(OriginEaError::Truncated);
    }

    let header_slice = bytes.get(0..8).ok_or(OriginEaError::Truncated)?;
    let mut header = [0u8; 8];
    header.copy_from_slice(header_slice);
    if header.get(0..4) != Some(&PALISADE_ORIGIN_MAGIC[..]) {
        return Err(OriginEaError::InvalidMagic);
    }
    let version = u16_le(&header, 4).ok_or(OriginEaError::Truncated)?;
    if version != PALISADE_ORIGIN_FORMAT_VERSION {
        return Err(OriginEaError::UnsupportedVersion(u32::from(version)));
    }
    let flags = u16_le(&header, 6).ok_or(OriginEaError::Truncated)?;
    if (flags & !FLAG_TRUNCATED) != 0 {
        return Err(OriginEaError::InvalidField("flags"));
    }
    let mac = bytes
        .get(8..PALISADE_ORIGIN_HEADER_LEN)
        .ok_or(OriginEaError::Truncated)?;
    let body = bytes
        .get(PALISADE_ORIGIN_HEADER_LEN..)
        .ok_or(OriginEaError::Truncated)?;

    if !key.verify(&header, body, mac) {
        return Err(OriginEaError::MacMismatch);
    }

    let mut record = decode_record_cbor(body)?;
    if (flags & FLAG_TRUNCATED) != 0 {
        record.truncated = true;
    }
    Ok(record)
}

/// Verifies both the HMAC-SHA-256 tag and that the record's content SHA-256
/// matches `current_sha256` (#115 stale-origin check).
pub fn verify_origin_for_content(
    bytes: &[u8],
    key: &OriginMacKey,
    current_sha256: &[u8; 32],
) -> Result<OriginRecord, OriginEaError> {
    let record = decode_and_verify_origin_ea(bytes, key)?;
    if &record.sha256 != current_sha256 {
        return Err(OriginEaError::HashMismatch);
    }
    Ok(record)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_owned()
}

// ---------------------------------------------------------------------------
// Minimal, bounded, pure-Rust canonical CBOR codec (RFC 8949 subset)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Map(BTreeMap<String, CborValue>),
}

fn cbor_write_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let mt = major << 5;
    if let Ok(v) = u8::try_from(val) {
        if v < 24 {
            out.push(mt | v);
        } else {
            out.push(mt | 24);
            out.push(v);
        }
    } else if let Ok(v) = u16::try_from(val) {
        out.push(mt | 25);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(val) {
        out.push(mt | 26);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_encode_value(out: &mut Vec<u8>, val: &CborValue) {
    match val {
        CborValue::Unsigned(u) => cbor_write_head(out, 0, *u),
        CborValue::Negative(n) => {
            if *n >= 0 {
                cbor_write_head(out, 0, n.unsigned_abs());
            } else {
                // RFC 8949 major type 1 encodes (-1 - arg).
                let arg = n.unsigned_abs().saturating_sub(1);
                cbor_write_head(out, 1, arg);
            }
        }
        CborValue::Bytes(b) => {
            cbor_write_head(out, 2, u64::try_from(b.len()).unwrap_or(u64::MAX));
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            cbor_write_head(out, 3, u64::try_from(s.len()).unwrap_or(u64::MAX));
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Bool(b) => out.push(if *b { 0xF5 } else { 0xF4 }),
        CborValue::Map(map) => {
            cbor_write_head(out, 5, u64::try_from(map.len()).unwrap_or(u64::MAX));
            for (k, v) in map {
                cbor_write_head(out, 3, u64::try_from(k.len()).unwrap_or(u64::MAX));
                out.extend_from_slice(k.as_bytes());
                cbor_encode_value(out, v);
            }
        }
    }
}

struct CborReader<'a> {
    data: &'a [u8],
    pos: usize,
    items_read: usize,
}

impl<'a> CborReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            items_read: 0,
        }
    }

    fn read_byte(&mut self) -> Result<u8, OriginEaError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or(OriginEaError::MalformedCbor("unexpected EOF"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], OriginEaError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(OriginEaError::MalformedCbor("length overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(OriginEaError::MalformedCbor("truncated slice"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, OriginEaError> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => {
                let v = self.read_byte()?;
                if v < 24 {
                    return Err(OriginEaError::MalformedCbor(
                        "non-canonical integer encoding",
                    ));
                }
                Ok(u64::from(v))
            }
            25 => {
                let b = self.read_exact(2)?;
                let arr: [u8; 2] = b
                    .try_into()
                    .map_err(|_| OriginEaError::MalformedCbor("short u16"))?;
                let v = u16::from_be_bytes(arr);
                if u8::try_from(v).is_ok() {
                    return Err(OriginEaError::MalformedCbor(
                        "non-canonical integer encoding",
                    ));
                }
                Ok(u64::from(v))
            }
            26 => {
                let b = self.read_exact(4)?;
                let arr: [u8; 4] = b
                    .try_into()
                    .map_err(|_| OriginEaError::MalformedCbor("short u32"))?;
                let v = u32::from_be_bytes(arr);
                if u16::try_from(v).is_ok() {
                    return Err(OriginEaError::MalformedCbor(
                        "non-canonical integer encoding",
                    ));
                }
                Ok(u64::from(v))
            }
            27 => {
                let b = self.read_exact(8)?;
                let arr: [u8; 8] = b
                    .try_into()
                    .map_err(|_| OriginEaError::MalformedCbor("short u64"))?;
                let v = u64::from_be_bytes(arr);
                if u32::try_from(v).is_ok() {
                    return Err(OriginEaError::MalformedCbor(
                        "non-canonical integer encoding",
                    ));
                }
                Ok(v)
            }
            _ => Err(OriginEaError::MalformedCbor(
                "unsupported additional info / indefinite length",
            )),
        }
    }

    fn read_value(&mut self, depth: usize) -> Result<CborValue, OriginEaError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(OriginEaError::DepthExceeded);
        }
        self.items_read += 1;
        if self.items_read > MAX_CBOR_ITEMS {
            return Err(OriginEaError::MalformedCbor("too many CBOR items"));
        }
        let head = self.read_byte()?;
        let major = head >> 5;
        let ai = head & 0x1F;
        match major {
            0 => Ok(CborValue::Unsigned(self.read_arg(ai)?)),
            1 => {
                let arg = self.read_arg(ai)?;
                let mag = arg
                    .checked_add(1)
                    .ok_or(OriginEaError::MalformedCbor("negative integer overflow"))?;
                let val = if mag == (i64::MAX as u64) + 1 {
                    i64::MIN
                } else {
                    let pos = i64::try_from(mag)
                        .map_err(|_| OriginEaError::MalformedCbor("negative integer range"))?;
                    -pos
                };
                Ok(CborValue::Negative(val))
            }
            2 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| OriginEaError::MalformedCbor("byte string too large"))?;
                if len > MAX_ORIGIN_EA_BYTES {
                    return Err(OriginEaError::MalformedCbor("byte string exceeds EA cap"));
                }
                Ok(CborValue::Bytes(self.read_exact(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| OriginEaError::MalformedCbor("text string too large"))?;
                if len > MAX_ORIGIN_URL_BYTES {
                    return Err(OriginEaError::MalformedCbor("text string exceeds cap"));
                }
                let raw = self.read_exact(len)?;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| OriginEaError::MalformedCbor("non-UTF-8 text string"))?;
                Ok(CborValue::Text(text.to_owned()))
            }
            5 => {
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| OriginEaError::MalformedCbor("map too large"))?;
                if count > MAX_CBOR_ITEMS {
                    return Err(OriginEaError::MalformedCbor("map exceeds item cap"));
                }
                let mut map = BTreeMap::new();
                for _ in 0..count {
                    let CborValue::Text(key) = self.read_value(depth + 1)? else {
                        return Err(OriginEaError::MalformedCbor("non-text map key"));
                    };
                    let val = self.read_value(depth + 1)?;
                    if map.insert(key, val).is_some() {
                        return Err(OriginEaError::MalformedCbor("duplicate map key"));
                    }
                }
                Ok(CborValue::Map(map))
            }
            7 => match ai {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                _ => Err(OriginEaError::MalformedCbor("unsupported simple value")),
            },
            _ => Err(OriginEaError::MalformedCbor("unsupported CBOR major type")),
        }
    }
}

fn writer_to_cbor(w: &OriginWriter) -> CborValue {
    let mut m = BTreeMap::new();
    m.insert("p".to_owned(), CborValue::Text(w.image_path.clone()));
    if let Some(h) = w.sha256 {
        m.insert("h".to_owned(), CborValue::Bytes(h.to_vec()));
    }
    if let Some(s) = &w.signer {
        m.insert("s".to_owned(), CborValue::Text(s.clone()));
    }
    if let Some(pid) = w.pid {
        m.insert("i".to_owned(), CborValue::Unsigned(u64::from(pid)));
    }
    if let Some(k) = &w.process_key {
        m.insert("k".to_owned(), CborValue::Text(k.clone()));
    }
    CborValue::Map(m)
}

fn cbor_to_writer(v: &CborValue) -> Result<OriginWriter, OriginEaError> {
    let CborValue::Map(m) = v else {
        return Err(OriginEaError::InvalidField("writer"));
    };
    let image_path = match m.get("p") {
        Some(CborValue::Text(s)) if !s.is_empty() && s.len() <= MAX_ORIGIN_TEXT_BYTES => s.clone(),
        _ => return Err(OriginEaError::InvalidField("writer.image_path")),
    };
    let sha256 = match m.get("h") {
        None => None,
        Some(CborValue::Bytes(b)) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            Some(arr)
        }
        _ => return Err(OriginEaError::InvalidField("writer.sha256")),
    };
    let signer = match m.get("s") {
        None => None,
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_TEXT_BYTES => Some(s.clone()),
        _ => return Err(OriginEaError::InvalidField("writer.signer")),
    };
    let pid = match m.get("i") {
        None => None,
        Some(CborValue::Unsigned(u)) => {
            Some(u32::try_from(*u).map_err(|_| OriginEaError::InvalidField("writer.pid"))?)
        }
        _ => return Err(OriginEaError::InvalidField("writer.pid")),
    };
    let process_key = match m.get("k") {
        None => None,
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_TEXT_BYTES => Some(s.clone()),
        _ => return Err(OriginEaError::InvalidField("writer.process_key")),
    };
    Ok(OriginWriter {
        image_path,
        sha256,
        signer,
        pid,
        process_key,
    })
}

fn encode_record_cbor(rec: &OriginRecord) -> Result<Vec<u8>, OriginEaError> {
    let mut m = BTreeMap::new();
    m.insert("v".to_owned(), CborValue::Unsigned(u64::from(rec.version)));
    m.insert("fid".to_owned(), CborValue::Bytes(rec.file_id.to_vec()));
    m.insert("vol".to_owned(), CborValue::Unsigned(rec.volume_serial));
    m.insert("sha".to_owned(), CborValue::Bytes(rec.sha256.to_vec()));
    m.insert("sz".to_owned(), CborValue::Unsigned(rec.size));
    m.insert(
        "ts".to_owned(),
        CborValue::Negative(rec.tagged_at_unix_secs),
    );
    m.insert(
        "sk".to_owned(),
        CborValue::Text(rec.source_kind.as_str().to_owned()),
    );
    m.insert("sid".to_owned(), CborValue::Text(rec.source_id.clone()));
    if let Some(sess) = &rec.session_id {
        m.insert("sess".to_owned(), CborValue::Text(sess.clone()));
    }
    if let Some(w) = &rec.writer {
        m.insert("w".to_owned(), writer_to_cbor(w));
    }
    if let Some(wp) = &rec.writer_parent {
        m.insert("wp".to_owned(), writer_to_cbor(wp));
    }
    if let Some(u) = &rec.user_sid {
        m.insert("usr".to_owned(), CborValue::Text(u.clone()));
    }
    if let Some(url) = &rec.url {
        m.insert("url".to_owned(), CborValue::Text(url.clone()));
    }
    if let Some(ref_url) = &rec.referrer_url {
        m.insert("ref".to_owned(), CborValue::Text(ref_url.clone()));
    }
    if let Some(z) = rec.zone_id {
        m.insert("z".to_owned(), CborValue::Unsigned(u64::from(z)));
    }
    if let Some(hus) = rec.host_url_source {
        m.insert("hus".to_owned(), CborValue::Text(hus.as_str().to_owned()));
    }
    m.insert("pv".to_owned(), CborValue::Unsigned(rec.policy_version));
    m.insert(
        "per".to_owned(),
        CborValue::Text(rec.persistence.as_str().to_owned()),
    );
    if rec.truncated {
        m.insert("tr".to_owned(), CborValue::Bool(true));
    }

    let mut out = Vec::with_capacity(256);
    cbor_encode_value(&mut out, &CborValue::Map(m));
    Ok(out)
}

fn decode_record_cbor(body: &[u8]) -> Result<OriginRecord, OriginEaError> {
    let mut reader = CborReader::new(body);
    let root = reader.read_value(0)?;
    if reader.pos != body.len() {
        return Err(OriginEaError::MalformedCbor(
            "trailing bytes after CBOR map",
        ));
    }
    let CborValue::Map(m) = root else {
        return Err(OriginEaError::MalformedCbor("root is not a CBOR map"));
    };

    let version = match m.get("v") {
        Some(CborValue::Unsigned(v)) => {
            let v16 = u16::try_from(*v).map_err(|_| OriginEaError::InvalidField("version"))?;
            if v16 != ORIGIN_RECORD_SCHEMA_VERSION {
                return Err(OriginEaError::UnsupportedVersion(u32::from(v16)));
            }
            v16
        }
        _ => return Err(OriginEaError::InvalidField("version")),
    };

    let file_id = match m.get("fid") {
        Some(CborValue::Bytes(b)) if b.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            arr
        }
        _ => return Err(OriginEaError::InvalidField("file_id")),
    };

    let volume_serial = match m.get("vol") {
        Some(CborValue::Unsigned(v)) => *v,
        _ => return Err(OriginEaError::InvalidField("volume_serial")),
    };

    let sha256 = match m.get("sha") {
        Some(CborValue::Bytes(b)) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            arr
        }
        _ => return Err(OriginEaError::InvalidField("sha256")),
    };

    let size = match m.get("sz") {
        Some(CborValue::Unsigned(s)) => *s,
        _ => return Err(OriginEaError::InvalidField("size")),
    };

    let tagged_at_unix_secs = match m.get("ts") {
        Some(CborValue::Unsigned(u)) => {
            i64::try_from(*u).map_err(|_| OriginEaError::InvalidField("tagged_at"))?
        }
        Some(CborValue::Negative(n)) => *n,
        _ => return Err(OriginEaError::InvalidField("tagged_at")),
    };

    let source_kind = match m.get("sk") {
        Some(CborValue::Text(s)) => {
            OriginSourceKind::parse(s).ok_or(OriginEaError::InvalidField("source_kind"))?
        }
        _ => return Err(OriginEaError::InvalidField("source_kind")),
    };

    let source_id = match m.get("sid") {
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_TEXT_BYTES => s.clone(),
        _ => return Err(OriginEaError::InvalidField("source_id")),
    };

    let session_id = match m.get("sess") {
        None => None,
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_TEXT_BYTES => Some(s.clone()),
        _ => return Err(OriginEaError::InvalidField("session_id")),
    };

    let writer = match m.get("w") {
        None => None,
        Some(v) => Some(cbor_to_writer(v)?),
    };

    let writer_parent = match m.get("wp") {
        None => None,
        Some(v) => Some(cbor_to_writer(v)?),
    };

    let user_sid = match m.get("usr") {
        None => None,
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_TEXT_BYTES => Some(s.clone()),
        _ => return Err(OriginEaError::InvalidField("user_sid")),
    };

    let url = match m.get("url") {
        None => None,
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_URL_BYTES => Some(s.clone()),
        _ => return Err(OriginEaError::InvalidField("url")),
    };

    let referrer_url = match m.get("ref") {
        None => None,
        Some(CborValue::Text(s)) if s.len() <= MAX_ORIGIN_URL_BYTES => Some(s.clone()),
        _ => return Err(OriginEaError::InvalidField("referrer_url")),
    };

    let zone_id = match m.get("z") {
        None => None,
        Some(CborValue::Unsigned(u)) => {
            Some(u32::try_from(*u).map_err(|_| OriginEaError::InvalidField("zone_id"))?)
        }
        _ => return Err(OriginEaError::InvalidField("zone_id")),
    };

    let host_url_source = match m.get("hus") {
        None => None,
        Some(CborValue::Text(s)) => {
            Some(HostUrlSource::parse(s).ok_or(OriginEaError::InvalidField("host_url_source"))?)
        }
        _ => return Err(OriginEaError::InvalidField("host_url_source")),
    };

    let policy_version = match m.get("pv") {
        Some(CborValue::Unsigned(v)) => *v,
        _ => return Err(OriginEaError::InvalidField("policy_version")),
    };

    let persistence = match m.get("per") {
        None => OriginPersistence::Ea,
        Some(CborValue::Text(s)) => {
            OriginPersistence::parse(s).ok_or(OriginEaError::InvalidField("persistence"))?
        }
        _ => return Err(OriginEaError::InvalidField("persistence")),
    };

    let truncated = match m.get("tr") {
        None => false,
        Some(CborValue::Bool(b)) => *b,
        _ => return Err(OriginEaError::InvalidField("truncated")),
    };

    Ok(OriginRecord {
        version,
        file_id,
        volume_serial,
        sha256,
        size,
        tagged_at_unix_secs,
        source_kind,
        source_id,
        session_id,
        writer,
        writer_parent,
        user_sid,
        url,
        referrer_url,
        zone_id,
        host_url_source,
        policy_version,
        persistence,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> OriginMacKey {
        OriginMacKey::new(&[0x42u8; 32]).unwrap()
    }

    fn sample_record() -> OriginRecord {
        OriginRecord {
            version: ORIGIN_RECORD_SCHEMA_VERSION,
            file_id: [0x11; 16],
            volume_serial: 0xABCD_1234_5678_90EF,
            sha256: [0xAA; 32],
            size: 65_536,
            tagged_at_unix_secs: 1_760_000_000,
            source_kind: OriginSourceKind::TrustedInstaller,
            source_id: "inst-config-mgmt".to_owned(),
            session_id: Some("sess-01950000".to_owned()),
            writer: Some(OriginWriter {
                image_path: r"C:\Program Files\MgmtAgent\agent.exe".to_owned(),
                sha256: Some([0xBB; 32]),
                signer: Some("Example Org Deployment".to_owned()),
                pid: Some(4242),
                process_key: Some("4242-1760000000000000".to_owned()),
            }),
            writer_parent: Some(OriginWriter {
                image_path: r"C:\Windows\System32\services.exe".to_owned(),
                sha256: None,
                signer: Some("OS Vendor".to_owned()),
                pid: Some(600),
                process_key: Some("600-1759999000000000".to_owned()),
            }),
            user_sid: Some("S-1-5-18".to_owned()),
            url: Some("https://downloads.example.internal/releases/app.msi".to_owned()),
            referrer_url: Some("https://downloads.example.internal/index".to_owned()),
            zone_id: Some(3),
            host_url_source: Some(HostUrlSource::Motw),
            policy_version: 14,
            persistence: OriginPersistence::Ea,
            truncated: false,
        }
    }

    #[test]
    fn native_origin_claim_parses_direct_chained_reputation_and_errors() {
        // Direct managed installer (12-byte format)
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&NativeOriginFlags::MANAGED_INSTALLER.bits().to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        let claim = parse_native_origin_claim(&buf).unwrap();
        assert_eq!(claim.version, 1);
        assert_eq!(claim.source, NativeOriginSource::ManagedInstallerDirect);
        assert!(claim.flags.is_managed_installer());
        assert!(!claim.flags.is_chained());
        assert_eq!(claim.chain_depth, 0);
        assert_eq!(claim.filetime, None);

        // Chained managed installer (20-byte format with FILETIME)
        let mut chained = Vec::new();
        chained.extend_from_slice(&2u32.to_le_bytes());
        chained.extend_from_slice(
            &NativeOriginFlags::MANAGED_INSTALLER
                .union(NativeOriginFlags::CHAINED_MANAGED_INSTALLER)
                .bits()
                .to_le_bytes(),
        );
        chained.extend_from_slice(&2u32.to_le_bytes());
        chained.extend_from_slice(&133_700_000_000_000_000u64.to_le_bytes());
        let claim = parse_native_origin_claim(&chained).unwrap();
        assert_eq!(claim.source, NativeOriginSource::ManagedInstallerChained);
        assert!(claim.flags.is_chained());
        assert_eq!(claim.chain_depth, 2);
        assert_eq!(claim.filetime, Some(133_700_000_000_000_000));

        // Reputation flag (8-byte minimal format)
        let mut rep = Vec::new();
        rep.extend_from_slice(&1u32.to_le_bytes());
        rep.extend_from_slice(&NativeOriginFlags::REPUTATION.bits().to_le_bytes());
        let claim = parse_native_origin_claim(&rep).unwrap();
        assert_eq!(claim.source, NativeOriginSource::Reputation);
        assert!(claim.flags.is_reputation());

        // Malformed / boundary cases
        assert_eq!(parse_native_origin_claim(&[]), Err(OriginEaError::Empty));
        assert_eq!(
            parse_native_origin_claim(&[1, 0, 0]),
            Err(OriginEaError::Truncated)
        );
        assert_eq!(
            parse_native_origin_claim(&[99, 0, 0, 0, 1, 0, 0, 0]),
            Err(OriginEaError::UnsupportedVersion(99))
        );
        let huge = vec![0u8; MAX_NATIVE_CLAIM_BYTES + 1];
        assert!(matches!(
            parse_native_origin_claim(&huge),
            Err(OriginEaError::Oversized { .. })
        ));
    }

    #[test]
    fn origin_ea_roundtrip_tamper_rejection_and_stale_hash() {
        let key = test_key();
        let rec = sample_record();
        let encoded = encode_origin_ea(&rec, &key).unwrap();
        assert!(encoded.len() <= MAX_ORIGIN_EA_BYTES);

        let decoded = decode_and_verify_origin_ea(&encoded, &key).unwrap();
        assert_eq!(decoded, rec);

        // Verify content match succeeds and mismatch fails.
        assert!(verify_origin_for_content(&encoded, &key, &rec.sha256).is_ok());
        assert_eq!(
            verify_origin_for_content(&encoded, &key, &[0xFF; 32]),
            Err(OriginEaError::HashMismatch)
        );

        // Flip 1 bit in payload -> MAC mismatch.
        let mut tampered = encoded.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            decode_and_verify_origin_ea(&tampered, &key),
            Err(OriginEaError::MacMismatch)
        );

        // Flip 1 bit in MAC -> MAC mismatch.
        let mut tampered_mac = encoded.clone();
        tampered_mac[10] ^= 0x80;
        assert_eq!(
            decode_and_verify_origin_ea(&tampered_mac, &key),
            Err(OriginEaError::MacMismatch)
        );

        // Wrong endpoint key -> MAC mismatch.
        let other_key = OriginMacKey::new(&[0x99u8; 32]).unwrap();
        assert_eq!(
            decode_and_verify_origin_ea(&encoded, &other_key),
            Err(OriginEaError::MacMismatch)
        );

        // Short key rejected.
        assert!(matches!(
            OriginMacKey::new(&[1u8; 16]),
            Err(OriginEaError::MacKeyTooShort { len: 16 })
        ));
    }

    #[test]
    fn origin_ea_truncates_urls_before_exceeding_4kib() {
        let key = test_key();
        let mut rec = sample_record();
        rec.url = Some(format!("https://example.internal/{}", "a".repeat(2000)));
        rec.referrer_url = Some(format!("https://example.internal/{}", "b".repeat(2000)));
        let encoded = encode_origin_ea(&rec, &key).unwrap();
        assert!(encoded.len() <= MAX_ORIGIN_EA_BYTES);
        let decoded = decode_and_verify_origin_ea(&encoded, &key).unwrap();
        assert!(decoded.truncated);
        assert!(decoded.referrer_url.is_none());
    }

    #[test]
    fn full_ea_information_stream_parses_multiple_entries() {
        let key = test_key();
        let rec = sample_record();
        let pal_bytes = encode_origin_ea(&rec, &key).unwrap();

        let mut claim_bytes = Vec::new();
        claim_bytes.extend_from_slice(&1u32.to_le_bytes());
        claim_bytes.extend_from_slice(&NativeOriginFlags::MANAGED_INSTALLER.bits().to_le_bytes());
        claim_bytes.extend_from_slice(&0u32.to_le_bytes());

        let make_entry = |name: &str, val: &[u8], is_last: bool| -> Vec<u8> {
            let mut e = Vec::new();
            let raw_len = 8 + name.len() + 1 + val.len();
            let padded = (raw_len + 3) & !3;
            let next_off: u32 = if is_last {
                0
            } else {
                u32::try_from(padded).unwrap()
            };
            e.extend_from_slice(&next_off.to_le_bytes());
            e.push(0);
            e.push(u8::try_from(name.len()).unwrap());
            e.extend_from_slice(&u16::try_from(val.len()).unwrap().to_le_bytes());
            e.extend_from_slice(name.as_bytes());
            e.push(0);
            e.extend_from_slice(val);
            if !is_last {
                e.resize(padded, 0);
            }
            e
        };

        let mut stream = make_entry(NATIVE_ORIGIN_CLAIM_EA_NAME, &claim_bytes, false);
        stream.extend(make_entry(PALISADE_ORIGIN_EA_NAME, &pal_bytes, true));

        let entries = parse_full_ea_information(&stream).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, NATIVE_ORIGIN_CLAIM_EA_NAME);
        assert_eq!(
            parse_native_origin_claim(entries[0].value).unwrap().source,
            NativeOriginSource::ManagedInstallerDirect
        );
        assert_eq!(entries[1].name, PALISADE_ORIGIN_EA_NAME);
        assert_eq!(
            decode_and_verify_origin_ea(entries[1].value, &key).unwrap(),
            rec
        );
    }

    #[test]
    fn fuzz_safe_on_malformed_and_crafted_cbor() {
        let key = test_key();
        // Malformed CBOR signed with valid key must still fail cleanly without panicking.
        let cases: &[&[u8]] = &[
            &[],
            &[0xFF],
            &[0xBF, 0xFF],                               // indefinite length map
            &[0xA1, 0x01, 0x02],                         // non-text map key
            &[0xA2, 0x61, b'v', 0x01, 0x61, b'v', 0x01], // duplicate key
            &[0x7B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // huge length
            &[
                0xA1, 0x61, b'a', 0xA1, 0x61, b'b', 0xA1, 0x61, b'c', 0xA1, 0x61, b'd', 0xA1, 0x61,
                b'e', 0xA1, 0x61, b'f', 0xA1, 0x61, b'g', 0xA1, 0x61, b'h', 0xA1, 0x61, b'i', 0x01,
            ], // deep nesting
        ];
        for body in cases {
            let mut header = [0u8; 8];
            header[0..4].copy_from_slice(&PALISADE_ORIGIN_MAGIC);
            header[4..6].copy_from_slice(&PALISADE_ORIGIN_FORMAT_VERSION.to_le_bytes());
            let mac = key.sign(&header, body);
            let mut packet = Vec::new();
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&mac);
            packet.extend_from_slice(body);
            assert!(decode_and_verify_origin_ea(&packet, &key).is_err());
        }

        // URL query redaction helper
        assert_eq!(
            redact_url_query("https://downloads.example.internal/a/b.exe?token=secret#frag"),
            "https://downloads.example.internal/a/b.exe"
        );
    }

    #[test]
    fn rejects_non_canonical_cbor_unknown_flags_bad_ea_chain_and_invalid_encode_fields() {
        let key = test_key();

        // Non-canonical CBOR integer (ai=24 encoding value 1 instead of inline 0x01).
        let non_canonical = [0xA1, 0x61, b'v', 0x18, 0x01];
        let mut header = [0u8; 8];
        header[0..4].copy_from_slice(&PALISADE_ORIGIN_MAGIC);
        header[4..6].copy_from_slice(&PALISADE_ORIGIN_FORMAT_VERSION.to_le_bytes());
        let mac = key.sign(&header, &non_canonical);
        let mut packet = Vec::new();
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&mac);
        packet.extend_from_slice(&non_canonical);
        assert_eq!(
            decode_and_verify_origin_ea(&packet, &key),
            Err(OriginEaError::MalformedCbor(
                "non-canonical integer encoding"
            ))
        );

        // Unknown header flag bits are rejected.
        let mut encoded = encode_origin_ea(&sample_record(), &key).unwrap();
        encoded[6..8].copy_from_slice(&0x0002u16.to_le_bytes());
        let mut bad_hdr = [0u8; 8];
        bad_hdr.copy_from_slice(&encoded[0..8]);
        let bad_mac = key.sign(&bad_hdr, &encoded[PALISADE_ORIGIN_HEADER_LEN..]);
        encoded[8..PALISADE_ORIGIN_HEADER_LEN].copy_from_slice(&bad_mac);
        assert_eq!(
            decode_and_verify_origin_ea(&encoded, &key),
            Err(OriginEaError::InvalidField("flags"))
        );

        // encode_origin_ea validates writer/session/user_sid text bounds upfront.
        let mut bad_rec = sample_record();
        bad_rec.writer.as_mut().unwrap().image_path.clear();
        assert_eq!(
            encode_origin_ea(&bad_rec, &key),
            Err(OriginEaError::InvalidField("writer.image_path"))
        );
        let mut bad_sid = sample_record();
        bad_sid.user_sid = Some("S".repeat(MAX_ORIGIN_TEXT_BYTES + 1));
        assert_eq!(
            encode_origin_ea(&bad_sid, &key),
            Err(OriginEaError::InvalidField("user_sid"))
        );

        // FILE_FULL_EA_INFORMATION: missing NUL separator after name, embedded NUL, and dangling next_off.
        let mut missing_nul = Vec::new();
        missing_nul.extend_from_slice(&0u32.to_le_bytes());
        missing_nul.push(0);
        missing_nul.push(3);
        missing_nul.extend_from_slice(&1u16.to_le_bytes());
        missing_nul.extend_from_slice(b"FOOX\x42");
        assert_eq!(
            parse_full_ea_information(&missing_nul),
            Err(OriginEaError::InvalidField("ea_name"))
        );

        let mut embedded_nul = Vec::new();
        embedded_nul.extend_from_slice(&0u32.to_le_bytes());
        embedded_nul.push(0);
        embedded_nul.push(3);
        embedded_nul.extend_from_slice(&1u16.to_le_bytes());
        embedded_nul.extend_from_slice(b"A\0B\0\x42");
        assert_eq!(
            parse_full_ea_information(&embedded_nul),
            Err(OriginEaError::InvalidField("ea_name"))
        );

        let mut dangling_next = Vec::new();
        dangling_next.extend_from_slice(&16u32.to_le_bytes());
        dangling_next.push(0);
        dangling_next.push(3);
        dangling_next.extend_from_slice(&1u16.to_le_bytes());
        dangling_next.extend_from_slice(b"FOO\0\x42\0\0\0");
        assert_eq!(dangling_next.len(), 16);
        assert_eq!(
            parse_full_ea_information(&dangling_next),
            Err(OriginEaError::Truncated)
        );
    }
}
