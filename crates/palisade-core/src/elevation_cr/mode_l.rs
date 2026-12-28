//! Mode L (long asymmetric signed), Mode P (proactive <= 120d, default 7d), and
//! Mode T (short-lived 1–5m) wire types, canonical encodings, and RFC 4648
//! base32 + CRC-32 checksum framing (#159).
//!
//! # Security properties
//!
//! - **Confidential request blob ([`SealedModeLRequest`])**: encrypted to the
//!   tenant's X25519 public key using ephemeral X25519 + HKDF-SHA256 +
//!   AES-256-GCM AEAD, then framed with a 4-byte IEEE CRC-32 checksum and
//!   encoded in RFC 4648 Base32 (`PLR1-...`). Device, user, and file
//!   identifiers are never exposed in plaintext in the request blob.
//! - **Signed authorisation ([`SignedAuthorisationEnvelope`])**: canonical
//!   binary claims bound to `device_id`, `user_sid`, `target_sha256`,
//!   `profile_id`, `period`, `children`, `jti`, `issued_at`, `not_after`, and
//!   `issuer_id`, signed with Ed25519 under domain [`AUTH_SIGN_DOMAIN`] and
//!   framed with RFC 4648 Base32 + CRC-32 (`PLA1-...`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::crc32;

use super::{
    AuthorisationPeriod, ChildrenPolicy, ElevationAction, ElevationCrError, ElevationCrMode,
    ElevationProfileId, HelpdeskDefinedPeriod, MODE_T_MAX_SECS, MODE_T_MIN_SECS,
    PROACTIVE_MAX_DAYS, Reader, push_len_u16, push_opt_str,
};

/// Canonical wire format version for Mode L/P/T payloads.
pub const MODE_L_WIRE_VERSION: u8 = 1;

/// HKDF-SHA256 salt for deriving the Mode L request AEAD key.
pub const MODE_L_KDF_SALT: &[u8] = b"palisade-elevation-cr-mode-l-kdf-v1\0";

/// AEAD associated-data domain prefix for Mode L encrypted request blobs.
pub const MODE_L_AAD_DOMAIN: &[u8] = b"palisade-elevation-cr-mode-l-req-v1\0";

/// Ed25519 signature domain prefix for Mode L/P/T authorisations.
pub const AUTH_SIGN_DOMAIN: &[u8] = b"palisade-elevation-cr-auth-v1\0";

/// Human-readable prefix for base32+checksum encrypted Mode L request blobs.
pub const REQUEST_BLOB_PREFIX: &str = "PLR1-";

/// Human-readable prefix for base32+checksum signed Mode L/P/T authorisations.
pub const AUTH_BLOB_PREFIX: &str = "PLA1-";

/// Maximum decoded binary length accepted by the Mode L/P/T decoders (4 KiB).
pub const MODE_L_MAX_BLOB_BYTES: usize = 4096;

/// Maximum length of string fields inside Mode L/P/T binary payloads.
pub const MAX_FIELD_STR_LEN: usize = 256;

/// RFC 4648 Base32 uppercase alphabet (no padding).
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes `bytes` using RFC 4648 Base32 (uppercase, unpadded).
#[must_use]
pub fn base32_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let out_len = bytes.len().saturating_mul(8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::try_from((buffer >> bits) & 0x1f).unwrap_or(0);
            if let Some(&ch) = BASE32_ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    if bits > 0 {
        let idx = usize::try_from((buffer << (5 - bits)) & 0x1f).unwrap_or(0);
        if let Some(&ch) = BASE32_ALPHABET.get(idx) {
            out.push(char::from(ch));
        }
    }
    out
}

/// Decodes RFC 4648 Base32 text (case-insensitive, ignoring `-` and ASCII
/// whitespace, rejecting invalid symbols and non-zero trailing padding bits).
///
/// # Errors
///
/// Returns [`ElevationCrError::InvalidBase32`] on malformed input.
pub fn base32_decode(input: &str) -> Result<Vec<u8>, ElevationCrError> {
    if input.len() > MODE_L_MAX_BLOB_BYTES.saturating_mul(3) {
        return Err(ElevationCrError::InvalidBase32("input exceeds size limit"));
    }
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut saw_pad = false;

    for b in input.bytes() {
        if b == b'-' || b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err(ElevationCrError::InvalidBase32(
                "data characters after padding",
            ));
        }
        let val: u32 = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(b - b'2') + 26,
            _ => {
                return Err(ElevationCrError::InvalidBase32(
                    "character outside RFC 4648 base32 alphabet",
                ));
            }
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((buffer >> bits) & 0xff).unwrap_or(0);
            out.push(byte);
            if out.len() > MODE_L_MAX_BLOB_BYTES {
                return Err(ElevationCrError::InvalidBase32(
                    "decoded payload exceeds size limit",
                ));
            }
        }
    }

    if bits >= 5 {
        return Err(ElevationCrError::InvalidBase32("truncated base32 quantum"));
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if (buffer & mask) != 0 {
            return Err(ElevationCrError::InvalidBase32(
                "non-zero trailing padding bits",
            ));
        }
    }
    Ok(out)
}

/// Formats an unpadded base32 string with 4-character hyphenated groups for
/// readability over phone or email.
fn group_base32(raw_b32: &str) -> String {
    let mut out = String::with_capacity(raw_b32.len() + raw_b32.len() / 4);
    for (i, ch) in raw_b32.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Appends a 4-byte big-endian IEEE CRC-32 checksum to `payload` and encodes
/// with `prefix` + grouped RFC 4648 Base32.
fn encode_checksummed_base32(prefix: &str, payload: &[u8]) -> String {
    let sum = crc32::checksum(payload);
    let mut framed = Vec::with_capacity(payload.len() + 4);
    framed.extend_from_slice(payload);
    framed.extend_from_slice(&sum.to_be_bytes());
    format!("{prefix}{}", group_base32(&base32_encode(&framed)))
}

/// Strips `prefix`, base32-decodes, verifies the trailing 4-byte IEEE CRC-32
/// checksum, and returns the verified inner payload bytes.
fn decode_checksummed_base32(prefix: &str, text: &str) -> Result<Vec<u8>, ElevationCrError> {
    let trimmed = text.trim();
    let body = trimmed
        .strip_prefix(prefix)
        .or_else(|| {
            // Case-insensitive prefix match.
            let head = trimmed.get(..prefix.len())?;
            if head.eq_ignore_ascii_case(prefix) {
                trimmed.get(prefix.len()..)
            } else {
                None
            }
        })
        .ok_or(ElevationCrError::Malformed("missing expected blob prefix"))?;
    let framed = base32_decode(body)?;
    if framed.len() < 5 {
        return Err(ElevationCrError::Malformed(
            "checksummed blob shorter than minimum frame",
        ));
    }
    let split = framed.len() - 4;
    let (payload, csum_bytes) = framed
        .split_at_checked(split)
        .ok_or(ElevationCrError::Malformed("checksum split failed"))?;
    let expected = u32::from_be_bytes([csum_bytes[0], csum_bytes[1], csum_bytes[2], csum_bytes[3]]);
    if crc32::checksum(payload) != expected {
        return Err(ElevationCrError::ChecksumMismatch);
    }
    Ok(payload.to_vec())
}

/// Plaintext payload encrypted inside a Mode L request blob (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ModeLRequestPayload {
    /// Target managed device ID.
    pub device_id: String,
    /// Requesting user's canonical SID.
    pub user_sid: String,
    /// SHA-256 digest of the target file.
    pub target_sha256: [u8; 32],
    /// Optional Authenticode signer common name.
    pub signer: Option<String>,
    /// Optional PE product name.
    pub product: Option<String>,
    /// Optional file version string.
    pub version: Option<String>,
    /// Requested action (`run` or `elevate`).
    pub requested_action: ElevationAction,
    /// Requested elevation token profile.
    pub requested_profile: ElevationProfileId,
    /// 128-bit random request nonce (single-use per device).
    pub nonce: [u8; 16],
    /// Agent wall-clock timestamp in Unix seconds UTC when created.
    pub timestamp_unix_secs: i64,
}

impl ModeLRequestPayload {
    /// Encodes the request payload into its canonical binary representation.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if required identifiers are
    /// empty or any field exceeds [`MAX_FIELD_STR_LEN`].
    pub fn encode_canonical(&self) -> Result<Vec<u8>, ElevationCrError> {
        if self.device_id.is_empty() || self.user_sid.is_empty() {
            return Err(ElevationCrError::Malformed(
                "device_id and user_sid must not be empty",
            ));
        }
        self.requested_profile.validate()?;
        for s in [
            Some(self.device_id.as_str()),
            Some(self.user_sid.as_str()),
            self.signer.as_deref(),
            self.product.as_deref(),
            self.version.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if s.len() > MAX_FIELD_STR_LEN {
                return Err(ElevationCrError::Malformed("string field exceeds limit"));
            }
        }
        let mut out = Vec::with_capacity(128);
        out.push(MODE_L_WIRE_VERSION);
        push_len_u16(&mut out, self.device_id.as_bytes())?;
        push_len_u16(&mut out, self.user_sid.as_bytes())?;
        out.extend_from_slice(&self.target_sha256);
        push_opt_str(&mut out, self.signer.as_deref())?;
        push_opt_str(&mut out, self.product.as_deref())?;
        push_opt_str(&mut out, self.version.as_deref())?;
        out.push(self.requested_action.wire_tag());
        push_len_u16(&mut out, self.requested_profile.as_str().as_bytes())?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.timestamp_unix_secs.to_be_bytes());
        Ok(out)
    }

    /// Decodes a canonical binary [`ModeLRequestPayload`].
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] or
    /// [`ElevationCrError::InvalidProfile`] on any malformed input.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, ElevationCrError> {
        if bytes.len() > MODE_L_MAX_BLOB_BYTES {
            return Err(ElevationCrError::Malformed("request payload exceeds limit"));
        }
        let mut r = Reader::new(bytes);
        let ver = r.u8()?;
        if ver != MODE_L_WIRE_VERSION {
            return Err(ElevationCrError::Malformed("unsupported request version"));
        }
        let device_id = r.string_u16(MAX_FIELD_STR_LEN)?;
        let user_sid = r.string_u16(MAX_FIELD_STR_LEN)?;
        if device_id.is_empty() || user_sid.is_empty() {
            return Err(ElevationCrError::Malformed(
                "device_id and user_sid must not be empty",
            ));
        }
        let target_sha256 = r.array::<32>()?;
        let signer = r.opt_string_u16(MAX_FIELD_STR_LEN)?;
        let product = r.opt_string_u16(MAX_FIELD_STR_LEN)?;
        let version = r.opt_string_u16(MAX_FIELD_STR_LEN)?;
        let requested_action = ElevationAction::from_wire_tag(r.u8()?)
            .ok_or(ElevationCrError::Malformed("unknown action tag"))?;
        let profile_raw = r.string_u16(64)?;
        let requested_profile = ElevationProfileId::parse(&profile_raw)?;
        let nonce = r.array::<16>()?;
        let timestamp_unix_secs = r.i64_be()?;
        r.finish()?;
        Ok(Self {
            device_id,
            user_sid,
            target_sha256,
            signer,
            product,
            version,
            requested_action,
            requested_profile,
            nonce,
            timestamp_unix_secs,
        })
    }
}

/// Encrypted Mode L request blob (X25519 + HKDF-SHA256 + AES-256-GCM AEAD)
/// framed as RFC 4648 Base32 + CRC-32 checksum (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SealedModeLRequest {
    /// Wire version (`1`).
    pub version: u8,
    /// 4-byte identifier hint for the tenant's X25519 public encryption key.
    pub key_id: [u8; 4],
    /// Ephemeral X25519 public key generated by the agent.
    pub ephemeral_public: [u8; 32],
    /// 96-bit AES-256-GCM nonce.
    pub nonce: [u8; 12],
    /// AES-256-GCM ciphertext with appended 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedModeLRequest {
    /// Builds the canonical AEAD associated data and HKDF `info` binding the
    /// version, key ID, ephemeral public key, and tenant static public key.
    #[must_use]
    pub fn build_aad(
        version: u8,
        key_id: &[u8; 4],
        ephemeral_public: &[u8; 32],
        tenant_public: &[u8; 32],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(MODE_L_AAD_DOMAIN.len() + 1 + 4 + 32 + 32);
        aad.extend_from_slice(MODE_L_AAD_DOMAIN);
        aad.push(version);
        aad.extend_from_slice(key_id);
        aad.extend_from_slice(ephemeral_public);
        aad.extend_from_slice(tenant_public);
        aad
    }

    /// Encodes the sealed request as a `PLR1-...` RFC 4648 Base32 + CRC-32
    /// checksum blob suitable for clipboard copy, email, or QR code.
    #[must_use]
    pub fn to_base32_blob(&self) -> String {
        let mut raw = Vec::with_capacity(1 + 4 + 32 + 12 + self.ciphertext.len());
        raw.push(self.version);
        raw.extend_from_slice(&self.key_id);
        raw.extend_from_slice(&self.ephemeral_public);
        raw.extend_from_slice(&self.nonce);
        raw.extend_from_slice(&self.ciphertext);
        encode_checksummed_base32(REQUEST_BLOB_PREFIX, &raw)
    }

    /// Decodes a `PLR1-...` base32+checksum request blob, verifying the CRC-32
    /// checksum before returning the sealed envelope.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::InvalidBase32`],
    /// [`ElevationCrError::ChecksumMismatch`], or
    /// [`ElevationCrError::Malformed`] if the blob is corrupted or truncated.
    pub fn from_base32_blob(text: &str) -> Result<Self, ElevationCrError> {
        let raw = decode_checksummed_base32(REQUEST_BLOB_PREFIX, text)?;
        let mut r = Reader::new(&raw);
        let version = r.u8()?;
        if version != MODE_L_WIRE_VERSION {
            return Err(ElevationCrError::Malformed(
                "unsupported sealed request version",
            ));
        }
        let key_id = r.array::<4>()?;
        let ephemeral_public = r.array::<32>()?;
        let nonce = r.array::<12>()?;
        let ciphertext = r.remaining().to_vec();
        if ciphertext.len() < 16 {
            return Err(ElevationCrError::Malformed(
                "sealed request ciphertext shorter than AEAD tag",
            ));
        }
        Ok(Self {
            version,
            key_id,
            ephemeral_public,
            nonce,
            ciphertext,
        })
    }
}

/// Signed authorisation claims covering Mode L, Mode P (proactive), and Mode T
/// (short-lived 1–5m approver code) (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignedAuthorisationClaims {
    /// Protocol mode (`ModeL`, `ModeP`, or `ModeT`).
    pub mode: ElevationCrMode,
    /// Unique 128-bit token identifier (`jti`) recorded for replay protection.
    pub jti: [u8; 16],
    /// Bound target device identifier.
    pub device_id: String,
    /// Bound user SID (`None` allowed only in Mode P for "any user on device").
    pub user_sid: Option<String>,
    /// Bound target file SHA-256 (`None` allowed only in Mode P for "any app",
    /// which requires break-glass role).
    pub target_sha256: Option<[u8; 32]>,
    /// Granted action (`run` or `elevate`).
    pub action: ElevationAction,
    /// Granted elevation token profile.
    pub profile_id: ElevationProfileId,
    /// Authorisation validity period (`once`, `session`, `until`, or
    /// `helpdesk_defined`).
    pub period: AuthorisationPeriod,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Request nonce echoed from [`ModeLRequestPayload::nonce`] for Mode L/T.
    pub request_nonce: Option<[u8; 16]>,
    /// Issuance timestamp in Unix seconds UTC.
    pub issued_at_unix_secs: i64,
    /// Hard expiry timestamp (`not_after`) in Unix seconds UTC.
    pub not_after_unix_secs: i64,
    /// Generator/admin identity for audit and reconnect reconciliation.
    pub issuer_id: String,
}

impl SignedAuthorisationClaims {
    /// Returns `true` if this authorisation omits a target file hash ("any app").
    #[must_use]
    pub const fn is_any_app(&self) -> bool {
        self.target_sha256.is_none()
    }

    /// Returns `true` if this authorisation omits a user SID ("any user on device").
    #[must_use]
    pub const fn is_any_user(&self) -> bool {
        self.user_sid.is_none()
    }

    /// Validates mode-specific lifetime and scoping invariants (#159):
    ///
    /// - `mode` must be `ModeL`, `ModeP`, or `ModeT` (never `ModeS`).
    /// - `not_after_unix_secs > issued_at_unix_secs`.
    /// - `user_sid`, when `Some`, must be non-empty.
    /// - `ModeL`: requires explicit non-empty `user_sid`, `target_sha256`,
    ///   `request_nonce`, and lifetime `<= 120` days (`PROACTIVE_MAX_DAYS`).
    /// - `ModeT`: requires explicit non-empty `user_sid`, `target_sha256`,
    ///   `request_nonce`, and lifetime within `60..=300` seconds (1–5 minutes).
    /// - `ModeP`: lifetime must be `<= 120` days (`PROACTIVE_MAX_DAYS`).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] or
    /// [`ElevationCrError::LifetimeOutOfBounds`] on violation.
    pub fn validate_bounds(&self) -> Result<(), ElevationCrError> {
        if self.device_id.is_empty() || self.issuer_id.is_empty() {
            return Err(ElevationCrError::Malformed(
                "device_id and issuer_id must not be empty",
            ));
        }
        if self.device_id.len() > MAX_FIELD_STR_LEN || self.issuer_id.len() > MAX_FIELD_STR_LEN {
            return Err(ElevationCrError::Malformed("string field exceeds limit"));
        }
        if let Some(sid) = &self.user_sid {
            if sid.is_empty() {
                return Err(ElevationCrError::Malformed("user_sid must not be empty"));
            }
            if sid.len() > MAX_FIELD_STR_LEN {
                return Err(ElevationCrError::Malformed("user_sid exceeds limit"));
            }
        }
        self.profile_id.validate()?;
        let lifetime = self
            .not_after_unix_secs
            .checked_sub(self.issued_at_unix_secs)
            .ok_or(ElevationCrError::LifetimeOutOfBounds("timestamp overflow"))?;
        if lifetime <= 0 {
            return Err(ElevationCrError::LifetimeOutOfBounds(
                "not_after must be strictly after issued_at",
            ));
        }
        if let AuthorisationPeriod::Until {
            expires_at_unix_secs,
        } = self.period
            && expires_at_unix_secs <= self.issued_at_unix_secs
        {
            return Err(ElevationCrError::LifetimeOutOfBounds(
                "until deadline must be strictly after issued_at",
            ));
        }
        let lifetime_u64 = u64::try_from(lifetime)
            .map_err(|_| ElevationCrError::LifetimeOutOfBounds("negative lifetime"))?;
        let hard_max_secs = u64::from(PROACTIVE_MAX_DAYS) * 86_400;

        match self.mode {
            ElevationCrMode::ModeS => {
                return Err(ElevationCrError::Malformed(
                    "Mode S cannot be encoded in signed asymmetric claims",
                ));
            }
            ElevationCrMode::ModeL => {
                if self.user_sid.is_none() || self.target_sha256.is_none() {
                    return Err(ElevationCrError::Malformed(
                        "Mode L requires explicit user_sid and target_sha256",
                    ));
                }
                if self.request_nonce.is_none() {
                    return Err(ElevationCrError::Malformed("Mode L requires request_nonce"));
                }
                if lifetime_u64 > hard_max_secs {
                    return Err(ElevationCrError::LifetimeOutOfBounds(
                        "Mode L lifetime must not exceed 120 days",
                    ));
                }
            }
            ElevationCrMode::ModeT => {
                if self.user_sid.is_none() || self.target_sha256.is_none() {
                    return Err(ElevationCrError::Malformed(
                        "Mode T requires explicit user_sid and target_sha256",
                    ));
                }
                if self.request_nonce.is_none() {
                    return Err(ElevationCrError::Malformed("Mode T requires request_nonce"));
                }
                if !(MODE_T_MIN_SECS..=MODE_T_MAX_SECS).contains(&lifetime_u64) {
                    return Err(ElevationCrError::LifetimeOutOfBounds(
                        "Mode T lifetime must be between 1 and 5 minutes",
                    ));
                }
            }
            ElevationCrMode::ModeP => {
                if lifetime_u64 > hard_max_secs {
                    return Err(ElevationCrError::LifetimeOutOfBounds(
                        "Mode P lifetime must not exceed 120 days",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Lints a proactive Mode P authorisation: wildcard (`target_sha256 == None`,
    /// "any app") is a hard lint error unless `caller_is_break_glass` is `true`
    /// (#159).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::WildcardRequiresBreakGlass`] if `target_sha256`
    /// is `None` without break-glass authorisation.
    pub fn check_proactive_wildcard(
        &self,
        caller_is_break_glass: bool,
    ) -> Result<(), ElevationCrError> {
        if self.target_sha256.is_none() && !caller_is_break_glass {
            return Err(ElevationCrError::WildcardRequiresBreakGlass);
        }
        Ok(())
    }

    /// Encodes the claims into their canonical deterministic binary form.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError`] if bounds validation fails or a field
    /// exceeds length limits.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, ElevationCrError> {
        self.validate_bounds()?;
        let mut out = Vec::with_capacity(192);
        out.push(MODE_L_WIRE_VERSION);
        out.push(self.mode.wire_tag());
        out.extend_from_slice(&self.jti);
        push_len_u16(&mut out, self.device_id.as_bytes())?;
        push_opt_str(&mut out, self.user_sid.as_deref())?;
        match self.target_sha256 {
            None => out.push(0),
            Some(hash) => {
                out.push(1);
                out.extend_from_slice(&hash);
            }
        }
        out.push(self.action.wire_tag());
        push_len_u16(&mut out, self.profile_id.as_str().as_bytes())?;
        out.push(self.period.wire_tag());
        match self.period {
            AuthorisationPeriod::Once | AuthorisationPeriod::Session => {}
            AuthorisationPeriod::Until {
                expires_at_unix_secs,
            } => out.extend_from_slice(&expires_at_unix_secs.to_be_bytes()),
            AuthorisationPeriod::HelpdeskDefined { selected } => out.push(selected.tag_byte()),
        }
        out.push(self.children.wire_tag());
        match self.request_nonce {
            None => out.push(0),
            Some(n) => {
                out.push(1);
                out.extend_from_slice(&n);
            }
        }
        out.extend_from_slice(&self.issued_at_unix_secs.to_be_bytes());
        out.extend_from_slice(&self.not_after_unix_secs.to_be_bytes());
        push_len_u16(&mut out, self.issuer_id.as_bytes())?;
        Ok(out)
    }

    /// Decodes canonical binary claims and validates mode bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError`] if the bytes are malformed, truncated, have
    /// trailing garbage, or violate mode bounds.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, ElevationCrError> {
        if bytes.len() > MODE_L_MAX_BLOB_BYTES {
            return Err(ElevationCrError::Malformed("claims payload exceeds limit"));
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != MODE_L_WIRE_VERSION {
            return Err(ElevationCrError::Malformed("unsupported claims version"));
        }
        let mode = ElevationCrMode::from_wire_tag(r.u8()?)
            .ok_or(ElevationCrError::Malformed("unknown mode tag"))?;
        let jti = r.array::<16>()?;
        let device_id = r.string_u16(MAX_FIELD_STR_LEN)?;
        let user_sid = r.opt_string_u16(MAX_FIELD_STR_LEN)?;
        let target_sha256 = match r.u8()? {
            0 => None,
            1 => Some(r.array::<32>()?),
            _ => return Err(ElevationCrError::Malformed("invalid target_sha256 tag")),
        };
        let action = ElevationAction::from_wire_tag(r.u8()?)
            .ok_or(ElevationCrError::Malformed("unknown action tag"))?;
        let profile_raw = r.string_u16(64)?;
        let profile_id = ElevationProfileId::parse(&profile_raw)?;
        let period = match r.u8()? {
            1 => AuthorisationPeriod::Once,
            2 => AuthorisationPeriod::Session,
            3 => AuthorisationPeriod::Until {
                expires_at_unix_secs: r.i64_be()?,
            },
            4 => {
                let selected = HelpdeskDefinedPeriod::from_tag_byte(r.u8()?)
                    .ok_or(ElevationCrError::Malformed("unknown helpdesk period tag"))?;
                AuthorisationPeriod::HelpdeskDefined { selected }
            }
            _ => return Err(ElevationCrError::Malformed("unknown period tag")),
        };
        let children = ChildrenPolicy::from_wire_tag(r.u8()?)
            .ok_or(ElevationCrError::Malformed("unknown children policy tag"))?;
        let request_nonce = match r.u8()? {
            0 => None,
            1 => Some(r.array::<16>()?),
            _ => return Err(ElevationCrError::Malformed("invalid request_nonce tag")),
        };
        let issued_at_unix_secs = r.i64_be()?;
        let not_after_unix_secs = r.i64_be()?;
        let issuer_id = r.string_u16(MAX_FIELD_STR_LEN)?;
        r.finish()?;
        let claims = Self {
            mode,
            jti,
            device_id,
            user_sid,
            target_sha256,
            action,
            profile_id,
            period,
            children,
            request_nonce,
            issued_at_unix_secs,
            not_after_unix_secs,
            issuer_id,
        };
        claims.validate_bounds()?;
        Ok(claims)
    }

    /// Builds the domain-separated message signed by Ed25519:
    /// `AUTH_SIGN_DOMAIN || key_id || canonical_claims_bytes`.
    #[must_use]
    pub fn signing_message_for_bytes(key_id: &[u8; 8], claims_bytes: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(AUTH_SIGN_DOMAIN.len() + 8 + claims_bytes.len());
        msg.extend_from_slice(AUTH_SIGN_DOMAIN);
        msg.extend_from_slice(key_id);
        msg.extend_from_slice(claims_bytes);
        msg
    }
}

/// Ed25519-signed authorisation envelope encoded as `PLA1-...` RFC 4648 Base32
/// + CRC-32 checksum (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignedAuthorisationEnvelope {
    /// Wire version (`1`).
    pub version: u8,
    /// 8-byte signing key ID matching a pinned tenant Ed25519 public key.
    pub key_id: [u8; 8],
    /// Exact canonical encoded [`SignedAuthorisationClaims`] bytes that were signed.
    pub claims_bytes: Vec<u8>,
    /// 64-byte Ed25519 signature over
    /// `SignedAuthorisationClaims::signing_message_for_bytes(&key_id, &claims_bytes)`.
    pub signature: Vec<u8>,
}

impl SignedAuthorisationEnvelope {
    /// Constructs a new envelope from signed canonical claims bytes and a
    /// 64-byte Ed25519 signature.
    #[must_use]
    pub fn new(key_id: [u8; 8], claims_bytes: Vec<u8>, signature: [u8; 64]) -> Self {
        Self {
            version: MODE_L_WIRE_VERSION,
            key_id,
            claims_bytes,
            signature: signature.to_vec(),
        }
    }

    /// Returns the 64-byte Ed25519 signature array, if valid length.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if `signature.len() != 64`.
    pub fn signature_bytes(&self) -> Result<[u8; 64], ElevationCrError> {
        self.signature
            .as_slice()
            .try_into()
            .map_err(|_| ElevationCrError::Malformed("Ed25519 signature must be 64 bytes"))
    }

    /// Decodes the embedded [`SignedAuthorisationClaims`].
    ///
    /// Callers MUST verify the Ed25519 signature against a pinned tenant key
    /// before trusting the decoded claims.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError`] if `claims_bytes` is malformed.
    pub fn decode_claims(&self) -> Result<SignedAuthorisationClaims, ElevationCrError> {
        SignedAuthorisationClaims::decode_canonical(&self.claims_bytes)
    }

    /// Encodes the envelope as a `PLA1-...` RFC 4648 Base32 + CRC-32 checksum blob.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if `claims_bytes` exceeds
    /// `u16::MAX` bytes or the signature is not 64 bytes.
    pub fn to_base32_blob(&self) -> Result<String, ElevationCrError> {
        if self.version != MODE_L_WIRE_VERSION {
            return Err(ElevationCrError::Malformed(
                "unsupported authorisation envelope version",
            ));
        }
        if self.claims_bytes.is_empty() || self.claims_bytes.len() > MODE_L_MAX_BLOB_BYTES {
            return Err(ElevationCrError::Malformed(
                "claims length out of allowed range",
            ));
        }
        let sig = self.signature_bytes()?;
        let mut raw = Vec::with_capacity(1 + 8 + 2 + self.claims_bytes.len() + 64);
        raw.push(self.version);
        raw.extend_from_slice(&self.key_id);
        push_len_u16(&mut raw, &self.claims_bytes)?;
        raw.extend_from_slice(&sig);
        Ok(encode_checksummed_base32(AUTH_BLOB_PREFIX, &raw))
    }

    /// Decodes a `PLA1-...` base32+checksum signed authorisation blob, verifying
    /// the CRC-32 checksum and structural layout.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError`] on invalid prefix, base32, checksum, or
    /// framing.
    pub fn from_base32_blob(text: &str) -> Result<Self, ElevationCrError> {
        let raw = decode_checksummed_base32(AUTH_BLOB_PREFIX, text)?;
        let mut r = Reader::new(&raw);
        let version = r.u8()?;
        if version != MODE_L_WIRE_VERSION {
            return Err(ElevationCrError::Malformed(
                "unsupported authorisation envelope version",
            ));
        }
        let key_id = r.array::<8>()?;
        let claims_len = usize::from(r.u16_be()?);
        if claims_len == 0 || claims_len > MODE_L_MAX_BLOB_BYTES {
            return Err(ElevationCrError::Malformed(
                "claims length out of allowed range",
            ));
        }
        let claims_bytes = r.take(claims_len)?.to_vec();
        let sig = r.array::<64>()?;
        r.finish()?;
        Ok(Self {
            version,
            key_id,
            claims_bytes,
            signature: sig.to_vec(),
        })
    }
}
