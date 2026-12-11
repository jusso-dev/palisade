//! Credential token format, offline checksum validation, peppered hashing
//! and redaction (#187).
//!
//! A token is `pal_<kind>_<body>_<crc>`:
//!
//! - `kind` is `pat` (personal access token), `svc` (API client secret) or
//!   `ent` (API client secret owned by the root tenant, so a leaked one is
//!   recognisable as instance-wide);
//! - `body` is 32 random bytes in base62, left-padded to 43 characters;
//! - `crc` is the IEEE CRC-32 of `pal_<kind>_<body>` in base62, left-padded
//!   to 6 characters.
//!
//! The checksum lets secret scanners reject random strings of the same
//! shape offline. It is not a security control: the 256-bit body is.
//!
//! Only a keyed SHA-256 (HMAC-SHA256 under a server pepper) of the token is
//! stored. Tokens are high-entropy, so a slow password hash adds nothing.

#![forbid(unsafe_code)]

use std::fmt;

use ring::hmac;

use crate::mgmt::auth::{ct_eq, random_bytes};
use crate::secret::Secret;

/// Published secret-scanning regex for Palisade credential tokens. Use it in
/// secret-scanning partner programmes and gitleaks configurations.
pub const TOKEN_REGEX: &str = r"\bpal_(?:pat|svc|ent)_[0-9A-Za-z]{43}_[0-9A-Za-z]{6}\b";

/// Base62 alphabet (`0-9A-Za-z`).
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Width of the base62 random body (32 bytes need 43 digits).
pub const BODY_LEN: usize = 43;
/// Width of the base62 CRC-32 (32 bits need 6 digits).
pub const CRC_LEN: usize = 6;
/// Number of trailing characters kept by [`redact`].
const REDACT_TAIL: usize = 4;

/// The kind of credential a token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TokenKind {
    /// Personal access token, acting as its user.
    Pat,
    /// API client (service account) secret.
    Svc,
    /// API client secret owned by the root tenant.
    Ent,
}

impl TokenKind {
    /// The `kind` segment.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pat => "pat",
            Self::Svc => "svc",
            Self::Ent => "ent",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "pat" => Some(Self::Pat),
            "svc" => Some(Self::Svc),
            "ent" => Some(Self::Ent),
            _ => None,
        }
    }
}

impl fmt::Display for TokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a string is not a well-formed token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFormatError {
    /// Wrong prefix, kind, segment count, length or alphabet.
    Malformed,
    /// Well-formed, but the checksum does not match.
    BadChecksum,
}

impl fmt::Display for TokenFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed token"),
            Self::BadChecksum => f.write_str("token checksum mismatch"),
        }
    }
}

/// Encodes `bytes` (big-endian) as base62, left-padded with `0` to `width`.
fn base62_fixed(bytes: &[u8], width: usize) -> String {
    let mut num: Vec<u8> = bytes.to_vec();
    let mut digits = Vec::with_capacity(width);
    while num.iter().any(|&b| b != 0) {
        let mut rem: u32 = 0;
        for byte in &mut num {
            let acc = (rem << 8) | u32::from(*byte);
            // `acc / 62` is at most (61 * 256 + 255) / 62 < 256.
            *byte = u8::try_from(acc / 62).unwrap_or(u8::MAX);
            rem = acc % 62;
        }
        digits.push(BASE62[usize::try_from(rem).unwrap_or(0)]);
    }
    while digits.len() < width {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

fn crc_segment(prefix_and_body: &str) -> String {
    let crc = palisade_core::crc32::checksum(prefix_and_body.as_bytes());
    base62_fixed(&crc.to_be_bytes(), CRC_LEN)
}

fn is_base62(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Generates a fresh token of `kind`. The result is only reachable through
/// [`Secret::expose`].
///
/// # Errors
///
/// When the operating system CSPRNG fails.
pub fn generate(kind: TokenKind) -> Result<Secret<String>, &'static str> {
    let random = random_bytes::<32>()?;
    let body = base62_fixed(&random, BODY_LEN);
    let head = format!("pal_{}_{body}", kind.as_str());
    let crc = crc_segment(&head);
    Ok(Secret::new(format!("{head}_{crc}")))
}

/// Validates the token structure and checksum offline (no server state)
/// and returns its kind.
///
/// # Errors
///
/// [`TokenFormatError`] when the string is not a Palisade credential token.
pub fn validate_offline(token: &str) -> Result<TokenKind, TokenFormatError> {
    let rest = token
        .strip_prefix("pal_")
        .ok_or(TokenFormatError::Malformed)?;
    let mut parts = rest.split('_');
    let (Some(kind), Some(body), Some(crc), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenFormatError::Malformed);
    };
    let kind = TokenKind::parse(kind).ok_or(TokenFormatError::Malformed)?;
    if body.len() != BODY_LEN || crc.len() != CRC_LEN || !is_base62(body) || !is_base62(crc) {
        return Err(TokenFormatError::Malformed);
    }
    let expected = crc_segment(&format!("pal_{}_{body}", kind.as_str()));
    if ct_eq(expected.as_bytes(), crc.as_bytes()) {
        Ok(kind)
    } else {
        Err(TokenFormatError::BadChecksum)
    }
}

/// A loggable form of a token: the `pal_<kind>_` prefix and the last four
/// characters only. Never log anything else of a token.
#[must_use]
pub fn redact(token: &str) -> String {
    let prefix = validate_offline(token)
        .map(|k| format!("pal_{}_", k.as_str()))
        .unwrap_or_else(|_| "pal_?_".to_owned());
    let tail: String = token
        .chars()
        .rev()
        .take(REDACT_TAIL)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}...{tail}")
}

/// Peppered token hasher (HMAC-SHA256 keyed by a server pepper).
pub struct TokenHasher {
    key: hmac::Key,
}

impl fmt::Debug for TokenHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenHasher(..)")
    }
}

impl TokenHasher {
    /// A hasher keyed by `pepper`.
    #[must_use]
    pub fn new(pepper: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, pepper),
        }
    }

    /// A hasher with a fresh random pepper.
    ///
    /// # Errors
    ///
    /// When the operating system CSPRNG fails.
    pub fn random() -> Result<Self, &'static str> {
        Ok(Self::new(&random_bytes::<32>()?))
    }

    /// The keyed digest of `token`.
    #[must_use]
    pub fn hash(&self, token: &str) -> [u8; 32] {
        let tag = hmac::sign(&self.key, token.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Whether `token` hashes to `stored`, compared in constant time.
    #[must_use]
    pub fn verify(&self, token: &str, stored: &[u8; 32]) -> bool {
        ct_eq(&self.hash(token), stored)
    }
}
