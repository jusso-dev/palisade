//! Admin API tokens (#227): format, generation, strict parsing and
//! constant-time verification.
//!
//! Format: `pal_<env>_<id>_<secret>`
//!
//! - `<env>`: 1 to 16 lowercase ASCII letters or digits (for example `prod`,
//!   `staging`, `dev`).
//! - `<id>`: 8 base62 characters generated from the OS CSPRNG.
//! - `<secret>`: 32 random bytes encoded as 43 base62 characters (256 bits of
//!   entropy).
//!
//! The non-secret prefix `pal_<env>_<id>_` may be stored and displayed in
//! logs and the UI (and matches `palisade-server`'s log redaction rule).
//! Only the SHA-256 hash of the full token is stored server-side.

#![forbid(unsafe_code)]

use std::fmt;

use zeroize::Zeroizing;

use crate::events::Sha256Hex;
use crate::pki::crypto;

/// The fixed token prefix.
pub const TOKEN_PREFIX: &str = "pal_";
/// Maximum length of the `<env>` segment.
pub const MAX_ENV_LEN: usize = 16;
/// Fixed length of the `<id>` segment.
pub const ID_LEN: usize = 8;
/// Number of random bytes in a generated token secret.
pub const SECRET_BYTES: usize = 32;
/// Fixed length of a base62-encoded 32-byte secret (`62^43 > 2^256`).
pub const GENERATED_SECRET_LEN: usize = 43;
/// Minimum accepted `<secret>` length when parsing untrusted input (matches
/// log redaction).
pub const MIN_SECRET_LEN: usize = 20;
/// Maximum accepted `<secret>` length when parsing untrusted input.
pub const MAX_SECRET_LEN: usize = 64;
/// Maximum accepted raw token string length.
pub const MAX_TOKEN_LEN: usize = 128;
/// Maximum accepted HTTP `Authorization` header length.
pub const MAX_AUTH_HEADER_LEN: usize = 256;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Why token generation or parsing failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// The environment tag is empty, too long or has disallowed characters.
    InvalidEnv,
    /// The `Authorization` header is missing `Bearer ` or is malformed.
    InvalidHeader,
    /// The raw token string does not match `pal_<env>_<8-char id>_<secret>`.
    InvalidFormat,
    /// The OS secure random source failed.
    Random,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEnv => {
                "token environment must be 1..=16 lowercase ASCII letters or digits"
            }
            Self::InvalidHeader => "malformed Authorization Bearer header",
            Self::InvalidFormat => "malformed admin API token",
            Self::Random => "the secure random source failed",
        })
    }
}

impl std::error::Error for TokenError {}

/// A newly generated admin API token. The full secret is held in a
/// [`Zeroizing`] buffer and never printed by `Debug` or `Display`.
pub struct GeneratedToken {
    /// Non-secret 8-character identifier.
    pub id: String,
    /// Non-secret display prefix (`pal_<env>_<id>_`).
    pub prefix: String,
    /// SHA-256 digest of the full token string, for storage.
    pub hash: Sha256Hex,
    secret: Zeroizing<String>,
}

impl GeneratedToken {
    /// Generates a new token for `env` (for example `"prod"` or `"dev"`).
    ///
    /// # Errors
    ///
    /// [`TokenError::InvalidEnv`] if `env` is invalid, or
    /// [`TokenError::Random`] if the CSPRNG fails.
    pub fn generate(env: &str) -> Result<Self, TokenError> {
        validate_env(env)?;
        let id = random_base62_chars(ID_LEN)?;
        let mut raw_secret = Zeroizing::new([0u8; SECRET_BYTES]);
        crypto::random(&mut *raw_secret).map_err(|_| TokenError::Random)?;
        let secret_b62 = Zeroizing::new(encode_base62_fixed(&raw_secret));

        let prefix = format!("{TOKEN_PREFIX}{env}_{id}_");
        let mut full = Zeroizing::new(String::with_capacity(
            prefix.len().saturating_add(secret_b62.len()),
        ));
        full.push_str(&prefix);
        full.push_str(&secret_b62);
        let hash = Sha256Hex::from_bytes(crypto::sha256(full.as_bytes()));

        Ok(Self {
            id,
            prefix,
            hash,
            secret: full,
        })
    }

    /// Exposes the full token string to show once to the caller. Never log
    /// this value.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.secret
    }

    /// Consumes this value and returns the zeroising full token string.
    #[must_use]
    pub fn into_secret(self) -> Zeroizing<String> {
        self.secret
    }
}

impl fmt::Debug for GeneratedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedToken")
            .field("id", &self.id)
            .field("prefix", &self.prefix)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// A parsed, syntactically valid admin API token borrowed from untrusted
/// input. `Debug` never prints the secret portion.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ParsedToken<'a> {
    raw: &'a str,
    env: &'a str,
    id: &'a str,
    prefix: &'a str,
}

impl<'a> ParsedToken<'a> {
    /// Strictly parses a raw admin API token string.
    ///
    /// # Errors
    ///
    /// [`TokenError::InvalidFormat`] on any length, character or delimiter
    /// violation.
    pub fn parse(raw: &'a str) -> Result<Self, TokenError> {
        if raw.is_empty() || raw.len() > MAX_TOKEN_LEN || !raw.is_ascii() {
            return Err(TokenError::InvalidFormat);
        }
        let after_pal = raw
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(TokenError::InvalidFormat)?;
        let (env, after_env) = after_pal.split_once('_').ok_or(TokenError::InvalidFormat)?;
        validate_env(env).map_err(|_| TokenError::InvalidFormat)?;
        let (id, secret) = after_env.split_once('_').ok_or(TokenError::InvalidFormat)?;
        if id.len() != ID_LEN || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(TokenError::InvalidFormat);
        }
        if secret.len() < MIN_SECRET_LEN
            || secret.len() > MAX_SECRET_LEN
            || !secret.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(TokenError::InvalidFormat);
        }
        let prefix_len = TOKEN_PREFIX
            .len()
            .saturating_add(env.len())
            .saturating_add(1)
            .saturating_add(ID_LEN)
            .saturating_add(1);
        let prefix = raw.get(..prefix_len).ok_or(TokenError::InvalidFormat)?;
        Ok(Self {
            raw,
            env,
            id,
            prefix,
        })
    }

    /// Strictly parses an HTTP `Authorization: Bearer <token>` header value.
    ///
    /// Accepts `Bearer` in any ASCII case followed by one or more ASCII
    /// spaces (`0x20`), rejects control characters, tabs, newlines and
    /// trailing arguments.
    ///
    /// # Errors
    ///
    /// [`TokenError::InvalidHeader`] or [`TokenError::InvalidFormat`].
    pub fn parse_authorization_header(header: &'a str) -> Result<Self, TokenError> {
        if header.len() > MAX_AUTH_HEADER_LEN || !header.is_ascii() {
            return Err(TokenError::InvalidHeader);
        }
        if header.bytes().any(|b| b.is_ascii_control() || b == b'\t') {
            return Err(TokenError::InvalidHeader);
        }
        let trimmed = header.trim_matches(' ');
        let scheme = trimmed.get(..6).ok_or(TokenError::InvalidHeader)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(TokenError::InvalidHeader);
        }
        let rest = trimmed.get(6..).ok_or(TokenError::InvalidHeader)?;
        if !rest.starts_with(' ') {
            return Err(TokenError::InvalidHeader);
        }
        let token = rest.trim_start_matches(' ');
        if token.contains(' ') {
            return Err(TokenError::InvalidHeader);
        }
        Self::parse(token)
    }

    /// The `<env>` segment.
    #[must_use]
    pub const fn env(&self) -> &'a str {
        self.env
    }

    /// The 8-character token ID.
    #[must_use]
    pub const fn id(&self) -> &'a str {
        self.id
    }

    /// The non-secret display prefix (`pal_<env>_<id>_`).
    #[must_use]
    pub const fn prefix(&self) -> &'a str {
        self.prefix
    }

    /// The SHA-256 hash of the full token string.
    #[must_use]
    pub fn sha256_hash(&self) -> Sha256Hex {
        Sha256Hex::from_bytes(crypto::sha256(self.raw.as_bytes()))
    }

    /// Compares this token's SHA-256 digest against `expected` in constant
    /// time.
    #[must_use]
    pub fn verify_hash(&self, expected: &Sha256Hex) -> bool {
        let actual = crypto::sha256(self.raw.as_bytes());
        crypto::constant_time_eq(&actual, expected.as_bytes())
    }
}

impl fmt::Debug for ParsedToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedToken")
            .field("env", &self.env)
            .field("id", &self.id)
            .field("prefix", &self.prefix)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

fn validate_env(env: &str) -> Result<(), TokenError> {
    if env.is_empty()
        || env.len() > MAX_ENV_LEN
        || !env
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(TokenError::InvalidEnv);
    }
    Ok(())
}

/// Draws `len` unbiased base62 characters from the OS CSPRNG via rejection
/// sampling (`248 = 62 * 4`).
fn random_base62_chars(len: usize) -> Result<String, TokenError> {
    const LIMIT: u8 = 248;
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];
    while out.len() < len {
        crypto::random(&mut buf).map_err(|_| TokenError::Random)?;
        for &b in &buf {
            if b < LIMIT {
                let idx = usize::from(b % 62);
                if let Some(&ch) = BASE62.get(idx) {
                    out.push(char::from(ch));
                }
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Encodes a 32-byte big-endian unsigned integer as a fixed-width
/// [`GENERATED_SECRET_LEN`]-character base62 string.
fn encode_base62_fixed(bytes: &[u8; SECRET_BYTES]) -> String {
    let mut num = Zeroizing::new(*bytes);
    let mut digits = Zeroizing::new([b'0'; GENERATED_SECRET_LEN]);
    for pos in (0..GENERATED_SECRET_LEN).rev() {
        let mut rem: u16 = 0;
        for byte in num.iter_mut() {
            let cur = (rem << 8) | u16::from(*byte);
            let q = cur / 62;
            rem = cur % 62;
            *byte = u8::try_from(q).unwrap_or(0);
        }
        if let (Some(slot), Some(&ch)) = (digits.get_mut(pos), BASE62.get(usize::from(rem))) {
            *slot = ch;
        }
    }
    String::from_utf8(digits.to_vec()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_parses_and_verifies() {
        let generated = GeneratedToken::generate("prod").unwrap();
        assert_eq!(generated.id.len(), ID_LEN);
        assert_eq!(generated.prefix, format!("pal_prod_{}_", generated.id));
        assert!(generated.expose_secret().starts_with(&generated.prefix));
        assert_eq!(
            generated.expose_secret().len(),
            generated.prefix.len() + GENERATED_SECRET_LEN
        );

        let parsed = ParsedToken::parse(generated.expose_secret()).unwrap();
        assert_eq!(parsed.env(), "prod");
        assert_eq!(parsed.id(), generated.id);
        assert_eq!(parsed.prefix(), generated.prefix);
        assert_eq!(parsed.sha256_hash(), generated.hash);
        assert!(parsed.verify_hash(&generated.hash));

        let header = format!("Bearer {}", generated.expose_secret());
        let from_header = ParsedToken::parse_authorization_header(&header).unwrap();
        assert_eq!(from_header.id(), generated.id);
        assert!(from_header.verify_hash(&generated.hash));

        // Case-insensitive Bearer scheme is accepted.
        let lower_header = format!("bearer {}", generated.expose_secret());
        assert!(ParsedToken::parse_authorization_header(&lower_header).is_ok());
    }

    #[test]
    fn debug_never_exposes_secret() {
        let generated = GeneratedToken::generate("dev").unwrap();
        let secret_part = generated
            .expose_secret()
            .strip_prefix(&generated.prefix)
            .unwrap();
        let dbg_gen = format!("{generated:?}");
        assert!(!dbg_gen.contains(secret_part), "{dbg_gen}");
        assert!(dbg_gen.contains(&generated.prefix));

        let parsed = ParsedToken::parse(generated.expose_secret()).unwrap();
        let dbg_parsed = format!("{parsed:?}");
        assert!(!dbg_parsed.contains(secret_part), "{dbg_parsed}");
        assert!(dbg_parsed.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_invalid_env_and_malformed_headers() {
        for bad_env in ["", "PROD", "prod-1", "a_b", "12345678901234567"] {
            assert_eq!(
                GeneratedToken::generate(bad_env).unwrap_err(),
                TokenError::InvalidEnv
            );
        }

        let generated = GeneratedToken::generate("prod").unwrap();
        let tok = generated.expose_secret();
        for bad_header in [
            "",
            tok,
            &format!("Basic {tok}"),
            &format!("Bearer\t{tok}"),
            &format!("Bearer {tok}\r\nX-Injected: 1"),
            &format!("Bearer {tok} extra"),
            "Bearer pal_prod_short_12345678901234567890",
            "Bearer pal_prod_12345678_tooshort",
            "Bearer pal_prod_12345678_12345678901234567890_extra",
        ] {
            assert!(
                ParsedToken::parse_authorization_header(bad_header).is_err(),
                "accepted bad header: {bad_header:?}"
            );
        }
    }

    #[test]
    fn base62_encoding_handles_extremes() {
        let zeros = encode_base62_fixed(&[0u8; SECRET_BYTES]);
        assert_eq!(zeros.len(), GENERATED_SECRET_LEN);
        assert!(zeros.bytes().all(|b| b == b'0'));

        let max = encode_base62_fixed(&[0xffu8; SECRET_BYTES]);
        assert_eq!(max.len(), GENERATED_SECRET_LEN);
        assert!(max.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(zeros, max);
    }

    #[test]
    fn wrong_hash_does_not_verify() {
        let a = GeneratedToken::generate("prod").unwrap();
        let b = GeneratedToken::generate("prod").unwrap();
        let parsed_a = ParsedToken::parse(a.expose_secret()).unwrap();
        assert!(!parsed_a.verify_hash(&b.hash));
    }
}
