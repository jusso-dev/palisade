//! Admin API tokens (#227): format, generation, strict parsing and constant-time verification.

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
/// Minimum accepted `<secret>` length when parsing untrusted input.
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

crate::impl_display_error!(TokenError {
    Self::InvalidEnv => "token environment must be 1..=16 lowercase ASCII letters or digits",
    Self::InvalidHeader => "malformed Authorization Bearer header",
    Self::InvalidFormat => "malformed admin API token",
    Self::Random => "the secure random source failed",
});

/// A newly generated admin API token.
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
    pub fn generate(env: &str) -> Result<Self, TokenError> {
        validate_env(env)?;
        let id = random_base62_chars(ID_LEN)?;
        let mut raw_secret = Zeroizing::new([0u8; SECRET_BYTES]);
        crypto::random(&mut *raw_secret).map_err(|_| TokenError::Random)?;
        let secret_b62 = Zeroizing::new(encode_base62_fixed(&raw_secret));
        let prefix = format!("{TOKEN_PREFIX}{env}_{id}_");
        let mut full = Zeroizing::new(String::with_capacity(prefix.len() + secret_b62.len()));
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

    /// Exposes the full token string to show once to the caller.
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

/// A parsed, syntactically valid admin API token borrowed from untrusted input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ParsedToken<'a> {
    raw: &'a str,
    env: &'a str,
    id: &'a str,
    prefix: &'a str,
}

impl<'a> ParsedToken<'a> {
    /// Strictly parses a raw admin API token string.
    pub fn parse(raw: &'a str) -> Result<Self, TokenError> {
        if raw.is_empty() || raw.len() > MAX_TOKEN_LEN || !raw.is_ascii() {
            return Err(TokenError::InvalidFormat);
        }
        let (env, after_env) = raw
            .strip_prefix(TOKEN_PREFIX)
            .and_then(|s| s.split_once('_'))
            .ok_or(TokenError::InvalidFormat)?;
        validate_env(env).map_err(|_| TokenError::InvalidFormat)?;
        let (id, secret) = after_env.split_once('_').ok_or(TokenError::InvalidFormat)?;
        if id.len() != ID_LEN
            || !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&secret.len())
            || !id.bytes().all(|b| b.is_ascii_alphanumeric())
            || !secret.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(TokenError::InvalidFormat);
        }
        let prefix = raw
            .get(..TOKEN_PREFIX.len() + env.len() + 1 + ID_LEN + 1)
            .ok_or(TokenError::InvalidFormat)?;
        Ok(Self {
            raw,
            env,
            id,
            prefix,
        })
    }

    /// Strictly parses an HTTP `Authorization: Bearer <token>` header value.
    pub fn parse_authorization_header(header: &'a str) -> Result<Self, TokenError> {
        if header.len() > MAX_AUTH_HEADER_LEN
            || !header.is_ascii()
            || header.bytes().any(|b| b.is_ascii_control() || b == b'\t')
        {
            return Err(TokenError::InvalidHeader);
        }
        let trimmed = header.trim_matches(' ');
        if !trimmed
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case("bearer"))
        {
            return Err(TokenError::InvalidHeader);
        }
        let rest = trimmed
            .get(6..)
            .filter(|r| r.starts_with(' '))
            .ok_or(TokenError::InvalidHeader)?;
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
    /// Compares this token's SHA-256 digest against `expected` in constant time.
    #[must_use]
    pub fn verify_hash(&self, expected: &Sha256Hex) -> bool {
        crypto::constant_time_eq(&crypto::sha256(self.raw.as_bytes()), expected.as_bytes())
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

fn random_base62_chars(len: usize) -> Result<String, TokenError> {
    let (mut out, mut buf) = (String::with_capacity(len), [0u8; 32]);
    while out.len() < len {
        crypto::random(&mut buf).map_err(|_| TokenError::Random)?;
        for &b in &buf {
            if b < 248
                && let Some(&ch) = BASE62.get(usize::from(b % 62))
            {
                out.push(char::from(ch));
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn encode_base62_fixed(bytes: &[u8; SECRET_BYTES]) -> String {
    let mut num = Zeroizing::new(*bytes);
    let mut digits = Zeroizing::new([b'0'; GENERATED_SECRET_LEN]);
    for pos in (0..GENERATED_SECRET_LEN).rev() {
        let mut rem = 0u16;
        for byte in num.iter_mut() {
            let cur = (rem << 8) | u16::from(*byte);
            *byte = u8::try_from(cur / 62).unwrap_or(0);
            rem = cur % 62;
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
    fn token_generate_parse_verify_redact_and_reject() {
        let g = GeneratedToken::generate("prod").unwrap();
        assert_eq!(
            (g.id.len(), g.prefix.as_str(), g.expose_secret().len()),
            (
                ID_LEN,
                format!("pal_prod_{}_", g.id).as_str(),
                g.prefix.len() + GENERATED_SECRET_LEN
            )
        );
        assert!(g.expose_secret().starts_with(&g.prefix));

        let p = ParsedToken::parse(g.expose_secret()).unwrap();
        assert_eq!(
            (p.env(), p.id(), p.prefix(), p.sha256_hash()),
            ("prod", g.id.as_str(), g.prefix.as_str(), g.hash)
        );
        assert!(p.verify_hash(&g.hash));
        assert!(!p.verify_hash(&GeneratedToken::generate("prod").unwrap().hash));

        let hdr = format!("Bearer {}", g.expose_secret());
        let from_hdr = ParsedToken::parse_authorization_header(&hdr).unwrap();
        assert_eq!(from_hdr.id(), g.id);
        assert!(from_hdr.verify_hash(&g.hash));
        assert!(
            ParsedToken::parse_authorization_header(&format!("bearer {}", g.expose_secret()))
                .is_ok()
        );

        let secret = g.expose_secret().strip_prefix(&g.prefix).unwrap();
        let (dg, dp) = (format!("{g:?}"), format!("{p:?}"));
        assert!(
            !dg.contains(secret)
                && dg.contains(&g.prefix)
                && !dp.contains(secret)
                && dp.contains("[REDACTED]")
        );

        for bad_env in ["", "PROD", "prod-1", "a_b", "12345678901234567"] {
            assert_eq!(
                GeneratedToken::generate(bad_env).unwrap_err(),
                TokenError::InvalidEnv
            );
        }
        let tok = g.expose_secret();
        for bad in [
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
                ParsedToken::parse_authorization_header(bad).is_err(),
                "{bad:?}"
            );
        }

        let (zeros, max) = (
            encode_base62_fixed(&[0u8; SECRET_BYTES]),
            encode_base62_fixed(&[0xffu8; SECRET_BYTES]),
        );
        assert!(zeros.len() == GENERATED_SECRET_LEN && zeros.bytes().all(|b| b == b'0'));
        assert!(
            max.len() == GENERATED_SECRET_LEN
                && max.bytes().all(|b| b.is_ascii_alphanumeric())
                && zeros != max
        );
    }
}
