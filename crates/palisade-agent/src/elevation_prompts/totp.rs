//! Offline RFC 6238 TOTP verification for disconnected elevation prompts (#156).
//!
//! Supports HMAC-SHA-1, HMAC-SHA-256, and HMAC-SHA-512 over 6–8 digit codes,
//! configurable time step (default 30 s), and `±skew_steps` (default `±1`)
//! clock-drift tolerance, verified against the official RFC 6238 Appendix B
//! test vectors.
//!
//! Secrets are wrapped in [`Zeroizing`] and redacted from `Debug` output.

use std::fmt;

use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm, MultiHasher};
use palisade_policy::elevation_prompts::TotpAlgorithm;
use sha2::{Digest as _, Sha256, Sha512};
use zeroize::Zeroizing;

use super::constant_time_eq;

/// Minimum allowed TOTP digit length.
pub const MIN_TOTP_DIGITS: u8 = 6;
/// Maximum allowed TOTP digit length.
pub const MAX_TOTP_DIGITS: u8 = 8;
/// Default RFC 6238 time-step period in seconds.
pub const DEFAULT_TOTP_PERIOD_SECS: u32 = 30;
/// Default accepted clock skew in time steps (`±1` step).
pub const DEFAULT_TOTP_SKEW_STEPS: u8 = 1;
/// Maximum permitted clock-skew window in steps.
pub const MAX_TOTP_SKEW_STEPS: u8 = 5;

/// Errors raised during TOTP secret decoding, generation, or verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpError {
    /// Secret material is empty.
    EmptySecret,
    /// Base32 input contains invalid characters or malformed padding.
    InvalidBase32,
    /// Configured digit count is outside `6..=8`.
    InvalidDigits(u8),
    /// Configured period is zero.
    ZeroPeriod,
    /// Configured clock-skew step window exceeds [`MAX_TOTP_SKEW_STEPS`].
    ExcessiveSkew(u8),
    /// User-supplied candidate code is not a valid decimal code of the expected
    /// digit length.
    MalformedCode,
    /// Candidate code matched a time step at or before the last accepted step
    /// (replay protection).
    ReplayedCode,
    /// Candidate code did not match any step in the active window.
    Mismatch,
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySecret => f.write_str("TOTP secret must not be empty"),
            Self::InvalidBase32 => f.write_str("invalid RFC 4648 Base32 TOTP secret"),
            Self::InvalidDigits(d) => {
                write!(
                    f,
                    "TOTP digits {d} must be within {MIN_TOTP_DIGITS}..={MAX_TOTP_DIGITS}"
                )
            }
            Self::ZeroPeriod => f.write_str("TOTP period_seconds must be > 0"),
            Self::ExcessiveSkew(s) => {
                write!(
                    f,
                    "TOTP skew_steps {s} exceeds maximum {MAX_TOTP_SKEW_STEPS}"
                )
            }
            Self::MalformedCode => f.write_str("malformed TOTP code"),
            Self::ReplayedCode => f.write_str("TOTP code already consumed for this time step"),
            Self::Mismatch => f.write_str("TOTP code did not verify"),
        }
    }
}

impl std::error::Error for TotpError {}

/// Enrolled per-user TOTP shared secret (wiped on drop, redacted in `Debug`).
#[derive(Clone)]
pub struct TotpSecret(Zeroizing<Vec<u8>>);

impl TotpSecret {
    /// Constructs a secret from raw key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::EmptySecret`] if `bytes` is empty.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TotpError> {
        if bytes.is_empty() {
            return Err(TotpError::EmptySecret);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    /// Decodes an RFC 4648 Base32 secret (ignoring ASCII whitespace, hyphens,
    /// and optional `=` padding; case-insensitive).
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidBase32`] or [`TotpError::EmptySecret`].
    pub fn from_base32(encoded: &str) -> Result<Self, TotpError> {
        let mut buffer: u32 = 0;
        let mut bits: u8 = 0;
        let mut out = Zeroizing::new(Vec::new());
        let mut saw_pad = false;

        for byte in encoded.bytes() {
            if byte.is_ascii_whitespace() || byte == b'-' {
                continue;
            }
            if byte == b'=' {
                saw_pad = true;
                continue;
            }
            if saw_pad {
                return Err(TotpError::InvalidBase32);
            }
            let val = match byte.to_ascii_uppercase() {
                b'A'..=b'Z' => byte.to_ascii_uppercase() - b'A',
                b'2'..=b'7' => byte - b'2' + 26,
                _ => return Err(TotpError::InvalidBase32),
            };
            buffer = (buffer << 5) | u32::from(val);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                let next = u8::try_from((buffer >> bits) & 0xff).unwrap_or(0);
                out.push(next);
            }
        }

        if out.is_empty() {
            return Err(TotpError::EmptySecret);
        }
        Ok(Self(out))
    }

    /// Exposes the raw secret bytes for HMAC computation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret(..)")
    }
}

/// Parameters governing RFC 6238 TOTP code generation and verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpConfig {
    /// HMAC digest algorithm (`Sha1`, `Sha256`, or `Sha512`).
    pub algorithm: TotpAlgorithm,
    /// Decimal digit count (`6..=8`, default 6).
    pub digits: u8,
    /// Time step in seconds (default 30).
    pub period_seconds: u32,
    /// Accepted clock-drift window (`±skew_steps`, default 1).
    pub skew_steps: u8,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            algorithm: TotpAlgorithm::Sha1,
            digits: MIN_TOTP_DIGITS,
            period_seconds: DEFAULT_TOTP_PERIOD_SECS,
            skew_steps: DEFAULT_TOTP_SKEW_STEPS,
        }
    }
}

impl TotpConfig {
    /// Validates the TOTP configuration parameters.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError`] if digits, period, or skew are out of range.
    pub const fn validate(self) -> Result<(), TotpError> {
        if self.digits < MIN_TOTP_DIGITS || self.digits > MAX_TOTP_DIGITS {
            return Err(TotpError::InvalidDigits(self.digits));
        }
        if self.period_seconds == 0 {
            return Err(TotpError::ZeroPeriod);
        }
        if self.skew_steps > MAX_TOTP_SKEW_STEPS {
            return Err(TotpError::ExcessiveSkew(self.skew_steps));
        }
        Ok(())
    }
}

/// Successful TOTP verification outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpVerification {
    /// Matched RFC 6238 time-step counter (`floor(unix_secs / period)`).
    pub matched_step: u64,
    /// Offset from the nominal current step (`-skew..=+skew`).
    pub skew: i32,
}

/// Generates the zero-padded RFC 6238 TOTP code at `unix_secs`.
///
/// # Errors
///
/// Returns [`TotpError`] if `config` is invalid.
pub fn generate_code(
    secret: &TotpSecret,
    config: TotpConfig,
    unix_secs: u64,
) -> Result<String, TotpError> {
    config.validate()?;
    let step = unix_secs / u64::from(config.period_seconds);
    let value = hotp_value(secret.as_bytes(), config.algorithm, step, config.digits);
    let width = usize::from(config.digits);
    Ok(format!("{value:0width$}"))
}

/// Verifies a user-supplied TOTP code at `unix_secs` across `±config.skew_steps`
/// in constant time without short-circuiting.
///
/// If `last_accepted_step` is provided, any match with
/// `matched_step <= last_accepted_step` is rejected with
/// [`TotpError::ReplayedCode`] so a single code cannot be replayed within its
/// validity window.
///
/// # Errors
///
/// Returns [`TotpError`] if `config` is invalid, `candidate` is malformed, the
/// matched step was already consumed, or no step in the window matches.
pub fn verify_code(
    secret: &TotpSecret,
    config: TotpConfig,
    candidate: &str,
    unix_secs: u64,
    last_accepted_step: Option<u64>,
) -> Result<TotpVerification, TotpError> {
    config.validate()?;
    let candidate_value = parse_totp_digits(candidate, config.digits)?;
    let candidate_bytes = candidate_value.to_be_bytes();

    let current_step = unix_secs / u64::from(config.period_seconds);
    let skew = i32::from(config.skew_steps);

    let mut matched: Option<TotpVerification> = None;
    for offset in -skew..=skew {
        let Some(step) = current_step.checked_add_signed(i64::from(offset)) else {
            continue;
        };
        let expected = hotp_value(secret.as_bytes(), config.algorithm, step, config.digits);
        let eq = constant_time_eq(&candidate_bytes, &expected.to_be_bytes());
        if eq && matched.is_none() {
            matched = Some(TotpVerification {
                matched_step: step,
                skew: offset,
            });
        }
    }

    match matched {
        Some(ver) => {
            if last_accepted_step.is_some_and(|prev| ver.matched_step <= prev) {
                Err(TotpError::ReplayedCode)
            } else {
                Ok(ver)
            }
        }
        None => Err(TotpError::Mismatch),
    }
}

fn parse_totp_digits(input: &str, expected_digits: u8) -> Result<u32, TotpError> {
    let want = usize::from(expected_digits);
    if input.len() > 32 {
        return Err(TotpError::MalformedCode);
    }
    let mut digits = 0usize;
    let mut value = 0u32;
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() || byte == b'-' {
            continue;
        }
        if !byte.is_ascii_digit() || digits == want {
            return Err(TotpError::MalformedCode);
        }
        digits += 1;
        value = value * 10 + u32::from(byte - b'0');
    }
    if digits == want {
        Ok(value)
    } else {
        Err(TotpError::MalformedCode)
    }
}

fn hotp_value(secret: &[u8], algorithm: TotpAlgorithm, counter: u64, digits: u8) -> u32 {
    let mac = hmac_digest(algorithm, secret, &counter.to_be_bytes());
    let offset = usize::from(mac.last().copied().unwrap_or(0) & 0x0f);
    let mut slice = [0u8; 4];
    if let Some(window) = mac.get(offset..offset + 4) {
        slice.copy_from_slice(window);
    }
    let truncated = u32::from_be_bytes(slice) & 0x7FFF_FFFF;
    let modulus = 10u32.pow(u32::from(digits));
    truncated % modulus
}

/// Computes RFC 2104 HMAC using the workspace's existing hash crates (`sha1` via
/// `palisade_fileid::hash::MultiHasher`, and `sha2::{Sha256, Sha512}`).
fn hmac_digest(algorithm: TotpAlgorithm, key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    let block_size = match algorithm {
        TotpAlgorithm::Sha1 | TotpAlgorithm::Sha256 => 64usize,
        TotpAlgorithm::Sha512 => 128usize,
    };

    let mut key_block = Zeroizing::new(vec![0u8; block_size]);
    if key.len() > block_size {
        let hashed = hash_once(algorithm, key);
        let copy_len = hashed.len().min(block_size);
        key_block[..copy_len].copy_from_slice(&hashed[..copy_len]);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new(vec![0x36u8; block_size]);
    let mut opad = Zeroizing::new(vec![0x5cu8; block_size]);
    for i in 0..block_size {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let inner = hash_two(algorithm, &ipad, message);
    hash_two(algorithm, &opad, &inner)
}

fn hash_once(algorithm: TotpAlgorithm, data: &[u8]) -> Zeroizing<Vec<u8>> {
    hash_two(algorithm, data, &[])
}

fn hash_two(algorithm: TotpAlgorithm, part1: &[u8], part2: &[u8]) -> Zeroizing<Vec<u8>> {
    match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut hasher = MultiHasher::new(AlgorithmSet::SHA1);
            hasher.update(part1);
            hasher.update(part2);
            let flat = hasher.finalize();
            let bytes = flat
                .get(HashAlgorithm::Sha1)
                .map_or_else(Vec::new, |d| d.as_bytes().to_vec());
            Zeroizing::new(bytes)
        }
        TotpAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(part1);
            hasher.update(part2);
            Zeroizing::new(hasher.finalize().to_vec())
        }
        TotpAlgorithm::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(part1);
            hasher.update(part2);
            Zeroizing::new(hasher.finalize().to_vec())
        }
    }
}
