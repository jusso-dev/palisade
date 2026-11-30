//! Hashed break-glass secrets for per-group stop codes (#222 mechanism B) and
//! local CLI passwords (#222 mechanism D).
//!
//! Plaintext secrets are never stored in policies or sent in clear to agents.
//! Instead, only a salted, self-describing password hash is stored:
//!
//! ```text
//! $pal-pbkdf2-sha256$i=<iterations>$<base64url-nopad-16B-salt>$<base64url-nopad-32B-hash>
//! ```
//!
//! PBKDF2-HMAC-SHA-256 with [`DEFAULT_ITERATIONS`] (600,000, matching OWASP
//! guidance) is used through `crate::pki::crypto` (ADR 0008 / ADR 0017) so no
//! unreviewed cryptography crate is introduced. Because the format carries an
//! explicit algorithm prefix, an Argon2id variant can be added seamlessly once
//! `argon2` clears dependency review (#227).

#![forbid(unsafe_code)]

use std::fmt;
use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use super::crypto;

/// Algorithm tag for the PBKDF2-HMAC-SHA-256 encoding.
pub const SCHEME_PBKDF2_SHA256: &str = "pal-pbkdf2-sha256";

/// Default PBKDF2-HMAC-SHA-256 iteration count (OWASP 2023+ recommendation).
pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// Minimum PBKDF2-HMAC-SHA-256 iteration count accepted for newly created or
/// parsed hashes in production.
pub const MIN_ITERATIONS: u32 = 100_000;

/// Maximum iteration count accepted when parsing untrusted hash strings, to
/// cap CPU work on verification.
pub const MAX_ITERATIONS: u32 = 2_000_000;

/// Minimum plaintext secret length in bytes (#222).
pub const MIN_SECRET_LEN: usize = 8;

/// Maximum plaintext secret length in bytes (#222).
pub const MAX_SECRET_LEN: usize = 64;

/// Salt length in bytes (128 bits).
pub const SALT_LEN: usize = 16;

/// Derived digest length in bytes (256 bits).
pub const HASH_LEN: usize = 32;

/// Maximum encoded hash string length accepted by [`SecretCodeHash::parse`].
pub const MAX_ENCODED_LEN: usize = 256;

/// Placeholder string returned by APIs when a stop code is redacted.
pub const REDACTED_CODE: &str = "***redacted***";

/// Why hashing or parsing a break-glass secret failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretCodeError {
    /// Plaintext secret is shorter than [`MIN_SECRET_LEN`], longer than
    /// [`MAX_SECRET_LEN`], or contains non-printable-ASCII characters.
    InvalidSecret,
    /// Iteration count is outside the permitted range.
    InvalidIterations,
    /// The encoded hash string is malformed or uses an unsupported scheme.
    MalformedHash,
    /// The OS CSPRNG failed while generating a salt.
    RandomFailed,
}

impl fmt::Display for SecretCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSecret => {
                "secret must be 8 to 64 printable ASCII characters without control characters"
            }
            Self::InvalidIterations => "iteration count is outside the permitted range",
            Self::MalformedHash => "malformed break-glass secret hash",
            Self::RandomFailed => "secure random generation failed",
        })
    }
}

impl std::error::Error for SecretCodeError {}

/// Validates a plaintext break-glass secret (8..=64 printable ASCII bytes).
///
/// # Errors
///
/// [`SecretCodeError::InvalidSecret`] if length or characters fail validation.
pub fn validate_secret(plaintext: &str) -> Result<(), SecretCodeError> {
    let bytes = plaintext.as_bytes();
    if bytes.len() < MIN_SECRET_LEN || bytes.len() > MAX_SECRET_LEN {
        return Err(SecretCodeError::InvalidSecret);
    }
    if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return Err(SecretCodeError::InvalidSecret);
    }
    Ok(())
}

/// A salted, self-describing hash of a break-glass stop code or CLI password.
///
/// `Debug` redacts the salt and digest so hash material is not dumped in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretCodeHash {
    iterations: u32,
    salt: [u8; SALT_LEN],
    digest: [u8; HASH_LEN],
}

impl SecretCodeHash {
    /// Hashes `plaintext` with a fresh 128-bit random salt and
    /// [`DEFAULT_ITERATIONS`] rounds of PBKDF2-HMAC-SHA-256.
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::InvalidSecret`] or [`SecretCodeError::RandomFailed`].
    pub fn hash(plaintext: &str) -> Result<Self, SecretCodeError> {
        Self::hash_with_iterations(plaintext, DEFAULT_ITERATIONS)
    }

    /// Hashes `plaintext` with a fresh random salt and explicit `iterations`
    /// in `MIN_ITERATIONS..=MAX_ITERATIONS`.
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::InvalidSecret`],
    /// [`SecretCodeError::InvalidIterations`], or
    /// [`SecretCodeError::RandomFailed`].
    pub fn hash_with_iterations(plaintext: &str, iterations: u32) -> Result<Self, SecretCodeError> {
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return Err(SecretCodeError::InvalidIterations);
        }
        Self::hash_unchecked_iterations(plaintext, iterations)
    }

    fn hash_unchecked_iterations(
        plaintext: &str,
        iterations: u32,
    ) -> Result<Self, SecretCodeError> {
        validate_secret(plaintext)?;
        let iter = NonZeroU32::new(iterations).ok_or(SecretCodeError::InvalidIterations)?;
        let mut salt = [0u8; SALT_LEN];
        crypto::random(&mut salt).map_err(|_| SecretCodeError::RandomFailed)?;
        let mut digest = Zeroizing::new([0u8; HASH_LEN]);
        crypto::pbkdf2_hmac_sha256(plaintext.as_bytes(), &salt, iter, &mut digest);
        Ok(Self {
            iterations,
            salt,
            digest: *digest,
        })
    }

    /// Parses a self-describing `$pal-pbkdf2-sha256$i=...$<salt>$<hash>` string.
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::MalformedHash`] if syntax, scheme, salt length,
    /// digest length, or iteration bounds are invalid.
    pub fn parse(encoded: &str) -> Result<Self, SecretCodeError> {
        if encoded.len() > MAX_ENCODED_LEN || !encoded.starts_with('$') {
            return Err(SecretCodeError::MalformedHash);
        }
        let mut parts = encoded.split('$');
        // Leading empty segment before the initial '$'.
        if parts.next() != Some("") {
            return Err(SecretCodeError::MalformedHash);
        }
        if parts.next() != Some(SCHEME_PBKDF2_SHA256) {
            return Err(SecretCodeError::MalformedHash);
        }
        let params = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let iter_str = params
            .strip_prefix("i=")
            .ok_or(SecretCodeError::MalformedHash)?;
        // Reject leading zeros or non-digits for canonical encoding.
        if iter_str.is_empty()
            || iter_str.starts_with('0')
            || !iter_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SecretCodeError::MalformedHash);
        }
        let iterations: u32 = iter_str
            .parse()
            .map_err(|_| SecretCodeError::MalformedHash)?;
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return Err(SecretCodeError::MalformedHash);
        }
        let salt_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let digest_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        if parts.next().is_some() {
            return Err(SecretCodeError::MalformedHash);
        }
        let salt_vec = URL_SAFE_NO_PAD
            .decode(salt_b64)
            .map_err(|_| SecretCodeError::MalformedHash)?;
        let digest_vec = URL_SAFE_NO_PAD
            .decode(digest_b64)
            .map_err(|_| SecretCodeError::MalformedHash)?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| SecretCodeError::MalformedHash)?;
        let digest: [u8; HASH_LEN] = digest_vec
            .try_into()
            .map_err(|_| SecretCodeError::MalformedHash)?;
        // Reject non-canonical base64 trailing bits.
        if URL_SAFE_NO_PAD.encode(salt) != salt_b64 || URL_SAFE_NO_PAD.encode(digest) != digest_b64
        {
            return Err(SecretCodeError::MalformedHash);
        }
        Ok(Self {
            iterations,
            salt,
            digest,
        })
    }

    /// Serialises to the canonical `$pal-pbkdf2-sha256$i=...$<salt>$<hash>`
    /// string for policy or database persistence.
    #[must_use]
    pub fn to_encoded(&self) -> String {
        format!(
            "${SCHEME_PBKDF2_SHA256}$i={}${}${}",
            self.iterations,
            URL_SAFE_NO_PAD.encode(self.salt),
            URL_SAFE_NO_PAD.encode(self.digest),
        )
    }

    /// The PBKDF2 iteration count stored in this hash.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Verifies `candidate` against this hash in constant time.
    ///
    /// Invalid candidates (wrong length or disallowed characters) return
    /// `false` without panicking.
    #[must_use]
    pub fn verify(&self, candidate: &str) -> bool {
        if validate_secret(candidate).is_err() {
            return false;
        }
        let Some(iter) = NonZeroU32::new(self.iterations) else {
            return false;
        };
        let mut derived = Zeroizing::new([0u8; HASH_LEN]);
        crypto::pbkdf2_hmac_sha256(candidate.as_bytes(), &self.salt, iter, &mut derived);
        crypto::constant_time_eq(&derived[..], &self.digest[..])
    }
}

impl fmt::Debug for SecretCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCodeHash")
            .field("scheme", &SCHEME_PBKDF2_SHA256)
            .field("iterations", &self.iterations)
            .field("hash", &REDACTED_CODE)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_encode_parse_and_verify_round_trip() {
        let h1 = SecretCodeHash::hash_with_iterations("Correct-Horse-42!", MIN_ITERATIONS).unwrap();
        let h2 = SecretCodeHash::hash_with_iterations("Correct-Horse-42!", MIN_ITERATIONS).unwrap();
        // Random salts ensure distinct encodings for identical secrets.
        assert_ne!(h1.to_encoded(), h2.to_encoded());

        let encoded = h1.to_encoded();
        let parsed = SecretCodeHash::parse(&encoded).unwrap();
        assert_eq!(parsed, h1);
        assert_eq!(parsed.to_encoded(), encoded);
        assert!(parsed.verify("Correct-Horse-42!"));
        assert!(!parsed.verify("Wrong-Horse-42!"));
        assert!(!parsed.verify("short"));
    }

    #[test]
    fn default_hash_uses_owasp_600k_iterations() {
        let h = SecretCodeHash::hash("BreakGlass#2026").unwrap();
        assert_eq!(h.iterations(), DEFAULT_ITERATIONS);
        assert!(h.verify("BreakGlass#2026"));
        assert!(!h.verify("BreakGlass#2025"));
    }

    #[test]
    fn validates_secret_length_and_characters() {
        assert_eq!(
            validate_secret("1234567"),
            Err(SecretCodeError::InvalidSecret)
        );
        assert!(validate_secret("12345678").is_ok());
        assert!(validate_secret(&"A".repeat(64)).is_ok());
        assert_eq!(
            validate_secret(&"A".repeat(65)),
            Err(SecretCodeError::InvalidSecret)
        );
        assert_eq!(
            validate_secret("has\nnewline"),
            Err(SecretCodeError::InvalidSecret)
        );
        assert_eq!(
            validate_secret("has\x7fdelete"),
            Err(SecretCodeError::InvalidSecret)
        );
        assert_eq!(
            validate_secret("non-ascii-é"),
            Err(SecretCodeError::InvalidSecret)
        );
    }

    #[test]
    fn rejects_invalid_iterations_and_malformed_hashes() {
        assert_eq!(
            SecretCodeHash::hash_with_iterations("ValidSecret1", MIN_ITERATIONS - 1),
            Err(SecretCodeError::InvalidIterations)
        );
        assert_eq!(
            SecretCodeHash::hash_with_iterations("ValidSecret1", MAX_ITERATIONS + 1),
            Err(SecretCodeError::InvalidIterations)
        );

        let good = SecretCodeHash::hash_with_iterations("ValidSecret1", MIN_ITERATIONS)
            .unwrap()
            .to_encoded();
        let bad_cases = [
            "",
            "plain-secret",
            "$argon2id$i=100000$AAAA$BBBB",
            "$pal-pbkdf2-sha256$i=99999$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$pal-pbkdf2-sha256$i=0100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$pal-pbkdf2-sha256$i=100000$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &format!("{good}$extra"),
        ];
        for bad in bad_cases {
            assert_eq!(
                SecretCodeHash::parse(bad),
                Err(SecretCodeError::MalformedHash),
                "should reject: {bad}"
            );
        }
    }

    #[test]
    fn debug_redacts_salt_and_digest() {
        let h = SecretCodeHash::hash_with_iterations("CanarySecret99", MIN_ITERATIONS).unwrap();
        let encoded = h.to_encoded();
        let parts: Vec<&str> = encoded.split('$').collect();
        let dbg = format!("{h:?}");
        assert!(dbg.contains(REDACTED_CODE));
        assert!(!dbg.contains(parts.get(3).copied().unwrap()));
        assert!(!dbg.contains(parts.get(4).copied().unwrap()));
    }
}
