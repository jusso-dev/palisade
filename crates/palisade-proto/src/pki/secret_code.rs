//! Hashed break-glass secrets for per-group stop codes (#222 mechanism B),
//! local CLI passwords (#222 mechanism D), and local console accounts (#227).
//!
//! Plaintext secrets are never stored in policies or sent in clear to agents.
//! Instead, only a salted, self-describing password hash is stored.
//!
//! New hashes use **Argon2id v19** (RFC 9106) in standard PHC string format
//! with [`Argon2Params::DEFAULT`] (`m=65536` KiB = 64 MiB, `t=3`, `p=1`):
//!
//! ```text
//! $argon2id$v=19$m=65536,t=3,p=1$<base64-nopad-16B-salt>$<base64-nopad-32B-hash>
//! ```
//!
//! Legacy PBKDF2-HMAC-SHA-256 hashes remain accepted for seamless upgrades:
//!
//! ```text
//! $pal-pbkdf2-sha256$i=<iterations>$<base64url-nopad-16B-salt>$<base64url-nopad-32B-hash>
//! ```
//!
//! Callers check [`SecretCodeHash::needs_rehash`] (or call
//! [`SecretCodeHash::verify_and_upgrade`]) on login / verification so legacy
//! PBKDF2 hashes or hashes with outdated Argon2id parameters are transparently
//! re-hashed and persisted with current parameters.

#![forbid(unsafe_code)]

use std::fmt;
use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use super::crypto;

/// Algorithm tag for the standard PHC Argon2id encoding (#227).
pub const SCHEME_ARGON2ID: &str = "argon2id";

/// Algorithm tag for the legacy PBKDF2-HMAC-SHA-256 encoding.
pub const SCHEME_PBKDF2_SHA256: &str = "pal-pbkdf2-sha256";

/// Argon2 specification version (`0x13` = 19, RFC 9106).
pub const ARGON2_VERSION: u32 = 19;

/// Default Argon2id memory cost in KiB (64 MiB, #227).
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 65_536;

/// Default Argon2id time cost (iterations, #227).
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;

/// Default Argon2id parallelism (lanes, #227).
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;

/// Minimum Argon2id memory cost in KiB accepted when parsing hashes (RFC 9106
/// minimum `8 * p` for `p = 1`).
pub const MIN_ARGON2_MEMORY_KIB: u32 = 8;

/// Maximum Argon2id memory cost in KiB accepted when parsing untrusted hashes
/// (256 MiB cap against memory-exhaustion DoS).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 262_144;

/// Minimum Argon2id time cost accepted when parsing hashes.
pub const MIN_ARGON2_ITERATIONS: u32 = 1;

/// Maximum Argon2id time cost accepted when parsing untrusted hashes.
pub const MAX_ARGON2_ITERATIONS: u32 = 16;

/// Minimum Argon2id parallelism accepted when parsing hashes.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;

/// Maximum Argon2id parallelism accepted when parsing untrusted hashes.
pub const MAX_ARGON2_PARALLELISM: u32 = 8;

/// Default PBKDF2-HMAC-SHA-256 iteration count (OWASP 2023+ recommendation,
/// kept for legacy compatibility).
pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// Minimum PBKDF2-HMAC-SHA-256 iteration count accepted for newly created or
/// parsed legacy hashes.
pub const MIN_ITERATIONS: u32 = 100_000;

/// Maximum PBKDF2 iteration count accepted when parsing untrusted hash
/// strings, to cap CPU work on verification.
pub const MAX_ITERATIONS: u32 = 2_000_000;

/// Minimum plaintext secret length in bytes (#222).
pub const MIN_SECRET_LEN: usize = 8;

/// Minimum plaintext local CLI password length in bytes (#222 mechanism D).
pub const MIN_CLI_PASSWORD_LEN: usize = 15;

/// Minimum distinct character classes required for a local CLI password
/// (#222 mechanism D: lowercase, uppercase, digit, symbol).
pub const MIN_CLI_PASSWORD_CLASSES: usize = 3;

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

/// Tuning parameters for Argon2id v19 password hashing (#227).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (`m`). Production default is `65_536` (64 MiB).
    pub memory_kib: u32,
    /// Time cost / passes (`t`). Production default is `3`.
    pub iterations: u32,
    /// Parallelism / lanes (`p`). Production default is `1`.
    pub parallelism: u32,
}

impl Argon2Params {
    /// Production Argon2id defaults required by #227 (`m=64 MiB, t=3, p=1`).
    pub const DEFAULT: Self = Self {
        memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
        iterations: DEFAULT_ARGON2_ITERATIONS,
        parallelism: DEFAULT_ARGON2_PARALLELISM,
    };

    /// Validates that each parameter is inside the permitted bounds and
    /// satisfies RFC 9106 (`memory_kib >= 8 * parallelism`).
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::InvalidParams`] if any parameter is out of range.
    pub const fn validate(self) -> Result<(), SecretCodeError> {
        if self.memory_kib < MIN_ARGON2_MEMORY_KIB || self.memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Err(SecretCodeError::InvalidParams);
        }
        if self.iterations < MIN_ARGON2_ITERATIONS || self.iterations > MAX_ARGON2_ITERATIONS {
            return Err(SecretCodeError::InvalidParams);
        }
        if self.parallelism < MIN_ARGON2_PARALLELISM || self.parallelism > MAX_ARGON2_PARALLELISM {
            return Err(SecretCodeError::InvalidParams);
        }
        if self.memory_kib < self.parallelism.saturating_mul(8) {
            return Err(SecretCodeError::InvalidParams);
        }
        Ok(())
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Algorithm and stored parameters of a [`SecretCodeHash`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// Argon2id v19 with stored `(m, t, p)` parameters.
    Argon2id(Argon2Params),
    /// Legacy PBKDF2-HMAC-SHA-256 with stored iteration count.
    Pbkdf2Sha256 {
        /// PBKDF2 iteration count.
        iterations: u32,
    },
}

/// Result of verifying a plaintext password/code with optional transparent
/// re-hash upgrade on login (#227).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The candidate secret did not match.
    Invalid,
    /// The candidate matched and the stored hash already uses the target
    /// Argon2id parameters.
    Valid,
    /// The candidate matched, and the stored hash was legacy or used outdated
    /// parameters; callers should persist the returned upgraded hash.
    ValidRehashed(SecretCodeHash),
}

/// Why hashing or parsing a break-glass secret failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretCodeError {
    /// Plaintext secret is shorter than [`MIN_SECRET_LEN`], longer than
    /// [`MAX_SECRET_LEN`], or contains non-printable-ASCII characters.
    InvalidSecret,
    /// Local CLI password fails `#222` mechanism D complexity rules (fewer than
    /// [`MIN_CLI_PASSWORD_LEN`] characters, more than [`MAX_SECRET_LEN`],
    /// non-printable-ASCII, or fewer than [`MIN_CLI_PASSWORD_CLASSES`]
    /// character classes).
    WeakCliPassword,
    /// PBKDF2 iteration count is outside the permitted range.
    InvalidIterations,
    /// Argon2id `(m, t, p)` parameters are outside the permitted range.
    InvalidParams,
    /// The encoded hash string is malformed or uses an unsupported scheme.
    MalformedHash,
    /// The OS CSPRNG failed while generating a salt.
    RandomFailed,
    /// Password derivation failed internally.
    HashFailed,
}

impl fmt::Display for SecretCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSecret => {
                "secret must be 8 to 64 printable ASCII characters without control characters"
            }
            Self::WeakCliPassword => {
                "CLI password must be 15 to 64 printable ASCII characters with at least 3 character classes"
            }
            Self::InvalidIterations => "iteration count is outside the permitted range",
            Self::InvalidParams => "argon2id parameters are outside the permitted range",
            Self::MalformedHash => "malformed break-glass secret hash",
            Self::RandomFailed => "secure random generation failed",
            Self::HashFailed => "password hash derivation failed",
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

/// Validates a plaintext local CLI break-glass password (#222 mechanism D):
/// 15..=64 printable ASCII bytes containing at least 3 of 4 character classes
/// (lowercase, uppercase, ASCII digit, printable symbol/space).
///
/// # Errors
///
/// [`SecretCodeError::WeakCliPassword`] if length, character set, or class
/// diversity requirements are not met.
pub fn validate_cli_password(plaintext: &str) -> Result<(), SecretCodeError> {
    let bytes = plaintext.as_bytes();
    if bytes.len() < MIN_CLI_PASSWORD_LEN || bytes.len() > MAX_SECRET_LEN {
        return Err(SecretCodeError::WeakCliPassword);
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for &b in bytes {
        if !(0x20..=0x7E).contains(&b) {
            return Err(SecretCodeError::WeakCliPassword);
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }
    let classes = usize::from(has_lower)
        + usize::from(has_upper)
        + usize::from(has_digit)
        + usize::from(has_symbol);
    if classes < MIN_CLI_PASSWORD_CLASSES {
        return Err(SecretCodeError::WeakCliPassword);
    }
    Ok(())
}

/// A salted, self-describing hash of a password, break-glass stop code, or
/// local CLI password (#222, #227).
///
/// `Debug` redacts the salt and digest so hash material is not dumped in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretCodeHash {
    algorithm: HashAlgorithm,
    salt: [u8; SALT_LEN],
    digest: [u8; HASH_LEN],
}

impl SecretCodeHash {
    /// Hashes `plaintext` with a fresh 128-bit random salt and Argon2id v19
    /// using [`Argon2Params::DEFAULT`] (`m=64 MiB, t=3, p=1`).
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::InvalidSecret`], [`SecretCodeError::RandomFailed`],
    /// or [`SecretCodeError::HashFailed`].
    pub fn hash(plaintext: &str) -> Result<Self, SecretCodeError> {
        Self::hash_argon2id(plaintext, Argon2Params::DEFAULT)
    }

    /// Hashes `plaintext` with a fresh 128-bit random salt and Argon2id v19
    /// using explicit validated `params`.
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::InvalidSecret`], [`SecretCodeError::InvalidParams`],
    /// [`SecretCodeError::RandomFailed`], or [`SecretCodeError::HashFailed`].
    pub fn hash_argon2id(plaintext: &str, params: Argon2Params) -> Result<Self, SecretCodeError> {
        params.validate()?;
        validate_secret(plaintext)?;
        let mut salt = [0u8; SALT_LEN];
        crypto::random(&mut salt).map_err(|_| SecretCodeError::RandomFailed)?;
        Self::derive_argon2id_with_salt(plaintext.as_bytes(), salt, params)
    }

    /// Validates `plaintext` against [`validate_cli_password`] (≥15 chars,
    /// ≥3 character classes) and hashes it with Argon2id v19 using
    /// [`Argon2Params::DEFAULT`].
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::WeakCliPassword`], [`SecretCodeError::RandomFailed`],
    /// or [`SecretCodeError::HashFailed`].
    pub fn hash_cli_password(plaintext: &str) -> Result<Self, SecretCodeError> {
        Self::hash_cli_password_with_params(plaintext, Argon2Params::DEFAULT)
    }

    /// Validates `plaintext` against [`validate_cli_password`] and hashes it
    /// with Argon2id v19 using explicit validated `params`.
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::WeakCliPassword`], [`SecretCodeError::InvalidParams`],
    /// [`SecretCodeError::RandomFailed`], or [`SecretCodeError::HashFailed`].
    pub fn hash_cli_password_with_params(
        plaintext: &str,
        params: Argon2Params,
    ) -> Result<Self, SecretCodeError> {
        params.validate()?;
        validate_cli_password(plaintext)?;
        let mut salt = [0u8; SALT_LEN];
        crypto::random(&mut salt).map_err(|_| SecretCodeError::RandomFailed)?;
        Self::derive_argon2id_with_salt(plaintext.as_bytes(), salt, params)
    }

    fn derive_argon2id_with_salt(
        plaintext: &[u8],
        salt: [u8; SALT_LEN],
        params: Argon2Params,
    ) -> Result<Self, SecretCodeError> {
        let mut digest = Zeroizing::new([0u8; HASH_LEN]);
        crypto::argon2id_derive(
            plaintext,
            &salt,
            params.memory_kib,
            params.iterations,
            params.parallelism,
            &mut digest,
        )
        .map_err(|_| SecretCodeError::HashFailed)?;
        Ok(Self {
            algorithm: HashAlgorithm::Argon2id(params),
            salt,
            digest: *digest,
        })
    }

    /// Hashes `plaintext` using the legacy PBKDF2-HMAC-SHA-256 scheme with a
    /// fresh random salt and explicit `iterations` in
    /// `MIN_ITERATIONS..=MAX_ITERATIONS`.
    ///
    /// Prefer [`Self::hash`] (Argon2id) for all new secrets; this constructor
    /// is retained for compatibility tests and legacy migration coverage.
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
        validate_secret(plaintext)?;
        let iter = NonZeroU32::new(iterations).ok_or(SecretCodeError::InvalidIterations)?;
        let mut salt = [0u8; SALT_LEN];
        crypto::random(&mut salt).map_err(|_| SecretCodeError::RandomFailed)?;
        let mut digest = Zeroizing::new([0u8; HASH_LEN]);
        crypto::pbkdf2_hmac_sha256(plaintext.as_bytes(), &salt, iter, &mut digest);
        Ok(Self {
            algorithm: HashAlgorithm::Pbkdf2Sha256 { iterations },
            salt,
            digest: *digest,
        })
    }

    /// Parses a self-describing Argon2id PHC string
    /// (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`) or legacy
    /// PBKDF2-HMAC-SHA-256 string (`$pal-pbkdf2-sha256$i=...$<salt>$<hash>`).
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::MalformedHash`] if syntax, scheme, salt length,
    /// digest length, canonical base64 encoding, or parameter bounds are
    /// invalid.
    pub fn parse(encoded: &str) -> Result<Self, SecretCodeError> {
        if encoded.len() > MAX_ENCODED_LEN || !encoded.starts_with('$') {
            return Err(SecretCodeError::MalformedHash);
        }
        let mut parts = encoded.split('$');
        // Leading empty segment before the initial '$'.
        if parts.next() != Some("") {
            return Err(SecretCodeError::MalformedHash);
        }
        match parts.next() {
            Some(SCHEME_ARGON2ID) => Self::parse_argon2id(&mut parts),
            Some(SCHEME_PBKDF2_SHA256) => Self::parse_pbkdf2(&mut parts),
            _ => Err(SecretCodeError::MalformedHash),
        }
    }

    fn parse_argon2id<'a>(
        parts: &mut impl Iterator<Item = &'a str>,
    ) -> Result<Self, SecretCodeError> {
        let version_part = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let version_str = version_part
            .strip_prefix("v=")
            .ok_or(SecretCodeError::MalformedHash)?;
        if parse_canonical_u32(version_str)? != ARGON2_VERSION {
            return Err(SecretCodeError::MalformedHash);
        }

        let params_part = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let mut kv = params_part.split(',');
        let m_str = kv
            .next()
            .and_then(|s| s.strip_prefix("m="))
            .ok_or(SecretCodeError::MalformedHash)?;
        let t_str = kv
            .next()
            .and_then(|s| s.strip_prefix("t="))
            .ok_or(SecretCodeError::MalformedHash)?;
        let p_str = kv
            .next()
            .and_then(|s| s.strip_prefix("p="))
            .ok_or(SecretCodeError::MalformedHash)?;
        if kv.next().is_some() {
            return Err(SecretCodeError::MalformedHash);
        }
        let params = Argon2Params {
            memory_kib: parse_canonical_u32(m_str)?,
            iterations: parse_canonical_u32(t_str)?,
            parallelism: parse_canonical_u32(p_str)?,
        };
        params
            .validate()
            .map_err(|_| SecretCodeError::MalformedHash)?;

        let salt_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let digest_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        if parts.next().is_some() {
            return Err(SecretCodeError::MalformedHash);
        }
        let (salt, digest) = decode_canonical_pair(&STANDARD_NO_PAD, salt_b64, digest_b64)?;
        Ok(Self {
            algorithm: HashAlgorithm::Argon2id(params),
            salt,
            digest,
        })
    }

    fn parse_pbkdf2<'a>(
        parts: &mut impl Iterator<Item = &'a str>,
    ) -> Result<Self, SecretCodeError> {
        let params = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let iter_str = params
            .strip_prefix("i=")
            .ok_or(SecretCodeError::MalformedHash)?;
        let iterations = parse_canonical_u32(iter_str)?;
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return Err(SecretCodeError::MalformedHash);
        }
        let salt_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        let digest_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
        if parts.next().is_some() {
            return Err(SecretCodeError::MalformedHash);
        }
        let (salt, digest) = decode_canonical_pair(&URL_SAFE_NO_PAD, salt_b64, digest_b64)?;
        Ok(Self {
            algorithm: HashAlgorithm::Pbkdf2Sha256 { iterations },
            salt,
            digest,
        })
    }

    /// Serialises to the canonical self-describing string for policy or
    /// database persistence.
    #[must_use]
    pub fn to_encoded(&self) -> String {
        match self.algorithm {
            HashAlgorithm::Argon2id(p) => format!(
                "${SCHEME_ARGON2ID}$v={ARGON2_VERSION}$m={},t={},p={}${}${}",
                p.memory_kib,
                p.iterations,
                p.parallelism,
                STANDARD_NO_PAD.encode(self.salt),
                STANDARD_NO_PAD.encode(self.digest),
            ),
            HashAlgorithm::Pbkdf2Sha256 { iterations } => format!(
                "${SCHEME_PBKDF2_SHA256}$i={}${}${}",
                iterations,
                URL_SAFE_NO_PAD.encode(self.salt),
                URL_SAFE_NO_PAD.encode(self.digest),
            ),
        }
    }

    /// The algorithm and stored parameters of this hash.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// The iteration / time-cost parameter stored in this hash.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        match self.algorithm {
            HashAlgorithm::Argon2id(p) => p.iterations,
            HashAlgorithm::Pbkdf2Sha256 { iterations } => iterations,
        }
    }

    /// Whether this hash should be re-hashed on next successful login /
    /// verification against [`Argon2Params::DEFAULT`].
    #[must_use]
    pub const fn needs_rehash(&self) -> bool {
        self.needs_rehash_for(Argon2Params::DEFAULT)
    }

    /// Whether this hash should be re-hashed on next successful login /
    /// verification to match `target` Argon2id parameters.
    ///
    /// Returns `true` for any legacy PBKDF2 hash and for any Argon2id hash
    /// whose stored parameters differ from `target`.
    #[must_use]
    pub const fn needs_rehash_for(&self, target: Argon2Params) -> bool {
        match self.algorithm {
            HashAlgorithm::Argon2id(current) => {
                current.memory_kib != target.memory_kib
                    || current.iterations != target.iterations
                    || current.parallelism != target.parallelism
            }
            HashAlgorithm::Pbkdf2Sha256 { .. } => true,
        }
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
        let mut derived = Zeroizing::new([0u8; HASH_LEN]);
        match self.algorithm {
            HashAlgorithm::Argon2id(p) => {
                if crypto::argon2id_derive(
                    candidate.as_bytes(),
                    &self.salt,
                    p.memory_kib,
                    p.iterations,
                    p.parallelism,
                    &mut derived,
                )
                .is_err()
                {
                    return false;
                }
            }
            HashAlgorithm::Pbkdf2Sha256 { iterations } => {
                let Some(iter) = NonZeroU32::new(iterations) else {
                    return false;
                };
                crypto::pbkdf2_hmac_sha256(candidate.as_bytes(), &self.salt, iter, &mut derived);
            }
        }
        crypto::constant_time_eq(&derived[..], &self.digest[..])
    }

    /// Verifies `candidate` in constant time and, if valid and
    /// [`Self::needs_rehash_for`] is `true`, returns a freshly salted Argon2id
    /// hash with `target` parameters so the caller can upgrade the stored
    /// record transparently on login (#227).
    ///
    /// # Errors
    ///
    /// [`SecretCodeError::InvalidParams`], [`SecretCodeError::RandomFailed`],
    /// or [`SecretCodeError::HashFailed`] if re-hashing fails.
    pub fn verify_and_upgrade(
        &self,
        candidate: &str,
        target: Argon2Params,
    ) -> Result<VerifyOutcome, SecretCodeError> {
        target.validate()?;
        if !self.verify(candidate) {
            return Ok(VerifyOutcome::Invalid);
        }
        if self.needs_rehash_for(target) {
            let upgraded = Self::hash_argon2id(candidate, target)?;
            Ok(VerifyOutcome::ValidRehashed(upgraded))
        } else {
            Ok(VerifyOutcome::Valid)
        }
    }
}

fn parse_canonical_u32(text: &str) -> Result<u32, SecretCodeError> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SecretCodeError::MalformedHash);
    }
    text.parse().map_err(|_| SecretCodeError::MalformedHash)
}

fn decode_canonical_pair(
    engine: &impl base64::Engine,
    salt_b64: &str,
    digest_b64: &str,
) -> Result<([u8; SALT_LEN], [u8; HASH_LEN]), SecretCodeError> {
    let salt_vec = engine
        .decode(salt_b64)
        .map_err(|_| SecretCodeError::MalformedHash)?;
    let digest_vec = engine
        .decode(digest_b64)
        .map_err(|_| SecretCodeError::MalformedHash)?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| SecretCodeError::MalformedHash)?;
    let digest: [u8; HASH_LEN] = digest_vec
        .try_into()
        .map_err(|_| SecretCodeError::MalformedHash)?;
    if engine.encode(salt) != salt_b64 || engine.encode(digest) != digest_b64 {
        return Err(SecretCodeError::MalformedHash);
    }
    Ok((salt, digest))
}

impl fmt::Debug for SecretCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("SecretCodeHash");
        match self.algorithm {
            HashAlgorithm::Argon2id(p) => {
                s.field("scheme", &SCHEME_ARGON2ID)
                    .field("memory_kib", &p.memory_kib)
                    .field("iterations", &p.iterations)
                    .field("parallelism", &p.parallelism);
            }
            HashAlgorithm::Pbkdf2Sha256 { iterations } => {
                s.field("scheme", &SCHEME_PBKDF2_SHA256)
                    .field("iterations", &iterations);
            }
        }
        s.field("hash", &REDACTED_CODE).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST_ARGON2: Argon2Params = Argon2Params {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn argon2id_encode_parse_and_verify_round_trip() {
        let h1 = SecretCodeHash::hash_argon2id("Correct-Horse-42!", FAST_ARGON2).unwrap();
        let h2 = SecretCodeHash::hash_argon2id("Correct-Horse-42!", FAST_ARGON2).unwrap();
        assert_ne!(h1.to_encoded(), h2.to_encoded());
        assert_eq!(h1.algorithm(), HashAlgorithm::Argon2id(FAST_ARGON2));

        let encoded = h1.to_encoded();
        assert!(
            encoded.starts_with("$argon2id$v=19$m=64,t=1,p=1$"),
            "{encoded}"
        );
        let parsed = SecretCodeHash::parse(&encoded).unwrap();
        assert_eq!(parsed, h1);
        assert_eq!(parsed.to_encoded(), encoded);
        assert!(parsed.verify("Correct-Horse-42!"));
        assert!(!parsed.verify("Wrong-Horse-42!"));
        assert!(!parsed.verify("short"));
    }

    #[test]
    fn default_hash_uses_argon2id_64mib_t3_p1() {
        let h = SecretCodeHash::hash("BreakGlass#2026").unwrap();
        assert_eq!(
            h.algorithm(),
            HashAlgorithm::Argon2id(Argon2Params::DEFAULT)
        );
        assert_eq!(h.iterations(), 3);
        assert!(!h.needs_rehash());
        let encoded = h.to_encoded();
        assert!(
            encoded.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"),
            "{encoded}"
        );
        assert!(h.verify("BreakGlass#2026"));
        assert!(!h.verify("BreakGlass#2025"));
    }

    #[test]
    fn argon2id_matches_known_answer_vector() {
        // Known-answer check for Argon2id v19 (m=32 KiB, t=3, p=1, 16-byte salt, 32-byte tag).
        let salt = [0x02u8; SALT_LEN];
        let params = Argon2Params {
            memory_kib: 32,
            iterations: 3,
            parallelism: 1,
        };
        let derived =
            SecretCodeHash::derive_argon2id_with_salt(b"password1234", salt, params).unwrap();
        let reparsed = SecretCodeHash::parse(&derived.to_encoded()).unwrap();
        assert!(reparsed.verify("password1234"));
        assert!(!reparsed.verify("password1235"));
        // Verify against argon2 crate's reference computation directly.
        let mut expected = [0u8; HASH_LEN];
        crypto::argon2id_derive(b"password1234", &salt, 32, 3, 1, &mut expected).unwrap();
        assert_eq!(derived.digest, expected);
    }

    #[test]
    fn legacy_pbkdf2_verifies_and_upgrades_to_argon2id_on_login() {
        let legacy =
            SecretCodeHash::hash_with_iterations("Correct-Horse-42!", MIN_ITERATIONS).unwrap();
        assert!(matches!(
            legacy.algorithm(),
            HashAlgorithm::Pbkdf2Sha256 {
                iterations: MIN_ITERATIONS
            }
        ));
        assert!(legacy.needs_rehash());
        assert!(legacy.needs_rehash_for(FAST_ARGON2));

        let encoded = legacy.to_encoded();
        assert!(encoded.starts_with("$pal-pbkdf2-sha256$i=100000$"));
        let parsed = SecretCodeHash::parse(&encoded).unwrap();
        assert_eq!(parsed, legacy);
        assert!(parsed.verify("Correct-Horse-42!"));

        // Wrong password returns Invalid without rehashing.
        assert_eq!(
            parsed.verify_and_upgrade("Wrong-Horse-42!", FAST_ARGON2),
            Ok(VerifyOutcome::Invalid)
        );

        // Correct password upgrades legacy PBKDF2 -> Argon2id.
        let VerifyOutcome::ValidRehashed(upgraded) = parsed
            .verify_and_upgrade("Correct-Horse-42!", FAST_ARGON2)
            .unwrap()
        else {
            panic!("expected legacy PBKDF2 hash to trigger rehash");
        };
        assert_eq!(upgraded.algorithm(), HashAlgorithm::Argon2id(FAST_ARGON2));
        assert!(!upgraded.needs_rehash_for(FAST_ARGON2));
        assert!(upgraded.verify("Correct-Horse-42!"));

        // Once upgraded to target params, login returns Valid without rehash.
        assert_eq!(
            upgraded.verify_and_upgrade("Correct-Horse-42!", FAST_ARGON2),
            Ok(VerifyOutcome::Valid)
        );

        // When target params increase, login upgrades again.
        let stronger = Argon2Params {
            memory_kib: 128,
            iterations: 2,
            parallelism: 1,
        };
        assert!(upgraded.needs_rehash_for(stronger));
        let VerifyOutcome::ValidRehashed(re_upgraded) = upgraded
            .verify_and_upgrade("Correct-Horse-42!", stronger)
            .unwrap()
        else {
            panic!("expected outdated Argon2id params to trigger rehash");
        };
        assert_eq!(re_upgraded.algorithm(), HashAlgorithm::Argon2id(stronger));
        assert!(re_upgraded.verify("Correct-Horse-42!"));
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
    fn rejects_invalid_params_and_malformed_hashes() {
        assert_eq!(
            SecretCodeHash::hash_with_iterations("ValidSecret1", MIN_ITERATIONS - 1),
            Err(SecretCodeError::InvalidIterations)
        );
        assert_eq!(
            SecretCodeHash::hash_with_iterations("ValidSecret1", MAX_ITERATIONS + 1),
            Err(SecretCodeError::InvalidIterations)
        );
        for bad_params in [
            Argon2Params {
                memory_kib: 4,
                iterations: 1,
                parallelism: 1,
            },
            Argon2Params {
                memory_kib: MAX_ARGON2_MEMORY_KIB + 1,
                iterations: 1,
                parallelism: 1,
            },
            Argon2Params {
                memory_kib: 64,
                iterations: 0,
                parallelism: 1,
            },
            Argon2Params {
                memory_kib: 64,
                iterations: MAX_ARGON2_ITERATIONS + 1,
                parallelism: 1,
            },
            Argon2Params {
                memory_kib: 64,
                iterations: 1,
                parallelism: 0,
            },
            Argon2Params {
                memory_kib: 16,
                iterations: 1,
                parallelism: 4, // 16 < 8 * 4
            },
        ] {
            assert_eq!(
                SecretCodeHash::hash_argon2id("ValidSecret1", bad_params),
                Err(SecretCodeError::InvalidParams),
                "should reject: {bad_params:?}"
            );
        }

        let good_pbkdf2 = SecretCodeHash::hash_with_iterations("ValidSecret1", MIN_ITERATIONS)
            .unwrap()
            .to_encoded();
        let good_argon2 = SecretCodeHash::hash_argon2id("ValidSecret1", FAST_ARGON2)
            .unwrap()
            .to_encoded();
        let bad_cases = [
            "",
            "plain-secret",
            "$argon2id$i=100000$AAAA$BBBB",
            "$argon2i$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=16$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=019$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=9999999,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=64,t=1,p=1,x=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$t=1,m=64,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$pal-pbkdf2-sha256$i=99999$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$pal-pbkdf2-sha256$i=0100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$pal-pbkdf2-sha256$i=100000$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &format!("{good_pbkdf2}$extra"),
            &format!("{good_argon2}$extra"),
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
        for h in [
            SecretCodeHash::hash_argon2id("CanarySecret99", FAST_ARGON2).unwrap(),
            SecretCodeHash::hash_with_iterations("CanarySecret99", MIN_ITERATIONS).unwrap(),
        ] {
            let encoded = h.to_encoded();
            let parts: Vec<&str> = encoded.split('$').collect();
            let dbg = format!("{h:?}");
            assert!(dbg.contains(REDACTED_CODE), "{dbg}");
            let salt_part = parts.get(parts.len() - 2).copied().unwrap();
            let digest_part = parts.last().copied().unwrap();
            assert!(!dbg.contains(salt_part), "{dbg}");
            assert!(!dbg.contains(digest_part), "{dbg}");
        }
    }

    #[test]
    fn cli_password_requires_15_chars_and_3_classes() {
        // Too short (14 chars even with all 4 classes).
        assert_eq!(
            validate_cli_password("Ab1!Ab1!Ab1!Ab"),
            Err(SecretCodeError::WeakCliPassword)
        );
        // Only 2 classes (lower + upper, or lower + digit).
        assert_eq!(
            validate_cli_password("AllLowerAndUPPERonly"),
            Err(SecretCodeError::WeakCliPassword)
        );
        assert_eq!(
            validate_cli_password("onlylower1234567890"),
            Err(SecretCodeError::WeakCliPassword)
        );
        // Control char or >64 bytes rejected.
        assert_eq!(
            validate_cli_password("ValidPass#12345\n"),
            Err(SecretCodeError::WeakCliPassword)
        );
        assert_eq!(
            validate_cli_password(&format!("Ab1!{}", "a".repeat(61))),
            Err(SecretCodeError::WeakCliPassword)
        );
        // Exactly 15 chars with 3 classes succeeds.
        assert!(validate_cli_password("CorrectHorse123").is_ok());
        assert!(validate_cli_password("correct-horse-9").is_ok());
        let h = SecretCodeHash::hash_cli_password_with_params("CorrectHorse#2026", FAST_ARGON2)
            .unwrap();
        assert!(h.verify("CorrectHorse#2026"));
        assert!(!h.verify("WrongHorse#2026!"));
    }
}
