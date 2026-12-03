//! Hashed break-glass secrets for per-group stop codes (#222 B), local CLI passwords (#222 D), and local console accounts (#227).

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
/// Minimum Argon2id memory cost in KiB accepted when parsing hashes.
pub const MIN_ARGON2_MEMORY_KIB: u32 = 8;
/// Maximum Argon2id memory cost in KiB accepted when parsing untrusted hashes (256 MiB).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 262_144;
/// Minimum Argon2id time cost accepted when parsing hashes.
pub const MIN_ARGON2_ITERATIONS: u32 = 1;
/// Maximum Argon2id time cost accepted when parsing untrusted hashes.
pub const MAX_ARGON2_ITERATIONS: u32 = 16;
/// Minimum Argon2id parallelism accepted when parsing hashes.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
/// Maximum Argon2id parallelism accepted when parsing untrusted hashes.
pub const MAX_ARGON2_PARALLELISM: u32 = 8;
/// Default PBKDF2-HMAC-SHA-256 iteration count (legacy compatibility).
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// Minimum PBKDF2-HMAC-SHA-256 iteration count accepted for legacy hashes.
pub const MIN_ITERATIONS: u32 = 100_000;
/// Maximum PBKDF2 iteration count accepted when parsing untrusted hash strings.
pub const MAX_ITERATIONS: u32 = 2_000_000;
/// Minimum plaintext secret length in bytes (#222).
pub const MIN_SECRET_LEN: usize = 8;
/// Minimum plaintext local CLI password length in bytes (#222 D).
pub const MIN_CLI_PASSWORD_LEN: usize = 15;
/// Minimum distinct character classes required for a local CLI password (#222 D).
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

    /// Validates that each parameter is inside the permitted bounds and satisfies RFC 9106.
    pub const fn validate(self) -> Result<(), SecretCodeError> {
        if self.memory_kib < MIN_ARGON2_MEMORY_KIB
            || self.memory_kib > MAX_ARGON2_MEMORY_KIB
            || self.iterations < MIN_ARGON2_ITERATIONS
            || self.iterations > MAX_ARGON2_ITERATIONS
            || self.parallelism < MIN_ARGON2_PARALLELISM
            || self.parallelism > MAX_ARGON2_PARALLELISM
            || self.memory_kib < self.parallelism.saturating_mul(8)
        {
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

/// Result of verifying a plaintext password/code with optional transparent re-hash upgrade (#227).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The candidate secret did not match.
    Invalid,
    /// The candidate matched and the stored hash already uses the target Argon2id parameters.
    Valid,
    /// The candidate matched, and the stored hash was legacy or used outdated parameters.
    ValidRehashed(SecretCodeHash),
}

/// Why hashing or parsing a break-glass secret failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretCodeError {
    /// Plaintext secret is outside 8..=64 printable ASCII bytes.
    InvalidSecret,
    /// Local CLI password fails `#222` mechanism D complexity rules.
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

crate::impl_display_error!(SecretCodeError {
    Self::InvalidSecret => "secret must be 8 to 64 printable ASCII characters without control characters",
    Self::WeakCliPassword => "CLI password must be 15 to 64 printable ASCII characters with at least 3 character classes",
    Self::InvalidIterations => "iteration count is outside the permitted range",
    Self::InvalidParams => "argon2id parameters are outside the permitted range",
    Self::MalformedHash => "malformed break-glass secret hash",
    Self::RandomFailed => "secure random generation failed",
    Self::HashFailed => "password hash derivation failed",
});

/// Validates a plaintext break-glass secret (8..=64 printable ASCII bytes).
pub fn validate_secret(plaintext: &str) -> Result<(), SecretCodeError> {
    let bytes = plaintext.as_bytes();
    if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&bytes.len())
        || !bytes.iter().all(|b| (0x20..=0x7E).contains(b))
    {
        return Err(SecretCodeError::InvalidSecret);
    }
    Ok(())
}

/// Validates a plaintext local CLI break-glass password (#222 D: 15..=64 printable ASCII, ≥3 classes).
pub fn validate_cli_password(plaintext: &str) -> Result<(), SecretCodeError> {
    let bytes = plaintext.as_bytes();
    if !(MIN_CLI_PASSWORD_LEN..=MAX_SECRET_LEN).contains(&bytes.len())
        || !bytes.iter().all(|b| (0x20..=0x7E).contains(b))
    {
        return Err(SecretCodeError::WeakCliPassword);
    }
    let mask = bytes.iter().fold(0u8, |m, &b| {
        m | if b.is_ascii_lowercase() {
            1
        } else if b.is_ascii_uppercase() {
            2
        } else if b.is_ascii_digit() {
            4
        } else {
            8
        }
    });
    if usize::try_from(mask.count_ones()).unwrap_or(0) < MIN_CLI_PASSWORD_CLASSES {
        return Err(SecretCodeError::WeakCliPassword);
    }
    Ok(())
}

/// A salted, self-describing hash of a password, break-glass stop code, or local CLI password (#222, #227).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretCodeHash {
    algorithm: HashAlgorithm,
    salt: [u8; SALT_LEN],
    digest: [u8; HASH_LEN],
}

impl SecretCodeHash {
    /// Hashes `plaintext` with Argon2id v19 using [`Argon2Params::DEFAULT`].
    pub fn hash(plaintext: &str) -> Result<Self, SecretCodeError> {
        Self::hash_argon2id(plaintext, Argon2Params::DEFAULT)
    }

    /// Hashes `plaintext` with Argon2id v19 using explicit validated `params`.
    pub fn hash_argon2id(plaintext: &str, params: Argon2Params) -> Result<Self, SecretCodeError> {
        validate_secret(plaintext)?;
        Self::hash_argon2id_checked(plaintext, params)
    }

    /// Validates `plaintext` against [`validate_cli_password`] and hashes it with [`Argon2Params::DEFAULT`].
    pub fn hash_cli_password(plaintext: &str) -> Result<Self, SecretCodeError> {
        Self::hash_cli_password_with_params(plaintext, Argon2Params::DEFAULT)
    }

    /// Validates `plaintext` against [`validate_cli_password`] and hashes it with explicit `params`.
    pub fn hash_cli_password_with_params(
        plaintext: &str,
        params: Argon2Params,
    ) -> Result<Self, SecretCodeError> {
        validate_cli_password(plaintext)?;
        Self::hash_argon2id_checked(plaintext, params)
    }

    fn hash_argon2id_checked(
        plaintext: &str,
        params: Argon2Params,
    ) -> Result<Self, SecretCodeError> {
        params.validate()?;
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

    /// Hashes `plaintext` using the legacy PBKDF2-HMAC-SHA-256 scheme.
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

    /// Parses a self-describing Argon2id PHC string or legacy PBKDF2-HMAC-SHA-256 string.
    pub fn parse(encoded: &str) -> Result<Self, SecretCodeError> {
        if encoded.len() > MAX_ENCODED_LEN || !encoded.starts_with('$') {
            return Err(SecretCodeError::MalformedHash);
        }
        let mut parts = encoded.split('$');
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
        let v = parts
            .next()
            .and_then(|s| s.strip_prefix("v="))
            .ok_or(SecretCodeError::MalformedHash)?;
        if parse_canonical_u32(v)? != ARGON2_VERSION {
            return Err(SecretCodeError::MalformedHash);
        }
        let mut kv = parts
            .next()
            .ok_or(SecretCodeError::MalformedHash)?
            .split(',');
        let mut param = |prefix| -> Result<u32, SecretCodeError> {
            parse_canonical_u32(
                kv.next()
                    .and_then(|s| s.strip_prefix(prefix))
                    .ok_or(SecretCodeError::MalformedHash)?,
            )
        };
        let params = Argon2Params {
            memory_kib: param("m=")?,
            iterations: param("t=")?,
            parallelism: param("p=")?,
        };
        if kv.next().is_some() || params.validate().is_err() {
            return Err(SecretCodeError::MalformedHash);
        }
        let (salt, digest) = decode_tail(&STANDARD_NO_PAD, parts)?;
        Ok(Self {
            algorithm: HashAlgorithm::Argon2id(params),
            salt,
            digest,
        })
    }

    fn parse_pbkdf2<'a>(
        parts: &mut impl Iterator<Item = &'a str>,
    ) -> Result<Self, SecretCodeError> {
        let iter_str = parts
            .next()
            .and_then(|s| s.strip_prefix("i="))
            .ok_or(SecretCodeError::MalformedHash)?;
        let iterations = parse_canonical_u32(iter_str)?;
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return Err(SecretCodeError::MalformedHash);
        }
        let (salt, digest) = decode_tail(&URL_SAFE_NO_PAD, parts)?;
        Ok(Self {
            algorithm: HashAlgorithm::Pbkdf2Sha256 { iterations },
            salt,
            digest,
        })
    }

    /// Serialises to the canonical self-describing string.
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
                "${SCHEME_PBKDF2_SHA256}$i={iterations}${}${}",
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

    /// Whether this hash should be re-hashed against [`Argon2Params::DEFAULT`].
    #[must_use]
    pub const fn needs_rehash(&self) -> bool {
        self.needs_rehash_for(Argon2Params::DEFAULT)
    }

    /// Whether this hash should be re-hashed to match `target` Argon2id parameters.
    #[must_use]
    pub const fn needs_rehash_for(&self, target: Argon2Params) -> bool {
        match self.algorithm {
            HashAlgorithm::Argon2id(c) => {
                c.memory_kib != target.memory_kib
                    || c.iterations != target.iterations
                    || c.parallelism != target.parallelism
            }
            HashAlgorithm::Pbkdf2Sha256 { .. } => true,
        }
    }

    /// Verifies `candidate` against this hash in constant time.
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

    /// Verifies `candidate` in constant time and upgrades to `target` if needed (#227).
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
            Ok(VerifyOutcome::ValidRehashed(Self::hash_argon2id(
                candidate, target,
            )?))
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

fn decode_tail<'a>(
    engine: &impl base64::Engine,
    parts: &mut impl Iterator<Item = &'a str>,
) -> Result<([u8; SALT_LEN], [u8; HASH_LEN]), SecretCodeError> {
    let salt_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
    let digest_b64 = parts.next().ok_or(SecretCodeError::MalformedHash)?;
    if parts.next().is_some() {
        return Err(SecretCodeError::MalformedHash);
    }
    let salt: [u8; SALT_LEN] = engine
        .decode(salt_b64)
        .map_err(|_| SecretCodeError::MalformedHash)?
        .try_into()
        .map_err(|_| SecretCodeError::MalformedHash)?;
    let digest: [u8; HASH_LEN] = engine
        .decode(digest_b64)
        .map_err(|_| SecretCodeError::MalformedHash)?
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
            HashAlgorithm::Argon2id(p) => s
                .field("scheme", &SCHEME_ARGON2ID)
                .field("memory_kib", &p.memory_kib)
                .field("iterations", &p.iterations)
                .field("parallelism", &p.parallelism),
            HashAlgorithm::Pbkdf2Sha256 { iterations } => s
                .field("scheme", &SCHEME_PBKDF2_SHA256)
                .field("iterations", &iterations),
        }
        .field("hash", &REDACTED_CODE)
        .finish()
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
        assert_eq!((&parsed, parsed.to_encoded()), (&h1, encoded));
        assert!(
            parsed.verify("Correct-Horse-42!")
                && !parsed.verify("Wrong-Horse-42!")
                && !parsed.verify("short")
        );
    }

    #[test]
    fn default_hash_and_known_answer_vector() {
        let h = SecretCodeHash::hash("BreakGlass#2026").unwrap();
        assert_eq!(
            (h.algorithm(), h.iterations(), h.needs_rehash()),
            (HashAlgorithm::Argon2id(Argon2Params::DEFAULT), 3, false)
        );
        assert!(
            h.to_encoded()
                .starts_with("$argon2id$v=19$m=65536,t=3,p=1$")
        );
        assert!(h.verify("BreakGlass#2026") && !h.verify("BreakGlass#2025"));

        let (salt, params) = (
            [0x02u8; SALT_LEN],
            Argon2Params {
                memory_kib: 32,
                iterations: 3,
                parallelism: 1,
            },
        );
        let derived =
            SecretCodeHash::derive_argon2id_with_salt(b"password1234", salt, params).unwrap();
        let reparsed = SecretCodeHash::parse(&derived.to_encoded()).unwrap();
        assert!(reparsed.verify("password1234") && !reparsed.verify("password1235"));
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
        assert!(legacy.needs_rehash() && legacy.needs_rehash_for(FAST_ARGON2));
        let encoded = legacy.to_encoded();
        assert!(encoded.starts_with("$pal-pbkdf2-sha256$i=100000$"));
        let parsed = SecretCodeHash::parse(&encoded).unwrap();
        assert_eq!(parsed, legacy);
        assert!(parsed.verify("Correct-Horse-42!"));
        assert_eq!(
            parsed.verify_and_upgrade("Wrong-Horse-42!", FAST_ARGON2),
            Ok(VerifyOutcome::Invalid)
        );
        let VerifyOutcome::ValidRehashed(upgraded) = parsed
            .verify_and_upgrade("Correct-Horse-42!", FAST_ARGON2)
            .unwrap()
        else {
            panic!("expected rehash")
        };
        assert!(
            upgraded.algorithm() == HashAlgorithm::Argon2id(FAST_ARGON2)
                && !upgraded.needs_rehash_for(FAST_ARGON2)
                && upgraded.verify("Correct-Horse-42!")
        );
        assert_eq!(
            upgraded.verify_and_upgrade("Correct-Horse-42!", FAST_ARGON2),
            Ok(VerifyOutcome::Valid)
        );
        let stronger = Argon2Params {
            memory_kib: 128,
            iterations: 2,
            parallelism: 1,
        };
        assert!(upgraded.needs_rehash_for(stronger));
        let VerifyOutcome::ValidRehashed(re) = upgraded
            .verify_and_upgrade("Correct-Horse-42!", stronger)
            .unwrap()
        else {
            panic!("expected rehash")
        };
        assert!(
            re.algorithm() == HashAlgorithm::Argon2id(stronger) && re.verify("Correct-Horse-42!")
        );
    }

    #[test]
    fn validation_malformed_and_redaction() {
        assert!(validate_secret("12345678").is_ok() && validate_secret(&"A".repeat(64)).is_ok());
        for bad in [
            "1234567",
            &"A".repeat(65),
            "has\nnewline",
            "has\x7fdelete",
            "non-ascii-é",
        ] {
            assert_eq!(validate_secret(bad), Err(SecretCodeError::InvalidSecret));
        }
        for iters in [MIN_ITERATIONS - 1, MAX_ITERATIONS + 1] {
            assert_eq!(
                SecretCodeHash::hash_with_iterations("ValidSecret1", iters),
                Err(SecretCodeError::InvalidIterations)
            );
        }
        for (m, t, p) in [
            (4, 1, 1),
            (MAX_ARGON2_MEMORY_KIB + 1, 1, 1),
            (64, 0, 1),
            (64, MAX_ARGON2_ITERATIONS + 1, 1),
            (64, 1, 0),
            (16, 1, 4),
        ] {
            assert_eq!(
                SecretCodeHash::hash_argon2id(
                    "ValidSecret1",
                    Argon2Params {
                        memory_kib: m,
                        iterations: t,
                        parallelism: p
                    }
                ),
                Err(SecretCodeError::InvalidParams)
            );
        }
        let good_p = SecretCodeHash::hash_with_iterations("ValidSecret1", MIN_ITERATIONS)
            .unwrap()
            .to_encoded();
        let good_a = SecretCodeHash::hash_argon2id("ValidSecret1", FAST_ARGON2)
            .unwrap()
            .to_encoded();
        let (s22, d43) = (
            "AAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        for bad in [
            "".into(),
            "plain-secret".into(),
            "$argon2id$i=100000$AAAA$BBBB".into(),
            format!("$argon2i$v=19$m=64,t=1,p=1${s22}${d43}"),
            format!("$argon2id$v=16$m=64,t=1,p=1${s22}${d43}"),
            format!("$argon2id$v=019$m=64,t=1,p=1${s22}${d43}"),
            format!("$argon2id$v=19$m=9999999,t=1,p=1${s22}${d43}"),
            format!("$argon2id$v=19$m=64,t=1,p=1,x=2${s22}${d43}"),
            format!("$argon2id$v=19$t=1,m=64,p=1${s22}${d43}"),
            format!("$pal-pbkdf2-sha256$i=99999${s22}${d43}"),
            format!("$pal-pbkdf2-sha256$i=0100000${s22}${d43}"),
            format!("$pal-pbkdf2-sha256$i=100000$short${d43}"),
            format!("{good_p}$extra"),
            format!("{good_a}$extra"),
        ] {
            assert_eq!(
                SecretCodeHash::parse(&bad),
                Err(SecretCodeError::MalformedHash),
                "{bad}"
            );
        }
        for h in [
            SecretCodeHash::hash_argon2id("CanarySecret99", FAST_ARGON2).unwrap(),
            SecretCodeHash::hash_with_iterations("CanarySecret99", MIN_ITERATIONS).unwrap(),
        ] {
            let encoded = h.to_encoded();
            let parts: Vec<&str> = encoded.split('$').collect();
            let dbg = format!("{h:?}");
            assert!(
                dbg.contains(REDACTED_CODE) && parts.iter().rev().take(2).all(|p| !dbg.contains(p))
            );
        }
        for bad in [
            "Ab1!Ab1!Ab1!Ab",
            "AllLowerAndUPPERonly",
            "onlylower1234567890",
            "ValidPass#12345\n",
            &format!("Ab1!{}", "a".repeat(61)),
        ] {
            assert_eq!(
                validate_cli_password(bad),
                Err(SecretCodeError::WeakCliPassword)
            );
        }
        assert!(
            validate_cli_password("CorrectHorse123").is_ok()
                && validate_cli_password("correct-horse-9").is_ok()
        );
        let h = SecretCodeHash::hash_cli_password_with_params("CorrectHorse#2026", FAST_ARGON2)
            .unwrap();
        assert!(h.verify("CorrectHorse#2026") && !h.verify("WrongHorse#2026!"));
    }
}
