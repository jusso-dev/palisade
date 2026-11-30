//! Encrypted private-key files and [`FileSigner`] (#224, #227).
//!
//! [`SoftwareSigner`] holds keys in memory; for labs, ceremonies and
//! file-backed deployments that do not yet have an HSM or cloud KMS, keys
//! stored on disk are sealed with a passphrase-derived AES-256-GCM key:
//!
//! # Format (`PLSK`)
//!
//! All integers are big-endian.
//!
//! ```text
//! header = "PLSK" version:u8 (= 1) kdf_id:u8 (= 1, PBKDF2-HMAC-SHA256)
//!          iterations:u32 salt:[u8;16]
//!          purpose:u8 algorithm:u8
//! body   = nonce:[u8;12] ciphertext tag:[u8;16]
//! ```
//!
//! - The additional authenticated data is `"palisade-sealed-key-v1\0"`
//!   followed by the 28-byte header, so magic, version, KDF parameters,
//!   salt, key purpose and signature algorithm cannot be modified without
//!   failing the GCM tag.
//! - Each sealed file uses a fresh random 16-byte salt and a fresh random
//!   12-byte nonce (drawn inside the crate's `crypto` module, never supplied
//!   by callers).
//!   Because every seal derives a unique key from its fresh salt and seals
//!   exactly once, ADR 0017's 2^32 per-key seal bound holds trivially.
//! - `iterations` must be within [`MIN_ITERATIONS`]..=[`MAX_ITERATIONS`]
//!   (default [`DEFAULT_ITERATIONS`] = 600,000, matching OWASP's PBKDF2-SHA256
//!   floor while bounding CPU cost on untrusted input).

#![forbid(unsafe_code)]

use std::fmt;
use std::num::NonZeroU32;
use std::path::Path;

use zeroize::Zeroizing;

use super::Domain;
use super::crypto::{self, AeadKey, NONCE_LEN, Rng, TAG_LEN};
use super::key::{KeyError, KeyPurpose, Kid, PublicKey, SignatureAlgorithm};
use super::signer::{Signature, Signer, SignerError, SoftwareSigner};

/// The sealed-key file magic bytes.
pub const MAGIC: [u8; 4] = *b"PLSK";
/// The current sealed-key format version.
pub const FORMAT_VERSION: u8 = 1;
/// KDF identifier for PBKDF2-HMAC-SHA256.
pub const KDF_PBKDF2_SHA256: u8 = 1;
/// The salt length in bytes.
pub const SALT_LEN: usize = 16;
/// The fixed header length in bytes.
pub const HEADER_LEN: usize = 4 + 1 + 1 + 4 + SALT_LEN + 1 + 1;
/// Minimum encoded size of a sealed key (header + nonce + empty plaintext + tag).
pub const MIN_SEALED_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;
/// Maximum accepted sealed-key file size (64 KiB; a P-384 or Ed25519 PKCS#8
/// key is well under 512 bytes).
pub const MAX_SEALED_LEN: usize = 64 * 1024;

/// Default PBKDF2-HMAC-SHA256 iteration count.
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// Lowest PBKDF2-HMAC-SHA256 iteration count accepted in production.
pub const MIN_ITERATIONS: u32 = 600_000;
/// Highest PBKDF2-HMAC-SHA256 iteration count accepted, to bound CPU cost
/// when parsing untrusted input.
pub const MAX_ITERATIONS: u32 = 5_000_000;

const DOMAIN: &[u8] = b"palisade-sealed-key-v1\0";

/// Why sealing, decoding or opening a sealed key failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealedKeyError {
    /// The passphrase is empty.
    EmptyPassphrase,
    /// The key's purpose does not allow the signature algorithm.
    Key(KeyError),
    /// The iteration count is outside `[MIN_ITERATIONS, MAX_ITERATIONS]`.
    InvalidIterations(u32),
    /// The input is not a valid `PLSK` v1 file.
    Malformed(&'static str),
    /// The GCM tag failed: wrong passphrase or tampered header/ciphertext.
    Authentication,
    /// The decrypted bytes could not be imported into the signer.
    Signer(SignerError),
    /// Reading the file from disk failed.
    Io(String),
    /// The OS secure random source or key generation failed.
    Crypto(&'static str),
}

impl fmt::Display for SealedKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPassphrase => f.write_str("sealed key passphrase must not be empty"),
            Self::Key(e) => write!(f, "{e}"),
            Self::InvalidIterations(n) => write!(
                f,
                "PBKDF2 iteration count {n} is outside {MIN_ITERATIONS}..={MAX_ITERATIONS}"
            ),
            Self::Malformed(reason) => write!(f, "malformed sealed key file: {reason}"),
            Self::Authentication => {
                f.write_str("sealed key did not authenticate (wrong passphrase or modified file)")
            }
            Self::Signer(e) => write!(f, "sealed key could not be loaded: {e}"),
            Self::Io(e) => write!(f, "cannot read sealed key file: {e}"),
            Self::Crypto(e) => write!(f, "cryptographic failure: {e}"),
        }
    }
}

impl std::error::Error for SealedKeyError {}

/// The authenticated metadata header of a sealed-key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedKeyHeader {
    /// Format version (always [`FORMAT_VERSION`]).
    pub version: u8,
    /// KDF identifier (always [`KDF_PBKDF2_SHA256`]).
    pub kdf_id: u8,
    /// PBKDF2-HMAC-SHA256 iteration count.
    pub iterations: u32,
    /// Random 16-byte KDF salt.
    pub salt: [u8; SALT_LEN],
    /// The signing purpose bound to the key.
    pub purpose: KeyPurpose,
    /// The signature algorithm bound to the key.
    pub algorithm: SignatureAlgorithm,
}

impl SealedKeyHeader {
    /// Encodes the header to its canonical 28-byte representation.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let mut cursor = 0usize;
        let mut write = |src: &[u8]| {
            if let Some(dst) = out.get_mut(cursor..cursor + src.len()) {
                dst.copy_from_slice(src);
                cursor += src.len();
            }
        };
        write(&MAGIC);
        write(&[self.version, self.kdf_id]);
        write(&self.iterations.to_be_bytes());
        write(&self.salt);
        write(&[self.purpose.code(), self.algorithm.code()]);
        out
    }
}

/// Decodes and validates the header of a sealed-key file without running the
/// KDF.
///
/// # Errors
///
/// [`SealedKeyError::Malformed`] or [`SealedKeyError::InvalidIterations`] or
/// [`SealedKeyError::Key`] if any header field is invalid.
pub fn decode_header(bytes: &[u8]) -> Result<SealedKeyHeader, SealedKeyError> {
    decode_header_with_floor(bytes, MIN_ITERATIONS)
}

fn decode_header_with_floor(
    bytes: &[u8],
    min_iterations: u32,
) -> Result<SealedKeyHeader, SealedKeyError> {
    if bytes.len() < MIN_SEALED_LEN {
        return Err(SealedKeyError::Malformed("too short"));
    }
    if bytes.len() > MAX_SEALED_LEN {
        return Err(SealedKeyError::Malformed("exceeds maximum size"));
    }
    let header = bytes
        .get(..HEADER_LEN)
        .ok_or(SealedKeyError::Malformed("missing header"))?;
    let magic = header
        .get(..4)
        .ok_or(SealedKeyError::Malformed("missing magic"))?;
    if magic != MAGIC {
        return Err(SealedKeyError::Malformed("wrong magic"));
    }
    let version = *header
        .get(4)
        .ok_or(SealedKeyError::Malformed("missing version"))?;
    if version != FORMAT_VERSION {
        return Err(SealedKeyError::Malformed("unsupported version"));
    }
    let kdf_id = *header
        .get(5)
        .ok_or(SealedKeyError::Malformed("missing kdf id"))?;
    if kdf_id != KDF_PBKDF2_SHA256 {
        return Err(SealedKeyError::Malformed("unsupported kdf"));
    }
    let iter_bytes: [u8; 4] = header
        .get(6..10)
        .and_then(|s| s.try_into().ok())
        .ok_or(SealedKeyError::Malformed("missing iterations"))?;
    let iterations = u32::from_be_bytes(iter_bytes);
    if iterations < min_iterations || iterations > MAX_ITERATIONS {
        return Err(SealedKeyError::InvalidIterations(iterations));
    }
    let salt: [u8; SALT_LEN] = header
        .get(10..10 + SALT_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(SealedKeyError::Malformed("missing salt"))?;
    let purpose_code = *header
        .get(10 + SALT_LEN)
        .ok_or(SealedKeyError::Malformed("missing purpose"))?;
    let alg_code = *header
        .get(11 + SALT_LEN)
        .ok_or(SealedKeyError::Malformed("missing algorithm"))?;
    let purpose = KeyPurpose::from_code(purpose_code)
        .ok_or(SealedKeyError::Malformed("unknown key purpose"))?;
    let algorithm = SignatureAlgorithm::from_code(alg_code)
        .ok_or(SealedKeyError::Malformed("unknown signature algorithm"))?;
    let key_alg = algorithm.key_algorithm();
    if !purpose.allows(key_alg) {
        return Err(SealedKeyError::Key(KeyError::AlgorithmNotAllowed {
            purpose,
            algorithm: key_alg,
        }));
    }
    Ok(SealedKeyHeader {
        version,
        kdf_id,
        iterations,
        salt,
        purpose,
        algorithm,
    })
}

fn aad(header: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len().saturating_add(header.len()));
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(header);
    out
}

/// Seals an unencrypted PKCS#8 private key under `passphrase` using
/// [`DEFAULT_ITERATIONS`].
///
/// # Errors
///
/// [`SealedKeyError`] if the passphrase is empty, the purpose does not allow
/// `algorithm`, or sealing fails.
pub fn seal_pkcs8(
    purpose: KeyPurpose,
    algorithm: SignatureAlgorithm,
    pkcs8_der: &[u8],
    passphrase: &[u8],
) -> Result<Vec<u8>, SealedKeyError> {
    seal_pkcs8_with_iterations(
        purpose,
        algorithm,
        pkcs8_der,
        passphrase,
        DEFAULT_ITERATIONS,
        MIN_ITERATIONS,
    )
}

fn seal_pkcs8_with_iterations(
    purpose: KeyPurpose,
    algorithm: SignatureAlgorithm,
    pkcs8_der: &[u8],
    passphrase: &[u8],
    iterations: u32,
    min_iterations: u32,
) -> Result<Vec<u8>, SealedKeyError> {
    if passphrase.is_empty() {
        return Err(SealedKeyError::EmptyPassphrase);
    }
    if iterations < min_iterations || iterations > MAX_ITERATIONS {
        return Err(SealedKeyError::InvalidIterations(iterations));
    }
    let key_alg = algorithm.key_algorithm();
    if !purpose.allows(key_alg) {
        return Err(SealedKeyError::Key(KeyError::AlgorithmNotAllowed {
            purpose,
            algorithm: key_alg,
        }));
    }
    if pkcs8_der.is_empty() {
        return Err(SealedKeyError::Malformed("empty key payload"));
    }
    if HEADER_LEN
        .saturating_add(NONCE_LEN)
        .saturating_add(pkcs8_der.len())
        .saturating_add(TAG_LEN)
        > MAX_SEALED_LEN
    {
        return Err(SealedKeyError::Malformed("key payload too large"));
    }

    let mut salt = [0u8; SALT_LEN];
    crypto::random(&mut salt).map_err(|e| SealedKeyError::Crypto(e.0))?;
    let header = SealedKeyHeader {
        version: FORMAT_VERSION,
        kdf_id: KDF_PBKDF2_SHA256,
        iterations,
        salt,
        purpose,
        algorithm,
    };
    let header_bytes = header.encode();
    let iter_nz =
        NonZeroU32::new(iterations).ok_or(SealedKeyError::InvalidIterations(iterations))?;

    let mut derived = Zeroizing::new([0u8; 32]);
    crypto::pbkdf2_hmac_sha256(passphrase, &salt, iter_nz, &mut derived);
    let aead = AeadKey::new(&derived).map_err(|e| SealedKeyError::Crypto(e.0))?;
    let body = aead
        .seal(&aad(&header_bytes), pkcs8_der)
        .map_err(|e| SealedKeyError::Crypto(e.0))?;

    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(body.len()));
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a sealed-key file and returns its authenticated header and decrypted
/// PKCS#8 bytes (wrapped in [`Zeroizing`]).
///
/// # Errors
///
/// [`SealedKeyError`] on bad format, disallowed parameters, empty passphrase
/// or failed GCM authentication.
pub fn open_pkcs8(
    sealed: &[u8],
    passphrase: &[u8],
) -> Result<(SealedKeyHeader, Zeroizing<Vec<u8>>), SealedKeyError> {
    open_pkcs8_with_floor(sealed, passphrase, MIN_ITERATIONS)
}

fn open_pkcs8_with_floor(
    sealed: &[u8],
    passphrase: &[u8],
    min_iterations: u32,
) -> Result<(SealedKeyHeader, Zeroizing<Vec<u8>>), SealedKeyError> {
    if passphrase.is_empty() {
        return Err(SealedKeyError::EmptyPassphrase);
    }
    let header = decode_header_with_floor(sealed, min_iterations)?;
    let (header_bytes, body) = sealed
        .split_at_checked(HEADER_LEN)
        .ok_or(SealedKeyError::Malformed("missing body"))?;
    let iter_nz = NonZeroU32::new(header.iterations)
        .ok_or(SealedKeyError::InvalidIterations(header.iterations))?;

    let mut derived = Zeroizing::new([0u8; 32]);
    crypto::pbkdf2_hmac_sha256(passphrase, &header.salt, iter_nz, &mut derived);
    let aead = AeadKey::new(&derived).map_err(|e| SealedKeyError::Crypto(e.0))?;
    let plaintext = aead
        .open(&aad(header_bytes), body)
        .ok_or(SealedKeyError::Authentication)?;
    Ok((header, Zeroizing::new(plaintext)))
}

/// A [`Signer`] backed by passphrase-encrypted key files (#224, #227).
///
/// Decrypted private keys are imported into an inner [`SoftwareSigner`] and
/// their plaintext PKCS#8 buffers are zeroised immediately. `Debug` prints
/// only key IDs and purposes, never key material or passphrases.
pub struct FileSigner {
    inner: SoftwareSigner,
}

impl FileSigner {
    /// An empty file-backed signer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: SoftwareSigner::new(),
        }
    }

    /// Generates a new signing key, seals it under `passphrase`, loads it
    /// into this signer and returns `(kid, sealed_bytes)`.
    ///
    /// # Errors
    ///
    /// [`SealedKeyError`] if key generation, sealing or import fails.
    pub fn generate_sealed(
        &mut self,
        purpose: KeyPurpose,
        algorithm: SignatureAlgorithm,
        passphrase: &[u8],
    ) -> Result<(Kid, Vec<u8>), SealedKeyError> {
        self.generate_sealed_with_iterations(
            purpose,
            algorithm,
            passphrase,
            DEFAULT_ITERATIONS,
            MIN_ITERATIONS,
        )
    }

    fn generate_sealed_with_iterations(
        &mut self,
        purpose: KeyPurpose,
        algorithm: SignatureAlgorithm,
        passphrase: &[u8],
        iterations: u32,
        min_iterations: u32,
    ) -> Result<(Kid, Vec<u8>), SealedKeyError> {
        if passphrase.is_empty() {
            return Err(SealedKeyError::EmptyPassphrase);
        }
        let key_alg = algorithm.key_algorithm();
        if !purpose.allows(key_alg) {
            return Err(SealedKeyError::Key(KeyError::AlgorithmNotAllowed {
                purpose,
                algorithm: key_alg,
            }));
        }
        let rng = Rng::new();
        let pkcs8 = Zeroizing::new(
            crypto::generate_pkcs8(algorithm, &rng).map_err(|e| SealedKeyError::Crypto(e.0))?,
        );
        let sealed = seal_pkcs8_with_iterations(
            purpose,
            algorithm,
            &pkcs8,
            passphrase,
            iterations,
            min_iterations,
        )?;
        let kid = self
            .inner
            .import_pkcs8(purpose, algorithm, &pkcs8)
            .map_err(SealedKeyError::Signer)?;
        Ok((kid, sealed))
    }

    /// Opens a sealed-key blob and adds the key to this signer.
    ///
    /// # Errors
    ///
    /// [`SealedKeyError`] if opening or importing fails.
    pub fn add_sealed_bytes(
        &mut self,
        sealed: &[u8],
        passphrase: &[u8],
    ) -> Result<Kid, SealedKeyError> {
        self.add_sealed_bytes_with_floor(sealed, passphrase, MIN_ITERATIONS)
    }

    fn add_sealed_bytes_with_floor(
        &mut self,
        sealed: &[u8],
        passphrase: &[u8],
        min_iterations: u32,
    ) -> Result<Kid, SealedKeyError> {
        let (header, pkcs8) = open_pkcs8_with_floor(sealed, passphrase, min_iterations)?;
        self.inner
            .import_pkcs8(header.purpose, header.algorithm, &pkcs8)
            .map_err(SealedKeyError::Signer)
    }

    /// Reads a sealed-key file from `path` (bounded to [`MAX_SEALED_LEN`])
    /// and adds the key to this signer.
    ///
    /// # Errors
    ///
    /// [`SealedKeyError::Io`] if reading fails, or any error from
    /// [`Self::add_sealed_bytes`].
    pub fn add_sealed_file(
        &mut self,
        path: &Path,
        passphrase: &[u8],
    ) -> Result<Kid, SealedKeyError> {
        use std::io::Read as _;
        let file = std::fs::File::open(path).map_err(|e| SealedKeyError::Io(e.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| SealedKeyError::Io(e.to_string()))?;
        if !meta.is_file() {
            return Err(SealedKeyError::Io("not a regular file".to_owned()));
        }
        if meta.len() > MAX_SEALED_LEN as u64 {
            return Err(SealedKeyError::Malformed("exceeds maximum size"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_SEALED_LEN.saturating_add(1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| SealedKeyError::Io(e.to_string()))?;
        if bytes.len() > MAX_SEALED_LEN {
            return Err(SealedKeyError::Malformed("exceeds maximum size"));
        }
        self.add_sealed_bytes(&bytes, passphrase)
    }

    /// Opens a single sealed-key blob into a new [`FileSigner`].
    ///
    /// # Errors
    ///
    /// As [`Self::add_sealed_bytes`].
    pub fn open_bytes(sealed: &[u8], passphrase: &[u8]) -> Result<(Self, Kid), SealedKeyError> {
        let mut signer = Self::new();
        let kid = signer.add_sealed_bytes(sealed, passphrase)?;
        Ok((signer, kid))
    }

    /// Opens a single sealed-key file into a new [`FileSigner`].
    ///
    /// # Errors
    ///
    /// As [`Self::add_sealed_file`].
    pub fn open_file(path: &Path, passphrase: &[u8]) -> Result<(Self, Kid), SealedKeyError> {
        let mut signer = Self::new();
        let kid = signer.add_sealed_file(path, passphrase)?;
        Ok((signer, kid))
    }

    /// The IDs of the keys held, in order.
    pub fn kids(&self) -> impl Iterator<Item = Kid> + '_ {
        self.inner.kids()
    }
}

impl Default for FileSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for FileSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FileSigner").field(&self.inner).finish()
    }
}

impl Signer for FileSigner {
    fn public_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.inner.public_key(kid)
    }

    fn purpose(&self, kid: &Kid) -> Option<KeyPurpose> {
        self.inner.purpose(kid)
    }

    fn sign(&self, kid: &Kid, domain: Domain, payload: &[u8]) -> Result<Signature, SignerError> {
        self.inner.sign(kid, domain, payload)
    }

    fn sign_x509(&self, kid: &Kid, tbs: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.inner.sign_x509(kid, tbs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST_ITERS: u32 = 1_000;

    #[test]
    fn default_iterations_round_trip_p384() {
        let passphrase = b"correct-horse-battery-staple-test-only";
        let mut writer = FileSigner::new();
        let (kid, sealed) = writer
            .generate_sealed(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                passphrase,
            )
            .unwrap();

        let header = decode_header(&sealed).unwrap();
        assert_eq!(header.version, FORMAT_VERSION);
        assert_eq!(header.kdf_id, KDF_PBKDF2_SHA256);
        assert_eq!(header.iterations, DEFAULT_ITERATIONS);
        assert_eq!(header.purpose, KeyPurpose::PolicySigning);
        assert_eq!(header.algorithm, SignatureAlgorithm::EcdsaP384Sha384);

        let (reader, opened_kid) = FileSigner::open_bytes(&sealed, passphrase).unwrap();
        assert_eq!(opened_kid, kid);
        assert_eq!(reader.public_key(&kid), writer.public_key(&kid));
        assert_eq!(reader.purpose(&kid), Some(KeyPurpose::PolicySigning));

        let payload = b"canonical-policy-bundle-bytes";
        let sig = reader.sign(&kid, Domain::Policy, payload).unwrap();
        assert!(reader.public_key(&kid).unwrap().verify(
            sig.algorithm(),
            Domain::Policy,
            payload,
            sig.bytes()
        ));
    }

    #[test]
    fn round_trip_ed25519_and_wrong_passphrase_rejected() {
        let passphrase = b"passphrase-one";
        let mut writer = FileSigner::new();
        let (kid, sealed) = writer
            .generate_sealed_with_iterations(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::Ed25519,
                passphrase,
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();

        let err = open_pkcs8_with_floor(&sealed, b"passphrase-two", FAST_ITERS).unwrap_err();
        assert_eq!(err, SealedKeyError::Authentication);

        let mut reader = FileSigner::new();
        let opened = reader
            .add_sealed_bytes_with_floor(&sealed, passphrase, FAST_ITERS)
            .unwrap();
        assert_eq!(opened, kid);

        // Duplicate load fails closed.
        let dup = reader
            .add_sealed_bytes_with_floor(&sealed, passphrase, FAST_ITERS)
            .unwrap_err();
        assert_eq!(dup, SealedKeyError::Signer(SignerError::DuplicateKey(kid)));
    }

    #[test]
    fn tampering_any_byte_fails_authentication_or_decode() {
        let passphrase = b"tamper-test-passphrase";
        let mut writer = FileSigner::new();
        let (_kid, sealed) = writer
            .generate_sealed_with_iterations(
                KeyPurpose::RootCa,
                SignatureAlgorithm::EcdsaP384Sha384,
                passphrase,
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();

        for i in 0..sealed.len() {
            let mut mutated = sealed.clone();
            if let Some(byte) = mutated.get_mut(i) {
                *byte ^= 0x01;
            }
            let res = open_pkcs8_with_floor(&mutated, passphrase, FAST_ITERS);
            assert!(
                res.is_err(),
                "bit flip at byte {i} was unexpectedly accepted"
            );
        }
    }

    #[test]
    fn purpose_swap_in_header_is_authenticated() {
        let passphrase = b"purpose-bind-passphrase";
        let mut writer = FileSigner::new();
        let (_kid, mut sealed) = writer
            .generate_sealed_with_iterations(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                passphrase,
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();

        // Replace PolicySigning with RootCa in the header.
        if let Some(slot) = sealed.get_mut(10 + SALT_LEN) {
            *slot = KeyPurpose::RootCa.code();
        }
        let err = open_pkcs8_with_floor(&sealed, passphrase, FAST_ITERS).unwrap_err();
        assert_eq!(err, SealedKeyError::Authentication);
    }

    #[test]
    fn rejects_empty_passphrase_and_low_or_high_iterations() {
        let pkcs8 = crypto::test_pkcs8(SignatureAlgorithm::EcdsaP384Sha384);
        assert_eq!(
            seal_pkcs8(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                &pkcs8,
                b"",
            )
            .unwrap_err(),
            SealedKeyError::EmptyPassphrase
        );
        assert_eq!(
            seal_pkcs8_with_iterations(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                &pkcs8,
                b"pw",
                100_000,
                MIN_ITERATIONS,
            )
            .unwrap_err(),
            SealedKeyError::InvalidIterations(100_000)
        );
        assert_eq!(
            seal_pkcs8_with_iterations(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
                &pkcs8,
                b"pw",
                MAX_ITERATIONS + 1,
                MIN_ITERATIONS,
            )
            .unwrap_err(),
            SealedKeyError::InvalidIterations(MAX_ITERATIONS + 1)
        );
    }

    #[test]
    fn rejects_disallowed_purpose_algorithm_combination() {
        let pkcs8 = crypto::test_pkcs8(SignatureAlgorithm::Ed25519);
        let err = seal_pkcs8(
            KeyPurpose::RootCa,
            SignatureAlgorithm::Ed25519,
            &pkcs8,
            b"pw",
        )
        .unwrap_err();
        assert!(matches!(err, SealedKeyError::Key(_)));
    }

    #[test]
    fn debug_never_prints_passphrase_or_key_bytes() {
        let passphrase = b"canary-passphrase-never-logged";
        let mut signer = FileSigner::new();
        let (_kid, _sealed) = signer
            .generate_sealed_with_iterations(
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::EcdsaP384Sha384,
                passphrase,
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();
        let shown = format!("{signer:?}");
        assert!(!shown.contains("canary"));
        assert!(shown.contains("FileSigner"));
    }

    #[test]
    fn fresh_salt_and_nonce_on_every_seal() {
        let pkcs8 = crypto::test_pkcs8(SignatureAlgorithm::Ed25519);
        let a = seal_pkcs8_with_iterations(
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::Ed25519,
            &pkcs8,
            b"same-passphrase",
            FAST_ITERS,
            FAST_ITERS,
        )
        .unwrap();
        let b = seal_pkcs8_with_iterations(
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::Ed25519,
            &pkcs8,
            b"same-passphrase",
            FAST_ITERS,
            FAST_ITERS,
        )
        .unwrap();
        assert_ne!(a, b);
        let ha = decode_header_with_floor(&a, FAST_ITERS).unwrap();
        let hb = decode_header_with_floor(&b, FAST_ITERS).unwrap();
        assert_ne!(ha.salt, hb.salt);
        assert_ne!(
            a.get(HEADER_LEN..HEADER_LEN + NONCE_LEN),
            b.get(HEADER_LEN..HEADER_LEN + NONCE_LEN)
        );
    }
}
