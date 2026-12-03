//! Encrypted private-key files and [`FileSigner`] (#224, #227).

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
/// Minimum encoded size of a sealed key.
pub const MIN_SEALED_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;
/// Maximum accepted sealed-key file size (64 KiB).
pub const MAX_SEALED_LEN: usize = 64 * 1024;
/// Default PBKDF2-HMAC-SHA256 iteration count.
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// Lowest PBKDF2-HMAC-SHA256 iteration count accepted in production.
pub const MIN_ITERATIONS: u32 = 600_000;
/// Highest PBKDF2-HMAC-SHA256 iteration count accepted.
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

crate::impl_display_error!(SealedKeyError {
    Self::EmptyPassphrase => "sealed key passphrase must not be empty",
    Self::Key(e) => "{e}",
    Self::InvalidIterations(n) => "PBKDF2 iteration count {n} is outside {MIN_ITERATIONS}..={MAX_ITERATIONS}",
    Self::Malformed(reason) => "malformed sealed key file: {reason}",
    Self::Authentication => "sealed key did not authenticate (wrong passphrase or modified file)",
    Self::Signer(e) => "sealed key could not be loaded: {e}",
    Self::Io(e) => "cannot read sealed key file: {e}",
    Self::Crypto(e) => "cryptographic failure: {e}",
});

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
        let mut pos = 0usize;
        for chunk in [
            &MAGIC[..],
            &[self.version, self.kdf_id],
            &self.iterations.to_be_bytes(),
            &self.salt,
            &[self.purpose.code(), self.algorithm.code()],
        ] {
            if let Some(dst) = out.get_mut(pos..pos + chunk.len()) {
                dst.copy_from_slice(chunk);
                pos += chunk.len();
            }
        }
        out
    }
}

/// Decodes and validates the header of a sealed-key file without running the KDF.
pub fn decode_header(bytes: &[u8]) -> Result<SealedKeyHeader, SealedKeyError> {
    decode_header_with_floor(bytes, MIN_ITERATIONS)
}

fn decode_header_with_floor(
    bytes: &[u8],
    min_iterations: u32,
) -> Result<SealedKeyHeader, SealedKeyError> {
    use SealedKeyError::Malformed as M;
    if bytes.len() < MIN_SEALED_LEN {
        return Err(M("too short"));
    }
    if bytes.len() > MAX_SEALED_LEN {
        return Err(M("exceeds maximum size"));
    }
    let mut r = crate::ByteReader(bytes.get(..HEADER_LEN).ok_or(M("missing header"))?);
    if r.array::<4, _>(M("missing magic"))? != MAGIC {
        return Err(M("wrong magic"));
    }
    let version = r.u8(M("missing version"))?;
    if version != FORMAT_VERSION {
        return Err(M("unsupported version"));
    }
    let kdf_id = r.u8(M("missing kdf id"))?;
    if kdf_id != KDF_PBKDF2_SHA256 {
        return Err(M("unsupported kdf"));
    }
    let iterations = r.u32_be(M("missing iterations"))?;
    if !(min_iterations..=MAX_ITERATIONS).contains(&iterations) {
        return Err(SealedKeyError::InvalidIterations(iterations));
    }
    let salt = r.array::<SALT_LEN, _>(M("missing salt"))?;
    let purpose =
        KeyPurpose::from_code(r.u8(M("missing purpose"))?).ok_or(M("unknown key purpose"))?;
    let algorithm = SignatureAlgorithm::from_code(r.u8(M("missing algorithm"))?)
        .ok_or(M("unknown signature algorithm"))?;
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
    let mut out = Vec::with_capacity(DOMAIN.len() + header.len());
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(header);
    out
}

fn derive_aead(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<AeadKey, SealedKeyError> {
    let iter_nz =
        NonZeroU32::new(iterations).ok_or(SealedKeyError::InvalidIterations(iterations))?;
    let mut derived = Zeroizing::new([0u8; 32]);
    crypto::pbkdf2_hmac_sha256(passphrase, salt, iter_nz, &mut derived);
    AeadKey::new(&derived).map_err(|e| SealedKeyError::Crypto(e.0))
}

/// Seals an unencrypted PKCS#8 private key under `passphrase` using [`DEFAULT_ITERATIONS`].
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
    if !(min_iterations..=MAX_ITERATIONS).contains(&iterations) {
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
    let header_bytes = SealedKeyHeader {
        version: FORMAT_VERSION,
        kdf_id: KDF_PBKDF2_SHA256,
        iterations,
        salt,
        purpose,
        algorithm,
    }
    .encode();
    let body = derive_aead(passphrase, &salt, iterations)?
        .seal(&aad(&header_bytes), pkcs8_der)
        .map_err(|e| SealedKeyError::Crypto(e.0))?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a sealed-key file and returns its authenticated header and decrypted PKCS#8 bytes.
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
    let plaintext = derive_aead(passphrase, &header.salt, header.iterations)?
        .open(&aad(header_bytes), body)
        .ok_or(SealedKeyError::Authentication)?;
    Ok((header, Zeroizing::new(plaintext)))
}

/// A [`Signer`] backed by passphrase-encrypted key files (#224, #227).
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

    /// Generates a new signing key, seals it under `passphrase`, loads it and returns `(kid, sealed_bytes)`.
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
        let pkcs8 = Zeroizing::new(
            crypto::generate_pkcs8(algorithm, &Rng::new())
                .map_err(|e| SealedKeyError::Crypto(e.0))?,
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

    /// Reads a sealed-key file from `path` (bounded to [`MAX_SEALED_LEN`]) and adds the key to this signer.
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
    pub fn open_bytes(sealed: &[u8], passphrase: &[u8]) -> Result<(Self, Kid), SealedKeyError> {
        let mut signer = Self::new();
        let kid = signer.add_sealed_bytes(sealed, passphrase)?;
        Ok((signer, kid))
    }

    /// Opens a single sealed-key file into a new [`FileSigner`].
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
    const P384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;
    const ED: SignatureAlgorithm = SignatureAlgorithm::Ed25519;

    #[test]
    fn default_iterations_round_trip_p384() {
        let pw = b"correct-horse-battery-staple-test-only";
        let mut writer = FileSigner::new();
        let (kid, sealed) = writer
            .generate_sealed(KeyPurpose::PolicySigning, P384, pw)
            .unwrap();
        let h = decode_header(&sealed).unwrap();
        assert_eq!(
            (h.version, h.kdf_id, h.iterations, h.purpose, h.algorithm),
            (
                FORMAT_VERSION,
                KDF_PBKDF2_SHA256,
                DEFAULT_ITERATIONS,
                KeyPurpose::PolicySigning,
                P384
            )
        );
        let (reader, opened_kid) = FileSigner::open_bytes(&sealed, pw).unwrap();
        assert_eq!(
            (opened_kid, reader.public_key(&kid), reader.purpose(&kid)),
            (
                kid,
                writer.public_key(&kid),
                Some(KeyPurpose::PolicySigning)
            )
        );
        let sig = reader
            .sign(&kid, Domain::Policy, b"canonical-policy-bundle-bytes")
            .unwrap();
        assert!(reader.public_key(&kid).unwrap().verify(
            sig.algorithm(),
            Domain::Policy,
            b"canonical-policy-bundle-bytes",
            sig.bytes()
        ));
    }

    #[test]
    fn ed25519_tamper_purpose_swap_and_validation() {
        let pw = b"passphrase-one";
        let (kid, sealed) = FileSigner::new()
            .generate_sealed_with_iterations(
                KeyPurpose::PolicySigning,
                ED,
                pw,
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();
        assert_eq!(
            open_pkcs8_with_floor(&sealed, b"passphrase-two", FAST_ITERS).unwrap_err(),
            SealedKeyError::Authentication
        );
        let mut reader = FileSigner::new();
        assert_eq!(
            reader
                .add_sealed_bytes_with_floor(&sealed, pw, FAST_ITERS)
                .unwrap(),
            kid
        );
        assert_eq!(
            reader
                .add_sealed_bytes_with_floor(&sealed, pw, FAST_ITERS)
                .unwrap_err(),
            SealedKeyError::Signer(SignerError::DuplicateKey(kid))
        );

        let (_, p384_sealed) = FileSigner::new()
            .generate_sealed_with_iterations(KeyPurpose::RootCa, P384, pw, FAST_ITERS, FAST_ITERS)
            .unwrap();
        for i in 0..p384_sealed.len() {
            let mut m = p384_sealed.clone();
            if let Some(b) = m.get_mut(i) {
                *b ^= 0x01;
            }
            assert!(
                open_pkcs8_with_floor(&m, pw, FAST_ITERS).is_err(),
                "byte {i}"
            );
        }
        let (_, mut swap) = FileSigner::new()
            .generate_sealed_with_iterations(
                KeyPurpose::PolicySigning,
                P384,
                pw,
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();
        if let Some(slot) = swap.get_mut(10 + SALT_LEN) {
            *slot = KeyPurpose::RootCa.code();
        }
        assert_eq!(
            open_pkcs8_with_floor(&swap, pw, FAST_ITERS).unwrap_err(),
            SealedKeyError::Authentication
        );

        let pkcs8 = crypto::test_pkcs8(P384);
        assert_eq!(
            seal_pkcs8(KeyPurpose::PolicySigning, P384, &pkcs8, b"").unwrap_err(),
            SealedKeyError::EmptyPassphrase
        );
        for iters in [100_000, MAX_ITERATIONS + 1] {
            assert_eq!(
                seal_pkcs8_with_iterations(
                    KeyPurpose::PolicySigning,
                    P384,
                    &pkcs8,
                    b"pw",
                    iters,
                    MIN_ITERATIONS
                )
                .unwrap_err(),
                SealedKeyError::InvalidIterations(iters)
            );
        }
        assert!(matches!(
            seal_pkcs8(KeyPurpose::RootCa, ED, &crypto::test_pkcs8(ED), b"pw").unwrap_err(),
            SealedKeyError::Key(_)
        ));

        let mut dbg_signer = FileSigner::new();
        let _ = dbg_signer
            .generate_sealed_with_iterations(
                KeyPurpose::UnlockToken,
                P384,
                b"canary-passphrase",
                FAST_ITERS,
                FAST_ITERS,
            )
            .unwrap();
        let shown = format!("{dbg_signer:?}");
        assert!(!shown.contains("canary") && shown.contains("FileSigner"));

        let ed_pkcs8 = crypto::test_pkcs8(ED);
        let a = seal_pkcs8_with_iterations(
            KeyPurpose::PolicySigning,
            ED,
            &ed_pkcs8,
            b"same",
            FAST_ITERS,
            FAST_ITERS,
        )
        .unwrap();
        let b = seal_pkcs8_with_iterations(
            KeyPurpose::PolicySigning,
            ED,
            &ed_pkcs8,
            b"same",
            FAST_ITERS,
            FAST_ITERS,
        )
        .unwrap();
        assert_ne!(a, b);
        assert_ne!(
            decode_header_with_floor(&a, FAST_ITERS).unwrap().salt,
            decode_header_with_floor(&b, FAST_ITERS).unwrap().salt
        );
        assert_ne!(
            a.get(HEADER_LEN..HEADER_LEN + NONCE_LEN),
            b.get(HEADER_LEN..HEADER_LEN + NONCE_LEN)
        );
    }
}
