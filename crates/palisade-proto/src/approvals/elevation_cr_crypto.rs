//! Shared `ring`-backed cryptographic primitives for offline elevation
//! challenge/response (#159).
//!
//! `palisade-agent` does not link `ring` directly (ADR 0008); this module
//! exposes the minimal HKDF-SHA256, HMAC-SHA256, AES-256-GCM, X25519,
//! Ed25519, SHA-256, constant-time equality, and CSPRNG primitives needed by
//! both `palisade-agent::elevation_cr` and `palisade-server::elevation_cr`.

#![forbid(unsafe_code)]

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use zeroize::Zeroizing;

use crate::pki::SignatureAlgorithm;
use crate::pki::crypto;

/// Cryptographic primitive error for offline elevation challenge/response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError(pub &'static str);

crate::impl_display_error!(CryptoError, |s, f| write!(
    f,
    "elevation challenge/response crypto error: {}",
    s.0
));

/// Fills `out` with cryptographically secure random bytes from the OS CSPRNG.
///
/// # Errors
///
/// Returns [`CryptoError`] if the OS CSPRNG fails.
pub fn fill_random(out: &mut [u8]) -> Result<(), CryptoError> {
    crypto::random(out).map_err(|e| CryptoError(e.0))
}

/// Computes SHA-256 over `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    crypto::sha256(data)
}

/// Derives a 32-byte key with HKDF-SHA256 (`salt`, `ikm`, `info`).
///
/// # Errors
///
/// Returns [`CryptoError`] if HKDF expansion fails.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    crypto::hkdf_sha256(salt, ikm, info).map_err(|e| CryptoError(e.0))
}

/// Computes HMAC-SHA256 over `message` under `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    crypto::MacKey::new(key).tag(message)
}

/// Constant-time equality comparison for equal-length byte slices.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    crypto::constant_time_eq(a, b)
}

/// Encrypts and authenticates `plaintext` under AES-256-GCM with `key`,
/// `nonce`, and `aad`, returning `ciphertext || 16-byte tag`.
///
/// # Errors
///
/// Returns [`CryptoError`] if key construction or AEAD sealing fails.
pub fn aes_256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aead_key = UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| CryptoError("invalid AES-256-GCM key"))?;
    let mut buf = plaintext.to_vec();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| CryptoError("AES-256-GCM seal failed"))?;
    Ok(buf)
}

/// Decrypts and authenticates `ciphertext_and_tag` under AES-256-GCM with
/// `key`, `nonce`, and `aad`.
///
/// # Errors
///
/// Returns [`CryptoError`] if the tag does not verify or the buffer is too
/// short.
pub fn aes_256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext_and_tag.len() < 16 {
        return Err(CryptoError("AES-256-GCM ciphertext shorter than tag"));
    }
    let aead_key = UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| CryptoError("invalid AES-256-GCM key"))?;
    let mut buf = ciphertext_and_tag.to_vec();
    let plain_len = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| CryptoError("AES-256-GCM authentication failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Derives the 32-byte X25519 public key corresponding to a 32-byte scalar.
#[must_use]
pub fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    crypto::x25519_base(secret)
}

/// Performs an ephemeral X25519 Diffie-Hellman agreement against
/// `peer_public`, returning `(ephemeral_public, shared_secret)`.
///
/// # Errors
///
/// Returns [`CryptoError`] on RNG failure or low-order peer point.
pub fn x25519_ephemeral_agree(
    peer_public: &[u8; 32],
) -> Result<([u8; 32], Zeroizing<[u8; 32]>), CryptoError> {
    crypto::x25519_ephemeral_agree(peer_public).map_err(|e| CryptoError(e.0))
}

/// Performs static X25519 Diffie-Hellman agreement with `secret` and
/// `peer_public`.
///
/// # Errors
///
/// Returns [`CryptoError`] if the peer public key produces the all-zero
/// low-order shared secret.
pub fn x25519_static_agree(
    secret: &[u8; 32],
    peer_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    crypto::x25519_static_agree(secret, peer_public).map_err(|e| CryptoError(e.0))
}

/// Generates a fresh Ed25519 private key in unencrypted PKCS#8 DER format.
///
/// # Errors
///
/// Returns [`CryptoError`] if key generation fails.
pub fn ed25519_generate_pkcs8() -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let rng = crypto::Rng::new();
    let doc =
        crypto::generate_pkcs8(SignatureAlgorithm::Ed25519, &rng).map_err(|e| CryptoError(e.0))?;
    Ok(Zeroizing::new(doc))
}

/// Extracts the 32-byte Ed25519 public key from a PKCS#8 DER document.
///
/// # Errors
///
/// Returns [`CryptoError`] if `pkcs8_der` is not a valid Ed25519 PKCS#8 key.
pub fn ed25519_public_key_from_pkcs8(pkcs8_der: &[u8]) -> Result<[u8; 32], CryptoError> {
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
        .map_err(|_| CryptoError("invalid Ed25519 PKCS#8 key"))?;
    kp.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError("unexpected Ed25519 public key length"))
}

/// Signs `message` with an Ed25519 PKCS#8 private key document.
///
/// # Errors
///
/// Returns [`CryptoError`] if `pkcs8_der` is not a valid Ed25519 key.
pub fn ed25519_sign(pkcs8_der: &[u8], message: &[u8]) -> Result<[u8; 64], CryptoError> {
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
        .map_err(|_| CryptoError("invalid Ed25519 PKCS#8 key"))?;
    let sig = kp.sign(message);
    sig.as_ref()
        .try_into()
        .map_err(|_| CryptoError("unexpected Ed25519 signature length"))
}

/// Verifies a 64-byte Ed25519 `signature` over `message` against `public_key`.
#[must_use]
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    crypto::verify(SignatureAlgorithm::Ed25519, public_key, message, signature)
}
